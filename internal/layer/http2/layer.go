package http2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
)

// Role identifies whether the Layer is the server side (peer is the client)
// or the client side (peer is the server) of an HTTP/2 connection.
type Role uint8

const (
	// ServerRole means the local endpoint behaves as the HTTP/2 server.
	ServerRole Role = iota
	// ClientRole means the local endpoint behaves as the HTTP/2 client.
	ClientRole
)

// String returns the role name.
func (r Role) String() string {
	switch r {
	case ServerRole:
		return "server"
	case ClientRole:
		return "client"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(r))
	}
}

// options is the runtime configuration for a Layer.
//
// Body-related options (spill dir, spill threshold, max size) have moved to
// the httpaggregator package as part of USK-637 — the HTTP/2 Layer itself
// no longer owns a BodyBuffer. The Options WithBodySpillDir /
// WithBodySpillThreshold / WithMaxBodySize are retained here as shims
// (accepting the values and exposing them via BodyOpts) so callers can keep
// threading configuration through BuildConfig unchanged; the aggregator
// consults BodyOpts when wrapping the Layer's event-granular Channels.
type options struct {
	scheme               string
	ctx                  envelope.EnvelopeContext
	initialSettings      *Settings
	maxConcurrentStreams uint32
	maxHeaderListSize    uint32
	bodySpillDir         string
	bodySpillThreshold   int64
	maxBody              int64
	stateReleaser        pluginv2.StateReleaser
	goAwayObserver       func()
	// h2FingerprintProfile is the raw tls_fingerprint value (e.g.
	// "firefox") driving the upstream (ClientRole) HTTP/2 send-shape.
	// "firefox" resolves to H2FingerprintFirefox, "chrome" / "edge" to
	// H2FingerprintChrome, empty / "none" to H2FingerprintNone, and every
	// other value to H2FingerprintDefault. See
	// WithH2Fingerprint and resolveH2Fingerprint (fingerprint.go).
	h2FingerprintProfile string
	// enableConnectProtocol overrides the ServerRole-only default
	// advertisement of SETTINGS_ENABLE_CONNECT_PROTOCOL. Tracked as a
	// pointer so the zero value of options can be distinguished from
	// "explicitly disabled". nil = use role default (ServerRole = 1,
	// ClientRole = 0); non-nil = use the supplied bool.
	enableConnectProtocol *bool
	// afterLoopsStart is a USK-1138 test seam: when non-nil, startLoops
	// calls it right after launching writerLoop / readerLoop. Tests use it
	// to hold New() in the window where readerLoop can already process the
	// peer's SETTINGS, which forces the scheduling that let a SETTINGS ACK
	// precede our own SETTINGS on the wire. No production Option sets it.
	afterLoopsStart func()
	// clientIdleTimeout resolves the client idle bound (ServerRole only).
	// See WithClientIdleTimeout. nil = no bound.
	clientIdleTimeout func() (time.Duration, bool)
	// idleGoAwayLinger overrides idleGoAwayLingerDefault. Test seam only;
	// no production Option sets it. Zero = use the default.
	idleGoAwayLinger time.Duration
	// beforeAcceptPeerStream / afterRegisterPeerStream are test seams run
	// by the reader around the registration of a new peer stream: before
	// assemblerFor creates it, and between assemblerFor and the
	// EventRecvHeaders transition. No production Option sets them.
	beforeAcceptPeerStream  func(streamID uint32)
	afterRegisterPeerStream func(streamID uint32)
	// afterWindowUpdateWrite is a test seam run by the writer right after a
	// WINDOW_UPDATE frame reached the socket. No production Option sets it.
	afterWindowUpdateWrite func(streamID uint32)
	// readerEnqueueTimeout overrides readerEnqueueTimeoutDefault: how long
	// the writer may complete no socket write, while the reader waits for
	// writer-queue space, before the connection is ended (USK-1418). Test seam only; no production Option sets it.
	// Zero = use the default.
	readerEnqueueTimeout time.Duration
	// beforeReaderEnqueueWait is a test seam run by the reader when a frame
	// it must send finds the writer queue full, right before it starts to
	// wait (USK-1418). No production Option sets it.
	beforeReaderEnqueueWait func()
	// now overrides time.Now for the connection WINDOW_UPDATE cadence.
	// Test seam only; no production Option sets it. nil = time.Now.
	now func() time.Time
}

// Option configures a Layer.
type Option func(*options)

// WithScheme sets the HTTP scheme ("http" or "https") stamped onto envelopes.
func WithScheme(scheme string) Option {
	return func(o *options) { o.scheme = scheme }
}

// WithEnvelopeContext sets the EnvelopeContext template stamped onto every
// envelope produced by this Layer. ReceivedAt is overwritten per-envelope.
func WithEnvelopeContext(ctx envelope.EnvelopeContext) Option {
	return func(o *options) { o.ctx = ctx }
}

// WithInitialSettings overrides the local SETTINGS sent during the preface.
func WithInitialSettings(s Settings) Option {
	return func(o *options) {
		copyS := s
		o.initialSettings = &copyS
	}
}

// WithMaxConcurrentStreams overrides only the SETTINGS_MAX_CONCURRENT_STREAMS
// value advertised in the preface SETTINGS frame, leaving every other
// default (including the large flow-control window) intact. Zero is treated
// as "use default" and is ignored. When both WithMaxConcurrentStreams and
// WithInitialSettings are supplied, WithInitialSettings wins (the explicit
// full-Settings override takes precedence over the per-field override).
func WithMaxConcurrentStreams(n uint32) Option {
	return func(o *options) { o.maxConcurrentStreams = n }
}

// WithMaxHeaderListSize sets the local SETTINGS_MAX_HEADER_LIST_SIZE value
// the decoder will accept. 0 = use HPACK's defaultMaxHeaderListSize.
func WithMaxHeaderListSize(n uint32) Option {
	return func(o *options) { o.maxHeaderListSize = n }
}

// WithH2Fingerprint selects the browser-shaped HTTP/2 send-fingerprint the
// upstream (ClientRole) Layer presents to the peer, sourced from the
// existing tls_fingerprint value (BuildConfig.EffectiveTLSFingerprint).
// "firefox" sends Firefox's SETTINGS, WINDOW_UPDATE increment and
// pseudo-header order; "chrome" and "edge" send Chromium's (USK-1565).
// Empty / "none" (the default, USK-1438) keeps the historical SETTINGS and
// WINDOW_UPDATE increment but sends the request pseudo-headers in the order
// the client sent them (H2HeadersEvent.PseudoOrder). Every other value —
// safari / random / unknown — keeps the historical (pre-USK-1007) SETTINGS,
// WINDOW_UPDATE increment, and pseudo-header order byte-for-byte. The
// profile has no effect on ServerRole (client-facing) Layers: browser
// fingerprinting concerns the proxy's *upstream* send-shape.
func WithH2Fingerprint(profile string) Option {
	return func(o *options) { o.h2FingerprintProfile = profile }
}

// WithBodySpillDir records the directory used for body spill temp files.
// The Layer itself no longer owns BodyBuffers post-USK-637; the aggregator
// wrapper reads this value via BodyOpts to drive its spill decisions.
func WithBodySpillDir(dir string) Option {
	return func(o *options) { o.bodySpillDir = dir }
}

// WithBodySpillThreshold records the spill threshold for aggregator use.
func WithBodySpillThreshold(n int64) Option {
	return func(o *options) { o.bodySpillThreshold = n }
}

// WithMaxBodySize records the absolute body size cap for aggregator use.
func WithMaxBodySize(n int64) Option {
	return func(o *options) { o.maxBody = n }
}

// WithEnableConnectProtocol overrides whether SETTINGS_ENABLE_CONNECT_PROTOCOL
// (RFC 8441 §3) is advertised in the initial SETTINGS frame. By default
// ServerRole advertises 1 (extended CONNECT permitted) and ClientRole
// advertises nothing for this setting. Passing true on either role forces
// advertisement of value 1; passing false on either role suppresses
// advertisement entirely. Per RFC 8441 §3, only servers SHOULD advertise
// this setting in production; the override is provided so tests and
// diagnostic configurations can mirror the server's setting from the client
// side.
//
// USK-764: introduced solely to let tests exercise the off-path. The live
// data path always uses the role default.
func WithEnableConnectProtocol(enable bool) Option {
	return func(o *options) {
		v := enable
		o.enableConnectProtocol = &v
	}
}

// WithStateReleaser injects a pluginv2.StateReleaser the Layer invokes
// when a stream reaches its terminal state. nil = no-op (legacy parallel:
// the Layer compiles and runs without pluginv2 wired up). The release is
// fired exactly once per stream from channel.markTerminated, regardless
// of which terminal path triggered it (Close, RST_STREAM, peer GOAWAY-
// driven failStream, or layer broadcastShutdown).
func WithStateReleaser(r pluginv2.StateReleaser) Option {
	return func(o *options) { o.stateReleaser = r }
}

// WithGoAwayObserver registers cb to fire exactly once when the Layer
// observes a peer GOAWAY frame on the wire. The callback is invoked from
// the readerLoop goroutine at internal/layer/http2/reader.go's
// handleGoAwayFrame site, after Conn.HandleGoAway records the state
// transition and before failStreamsAfterGoAway notifies open streams —
// the earliest deterministic point at which GoAwayClosed() will read
// true on subsequent calls.
//
// Contract — non-blocking callback:
//
//   - cb MUST return promptly (microseconds, not milliseconds). The
//     readerLoop is the sole consumer of the upstream TCP/TLS conn; any
//     work performed inside cb stalls every other frame on this
//     connection (DATA / HEADERS / WINDOW_UPDATE / PING_ACK).
//   - cb MUST NOT call back into this Layer's blocking surfaces
//     (Close, Channel.Send/Next on this Layer). Doing so risks self-
//     deadlock because some of those paths re-enter the readerLoop's
//     synchronisation surfaces.
//   - cb MUST NOT acquire mutexes whose holders may themselves block on
//     readerLoop progress.
//
// Typical use (USK-992): cb is a closure that performs a non-blocking
// send on a buffered cap=1 wake channel consumed by a separate worker
// goroutine. The worker performs the actual TCP+TLS dial, off the
// readerLoop hot path.
//
// nil cb is a no-op (the option may be passed unconditionally). The
// callback fires at most once per Layer regardless of how many GOAWAY
// frames the peer sends (RFC 9113 §6.8 permits multiple GOAWAYs with
// non-decreasing last_stream_id; a hostile peer can also burst them):
// the bootstrap registration installed by this Option is wrapped in
// the same per-registration sync.Once as any caller of
// RegisterGoAwayObserver.
//
// USK-994: WithGoAwayObserver is the construction-time bootstrap over
// the runtime-attachable mechanism. Use RegisterGoAwayObserver when you
// need to attach an observer to an already-constructed Layer (e.g. a
// pooled Layer handed out by connector/h2_pool to a CONNECT that wants
// to participate in proactive pre-warm).
func WithGoAwayObserver(cb func()) Option {
	return func(o *options) { o.goAwayObserver = cb }
}

// WithClientIdleTimeout bounds how long a client-facing (ServerRole)
// connection may stay open with no open streams. fn is resolved each time
// an idle period starts: ok=false disables the bound for that period, a
// positive d arms it. When it elapses the Layer sends GOAWAY(NO_ERROR) with
// the last processed client stream id and closes the connection.
// Ignored on ClientRole Layers. nil fn (the default) means no bound.
func WithClientIdleTimeout(fn func() (time.Duration, bool)) Option {
	return func(o *options) { o.clientIdleTimeout = fn }
}

// BodyBufferOpts exposes the aggregator-relevant body configuration values
// threaded into this Layer at construction time. The aggregator reads these
// when wrapping a per-stream Channel so body accumulation respects the same
// limits the HTTP/1.x Layer applies.
type BodyBufferOpts struct {
	SpillDir       string
	SpillThreshold int64
	MaxBody        int64
}

// BodyOpts returns the body-buffer configuration threaded into this Layer.
// Used by internal/layer/httpaggregator to size its BodyBuffer operations.
func (l *Layer) BodyOpts() BodyBufferOpts {
	return BodyBufferOpts{
		SpillDir:       l.opts.bodySpillDir,
		SpillThreshold: l.opts.bodySpillThreshold,
		MaxBody:        l.opts.maxBody,
	}
}

// Layer is the HTTP/2 Layer per RFC-001. It wraps a net.Conn and yields one
// event-granular Channel per HTTP/2 stream via Channels().
type Layer struct {
	netConn     net.Conn
	role        Role
	streamID    string // connection-level identifier (logging / trace correlation)
	opts        options
	conn        *Conn
	frameReader *frame.Reader
	frameWriter *frame.Writer
	decoder     *hpack.Decoder
	encoder     *hpack.Encoder

	encoderTableSize uint32

	// h2Fingerprint is the resolved browser send-fingerprint for this Layer
	// (set once in New). It drives the request pseudo-header order emitted by
	// the native send path (sendHeadersEvent). ClientRole-only: ServerRole
	// Layers always resolve to H2FingerprintDefault.
	h2Fingerprint H2Fingerprint

	// streamCreditBatch, streamEventCap and streamHeaderBudget are derived
	// once in New from the local SETTINGS_INITIAL_WINDOW_SIZE, which this
	// Layer only advertises in its preface (USK-1399, RFC-001 §9.1 point 3). streamCreditBatch is
	// the read-driven stream WINDOW_UPDATE batch: half the advertised stream
	// window. streamEventCap bounds the events one stream may queue for its
	// consumer, counting every event: flow control bounds DATA by bytes but
	// not by frame count (a peer may send many small or zero-length DATA
	// frames), and does not bound header blocks at all, so this caps the
	// per-event overhead. streamHeaderBudget bounds the header-block bytes
	// (raw + decoded, see headerBlockCharge) one stream may queue unread —
	// a peer may send any number of 1xx responses — at the advertised
	// stream window.
	streamCreditBatch  uint32
	streamEventCap     int
	streamHeaderBudget uint64

	// connCredit is the connection WINDOW_UPDATE cadence, set once in New
	// from the fingerprint and role (connCreditPolicyFor). connUnacked is
	// the arrival credit not yet handed to the writer and lastConnWU the
	// time the last connection WINDOW_UPDATE was handed over (the startup
	// one included); both are owned by the reader goroutine
	// (connWindowUpdate). Credit still withheld when the connection ends is
	// dropped: nothing can spend it.
	connCredit  connCreditPolicy
	connUnacked uint32
	lastConnWU  time.Time

	// eventCapWarned / headerBudgetWarned make the first reset for each
	// queue bound on this connection a Warn and later ones Debug, so a peer
	// resetting streams in a loop cannot flood the log.
	eventCapWarned     atomic.Bool
	headerBudgetWarned atomic.Bool

	mu         sync.Mutex
	channels   map[uint32]*channel
	assemblers map[uint32]*eventAssembler
	closed     bool

	channelOut          chan layer.Channel
	closeChannelOutOnce sync.Once

	pendingHeaderStream uint32
	// headerBlockOpen mirrors pendingHeaderStream != 0 for the idle
	// goroutine, which must not read the reader-owned field (USK-1188).
	// Written only through setPendingHeaderStream.
	headerBlockOpen atomic.Bool
	// pendingAsm is the assembler collecting the header block of
	// pendingHeaderStream (nil when no block is open or the block is being
	// discarded). Reader goroutine only.
	pendingAsm *eventAssembler

	// discard is the reader goroutine's state for a header block it decodes
	// only to keep the HPACK dynamic table in sync and then drops (a
	// refused stream, or a stream this endpoint already closed). Reader
	// goroutine only. See discardHeaderFragment.
	discard *headerDiscard

	// retired holds ids of streams the writer goroutine closed (sent
	// END_STREAM or RST_STREAM) whose reader-owned state (l.assemblers) and
	// l.channels entry the reader still has to clean up (USK-1144).
	// Guarded by retireMu, a leaf lock; retirePending mirrors
	// len(retired) > 0 so the reader's per-frame check is one atomic load.
	retireMu      sync.Mutex
	retired       []uint32
	retirePending atomic.Bool

	writerQueue chan writeRequest
	writerDone  chan struct{}
	readerDone  chan struct{}

	shutdown     chan struct{}
	shutdownOnce sync.Once

	// firstHdr is the first peer HEADERS envelope (a copy), published by
	// closing firstHdrCh once (FirstPeerHeaders, ServerRole only).
	firstHdrOnce sync.Once
	firstHdrCh   chan struct{}
	firstHdr     *envelope.Envelope
	// targetHost is the SetTargetHost override of the context template's
	// TargetHost; nil means none.
	targetHost atomic.Pointer[string]

	// closeConnOnce makes netConn.Close single-owner: Close and the stall
	// teardown (abortStalledWriter) both close it (USK-1418). closeConnErr
	// is the result of that one Close.
	closeConnOnce sync.Once
	closeConnErr  error
	// writerStalled is set by abortStalledWriter: the writer made no
	// progress for readerEnqueueTimeout while the reader had a frame to
	// send, and the connection is being ended (USK-1418). The reader
	// returns at its next check.
	writerStalled atomic.Bool
	// writeProgress counts socket writes the writer completed (every
	// frame goes through progressWriter). readerEnqueue reads it to tell a
	// writer that is slow from one that has stopped (USK-1418 review F-1).
	writeProgress atomic.Uint64

	// goAwayObsMu protects goAwayObs and goAwayHit. Held only briefly:
	//   - registration / cancellation: append / O(N) pointer-identity scan
	//     over a list whose typical length is 1-4 (one per CONNECT sharing
	//     the pooled Layer up to MaxStreamsPerConn).
	//   - handleGoAwayFrame: snapshot the slice and set goAwayHit, drop the
	//     lock, then fire each entry's per-registration sync.Once outside
	//     the lock so a misbehaved observer cannot stall the readerLoop's
	//     mutex.
	//
	// Each registration carries its own sync.Once (goAwayObsEntry.once) so
	// concurrent CONNECTs sharing one pooled Layer each get exactly one
	// observer fire per (Layer, registration) tuple — whether they
	// registered before the first GOAWAY arrived (normal path) or after
	// (fires synchronously inside RegisterGoAwayObserver).
	//
	// USK-994: see RegisterGoAwayObserver for the runtime-attachable API.
	// WithGoAwayObserver remains the construction-time bootstrap; it
	// installs itself via the same mechanism inside New so the two paths
	// share one observer list.
	goAwayObsMu sync.Mutex
	goAwayObs   []*goAwayObsEntry
	goAwayHit   bool

	// windowUpdated (cap 1) wakes the writer to resume DATA parked on flow
	// control and to apply stream resets recorded in sched (USK-1166).
	windowUpdated chan struct{}

	// sched is the writer goroutine's flow-control scheduler (USK-1166).
	sched *writeSched

	// nextClientStreamID is the next odd id to hand out to a client-
	// initiated stream. Allocation happens lazily — on the first
	// sendHeadersEvent — under mu, atomically with the writer-queue
	// enqueue (USK-740). This guarantees id order matches enqueue order
	// on the writer queue, which is FIFO from there to the wire, and so
	// satisfies RFC 9113 §5.1.1 wire-order without an explicit
	// HEADERS-order gate.
	nextClientStreamID uint32

	lastErrMu sync.Mutex
	lastErr   error

	// streamsChanged (cap 1) wakes idleLoop when a stream is retired, so it
	// can start an idle period once none is open (USK-1188). nil when the
	// Layer runs no idleLoop.
	streamsChanged chan struct{}
	// idleDone is closed when idleLoop exits; nil when there is none.
	idleDone chan struct{}
}

// Role returns the Layer's role (ServerRole or ClientRole).
func (l *Layer) GetRole() Role { return l.role }

// releaseStreamState fires the configured pluginv2.StateReleaser for
// streamID using the Layer's EnvelopeContext.ConnID. No-op when no
// releaser was configured (the legacy parallel path) or when ConnID is
// unset (defensive — refuses to issue a release with an empty key).
func (l *Layer) releaseStreamState(streamID string) {
	if l.opts.stateReleaser == nil {
		return
	}
	if l.opts.ctx.ConnID == "" {
		return
	}
	l.opts.stateReleaser.ReleaseStream(l.opts.ctx.ConnID, streamID)
}

// EnvelopeContextTemplate returns a copy of the EnvelopeContext template
// stamped onto envelopes produced by this Layer.
func (l *Layer) EnvelopeContextTemplate() envelope.EnvelopeContext {
	c := l.opts.ctx
	l.applyTargetHost(&c)
	return c
}

// Scheme returns the HTTP scheme ("http" or "https") this Layer was built
// with (see [WithScheme]); the zero-value Layer reports "". The connector
// GOAWAY redial uses it to redial over the same transport the original
// stack was built on: "http" stacks (cleartext h2c, BuildPlainH2CStack) sit
// on plain TCP, every other Layer on TLS.
func (l *Layer) Scheme() string {
	return l.opts.scheme
}

// LastReaderError returns the most recent non-EOF error observed by the
// reader goroutine.
func (l *Layer) LastReaderError() error {
	l.lastErrMu.Lock()
	defer l.lastErrMu.Unlock()
	return l.lastErr
}

// GoAwayClosed reports whether this Layer can no longer accept new streams
// because GOAWAY has been sent (locally) or received (from peer). OpenStream
// returns *layer.StreamError{Code: ErrorRefused} in either case (see
// Layer.OpenStream below); the connection pool calls this to evict dead
// entries before handing them out, so a request that pool-hits a recycled
// upstream conn does not surface a spurious "refused" failure.
func (l *Layer) GoAwayClosed() bool {
	if sent, _ := l.conn.GoAwaySent(); sent {
		return true
	}
	if recv, _, _ := l.conn.GoAwayReceived(); recv {
		return true
	}
	return false
}

// goAwayObsEntry is one registration with a per-registration sync.Once
// that gates the observer call so each cb fires at most once per
// (Layer, registration) tuple regardless of how many GOAWAY frames the
// peer sends.
//
// Cancellation semantics: the registration's cancel func removes the
// entry from l.goAwayObs under goAwayObsMu. An in-flight
// handleGoAwayFrame snapshot taken before cancel may still hold a
// *goAwayObsEntry pointer to a removed entry; if entry.once.Do has not
// yet run on that pointer at the moment cancel completes, the cb still
// fires once (the per-registration Once gates the call, not the live
// slice membership). Subsequent GOAWAYs after cancel cannot re-fire
// because the entry is no longer reachable from the live slice. The
// pre-fire-versus-cancel race window is intrinsic to the snapshot-then-
// fire-outside-the-lock design (chosen so a misbehaved cb cannot stall
// the readerLoop's mutex) and is documented as acceptable: cb runs at
// most one extra time beyond the cancel call.
type goAwayObsEntry struct {
	cb   func()
	once sync.Once
}

// RegisterGoAwayObserver attaches cb to fire exactly once when the Layer
// observes a peer GOAWAY frame. Returns a cancel func the caller MUST
// invoke at lifecycle end (e.g. CONNECT exit) to remove cb from the
// Layer's observer list — Layers outlive any single CONNECT (they are
// pooled), so leaving cb registered would (a) leak the per-CONNECT
// closure capture across CONNECTs (memory) and (b) cause a GOAWAY in a
// future CONNECT to tickle the dead CONNECT's wake channel
// (correctness).
//
// If the Layer has ALREADY observed GOAWAY at registration time
// (GoAwayClosed() reads true), cb fires synchronously before
// RegisterGoAwayObserver returns. This closes the race between
// Pool.Get returning a Layer that observed GOAWAY between the previous
// CONNECT's release and this CONNECT's Get, and the caller installing
// the observer.
//
// Each cb is independently wrapped in sync.Once so different CONNECTs
// sharing the same pooled Layer each receive exactly one observer fire
// per (Layer, registration) tuple — regardless of whether they
// registered before or after the first GOAWAY arrived.
//
// Contract — non-blocking callback: inherits the WithGoAwayObserver
// rules verbatim (see godoc on WithGoAwayObserver). The callback runs
// on the readerLoop goroutine when a peer GOAWAY arrives during the
// registration's lifetime, or synchronously on the caller's goroutine
// when GOAWAY was observed before registration.
//
// nil cb is a no-op; the returned cancel func is also a no-op (safe to
// defer unconditionally).
//
// The returned cancel func is idempotent — calling it more than once is
// safe.
//
// USK-994: introduced to plumb proactive pre-warm wake signalling
// through the pool-constructed chain[0] Layer in
// internal/proxybuild/builder.go::buildOnHTTP2Stack.
func (l *Layer) RegisterGoAwayObserver(cb func()) (cancel func()) {
	if cb == nil {
		return func() {}
	}
	entry := &goAwayObsEntry{cb: cb}

	l.goAwayObsMu.Lock()
	hit := l.goAwayHit
	if !hit && l.GoAwayClosed() {
		// USK-1003: handleGoAwayFrame flips conn-level state via
		// l.conn.HandleGoAway BEFORE acquiring goAwayObsMu to set
		// goAwayHit (reader.go:101 vs reader.go:153-154). A caller that
		// observes GoAwayClosed() == true and immediately registers can
		// race into the gap between those two writes — goAwayHit reads
		// false here, the entry would be appended to l.goAwayObs, and
		// the reader's pending snapshot would fire cb async. The godoc
		// promises a synchronous fire when GOAWAY is already visible,
		// so cross-check the conn-level signal under goAwayObsMu and
		// treat it as already-hit. GoAwayClosed() reads conn-level
		// mutexes, not goAwayObsMu, so this is safe to call here.
		hit = true
	}
	if !hit {
		l.goAwayObs = append(l.goAwayObs, entry)
	}
	l.goAwayObsMu.Unlock()

	if hit {
		// GOAWAY already observed before this registration. Fire
		// synchronously outside the lock so cb's contract (non-blocking)
		// does not pin goAwayObsMu. Use the entry's own once so a
		// pathological cancel + re-fire path stays single-fire.
		entry.once.Do(cb)
		// No live entry to remove; cancel is a no-op.
		return func() {}
	}

	var cancelOnce sync.Once
	return func() {
		cancelOnce.Do(func() {
			l.goAwayObsMu.Lock()
			defer l.goAwayObsMu.Unlock()
			// O(N) pointer-identity scan; N is typically 1-4.
			for i, e := range l.goAwayObs {
				if e == entry {
					// Order-preserving removal — order does not matter
					// for observer semantics, but keeps debug output
					// stable.
					l.goAwayObs = append(l.goAwayObs[:i], l.goAwayObs[i+1:]...)
					return
				}
			}
		})
	}
}

// IsShutdown reports whether this Layer's shutdown channel has been closed.
// A closed shutdown channel means the Layer can no longer accept new streams
// — OpenStream returns *layer.StreamError{Code: ErrorRefused, Reason: "layer
// shutdown"} for any caller in this state.
//
// USK-796: complements GoAwayClosed for the upstream-clean-EOF path. When
// handleReadError observes io.EOF (upstream FIN), it closes the shutdown
// channel without setting lastErr and without exchanging GOAWAY, so neither
// LastReaderError() nor GoAwayClosed() flags the Layer as dead. The pool
// must consult IsShutdown() to evict such entries before handing them to
// the next CONNECT, otherwise the pool fast-path immediately surfaces
// "layer shutdown" failures.
//
// Implemented as a non-blocking select on the existing shutdown channel,
// plus the writerStalled flag the stall teardown sets before it fails the
// open streams (USK-1418): no locks, safe to call concurrently with the
// writer path that closes the channel via shutdownOnce.
func (l *Layer) IsShutdown() bool {
	if l.writerStalled.Load() {
		// The stall teardown is ending the connection; it closes shutdown
		// after failing the open streams (USK-1418).
		return true
	}
	select {
	case <-l.shutdown:
		return true
	default:
		return false
	}
}

// ActiveStreamCount returns the number of streams currently open or
// half-closed.
func (l *Layer) ActiveStreamCount() int {
	return l.conn.Streams().ActiveCount()
}

// InitiatedStreams reports whether this Layer has ever allocated a
// locally initiated stream id for a request HEADERS (USK-1179). The
// signal is client-side and lifetime-scoped:
// an OpenStream that is refused, or a channel that is opened but never
// sends HEADERS, does not count.
func (l *Layer) InitiatedStreams() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.nextClientStreamID > 1
}

// PeerMaxConcurrentStreams returns the peer-advertised
// SETTINGS_MAX_CONCURRENT_STREAMS.
func (l *Layer) PeerMaxConcurrentStreams() uint32 {
	if !l.conn.PeerSettingsReceived() {
		return 0
	}
	return l.conn.PeerSettings().MaxConcurrentStreams
}

// PeerSettings returns the peer-advertised initial SETTINGS, or the
// RFC 9113 §6.5.2 defaults if no peer SETTINGS frame has been received
// yet. Callers that need to distinguish "received default" from "not yet
// received" should call PeerSettingsReceived first, or wait on
// WaitPeerSettings.
func (l *Layer) PeerSettings() Settings {
	return l.conn.PeerSettings()
}

// PeerSettingsReceived reports whether the peer has sent at least one
// SETTINGS frame.
func (l *Layer) PeerSettingsReceived() bool {
	return l.conn.PeerSettingsReceived()
}

// ErrShutdownBeforePeerSettings is returned by WaitPeerSettings when the
// Layer is torn down before the peer's first SETTINGS frame arrives.
var ErrShutdownBeforePeerSettings = errors.New("http2: layer shutdown before peer SETTINGS received")

// WaitPeerSettings blocks until the peer's first non-ACK SETTINGS frame is
// applied, the supplied context is canceled, or the Layer is shut down. On
// success returns nil and PeerSettings() / PeerSettingsReceived() reflect
// the peer's advertised values.
//
// Errors:
//   - ctx.Err() when ctx is canceled or its deadline expires before peer
//     SETTINGS arrive
//   - ErrShutdownBeforePeerSettings when l.shutdown closes (Close() called,
//     reader observed EOF, etc.) before peer SETTINGS arrive
//
// USK-871: the proxy ServerRole needs to mirror the upstream's
// SETTINGS_ENABLE_CONNECT_PROTOCOL value, so stack assembly waits on this
// signal between dialing upstream and constructing the client-facing Layer.
// Fast-path: if the peer SETTINGS frame has already been observed, returns
// immediately with nil.
func (l *Layer) WaitPeerSettings(ctx context.Context) error {
	ready := l.conn.PeerSettingsReady()
	// Fast path: already received. The channel close on a closed channel is
	// monotonic so this is race-free.
	select {
	case <-ready:
		return nil
	default:
	}
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-l.shutdown:
		return ErrShutdownBeforePeerSettings
	}
}

// New creates an HTTP/2 Layer wrapping conn.
func New(conn net.Conn, streamID string, role Role, opts ...Option) (*Layer, error) {
	o := options{
		scheme: "https",
	}
	for _, opt := range opts {
		opt(&o)
	}

	// USK-1007: resolve the browser send-fingerprint once. Firefox and
	// Chrome shaping apply to the upstream (ClientRole) send-shape only;
	// every other profile (and every ServerRole Layer) resolves to the
	// historical default behaviour, keeping the pre-USK-1007 wire output
	// intact.
	fp := resolveH2Fingerprint(o.h2FingerprintProfile, role)

	httpConn := NewConn()
	if o.initialSettings != nil {
		settings := *o.initialSettings
		applyEnablePushDefault(&settings, role)
		applyEnableConnectProtocolDefault(&settings, role, o.enableConnectProtocol)
		if err := httpConn.SetLocalSettings(settings); err != nil {
			return nil, err
		}
	} else {
		def := defaultLocalSettings(fp)
		// Apply per-field MaxConcurrentStreams override only when the
		// caller did not supply a full WithInitialSettings; the explicit
		// override wins per the WithMaxConcurrentStreams contract. (The
		// Firefox and Chrome shapes drop MAX_CONCURRENT_STREAMS from the
		// wire regardless — firefoxSettingsFrame / chromeSettingsFrame never
		// emit it — but honouring the field here keeps the local-settings
		// accounting consistent for that unusual combination.)
		if o.maxConcurrentStreams != 0 {
			def.MaxConcurrentStreams = o.maxConcurrentStreams
		}
		applyEnablePushDefault(&def, role)
		applyEnableConnectProtocolDefault(&def, role, o.enableConnectProtocol)
		if err := httpConn.SetLocalSettings(def); err != nil {
			return nil, err
		}
	}
	local := httpConn.LocalSettings()
	httpConn.Streams().SetLocalResetCapacity(2 * int(local.MaxConcurrentStreams))

	// Our HEADER_TABLE_SIZE sizes only the decoder. The encoder's table is
	// bounded by the peer's setting, which starts at 4096 (RFC 7541 §4.2,
	// RFC 9113 §6.5.2); handleWriteHeaders follows the peer's value once
	// it arrives. Starting the encoder at our own (larger) value would open
	// the first header block with a table size update no browser sends
	// (USK-1565).
	dec := hpack.NewDecoder(local.HeaderTableSize)
	if o.maxHeaderListSize > 0 {
		dec.SetMaxHeaderListSize(o.maxHeaderListSize)
	}
	enc := hpack.NewEncoder(defaultHeaderTableSize, true)

	l := &Layer{
		netConn:            conn,
		role:               role,
		streamID:           streamID,
		opts:               o,
		conn:               httpConn,
		frameReader:        frame.NewReader(conn),
		decoder:            dec,
		encoder:            enc,
		channels:           make(map[uint32]*channel),
		assemblers:         make(map[uint32]*eventAssembler),
		channelOut:         make(chan layer.Channel, 8),
		writerQueue:        make(chan writeRequest, 64),
		writerDone:         make(chan struct{}),
		readerDone:         make(chan struct{}),
		shutdown:           make(chan struct{}),
		firstHdrCh:         make(chan struct{}),
		windowUpdated:      make(chan struct{}, 1),
		sched:              newWriteSched(),
		nextClientStreamID: 1,
		encoderTableSize:   defaultHeaderTableSize,
		h2Fingerprint:      fp,
		streamCreditBatch:  streamCreditBatchFor(local.InitialWindowSize),
		streamEventCap:     streamEventCapFor(local.InitialWindowSize),
		streamHeaderBudget: uint64(local.InitialWindowSize),
		connCredit:         connCreditPolicyFor(fp, role),
	}
	l.frameWriter = frame.NewWriter(&progressWriter{w: conn, n: &l.writeProgress})
	// USK-1426: the receive cap is the MAX_FRAME_SIZE we advertise (RFC
	// 9113 §4.2), never the peer's. It applies from the first frame, not
	// from the peer's ACK of our SETTINGS: until that ACK the peer may
	// still assume the 16384 default, so a value above 16384 would accept
	// frames a stricter endpoint rejects. Every production path uses 16384
	// (advertised by the Firefox fingerprint and DefaultSettings, left at
	// the RFC 9113 initial value by the Chrome fingerprint, which does not
	// send it), so the gap is not reachable today; re-open (ACK-gate the
	// raise) when one advertises more. SetLocalSettings already range-checked the value.
	if err := l.frameReader.SetMaxFrameSize(local.MaxFrameSize); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http2: receive max frame size: %w", err)
	}
	if role == ServerRole && o.clientIdleTimeout != nil {
		l.streamsChanged = make(chan struct{}, 1)
		l.idleDone = make(chan struct{})
	}

	if err := l.runPreface(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// USK-994: install the WithGoAwayObserver bootstrap (if any) through
	// the runtime-attachable mechanism so the single fire path is
	// uniform with RegisterGoAwayObserver callers. The bootstrap
	// observer lives for the Layer's lifetime, so we discard the cancel
	// func — matches the pre-USK-994 single-slot semantics exactly.
	if o.goAwayObserver != nil {
		_ = l.RegisterGoAwayObserver(o.goAwayObserver)
	}

	// USK-1138: queue our SETTINGS (and the connection WINDOW_UPDATE)
	// BEFORE starting the goroutines. RFC 9113 §3.4 requires our SETTINGS
	// to be the first frame we send. If readerLoop ran first it could
	// process a peer SETTINGS that is already readable (e.g. coalesced
	// with the client preface) and queue its ACK ahead of our SETTINGS;
	// nghttp2 / curl reject that with GOAWAY(PROTOCOL_ERROR, "SETTINGS
	// expected"). writerLoop is the single FIFO consumer, so wire order is
	// enqueue order. writerQueue is buffered (64) and writerDone is still
	// open, so these two enqueues never block.
	l.enqueueWrite(writeRequest{settings: &writeSettings{
		params: settingsToFrame(local, role, fp),
	}})

	bump := connWindowIncrement(fp)
	if err := l.conn.IncrementRecvWindow(bump); err != nil {
		// No goroutines have been started yet, so nothing leaks.
		_ = conn.Close()
		return nil, err
	}
	l.enqueueWrite(writeRequest{windowUpdate: &writeWindowUpdate{
		streamID:        0,
		increment:       bump,
		skipLocalUpdate: true,
	}})
	l.lastConnWU = l.now()

	l.startLoops()

	return l, nil
}

// now returns the current time, or the test clock when one is set.
func (l *Layer) now() time.Time {
	if l.opts.now != nil {
		return l.opts.now()
	}
	return time.Now()
}

// startLoops launches the writer and reader goroutines, and the idle
// goroutine when the client idle bound is configured (USK-1188). All
// terminate on Close() (writerDone / readerDone / idleDone). The
// afterLoopsStart hook, if set, runs after the goroutines have been started
// (USK-1138 test seam).
func (l *Layer) startLoops() {
	go l.writerLoop()
	go l.readerLoop()
	if l.idleDone != nil {
		go l.idleLoop()
	}
	if l.opts.afterLoopsStart != nil {
		l.opts.afterLoopsStart()
	}
}

// minStreamEventCap is the floor of the per-stream event cap.
const minStreamEventCap = 1024

// streamCreditBatchFor returns the stream WINDOW_UPDATE batch size for a
// local initial stream window: half the window, as browsers and x/net do,
// so the peer always has at least half a window of room while the
// consumer keeps reading. Never 0, so a credit is never stranded.
func streamCreditBatchFor(initialWindow uint32) uint32 {
	if b := initialWindow / 2; b > 0 {
		return b
	}
	return 1
}

// streamEventCapFor returns the per-stream queued-event cap for a local
// initial stream window: max(1024, window/1024). 16384 for the default
// 16 MiB window; 1024 for 128 KiB (Firefox) or less. The cap counts every
// queued event, so it budgets an average of at least 1 KiB of window per
// event; a peer that sends a held stream many smaller frames (e.g. one SSE
// event per DATA frame) is reset once the cap is reached, even within its
// flow-control window.
func streamEventCapFor(initialWindow uint32) int {
	if c := int(initialWindow / 1024); c > minStreamEventCap {
		return c
	}
	return minStreamEventCap
}

const defaultLargeConnWindow = 16 * 1024 * 1024
const defaultLargeStreamWindow = 16 * 1024 * 1024

const closeDrainTimeout = 100 * time.Millisecond

// Channels yields one event-granular Channel per HTTP/2 stream.
//
// The reader goroutine hands each new peer stream over on this channel
// (capacity 8) and waits while it is full, so the caller must drain it in a
// loop and do no per-stream work in the receive loop — hand each Channel to
// its own goroutine (USK-1418).
func (l *Layer) Channels() <-chan layer.Channel { return l.channelOut }

// OpenStream returns a new client-initiated stream Channel. Only valid
// in ClientRole.
//
// USK-740: OpenStream is a pure constructor. The wire-level HTTP/2
// stream id is NOT allocated here — it is reserved lazily on the first
// sendHeadersEvent, atomically with the state-machine transition,
// channel registration, and writer-queue enqueue. Because the writer
// queue is FIFO and the lazy-allocate critical section is single-mu,
// id order matches enqueue order by construction, satisfying RFC 9113
// §5.1.1 wire-order. The HEADERS-order gate USK-739 introduced is no
// longer needed.
//
// Side effects:
//   - h2Stream on the returned channel reads as 0 until the first Send
//     (use H2StreamID() to observe). For tests that need to assert id
//     ordering, drive a Send before reading the id.
//   - Pairing OpenStream with Close() is no longer required for
//     synchronization correctness. Callers may still want to Close in
//     the abandon-without-Send case for resource cleanup, but a
//     channel orphaned between OpenStream and Send no longer blocks
//     subsequent OpenStream callers.
func (l *Layer) OpenStream(ctx context.Context) (layer.Channel, error) {
	if l.role != ClientRole {
		return nil, errors.New("http2: OpenStream is only valid in ClientRole")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.shutdown:
		return nil, &layer.StreamError{Code: layer.ErrorRefused, Reason: "layer shutdown"}
	default:
	}

	if se := l.goAwayRefusal(); se != nil {
		return nil, se
	}

	// Pure constructor: bind to layer, leave h2Stream==0 so the first
	// sendHeadersEvent can allocate the id under l.mu.
	return newChannel(l, 0), nil
}

// goAwayRefusal returns the refusal for a new locally initiated stream once
// the connection has sent or received GOAWAY, or nil. RFC 9113 §6.8: after
// GOAWAY an endpoint MUST NOT open additional streams, whatever the
// last_stream_id. OpenStream and the lazy first-HEADERS id allocation
// (USK-1175) share it so the two gates refuse on identical predicates.
func (l *Layer) goAwayRefusal() *layer.StreamError {
	if sent, _ := l.conn.GoAwaySent(); sent {
		return &layer.StreamError{Code: layer.ErrorRefused, Reason: "GOAWAY sent"}
	}
	if recv, _, _ := l.conn.GoAwayReceived(); recv {
		return &layer.StreamError{Code: layer.ErrorRefused, Reason: "GOAWAY received"}
	}
	return nil
}

// Close tears down the Layer: sends GOAWAY (best-effort; skipped if the
// writer cannot accept it within closeDrainTimeout, or if a GOAWAY was
// already sent), drains the writer, closes streams, closes the connection.
// Safe to call multiple times.
func (l *Layer) Close() error {
	return l.close(true)
}

// close is Close. waitIdle is false only when idleLoop itself closes the
// Layer, which must not wait for its own exit.
func (l *Layer) close(waitIdle bool) error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()

	// USK-1180: GOAWAY on teardown is advisory (RFC 9113 §6.8), so the
	// enqueue is bounded. If the writer cannot drain the queue (since
	// USK-1166 it no longer waits on flow control, but a socket write can
	// still block on a peer that stops reading) and the queue is full, a blocking enqueue
	// would never return — shutdown is not closed yet, so nothing wakes the
	// writer, the reader, or this goroutine. Give up on GOAWAY instead and
	// proceed to close(shutdown), which unblocks every waiter.
	//
	// A GOAWAY already sent (the idle GOAWAY, or one answering a connection
	// error) is not repeated (USK-1188): the peer already knows which
	// streams were processed.
	last := l.conn.Streams().LastPeerStreamID()
	if sent, _ := l.conn.GoAwaySent(); !sent && !l.enqueueWriteBounded(writeRequest{goAway: &writeGoAway{
		lastStreamID: last,
		code:         ErrCodeNo,
	}}, closeDrainTimeout) {
		// The peer will see the connection close without a GOAWAY. Leave a
		// trace so that anomaly is explainable from the proxy log.
		slog.Debug("http2: GOAWAY not sent on Close; writer queue full or writer already exited",
			slog.String("role", l.role.String()),
			slog.String("conn_stream_id", l.streamID),
			slog.Uint64("last_stream_id", uint64(last)),
		)
	}

	l.shutdownOnce.Do(func() { close(l.shutdown) })

	select {
	case <-l.writerDone:
	case <-time.After(closeDrainTimeout):
	}
	closeErr := l.closeNetConn()
	<-l.writerDone
	<-l.readerDone
	if waitIdle && l.idleDone != nil {
		<-l.idleDone
	}

	l.broadcastShutdown()
	return closeErr
}

// enqueueWrite places a write request on the writer queue.
//
// USK-812: Go's select is pseudo-random when multiple cases are ready, so a
// concurrent close(shutdown) racing a queue-send with available buffer
// capacity could pseudo-randomly reject the request even though the
// writer's drain loop would have processed it. Try the buffered send first
// in a non-blocking probe; only fall back to the cancellation branch when
// the queue is genuinely full. The writerLoop's `case <-l.shutdown:` branch
// drains queued requests best-effort, so a request enqueued just before
// shutdown still reaches the wire.
//
// Post-exit safety: if writerLoop has already returned (writerDone closed),
// any send to writerQueue would be orphaned — there is no consumer. Short-
// circuit such sends to failWriteRequest(ErrWriterClosed) so done fires
// and the caller unwinds at once. The slow-path select also adds
// `<-l.writerDone` for the queue-full case. A send that still lands on the
// buffer after the writer stopped reading it gets no done; waitDone ends
// that wait on writerDone (USK-1547).
func (l *Layer) enqueueWrite(req writeRequest) {
	select {
	case <-l.writerDone:
		failWriteRequest(req, ErrWriterClosed)
		return
	default:
	}
	select {
	case l.writerQueue <- req:
		return
	default:
	}
	select {
	case l.writerQueue <- req:
	case <-l.writerDone:
		failWriteRequest(req, ErrWriterClosed)
	case <-l.shutdown:
		failWriteRequest(req, ErrWriterClosed)
	}
}

// readerEnqueueTimeoutDefault bounds how long the writer may make no
// progress while the reader waits for writer-queue space for a frame it
// must send (USK-1418). The writer only stops draining the queue when a
// socket write blocks, i.e. the peer stopped reading; once no write has
// completed for this long the connection is ended. A writer that keeps
// completing writes — a slow but reading peer, with other senders queued
// ahead of the reader — does not end it, however long the reader waits.
// Not user-configurable.
const readerEnqueueTimeoutDefault = 30 * time.Second

// errWriterStalled is the reader error recorded when the writer made no
// progress for readerEnqueueTimeout while the reader had a frame to send
// (USK-1418).
var errWriterStalled = errors.New("http2: peer stopped reading; writer made no progress")

// readerEnqueueTimeout returns the reader's writer-queue wait bound.
func (l *Layer) readerEnqueueTimeout() time.Duration {
	if l.opts.readerEnqueueTimeout > 0 {
		return l.opts.readerEnqueueTimeout
	}
	return readerEnqueueTimeoutDefault
}

// readerEnqueue queues a frame the reader goroutine must send and cannot
// coalesce or drop: a PING ACK (RFC 9113 §6.7: identical payload) or
// SETTINGS ACK (§6.5.3: immediately, in order), RST_STREAM, GOAWAY. The
// reader must not wait on the writer without bound (USK-1418): a writer
// stuck in a socket write on a peer that stopped reading would otherwise
// stop every other stream on the connection, and a pooled upstream Layer
// would still look healthy. So the wait ends the connection
// (abortStalledWriter) once the writer has completed no socket write for
// readerEnqueueTimeout: each time the timer fires with writeProgress moved
// it is re-armed, so the connection ends between one and two timeouts after
// the writer's last completed write. Reader goroutine only.
func (l *Layer) readerEnqueue(req writeRequest) {
	d := l.readerEnqueueTimeout()
	if _, timedOut := l.enqueueWriteWait(req, d, l.opts.beforeReaderEnqueueWait, &l.writeProgress); timedOut {
		l.abortStalledWriter(d)
	}
}

// abortStalledWriter ends the connection after the writer made no progress
// for timeout while the reader had a frame to send (USK-1418). It records
// errWriterStalled as the reader error unless an earlier one (the
// ConnError handleReadError is answering) is already recorded, fails every
// open stream with ErrorAborted so its flow is recorded as an error, closes
// shutdown and closes the connection: that unblocks the writer's socket
// write, its drain fails the pending writes, and the reader returns at its
// next check. IsShutdown reports true from the moment writerStalled is set,
// so whoever sees a stream fail already finds the Layer shut down. Channels() is closed by broadcastShutdown when the reader
// exits, and IsShutdown reports true, so pools evict the Layer. No GOAWAY is
// sent: the peer is not reading, and this is not a protocol error.
//
// Reader goroutine only. Idempotent.
func (l *Layer) abortStalledWriter(timeout time.Duration) {
	if !l.writerStalled.CompareAndSwap(false, true) {
		return
	}
	l.lastErrMu.Lock()
	if l.lastErr == nil {
		l.lastErr = errWriterStalled
	}
	l.lastErrMu.Unlock()
	slog.Warn("http2: peer stopped reading; ending connection",
		slog.String("role", l.role.String()),
		slog.String("conn_stream_id", l.streamID),
		slog.Duration("timeout", timeout),
		slog.Int("queue_len", len(l.writerQueue)),
	)
	l.failOpenStreams(&layer.StreamError{
		Code:   layer.ErrorAborted,
		Reason: fmt.Sprintf("http2: peer stopped reading; writer made no progress for %v", timeout),
	})
	l.shutdownOnce.Do(func() { close(l.shutdown) })
	_ = l.closeNetConn()
}

// progressWriter counts the writes to w that completed (USK-1418 review
// F-1). The frame writer writes through it, so n moves whenever a frame
// reached the socket.
type progressWriter struct {
	w io.Writer
	n *atomic.Uint64
}

func (pw *progressWriter) Write(p []byte) (int, error) {
	n, err := pw.w.Write(p)
	if err == nil {
		pw.n.Add(1)
	}
	return n, err
}

// closeNetConn closes the underlying connection exactly once and returns
// the result of that Close (USK-1418: Close and abortStalledWriter share
// it).
func (l *Layer) closeNetConn() error {
	l.closeConnOnce.Do(func() { l.closeConnErr = l.netConn.Close() })
	return l.closeConnErr
}

// enqueueWriteBounded is enqueueWrite for callers that must not wait
// indefinitely for queue space: it waits at most d for the writer to accept
// req and reports whether it did. On timeout req is failed with
// ErrWriterClosed. Used by Close (USK-1180), which runs before shutdown is
// closed and therefore cannot rely on enqueueWrite's `<-l.shutdown` escape.
func (l *Layer) enqueueWriteBounded(req writeRequest, d time.Duration) bool {
	ok, _ := l.enqueueWriteWait(req, d, nil, nil)
	return ok
}

// enqueueWriteWait waits at most d for the writer to accept req. It reports
// whether req was queued and, if not, whether the wait timed out (as opposed
// to the writer exiting or shutdown closing). A request not queued is failed
// with ErrWriterClosed. beforeWait, if non-nil, runs when the queue is
// found full, before the wait starts (test seam). If progress is non-nil,
// d bounds the time without progress instead of the whole wait: when the
// timer fires and progress has moved since it was armed, it is re-armed.
func (l *Layer) enqueueWriteWait(req writeRequest, d time.Duration, beforeWait func(), progress *atomic.Uint64) (ok, timedOut bool) {
	select {
	case <-l.writerDone:
		failWriteRequest(req, ErrWriterClosed)
		return false, false
	default:
	}
	select {
	case l.writerQueue <- req:
		return true, false
	default:
	}
	if beforeWait != nil {
		beforeWait()
	}
	var mark uint64
	if progress != nil {
		mark = progress.Load()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
wait:
	for {
		select {
		case l.writerQueue <- req:
			return true, false
		case <-l.writerDone:
		case <-l.shutdown:
		case <-timer.C:
			if progress != nil {
				if p := progress.Load(); p != mark {
					mark = p
					timer.Reset(d)
					continue wait
				}
			}
			timedOut = true
		}
		break
	}
	failWriteRequest(req, ErrWriterClosed)
	return false, timedOut
}

// failWriteRequest delivers err on the done channel of whichever sub-request
// is non-nil in req.
func failWriteRequest(req writeRequest, err error) {
	switch {
	case req.headers != nil:
		deliverDone(req.headers.done, err)
	case req.dataEvent != nil:
		deliverDone(req.dataEvent.done, err)
	case req.rst != nil:
		deliverDone(req.rst.done, err)
	case req.windowUpdate != nil:
		deliverDone(req.windowUpdate.done, err)
	case req.pingAck != nil:
		deliverDone(req.pingAck.done, err)
	case req.settings != nil:
		deliverDone(req.settings.done, err)
	case req.settingsAck != nil:
		deliverDone(req.settingsAck.done, err)
	case req.goAway != nil:
		deliverDone(req.goAway.done, err)
	}
}

// runPreface performs the preface exchange before reader/writer goroutines
// start.
func (l *Layer) runPreface() error {
	switch l.role {
	case ServerRole:
		return runServerPreface(l.netConn)
	case ClientRole:
		return runClientPreface(l.netConn)
	default:
		return fmt.Errorf("http2: unknown role %d", l.role)
	}
}

// settingsToFrame converts a Settings struct into a list of frame.Setting
// suitable for sending in a SETTINGS frame.
//
// SETTINGS_ENABLE_PUSH (0x02) is included only when role == ClientRole. RFC
// 9113 §7.2.2 forbids servers from explicitly setting the value: "Servers
// MUST NOT explicitly set this value. Clients MUST treat receipt of a
// SETTINGS frame with SETTINGS_ENABLE_PUSH set to a value other than 0 as
// a connection error of type PROTOCOL_ERROR." Strict h2 clients (curl,
// Chrome, golang.org/x/net/http2) enforce that MUST and respond to any
// emitted value — including 1 — with GOAWAY(PROTOCOL_ERROR), so ServerRole
// must omit the setting entirely (USK-825). ClientRole continues to emit
// value 0 per RFC 9113 §6.5.2 ("A client MUST send a value of 0"), set by
// applyEnablePushDefault before this function runs.
//
// SETTINGS_MAX_HEADER_LIST_SIZE (0x06) is included only when the field is
// non-zero. RFC 9113 §6.5.2 specifies the default as "unlimited", which on
// the wire means omitting the setting entirely. Emitting the setting with
// value 0 advertises a hard zero header-list limit to the peer; gRPC-go
// clients interpret that as "any header byte violates the server limit"
// and reject every RPC with `header list size to send violates the maximum
// size (0 bytes) set by server`. The same gap is documented (and side-
// stepped via WithMaxHeaderListSize) by the gRPC layer integration suite.
//
// SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08) is included only when the field
// is non-zero. RFC 8441 §3 says only servers advertise it; clients ignore
// the setting when sending. Endpoints that have not opted in (the default
// for ClientRole, and ServerRole when WithEnableConnectProtocol(false) is
// supplied) leave the field at 0 and the setting is omitted from the
// initial SETTINGS frame entirely. This keeps the wire output identical
// to the pre-USK-764 behaviour for endpoints that do not support extended
// CONNECT.
//
// USK-1007: when fp == H2FingerprintFirefox on a ClientRole Layer, the
// Firefox-shaped ordered set is emitted instead (firefoxSettingsFrame) —
// HEADER_TABLE_SIZE, ENABLE_PUSH, INITIAL_WINDOW_SIZE, MAX_FRAME_SIZE, with
// MAX_CONCURRENT_STREAMS dropped. USK-1565: fp == H2FingerprintChrome emits
// the Chromium set (chromeSettingsFrame) — HEADER_TABLE_SIZE, ENABLE_PUSH,
// INITIAL_WINDOW_SIZE, MAX_HEADER_LIST_SIZE. Every other fingerprint keeps
// the historical default emission below byte-for-byte.
func settingsToFrame(s Settings, role Role, fp H2Fingerprint) []frame.Setting {
	if role == ClientRole {
		switch fp {
		case H2FingerprintFirefox:
			return firefoxSettingsFrame(s)
		case H2FingerprintChrome:
			return chromeSettingsFrame(s)
		}
	}
	out := []frame.Setting{
		{ID: frame.SettingHeaderTableSize, Value: s.HeaderTableSize},
	}
	if role == ClientRole {
		// RFC 9113 §6.5.2: clients MUST send ENABLE_PUSH=0.
		// applyEnablePushDefault has already forced s.EnablePush to 0.
		out = append(out, frame.Setting{ID: frame.SettingEnablePush, Value: s.EnablePush})
	}
	// RFC 9113 §7.2.2: "Servers MUST NOT explicitly set this value." ServerRole
	// omits SETTINGS_ENABLE_PUSH from the initial SETTINGS frame entirely
	// (USK-825). Strict h2 clients reject any emitted value with
	// GOAWAY(PROTOCOL_ERROR), including value 1 (the prior default seeded by
	// defaultEnablePush).
	out = append(out,
		frame.Setting{ID: frame.SettingMaxConcurrentStreams, Value: s.MaxConcurrentStreams},
		frame.Setting{ID: frame.SettingInitialWindowSize, Value: s.InitialWindowSize},
		frame.Setting{ID: frame.SettingMaxFrameSize, Value: s.MaxFrameSize},
	)
	if s.MaxHeaderListSize != 0 {
		out = append(out, frame.Setting{
			ID:    frame.SettingMaxHeaderListSize,
			Value: s.MaxHeaderListSize,
		})
	}
	if s.EnableConnectProtocol != 0 {
		out = append(out, frame.Setting{
			ID:    frame.SettingEnableConnectProtocol,
			Value: s.EnableConnectProtocol,
		})
	}
	return out
}

// applyEnablePushDefault forces SETTINGS_ENABLE_PUSH to comply with
// RFC 9113 based on the local Role.
//
// RFC 9113 §6.5.2 requires of clients:
//
//   - "A client MUST send a value of 0 [for SETTINGS_ENABLE_PUSH]; a
//     server MUST treat any other value from a client as a connection
//     error of type PROTOCOL_ERROR."
//
// RFC 9113 §7.2.2 requires of servers:
//
//   - "Servers MUST NOT explicitly set this value. Clients MUST treat
//     receipt of a SETTINGS frame with SETTINGS_ENABLE_PUSH set to a
//     value other than 0 as a connection error of type PROTOCOL_ERROR."
//
// DefaultSettings() seeds value 1 (the legacy non-zero default). For
// ClientRole that default violates §6.5.2: strict upstreams (Google
// Frontend, nghttp2-server) reply to a `SETTINGS{ENABLE_PUSH=1}` from
// a client with GOAWAY(PROTOCOL_ERROR, last_stream_id=0), causing
// every first stream to be refused (USK-820).
//
// For ServerRole the wire-level fix is to omit SETTINGS_ENABLE_PUSH
// entirely (settingsToFrame handles the wire-side omission), but we
// still zero the in-memory value here for state hygiene — LocalSettings()
// must report the same shape the wire actually carries. Strict h2
// clients (curl, Chrome, golang.org/x/net/http2) treat any non-zero
// emitted value as a PROTOCOL_ERROR, and after USK-823 retired HTTP/2
// server-push recording end-to-end no caller has a legitimate reason
// to advertise push availability from a ServerRole Layer (USK-825).
//
// Both roles are unconditionally normalized to 0; the previous "leave
// ServerRole untouched so caller intent survives" carve-out has no
// remaining legitimate caller and is incompatible with §7.2.2 MUST.
func applyEnablePushDefault(s *Settings, role Role) {
	switch role {
	case ClientRole, ServerRole:
		s.EnablePush = 0
	}
}

// applyEnableConnectProtocolDefault sets s.EnableConnectProtocol per the
// USK-764 advertisement policy:
//
//   - When override is non-nil, use its bool (true → 1, false → 0). This
//     covers WithEnableConnectProtocol(true|false) on either role.
//   - Otherwise, ServerRole defaults to 1 (advertise extended CONNECT
//     support per RFC 8441 §3) and ClientRole defaults to 0 (clients do
//     not advertise this setting per RFC 8441 §3).
//
// Any pre-existing s.EnableConnectProtocol from a caller-supplied
// WithInitialSettings is unconditionally overwritten — the role default
// and explicit option are the only paths that flip the bit.
func applyEnableConnectProtocolDefault(s *Settings, role Role, override *bool) {
	if override != nil {
		if *override {
			s.EnableConnectProtocol = 1
		} else {
			s.EnableConnectProtocol = 0
		}
		return
	}
	if role == ServerRole {
		s.EnableConnectProtocol = 1
	} else {
		s.EnableConnectProtocol = 0
	}
}
