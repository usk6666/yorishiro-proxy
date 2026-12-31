// Package session implements the universal session loop that drives all
// protocols through the Channel + Pipeline architecture. RunSession is
// protocol-agnostic: it only knows Channel (read/write envelopes) and Pipeline
// (ordered processing steps). Two goroutines handle the bidirectional data
// flow: client-to-upstream and upstream-to-client.
package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/sse"
	"github.com/usk6666/yorishiro-proxy/internal/layer/ws"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
	"github.com/usk6666/yorishiro-proxy/internal/rules/common"
	"golang.org/x/sync/errgroup"
)

// DialFunc creates an upstream Channel lazily. It is called with the first
// Send Envelope so that the target address can be derived from the envelope's
// Context.TargetHost.
type DialFunc func(ctx context.Context, env *envelope.Envelope) (layer.Channel, error)

// SessionOptions configures optional callbacks for RunSession.
type SessionOptions struct {
	// OnComplete is called after both goroutines have terminated.
	// streamID is the StreamID captured from the first Envelope (may be empty
	// if no Envelope was processed). err is nil on normal EOF termination, or
	// the error that caused the session to end.
	//
	// The context passed to OnComplete is derived from the original context
	// (not the errgroup context), so it remains valid for store writes even
	// after the errgroup cancels its derived context.
	OnComplete func(ctx context.Context, streamID string, err error)

	// LifecycleEngine, when non-nil, is the pluginv2 Engine that
	// upgrade-time Layer constructors (currently runUpgradeWS) attach via
	// WithLifecycleEngine so terminal-event hooks (ws.on_close) fire from
	// the post-Upgrade Layer. SessionOptions is the canonical session-scope
	// plumbing channel for this kind of cross-Layer wiring; threading it
	// through SessionOptions avoids growing connector.BuildConfig with
	// session-only fields.
	LifecycleEngine *pluginv2.Engine

	// StateReleaser, when non-nil, is the pluginv2 StateReleaser that
	// upgrade-time Layer constructors attach via WithStateReleaser so the
	// new Layer releases per-transaction / per-stream scoped state at its
	// own terminal events. *pluginv2.Engine satisfies this interface, so
	// callers typically populate both LifecycleEngine and StateReleaser
	// with the same engine pointer.
	StateReleaser pluginv2.StateReleaser

	// OnPipelineDrop, when non-nil, is invoked once per Pipeline.Run that
	// returned Action=Drop with a non-empty BlockedBy attribution. The
	// session calls this AFTER it has skipped wire forwarding, so the
	// callback runs while the session goroutines are still scheduled —
	// store writes complete before the session terminates.
	//
	// Production wiring (proxybuild.buildPipelineDropRecorder) writes a
	// flow.Stream with State="error" and BlockedBy=blockedBy. The
	// callback is not consulted for the capture_scope filter (USK-776):
	// blocked envelopes are always recorded regardless of scope, which
	// is the AC #3 deferral that USK-782 closes.
	//
	// ctx carries, via pipeline.BlockAnnotationsFromContext, the
	// Result.Annotations of the Steps that continued before the Drop
	// (e.g. a SafetyStep log_only observation), so the recorder can keep
	// them on the audit Stream (USK-1109).
	//
	// env is the (possibly Pipeline-mutated) Envelope that was Dropped.
	// Implementations must not retain env beyond the call — its Message
	// may share BodyBuffer references with the snapshot held by the
	// bodyBufRegistry.
	OnPipelineDrop func(ctx context.Context, env *envelope.Envelope, blockedBy string)

	// WSMaxFrameSize, when positive, is the per-frame WebSocket payload cap
	// applied to the post-Upgrade *ws.Layer pair on both client- and
	// upstream-facing sides, for received and sent frames and the
	// permessage-deflate decompression (ws.WithMaxFrameSize). Zero falls
	// back to the layer default (config.MaxWebSocketFrameSize, 16 MiB).
	// Bridged from connector.BuildConfig.WSMaxFrameSize by
	// proxybuild.buildSessionOptions and, for TCP forward listeners, by
	// proxybuild.tcpForwardSessionOpts / tcpForwardH2SessionOpts.
	// USK-806, USK-1322.
	WSMaxFrameSize int64

	// SSEMaxEventSize, when positive, caps the per-event raw byte size on the
	// post-Upgrade SSE Channel built by sse.Wrap. Zero falls back to the
	// layer default (config.MaxSSEEventSize, 1 MiB). Bridged from
	// connector.BuildConfig.SSEMaxEventSize by proxybuild.buildSessionOptions.
	// USK-806.
	SSEMaxEventSize int

	// InterceptReleaseTracker, when non-nil, records the timestamps the MCP
	// intercept tool's Release path stamps each time a held envelope is
	// unblocked. The session relay loops query the tracker on EOF and, when
	// a recent release on the opposite Direction is found within
	// InterceptReleaseEOFWindow, invoke OnInterceptReleaseEOF so the
	// operator-facing Stream tag can be appended.
	//
	// Plumbing is fire-and-forget: a missing tracker (nil) disables the
	// USK-851 detection without affecting wire behaviour.
	InterceptReleaseTracker *common.ReleaseTracker

	// InterceptReleaseEOFWindow is the correlation window applied to
	// InterceptReleaseTracker lookups. Zero falls back to a 2-second
	// hard-coded default — see USK-851 design review decision U3. The
	// window is intentionally NOT exposed as configuration in this Issue;
	// changing it is a follow-up (approach B) tracked under the same Issue
	// thread.
	InterceptReleaseEOFWindow time.Duration

	// OnInterceptReleaseEOF, when non-nil, is invoked once per Stream when
	// a relay goroutine observes EOF on src.Next within
	// InterceptReleaseEOFWindow of a recent release on the OPPOSITE
	// Direction. Production wiring (proxybuild) appends the Stream tag
	// "intercept_hold_outcome=upstream_closed_after_intercept_release"
	// via flow.Store.UpdateStream so operators querying
	// `resource=stream id=<…>` see the diagnostic without trawling logs.
	//
	// The callback fires AT MOST ONCE per Stream — the relay loop uses
	// ReleaseTracker.LookupAndForgetOpposite, which atomically performs
	// the lookup and entry-clear under the tracker's mutex, so even when
	// both relay goroutines observe EOF concurrently only one observation
	// finds the opposite-direction release. Empty streamID is filtered by
	// the relay before invocation.
	//
	// Implementations must not block the relay goroutine; the production
	// recorder writes asynchronously via the store's single-writer queue.
	OnInterceptReleaseEOF func(ctx context.Context, streamID string)

	// InterceptHoldTracker, when non-nil, is the shared HoldTracker that
	// InterceptStep stamps on hold-enter / hold-exit. The session relay
	// goroutines query it on each USK-854 keepalive tick to learn whether
	// a hold is still in flight. A nil tracker disables the keepalive
	// injection entirely (the only effect is that WSHoldKeepaliveEnabled
	// has no observable behaviour).
	InterceptHoldTracker *common.HoldTracker

	// WSHoldKeepaliveEnabled toggles the USK-854 synthetic WS Ping
	// injection during a hold. Default false: keepalive is opt-in because
	// Ping injection is wire-observable. Resolved from
	// ProxyConfig.WebSocket.HoldKeepaliveEnabled (USK-799 precedent: wire
	// caps on ProxyConfig per-protocol section, not in a top-level
	// intercept namespace).
	WSHoldKeepaliveEnabled bool

	// WSHoldKeepaliveInterval is the cadence at which the keepalive
	// goroutine emits synthetic Ping frames while a hold is in flight.
	// Zero falls back to config.DefaultWSHoldKeepaliveInterval (5s).
	WSHoldKeepaliveInterval time.Duration

	// PluginEngine, when non-nil, is the pluginv2 Engine consulted by the
	// USK-854 keepalive goroutine for the per-Stream opt-out. A plugin
	// sets ctx.stream_state["ws_hold_keepalive"] = False from a
	// (ws, on_upgrade, pre) hook to suppress injection on a specific
	// Stream without disabling the global config knob. Distinct from
	// LifecycleEngine semantically — both fields typically point at the
	// same *pluginv2.Engine in production.
	PluginEngine *pluginv2.Engine

	// preDialed, when non-nil, puts RunSession in "upstream pre-
	// established" mode: the upstream Channel already exists, so it is
	// published to the upstream->client goroutine before either goroutine
	// starts instead of being dialled lazily on the first client
	// envelope. Both directions are read from the start, so a peer that
	// speaks first (WS greetings / server push) is relayed without
	// waiting for the client (USK-1171). The dial argument is never
	// called in this mode.
	//
	// Set only by orchestrators that built the upstream Channel
	// themselves: runUpgradeWS (USK-1171) and RunPreDialedStackSession,
	// which the raw [bytechunk → bytechunk] relays use so server-speaks-
	// first protocols work (USK-1216). The lazy dial stays the default
	// because HTTP routing needs the first envelope to pick the upstream.
	preDialed layer.Channel

	// onClientEnd, when non-nil, is called once when the client->upstream
	// direction ends for any reason other than an upgrade handoff (EOF or
	// error). It returns the io.Closer that tears the upstream wire down,
	// or nil to leave the upstream alone. RunSession marks the teardown as
	// its own doing before closing, so the upstream read error that
	// follows ends the upstream->client direction gracefully instead of
	// being recorded as an upstream failure.
	//
	// Needed by the WS swap (USK-1171): the post-swap upstream read is
	// live from the start, a ws Channel's Close is a no-op and its Next
	// does not honour ctx cancellation, so without a teardown a client
	// that goes away while the upstream is idle would park the session
	// until the upstream closes on its own.
	onClientEnd func() io.Closer

	// tunnelTarget / tunnelCheck, when tunnelCheck is non-nil, are the
	// target of the HTTP/1 CONNECT whose upstream proxy's 2xx turned the
	// exchange into a raw tunnel, and the check that admits it
	// (Pipeline.ConnectTunnelAdmit, USK-1513). Set only by
	// runUpgradeConnect; RefuseRawRelay attaches them to the live
	// connection (LiveConnHandle.ResolveOpaqueWith), so a policy change
	// that denies the tunnel target cuts the tunnel.
	tunnelTarget string
	tunnelCheck  connector.LiveConnAdmitFunc
}

// interceptReleaseEOFDefaultWindow is the canonical correlation window for
// the USK-851 detection rule. Exported so tests can mirror the production
// constant without redefining it.
const interceptReleaseEOFDefaultWindow = 2 * time.Second

// checkInterceptReleaseEOF inspects InterceptReleaseTracker for a recent
// release on the OPPOSITE direction of dir and, on a hit within the
// configured window, invokes OnInterceptReleaseEOF. The lookup-and-clear
// is performed atomically via LookupAndForgetOpposite, so even when both
// relay goroutines observe EOF concurrently the callback fires at most
// once per Stream.
//
// streamID == "" or InterceptReleaseTracker == nil short-circuits to a
// no-op — keeps callers free of nil checks at each EOF site.
//
// USK-860: the oppositeRelayed argument tells the helper whether the
// relay loop in the OPPOSITE direction successfully forwarded at least
// one envelope between the matching release and this EOF. When true, the
// callback is suppressed because the post-release wire conversation
// completed normally (e.g. a request was modify_and_forwarded, the
// upstream answered with a 200 OK that the proxy fully relayed back, and
// the upstream then closed cleanly with Connection: close). The
// LookupAndForgetOpposite call is still issued so the tracker entry is
// cleared — only the callback firing is gated. The cleared tracker entry
// preserves "at most once" semantics for any subsequent EOF on the
// peer relay goroutine (which would otherwise observe the same release
// timestamp).
func checkInterceptReleaseEOF(ctx context.Context, opt SessionOptions, streamID string, dir envelope.Direction, oppositeRelayed bool) {
	if streamID == "" || opt.InterceptReleaseTracker == nil || opt.OnInterceptReleaseEOF == nil {
		return
	}
	window := opt.InterceptReleaseEOFWindow
	if window <= 0 {
		window = interceptReleaseEOFDefaultWindow
	}
	if _, ok := opt.InterceptReleaseTracker.LookupAndForgetOpposite(streamID, dir, time.Now(), window); !ok {
		return
	}
	if oppositeRelayed {
		// The matching release was followed by a successful opposite-
		// direction relay; the EOF here is the normal end of conversation,
		// not the "long-held frame caused upstream half-close" symptom the
		// tag describes. Suppress the callback while still letting the
		// lookup-and-forget above clear the tracker entry.
		return
	}
	opt.OnInterceptReleaseEOF(ctx, streamID)
}

// streamCapture captures the StreamID from the first Envelope in a
// goroutine-safe manner.
type streamCapture struct {
	mu       sync.Mutex
	streamID string
	captured bool
}

// set records the StreamID if it has not been captured yet.
func (s *streamCapture) set(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.captured {
		s.streamID = id
		s.captured = true
	}
}

// get returns the captured StreamID.
func (s *streamCapture) get() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streamID
}

// bodyBufRegistry owns the BodyBuffer references a session accumulates via
// variant-snapshot Retains inside Pipeline.Run, and Releases them in a single
// drain after both session goroutines exit.
//
// Ownership model. For every non-nil HTTPMessage.BodyBuffer entering
// Pipeline.Run, Envelope.Clone invokes HTTPMessage.CloneMessage which calls
// BodyBuffer.Retain — the snapshot stored in ctx thereby holds one extra
// reference. The snapshot is reachable only through that ctx, which goes out
// of scope when Run returns; Go's GC can reclaim the snapshot struct but will
// never decrement the refcount, so the backing temp file would leak.
// bodyBufRegistry captures the pre-Run pointer into a session-scoped slice and
// issues one Release per slot at session end, matching the one Retain per Run.
//
// The registry never dedupes: two Retains demand two Releases, so appending
// duplicate pointers is correct when two different envelopes happen to share
// the same buffer pointer (not a current scenario but a safe default).
// Release errors from os.Remove surface only the filesystem-level failure
// and are ignored — the bodybuf teardown already logs inconsistencies, and a
// Release error must not override the session's primary result.
type bodyBufRegistry struct {
	mu   sync.Mutex
	bufs []*bodybuf.BodyBuffer

	// streams are the streamed bodies (HTTPMessage.BodyStream) of
	// envelopes read from the upstream (responses, USK-1409) or the client
	// (requests, USK-1414). The Channel that forwards one owns and closes
	// it; closeBodyStreams ends any that never reached a Send (Pipeline
	// Drop / Respond, a dial failure, an early error). Close is idempotent.
	streams []*envelope.BodyStream
}

// trackBodyStream registers env's streamed body, if any, for
// closeBodyStreams.
func (r *bodyBufRegistry) trackBodyStream(env *envelope.Envelope) {
	if env == nil {
		return
	}
	m, ok := env.Message.(*envelope.HTTPMessage)
	if !ok || m == nil || m.BodyStream == nil {
		return
	}
	r.mu.Lock()
	r.streams = append(r.streams, m.BodyStream)
	r.mu.Unlock()
}

// closeBodyStreams closes every tracked streamed body (USK-1409 R11). It
// runs after both session goroutines ended and BEFORE OnComplete, so a
// body that never reached a Send still completes — and RecordStep saves
// its Flow — before the Stream's final state is written. Safe to call more
// than once.
func (r *bodyBufRegistry) closeBodyStreams() {
	r.mu.Lock()
	streams := r.streams
	r.streams = nil
	r.mu.Unlock()
	for _, bs := range streams {
		_ = bs.Close()
	}
}

// track records a BodyBuffer pointer for terminal Release. A nil pointer is a
// no-op so callers can forward extracted fields unconditionally.
func (r *bodyBufRegistry) track(b *bodybuf.BodyBuffer) {
	if b == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bufs = append(r.bufs, b)
}

// trackEnvelope tracks the BodyBuffer carried by env if env is HTTP-typed,
// plus env.RawBuffer (USK-772) when populated by the HTTP/1.x parser's
// disk-spill path. Non-HTTP envelopes have no BodyBuffer; pre-USK-772
// envelopes have no RawBuffer.
//
// Contract for callers that synthesize Respond-path envelopes (rules,
// plugins, safety Steps): the response Envelope's HTTPMessage.BodyBuffer MUST
// be a distinct pointer from the request's, OR the synthesizer must issue
// an extra Retain to match the extra Release that this registry will later
// issue. Aliasing without a compensating Retain would cause drain() to
// double-Release the shared pointer, panicking on the zero-refcount contract
// of bodybuf.Release. No current Step aliases, and the panic is fail-loud
// rather than fail-silent, so regressions surface immediately. The same
// constraint applies to env.RawBuffer.
func (r *bodyBufRegistry) trackEnvelope(env *envelope.Envelope) {
	if env == nil {
		return
	}
	if env.RawBuffer != nil {
		r.track(env.RawBuffer)
	}
	if env.Message == nil {
		return
	}
	if m, ok := env.Message.(*envelope.HTTPMessage); ok && m != nil {
		r.track(m.BodyBuffer)
	}
}

// drain releases all tracked buffers and clears the backing slice. Safe to
// call multiple times; subsequent calls are no-ops.
func (r *bodyBufRegistry) drain() {
	r.closeBodyStreams()
	r.mu.Lock()
	bufs := r.bufs
	r.bufs = nil
	r.mu.Unlock()
	for _, b := range bufs {
		_ = b.Release()
	}
}

// runPipelineTracked runs p on env and registers the buffer refcounts that
// the session backstop must Release at drain time. The fifth return value
// is pipeline.RunOutcome.Annotations (non-nil only on Drop / Respond); the
// caller hands it to OnPipelineDrop via pipeline.WithBlockAnnotations
// (USK-1109).
//
// Refcount accounting (USK-635 follow-up to USK-634):
// Every disk-backed HTTP body arrives with two outstanding Retains that the
// session is responsible for releasing at end of session:
//
//  1. The Layer-owned Retain from bodybuf.NewFile at parse time. The downstream
//     channel.Send reads the buffer to emit wire bytes but does NOT Release
//     (the buffer is immutable wire source for zero-copy fidelity). For the
//     Drop / Respond / DialFailure paths the buffer is never Sent, so nothing
//     consumes this Retain either. The session backstop therefore owns it —
//     EXCEPT on the Transform commit path, where TransformReplaceBody calls
//     msg.BodyBuffer.Release() + msg.BodyBuffer = nil to swap in the rewritten
//     bytes. We detect that case via pointer identity: if post-Run
//     msg.BodyBuffer is nil (or different from pre), Transform already
//     cancelled the Layer Retain and the backstop must not.
//
//  2. The Pipeline.Run variant-snapshot Retain from HTTPMessage.CloneMessage.
//     The snapshot lives only inside the ctx threaded into Run; when Run
//     returns the ctx goes out of scope and Go's GC can reclaim the snapshot
//     struct, but the BodyBuffer's refcount never decrements automatically.
//     The backstop always owns this Retain (one per Pipeline.Run invocation
//     with a non-nil pre-Run BodyBuffer).
//
// Substituted envelopes. A Step may return a different envelope than the one
// it was given (intercept modify_and_forward, plugin mutation). The rules
// above then apply to the returned envelope as an alias of the input: it
// carries the input's Layer reference while it still points at pre, and
// holds no references of its own. A Step whose substitute owns references —
// InterceptStep's HoldAction.Modified is a control-plane Clone — must
// normalize it before returning (pipeline.adoptForward): release the
// substitute's own reference on every buffer it shares with the input, and
// release the input's BodyBuffer reference itself when the substitute no
// longer points at it. A plugin substitute only aliases, so the plugin
// dispatcher just does the latter (pipeline.releaseDroppedBody) when a hook
// replaced the body. Pointer identity alone cannot tell an owning
// substitute from an aliasing one, so the accounting cannot be inferred
// here after the fact.
//
// For the synthetic resp envelope on the Respond path: its BodyBuffer (if
// any) was not traversed by Pipeline.Run so it holds only the Layer Retain
// — one track is enough. No current Step populates resp.Message.BodyBuffer
// but the pre-emptive track prevents a future Step from introducing a leak.
//
// MCP resend_http / fuzz_http run the Pipeline outside RunSession and apply
// the same accounting in internal/mcp resendBufferRelease (USK-1428); a
// change to the rules here must be mirrored there.
//
// Panic safety: a Step panic inside p.Run unwinds through this function
// without reaching the post-Run reg.track calls. This is intentional —
// errgroup (golang.org/x/sync/errgroup v0.19.0) does not recover panics, so
// a Step panic terminates the process. Any deferred registration at this
// layer would not run either (the process dies before RunSession's
// defer reg.drain() executes). Temp-file cleanup on process crash falls to
// the startup orphan sweep in config.SweepOrphanBodyFiles.
func runPipelineTracked(
	ctx context.Context,
	p *pipeline.Pipeline,
	env *envelope.Envelope,
	reg *bodyBufRegistry,
) (*envelope.Envelope, pipeline.Action, *envelope.Envelope, string, map[string]string) {
	var pre *bodybuf.BodyBuffer
	var preRaw *bodybuf.BodyBuffer
	if env != nil {
		preRaw = env.RawBuffer
		if env.Message != nil {
			if m, ok := env.Message.(*envelope.HTTPMessage); ok && m != nil {
				pre = m.BodyBuffer
			}
		}
	}

	o := p.RunDetailed(ctx, env)
	outEnv, action, resp, blockedBy := o.Envelope, o.Action, o.Response, o.BlockedBy

	if pre != nil {
		// Always register the Pipeline snapshot Retain (Clone added one).
		reg.track(pre)
		// Additionally register the Layer Retain unless Transform's commit
		// path already Released it. Transform sets msg.BodyBuffer=nil; any
		// other outcome (nil pre, pointer unchanged) means the Layer Retain
		// is still outstanding and the backstop owns it.
		if m, ok := outEnv.Message.(*envelope.HTTPMessage); ok && m != nil && m.BodyBuffer == pre {
			reg.track(pre)
		}
	}
	if preRaw != nil {
		// USK-772: env.RawBuffer carries two outstanding Retains entering
		// runPipelineTracked, mirroring HTTPMessage.BodyBuffer:
		//
		//  1. The Layer-owned Retain from bodybuf.NewFile at parse time
		//     (the parser's disk-spill bodybuf is created with refCount=1
		//     and that reference is transferred to env.RawBuffer).
		//  2. The Pipeline.Run variant-snapshot Retain from Envelope.Clone
		//     (when a snapshot lives on for variant recording).
		//
		// No production Step currently mutates env.RawBuffer (unlike
		// HTTPMessage.BodyBuffer where Transform may swap it), so the Layer
		// Retain is always outstanding post-Run; we register both
		// unconditionally.
		reg.track(preRaw)
		reg.track(preRaw)
	}
	if action == pipeline.Respond {
		reg.trackEnvelope(resp)
	}

	return outEnv, action, resp, blockedBy, o.Annotations
}

// upstreamHolder passes the upstream Channel from goroutine 1 to goroutine 2
// with proper synchronization via the ready channel. The done channel is
// closed when goroutine 1 exits, allowing goroutine 2 to detect that no
// upstream will ever be established.
type upstreamHolder struct {
	ch    layer.Channel
	ready chan struct{} // closed when upstream Channel is established
	done  chan struct{} // closed when goroutine 1 (client->upstream) exits

	// dialErr is the error the dial returned, if any. Written only by
	// goroutine 1 (client->upstream); read after the errgroup's Wait.
	dialErr error
	// recvErr is the terminal error (io.EOF included) the upstream->client
	// goroutine finished with, if any. Written only by goroutine 2 (upstream->client); read after the
	// errgroup's Wait.
	recvErr error

	// tornDown is set by goroutine 1 BEFORE it closes the upstream wire
	// via SessionOptions.onClientEnd. Goroutine 2 reads it when its
	// upstream read fails, to tell the proxy's own teardown from an
	// upstream failure.
	tornDown atomic.Bool

	// endingRPC latches once clientToUpstream starts delivering a
	// proxy-synthesized native-gRPC or gRPC-Web End terminator (USK-1202,
	// USK-1220). It is set
	// BEFORE the client.Send of the terminator: from that moment the grpc
	// client Channel may refuse further Sends (errSendAfterEnd), the
	// upstream is about to be cascade-closed, and a client RST_STREAM in
	// reply to the Trailers-Only is to be expected. upstreamToClient and
	// lateClientErrorWatcher return nil instead of those consequential
	// errors so they cannot win the errgroup's first-error slot over the
	// clean termination. A failing Send of the terminator itself still
	// surfaces, from clientToUpstream.
	endingRPC atomic.Bool

	// rawBlocked latches when rawTargetScopeTeardown aborts both raw
	// Channels after a target scope deny (USK-1083). It is set BEFORE the
	// aborts so that a client.Send of an upstream chunk upstreamToClient
	// already held (e.g. a server-first banner) failing on the aborted
	// client conn is reported as the proxy's own teardown by relaySendErr
	// and cannot win the errgroup's first-error slot over
	// errRawBlockedByTargetScope. Kept separate from tornDown, which
	// onClientEnd also sets for an ordinary client end.
	rawBlocked atomic.Bool
}

// refused reports whether the UPSTREAM declared the stream unprocessed —
// GOAWAY with a last_stream_id below it, RST_STREAM(REFUSED_STREAM), or an
// OpenStream refusal the upstream caused that outlived the dial's retry —
// as opposed to a refusal the client sent or a local failure. A failed
// upstream redial is a local failure: the dial closure returns it as a
// plain error, not the stale connection's refusal (USK-1404). Only valid
// after the errgroup's Wait.
//
// uh.ch.Err() covers the mid-request Send path, where the upstream Send
// fails with a plain error but the Channel's terminal error is the
// refusal.
func (uh *upstreamHolder) refused() bool {
	if isRefusedStreamError(uh.dialErr) || isRefusedStreamError(uh.recvErr) {
		return true
	}
	return uh.ch != nil && isRefusedStreamError(uh.ch.Err())
}

// isRefusedStreamError reports whether err wraps a
// *layer.StreamError{Code: ErrorRefused}.
func isRefusedStreamError(err error) bool {
	var se *layer.StreamError
	return errors.As(err, &se) && se != nil && se.Code == layer.ErrorRefused
}

// peerWireCode returns the protocol-native error code the UPSTREAM peer put
// on the wire when it terminated the stream (HTTP/2: its RST_STREAM code),
// probing with the same precedence as refused. Only valid after the
// errgroup's Wait.
func (uh *upstreamHolder) peerWireCode() (uint32, bool) {
	if c, ok := peerWireCodeOf(uh.dialErr); ok {
		return c, true
	}
	if c, ok := peerWireCodeOf(uh.recvErr); ok {
		return c, true
	}
	if uh.ch != nil {
		return peerWireCodeOf(uh.ch.Err())
	}
	return 0, false
}

// peerWireCodeOf reports the peer wire code carried by a wrapped
// *layer.StreamError, if any.
func peerWireCodeOf(err error) (uint32, bool) {
	var se *layer.StreamError
	if errors.As(err, &se) && se != nil && se.HasPeerWireCode {
		return se.PeerWireCode, true
	}
	return 0, false
}

// clientCloseCode is the session's decision on how to reset the client
// stream at teardown; the zero value means a plain Close.
type clientCloseCode struct {
	code  uint32
	valid bool
}

// upstreamCloseCode decides, after the errgroup's Wait and only for a failed
// session, which reset code the client should see so that it observes what
// a direct connection to the origin would have shown:
//
//  1. the upstream peer reset the stream with a wire code → that code,
//     verbatim (USK-1269);
//  2. else the upstream declared the stream unprocessed → REFUSED_STREAM,
//     so the client retries (USK-1157);
//  3. else a plain Close (CANCEL): the failure was the proxy's own, or the
//     client's.
func (uh *upstreamHolder) upstreamCloseCode() clientCloseCode {
	if c, ok := uh.peerWireCode(); ok {
		return clientCloseCode{code: c, valid: true}
	}
	if uh.refused() {
		return clientCloseCode{code: h2ErrCodeRefusedStream, valid: true}
	}
	return clientCloseCode{}
}

// h2ErrCodeRefusedStream is HTTP/2 REFUSED_STREAM (RFC 9113 §7). The session
// only passes it through to the client Channel; it does not interpret codes.
const h2ErrCodeRefusedStream uint32 = 0x7

// codeCloser is implemented by client Channels (the HTTP/2 stream and the
// httpaggregator / gRPC / gRPC-Web wrappers over it) that can reset their
// peer with a specific RST_STREAM error code instead of CANCEL. The Channel
// decides from its own wire state whether the code still applies (a
// response that already started cannot be refused).
type codeCloser interface {
	CloseWithCode(code uint32) error
}

// closeClient tears the client Channel down at the end of a session. When
// the session decided on a reset code (see upstreamCloseCode) and the client
// Channel can express one, it closes via CloseWithCode; otherwise it is a
// plain Close.
func closeClient(client layer.Channel, cc clientCloseCode) {
	if cc.valid {
		if c, ok := client.(codeCloser); ok {
			slog.Debug("session: relaying upstream stream termination to client",
				"stream_id", client.StreamID(),
				"code", cc.code)
			_ = c.CloseWithCode(cc.code)
			return
		}
	}
	_ = client.Close()
}

// ClassifyError returns the canonical label for a stream-level error if err
// wraps a *layer.StreamError, or the empty string otherwise. Callers wire
// the result into flow.StreamUpdate.FailureReason from OnComplete so that
// analysts can distinguish GOAWAY-refused streams from cancels and protocol
// errors in recordings.
//
// Values mirror layer.ErrorCode.String(): "canceled", "aborted",
// "internal_error", "refused", "protocol_error".
//
// An error that names its own failure reason (a FailureReason() string
// method, e.g. httpaggregator.RequestBodyTooLargeError, USK-1485) is
// classified by it first, even when it also matches *layer.StreamError.
//
// Non-StreamError failures (context cancellation, dial errors, pipeline
// errors) intentionally return the empty string. FailureReason reflects a
// wire-observed protocol signal, not local control-flow.
func ClassifyError(err error) string {
	if err == nil {
		return ""
	}
	var fr interface{ FailureReason() string }
	if errors.As(err, &fr) && fr != nil {
		if r := fr.FailureReason(); r != "" {
			return r
		}
	}
	var se *layer.StreamError
	if errors.As(err, &se) && se != nil {
		return se.Code.String()
	}
	return ""
}

// RunSession is the universal session loop for all protocols.
//
// It reads Envelopes from the client Channel, runs them through the Pipeline,
// and forwards them to an upstream Channel created lazily via dial. A second
// goroutine reads responses from upstream, runs them through the Pipeline,
// and sends them back to the client.
//
// Both goroutines are managed by errgroup.WithContext: if either returns an
// error the context is cancelled and the other goroutine terminates. io.EOF
// from Channel.Next is treated as normal stream termination, not an error.
func RunSession(ctx context.Context, client layer.Channel, dial DialFunc, p *pipeline.Pipeline, opts ...SessionOptions) (retErr error) {
	// clientClose is decided after the errgroup's Wait, BEFORE the
	// deferred upstream Close below runs (defers are LIFO), and consumed
	// by the client teardown — see closeClient.
	var clientClose clientCloseCode

	// Cleanup is conditional: when the session exits with ErrUpgradePending
	// the caller (RunStackSession) needs the underlying wires alive so it
	// can DetachStream and construct the post-upgrade Layer. A normal exit
	// closes both wires.
	defer func() {
		if errors.Is(retErr, ErrUpgradePending) {
			return
		}
		closeClient(client, clientClose)
	}()

	var opt SessionOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	// Keep a reference to the original context for OnComplete, because
	// errgroup.WithContext creates a derived context that is cancelled when
	// Wait() returns — making it unusable for store writes.
	origCtx := ctx

	uh := &upstreamHolder{
		ready: make(chan struct{}),
		done:  make(chan struct{}),
	}
	defer func() {
		if errors.Is(retErr, ErrUpgradePending) {
			return
		}
		if uh.ch != nil {
			uh.ch.Close()
		}
	}()

	sc := &streamCapture{}

	// USK-1171: upstream pre-established mode. The writes happen before
	// the g.Go calls below, so both goroutines observe them (go statement
	// happens-before). uh.ch != nil makes dispatchClientAction skip its
	// lazy dial, so close(uh.ready) fires at exactly one site per mode.
	// The StreamID is seeded from the client Channel because
	// upstreamToClient reads it once on entry, possibly before any client
	// envelope arrives, and OnComplete needs it to finalise the Stream
	// even when the client never sends.
	if opt.preDialed != nil {
		uh.ch = opt.preDialed
		close(uh.ready)
		sc.set(client.StreamID())
	}

	// Backstop for BodyBuffer references that Pipeline.Run's variant-snapshot
	// Clone retained. Drained after g.Wait() returns and after OnComplete, so
	// post-session hooks can still materialize bodies via BodyBuffer.Bytes.
	reg := &bodyBufRegistry{}
	defer reg.drain()

	// upstreamDone is closed by upstreamToClient on exit. The late-error
	// watcher uses this to stop polling once the response side has already
	// finished (whether normally or due to an error).
	upstreamDone := make(chan struct{})

	g, ctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		defer close(uh.done)
		return clientToUpstream(ctx, client, dial, p, uh, sc, reg, opt)
	})

	g.Go(func() error {
		defer close(upstreamDone)
		return upstreamToClient(ctx, client, p, uh, sc, reg, opt)
	})

	g.Go(func() error {
		return lateClientErrorWatcher(ctx, client, uh, upstreamDone)
	})

	result := g.Wait()
	// USK-1202: the proxy itself ended the RPC with a delivered gRPC
	// terminator. That is a clean end of the session, not a failure; the
	// sentinel only existed to drive the cascade-close in clientToUpstream.
	// The same holds for the gRPC Start Drop (errRPCDroppedByProxy): the
	// proxy refused the RPC on purpose, which is not a session failure.
	if errors.Is(result, errRPCTerminatedByProxy) || errors.Is(result, errRPCDroppedByProxy) {
		result = nil
	}
	// USK-1083: likewise a raw connection the proxy closed on a target
	// scope deny; the audit Stream already records the block.
	if errors.Is(result, errRawBlockedByTargetScope) {
		result = nil
	}
	if result != nil {
		clientClose = uh.upstreamCloseCode()
	}

	// On upgrade, expose the still-live upstream Channel via the session's
	// notice helper so RunStackSession can construct the post-upgrade Layer
	// without re-dialing.
	if errors.Is(result, ErrUpgradePending) {
		if notice := UpgradeNoticeFromContext(origCtx); notice != nil {
			notice.attachUpstream(uh.ch)
		}
	}

	// USK-1409 R11: end streamed bodies that never reached a Send before
	// the Stream's final state is written.
	reg.closeBodyStreams()

	if opt.OnComplete != nil {
		opt.OnComplete(context.WithoutCancel(origCtx), sc.get(), result)
	}

	return result
}

// RunStackSession is the upgrade-aware entry point. It wraps RunSession in
// a restart loop that detects HTTP→WebSocket Upgrade or HTTP→SSE response
// envelopes via UpgradeStep + UpgradeNotice (plumbed through ctx), drains
// both session goroutines via ErrUpgradePending, swaps the topmost client
// and/or upstream Layer on the supplied ConnectionStack, and recursively
// re-runs the session on the new Channels.
//
// The recursion depth is bounded by 2 (HTTP → WS, no further upgrades) per
// RFC-001 N7. After the recursive call returns a non-ErrUpgradePending
// error, the caller's OnComplete fires exactly once with the terminal
// result — the first session's OnComplete invocation is suppressed (it
// would carry ErrUpgradePending which is not a user-visible error).
//
// Friction 2-C strict ordering preserved (per design review R4):
//  1. clientToUpstream forwards the request to upstream.
//  2. upstreamToClient receives 101, runs Pipeline (UpgradeStep flips notice).
//  3. upstreamToClient forwards 101 to client (must succeed before swap).
//  4. upstreamToClient returns ErrUpgradePending.
//  5. errgroup ctx cancels clientToUpstream which also returns ErrUpgradePending.
//  6. RunSession returns ErrUpgradePending; this function takes over.
//  7. DetachStream on both sides (or only upstream for SSE).
//  8. Construct new Layer(s); call ReplaceClientTop / ReplaceUpstreamTop.
//  9. Recursively call RunStackSession on the new Channel(s).
//
// Type-assertion guard (R19): WS upgrade requires *http1.Layer on the
// client side. A non-http1 topmost surfaces a wrapped error.
//
// Production OnStack wiring is downstream of this issue (R20); existing
// tests using RunSession directly remain unchanged.
func RunStackSession(
	ctx context.Context,
	stack *connector.ConnectionStack,
	dial DialFunc,
	p *pipeline.Pipeline,
	opts ...SessionOptions,
) error {
	if stack == nil {
		return errors.New("session: RunStackSession requires non-nil ConnectionStack")
	}

	clientTop := stack.ClientTopmost()
	if clientTop == nil {
		return errors.New("session: ConnectionStack has no client topmost layer")
	}

	// The first session reads from the current client topmost Layer's
	// Channel. We range-receive the (possibly already-buffered) Channel
	// out of the Layer.
	clientCh, ok := <-clientTop.Channels()
	if !ok || clientCh == nil {
		return errors.New("session: client topmost layer produced no Channel")
	}

	return RunStackSessionExchange(ctx, stack, clientCh, dial, p, opts...)
}

// errPreDialedNoDial is returned by the DialFunc RunPreDialedStackSession
// hands to RunStackSessionExchange. RunSession never calls it in
// pre-dialed mode; reaching it is a logic bug, surfaced instead of a hang.
var errPreDialedNoDial = errors.New("session: pre-dialed session must not dial")

// RunPreDialedStackSession runs a session over a ConnectionStack whose
// upstream connection already exists (USK-1216). Both the client and the
// upstream Channel are pulled from the stack's topmost Layers up front and
// the session runs in "upstream pre-established" mode
// (SessionOptions.preDialed): both directions are read from the start, so
// a peer that speaks first — an SMTP / MySQL / FTP / IMAP banner on a raw
// relay — reaches the other peer without waiting for the client to send.
//
// Use it only for stacks whose topmost Layers yield their Channel
// immediately and whose upstream does not depend on the first client
// envelope (the [bytechunk → bytechunk] raw relay). HTTP routing needs the
// lazy dial of RunStackSession, which stays the default everywhere else.
func RunPreDialedStackSession(
	ctx context.Context,
	stack *connector.ConnectionStack,
	p *pipeline.Pipeline,
	opts ...SessionOptions,
) error {
	if stack == nil {
		return errors.New("session: RunPreDialedStackSession requires non-nil ConnectionStack")
	}
	clientTop, upstreamTop := stack.ClientTopmost(), stack.UpstreamTopmost()
	if clientTop == nil || upstreamTop == nil {
		return errors.New("session: pre-dialed ConnectionStack needs both a client and an upstream topmost layer")
	}
	clientCh, ok := <-clientTop.Channels()
	if !ok || clientCh == nil {
		return errors.New("session: client topmost layer produced no Channel")
	}
	upstreamCh, ok := <-upstreamTop.Channels()
	if !ok || upstreamCh == nil {
		return errors.New("session: upstream topmost layer produced no Channel")
	}

	var opt SessionOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	opt.preDialed = upstreamCh
	dial := func(context.Context, *envelope.Envelope) (layer.Channel, error) {
		return nil, errPreDialedNoDial
	}
	return RunStackSessionExchange(ctx, stack, clientCh, dial, p, opt)
}

// RunStackSessionExchange is the per-exchange variant of RunStackSession.
// It accepts a pre-fetched client Channel rather than pulling one from
// stack.ClientTopmost().Channels(). This is the entry point used by HTTP/1.x
// keep-alive (USK-730), where the proxybuild OnStack wiring iterates the
// client Layer's Channels() and runs one session per exchange.
//
// Upgrade orchestration is unchanged: an upgrading exchange detaches the
// client + upstream HTTP/1 Layers, swaps them with ws / sse Layers, and
// recursively calls RunStackSession (which pulls one Channel from the new
// Layer's Channels()). The recursion depth is still bounded by 2.
func RunStackSessionExchange(
	ctx context.Context,
	stack *connector.ConnectionStack,
	clientCh layer.Channel,
	dial DialFunc,
	p *pipeline.Pipeline,
	opts ...SessionOptions,
) error {
	if stack == nil {
		return errors.New("session: RunStackSessionExchange requires non-nil ConnectionStack")
	}
	if clientCh == nil {
		return errors.New("session: RunStackSessionExchange requires non-nil client Channel")
	}

	var userOpt SessionOptions
	if len(opts) > 0 {
		userOpt = opts[0]
	}

	notice := &UpgradeNotice{}
	sessCtx := WithUpgradeNotice(ctx, notice)

	// Wrap user OnComplete: suppress the first session's callback when it
	// fires with ErrUpgradePending, otherwise pass through. All other
	// SessionOptions fields are preserved verbatim so terminal-event hooks
	// (LifecycleEngine, StateReleaser) and audit hooks (OnPipelineDrop —
	// USK-782) reach RunSession unmodified.
	wrapped := userOpt
	wrapped.OnComplete = func(cbCtx context.Context, streamID string, err error) {
		if errors.Is(err, ErrUpgradePending) {
			return
		}
		if userOpt.OnComplete != nil {
			userOpt.OnComplete(cbCtx, streamID, err)
		}
	}

	err := RunSession(sessCtx, clientCh, dial, p, wrapped)
	if !errors.Is(err, ErrUpgradePending) {
		return err
	}

	// Upgrade detected. Acquire the still-live upstream Channel from the
	// notice (RunSession parked it before the OnComplete suppression).
	upstreamCh := notice.Upstream()
	if upstreamCh == nil {
		return errors.New("session: upgrade pending but upstream Channel was never established")
	}

	// USK-841 Phase A milestone (a): upgrade detected by UpgradeStep + the
	// pre-swap session has fully drained. Operators correlate this trace
	// with the symptom ("frames not recorded") by phase+streamID matching.
	// At this point notice.markSendUpgrade was seen, the 101 was observed,
	// and the first session returned ErrUpgradePending.
	clientChStreamID := ""
	if clientCh != nil {
		clientChStreamID = clientCh.StreamID()
	}
	upstreamChStreamID := upstreamCh.StreamID()
	slog.Debug("session: upgrade-pending observed by RunStackSessionExchange",
		"phase", "upgrade-detected",
		"kind", string(notice.Pending()),
		"clientStreamID", clientChStreamID,
		"upstreamStreamID", upstreamChStreamID,
	)

	switch notice.Pending() {
	case UpgradeWS:
		return runUpgradeWS(ctx, stack, dial, p, userOpt, upstreamCh, notice.WSUpgradeRequest(), notice.WSExtensionHeader())
	case UpgradeWSOverH2:
		return runUpgradeWSOverH2(ctx, stack, p, userOpt, clientCh, upstreamCh, notice.WSUpgradeRequest(), notice.WSExtensionHeader())
	case UpgradeSSE:
		return runUpgradeSSE(ctx, stack, dial, p, userOpt, upstreamCh, notice.SSEFirstResponse())
	case UpgradeSSEOverH2:
		return runUpgradeSSEOverH2(ctx, stack, p, userOpt, clientCh, upstreamCh, notice.SSEFirstResponse())
	case UpgradeConnectTunnel:
		return runUpgradeConnect(ctx, stack, p, userOpt, upstreamCh, notice.ConnectRequest(), notice.connectResponseContext())
	default:
		// ErrUpgradePending without a kind set is a logic bug; surface it
		// rather than silently looping.
		return errors.New("session: ErrUpgradePending observed but UpgradeNotice.Pending() is empty")
	}
}

// runUpgradeWS performs the WS-side swap: detach both the client and
// upstream HTTP/1.x Layers, construct ws.Layers (RoleServer client side,
// RoleClient upstream side), install them via ReplaceClient/UpstreamTop,
// then recursively call RunStackSession with a trivial DialFunc that
// returns the pre-acquired upstream WS Channel.
//
// upgradeReq is the WS upgrade request envelope captured by UpgradeStep
// at observation time. Its Context (ConnID / ClientAddr / TargetHost /
// TLS) and HTTPMessage (Path / RawQuery) are propagated onto the post-
// swap ws.Layer's envelope template via ws.WithEnvelopeContext so per-
// frame envelopes carry the connection-scoped metadata that
// capture_scope / capture filters key on. Without this propagation every
// WS frame envelope emerges with an empty Context and is rejected as
// out-of-scope (USK-841). nil is tolerated for the test paths that
// construct runUpgradeWS directly without going through
// RunStackSessionExchange.
//
// extensionHeader is the verbatim wire-observed value of the
// Sec-WebSocket-Extensions response header (101 Switching Protocols).
// Propagated via ws.WithDeflateFromExtensionHeader so the post-swap
// ws.Layer honors the negotiated permessage-deflate (RFC 7692)
// parameters; empty means "no extension negotiated" and the Option is a
// no-op (USK-847).
func runUpgradeWS(
	ctx context.Context,
	stack *connector.ConnectionStack,
	_ DialFunc,
	p *pipeline.Pipeline,
	userOpt SessionOptions,
	upstreamCh layer.Channel,
	upgradeReq *envelope.Envelope,
	extensionHeader string,
) error {
	clientTop := stack.ClientTopmost()
	upstreamTop := stack.UpstreamTopmost()

	// USK-841 Phase A milestone (b): runUpgradeWS was invoked. The trace
	// fires BEFORE any DetachStream call so a partial-orchestration failure
	// (wrong Layer type, missing topmost) is identifiable as "runUpgradeWS
	// reached but blocked on Layer-type assert" vs "runUpgradeWS never
	// reached".
	//
	// USK-848: upstreamStreamID is the legacy connection-level id
	// ("<connID>/upstream"); handshakeStreamID is the wire-observed per-
	// exchange UUID minted by http1.parseRequest and propagated through
	// attachWSUpgradeRequest. Both are logged so the trace makes the
	// identity unambiguous; the chosen post-swap clientStreamID is
	// resolved (and logged again) once the upgradeReq nil-fallback is
	// applied below.
	slog.Debug("session: runUpgradeWS entered",
		"phase", "runUpgradeWS-entry",
		"upstreamStreamID", upstreamCh.StreamID(),
		"handshakeStreamID", wsHandshakeStreamID(upgradeReq),
		"clientTopType", fmt.Sprintf("%T", clientTop),
		"upstreamTopType", fmt.Sprintf("%T", upstreamTop),
	)

	clientHTTP, ok := clientTop.(*http1.Layer)
	if !ok {
		return fmt.Errorf("session: ws upgrade requires *http1.Layer client topmost, got %T", clientTop)
	}

	upstreamHTTP, ok := upstreamTop.(*http1.Layer)
	if !ok {
		return fmt.Errorf("session: ws upgrade requires *http1.Layer upstream topmost, got %T", upstreamTop)
	}

	clientReader, clientWriter, clientCloser, err := clientHTTP.DetachStream()
	if err != nil {
		return fmt.Errorf("session: detach client http1: %w", err)
	}
	upReader, upWriter, upCloser, err := upstreamHTTP.DetachStream()
	if err != nil {
		return fmt.Errorf("session: detach upstream http1: %w", err)
	}

	// Hygiene: close the old http1 Layer wrappers to mark their internal
	// Channels terminated. DetachStream already transferred ownership of
	// the conn so Close is a no-op for the wire (R21).
	_ = clientHTTP.Close()
	_ = upstreamHTTP.Close()

	// USK-848: prefer the handshake's per-exchange UUID (minted in
	// http1.parseRequest, propagated through UpgradeStep ->
	// attachWSUpgradeRequest -> notice.WSUpgradeRequest()) so the post-
	// swap WS Stream is the SAME row as the pre-swap HTTP handshake
	// Stream. RecordStep.maybeRetagProtocol then flips Stream.Protocol
	// from "http" -> "ws" exactly once (USK-781 precedent), and the
	// session's OnComplete on close finalises the unified Stream
	// (implicitly closing USK-850's "parent HTTP Stream stuck at
	// state=active"). When upgradeReq is nil (test paths that call
	// runUpgradeWS directly, bypassing UpgradeStep) we fall back to the
	// legacy connection-level id "<connID>/upstream" — preserving prior
	// behaviour for callers documented in the function comment above.
	clientStreamID := upstreamCh.StreamID()
	if id := wsHandshakeStreamID(upgradeReq); id != "" {
		clientStreamID = id
	}

	// USK-841 Phase A milestone (c): DetachStream returned on both sides.
	// The clientReader type discriminates whether the http1 capture path
	// fired (io.MultiReader = some post-Interrupt bytes were drained and
	// prepended; bare *bufio.Reader = nothing to replay). The upstreamReader
	// type is always the upstream's bufio.Reader since UpgradeStep never
	// calls PrepareSwap on the upstream side (one of the H4 hypotheses).
	// If upstreamReaderType is *bufio.Reader and the upstream had pushed
	// bytes right after 101, those bytes are sitting in bufio's buffered
	// remainder — readable by the new ws.Layer — so the only way they get
	// lost is if the buffered slice between PrepareSwap-window and
	// DetachStream is non-empty AND the http1 reader was the source. The
	// trace shows the raw type so Phase B can correlate.
	//
	// USK-848: streamID is the chosen post-swap clientStreamID (handshake
	// UUID when available, otherwise the legacy "<connID>/upstream"); the
	// raw upstreamStreamID is logged separately so a future operator can
	// still see which fallback path fired.
	slog.Debug("session: runUpgradeWS DetachStream complete",
		"phase", "runUpgradeWS-detached",
		"streamID", clientStreamID,
		"upstreamStreamID", upstreamCh.StreamID(),
		"clientReaderType", fmt.Sprintf("%T", clientReader),
		"upstreamReaderType", fmt.Sprintf("%T", upReader),
	)

	wsOpts := wsLifecycleOptions(userOpt)
	// USK-841: propagate the wire-observed EnvelopeContext from the pre-
	// swap WS Upgrade request onto the post-swap WS Layer pair. Without
	// this, every WS frame envelope emerges with empty ConnID /
	// TargetHost / TLS, and capture_scope (which keys on hostname for
	// non-HTTP envelopes via Context.TargetHost / Context.TLS.SNI) drops
	// every frame as out-of-scope. The Option is prepended so callers
	// that pass extra Options downstream of wsLifecycleOptions still take
	// precedence — wsLifecycleOptions does not carry an EnvelopeContext.
	if envCtx, ok := wsEnvelopeContextFromUpgradeReq(upgradeReq); ok {
		wsOpts = append([]ws.Option{ws.WithEnvelopeContext(envCtx)}, wsOpts...)
	}
	// USK-848: when we reuse the handshake StreamID (USK-781 precedent),
	// Sequence 0 (Send) is already occupied by the HTTP upgrade request
	// and Sequence 1 (Receive) by the 101 Switching Protocols response
	// flow records under the same StreamID. The post-swap WS Channels
	// must seed their per-direction counters past those slots so the
	// flow store's (stream_id, sequence, direction, variant) UNIQUE
	// constraint does not reject the first WS frame in either direction.
	// Same wss-over-h2 pattern at session.go:842-845 (seeded at 1 there
	// because the h2 swap has only the CONNECT request at Send/Seq=0 +
	// the 2xx response at Receive/Seq=0; h1.1 has the additional 101
	// hop). The seed is gated on the upgradeReq-fallback branch firing —
	// when we keep the legacy connection-scoped StreamID the WS Stream
	// is fresh and Sequence=0 is safe.
	if wsHandshakeStreamID(upgradeReq) != "" {
		wsOpts = append(wsOpts, ws.WithInitialSequence(2))
	}
	// USK-847: propagate the wire-observed Sec-WebSocket-Extensions
	// response header onto the post-swap WS Layer pair so the negotiated
	// permessage-deflate (RFC 7692) parameters are honored on both
	// directions. WithDeflateFromExtensionHeader is a no-op on an empty
	// string, so an unconditional append keeps the wiring simple while
	// remaining harmless when no extension was negotiated.
	wsOpts = append(wsOpts, ws.WithDeflateFromExtensionHeader(extensionHeader))
	clientWS := ws.New(clientReader, clientWriter, clientCloser, clientStreamID, ws.RoleServer, wsOpts...)
	upstreamWS := ws.New(upReader, upWriter, upCloser, clientStreamID, ws.RoleClient, wsOpts...)

	stack.ReplaceClientTop(clientWS)
	stack.ReplaceUpstreamTop(upstreamWS)

	// Pull the upstream WS Channel up-front so the recursive dial returns
	// it without blocking on Channels() inside RunSession's goroutine.
	upstreamWSCh, ok := <-upstreamWS.Channels()
	if !ok || upstreamWSCh == nil {
		return errors.New("session: upstream ws layer produced no Channel")
	}

	// USK-854: arm the WS hold-window keepalive against the upstream WS
	// Channel. The wrapped Channel routes Send through a shared mutex so
	// the keepalive goroutine and dispatchClientAction observe single-
	// flight Sends. wrapWSChannelForKeepalive returns the bare Channel
	// + nil sender when keepalive is disabled, so non-WS sessions and
	// opt-in misses incur no overhead.
	wrappedUpstreamCh, keepaliveSender := wrapWSChannelForKeepalive(upstreamWSCh, userOpt)
	keepaliveConnID := wsChannelConnID(upstreamWSCh)
	keepaliveStop := startWSHoldKeepalive(ctx, userOpt, keepaliveSender, clientStreamID, envelope.Send, keepaliveConnID)
	defer keepaliveStop()

	upgradeDial := DialFunc(func(_ context.Context, _ *envelope.Envelope) (layer.Channel, error) {
		return wrappedUpstreamCh, nil
	})

	// USK-1171: the post-swap session reads both directions immediately.
	// Without this the recursive RunSession only published the upstream
	// Channel on the first client frame, so a server-speaks-first WS
	// protocol (greeting, push) stalled until the client sent something.
	// userOpt is this function's local copy; the caller's options are
	// untouched.
	userOpt.preDialed = wrappedUpstreamCh
	// When the client goes away, tear the upstream down so the upstream
	// read (live from the start, and deaf to ctx) ends too. The exception
	// is a client that sent a Close frame: per RFC 6455 §7.1.1 the server
	// answers with its own Close and closes TCP, and that reply must still
	// reach the client.
	userOpt.onClientEnd = func() io.Closer {
		if clientWS.CloseFrameSeen() {
			return nil
		}
		return upstreamWS
	}

	// USK-841 Phase A milestone (d): the post-swap recursive session is
	// about to start. Both ws.Layers are installed on the ConnectionStack
	// via ReplaceClient/UpstreamTop; the upstream Channel was successfully
	// pulled out of upstreamWS.Channels(). If the recursive session never
	// records any WS frame, the failure is downstream of this point: most
	// likely inside the new ws.Layer's wsChannel.Next path (milestone (e))
	// or the upstream bufio reader's positioning relative to the wire.
	slog.Debug("session: runUpgradeWS recursive RunStackSession entry",
		"phase", "recursive-session-entry",
		"streamID", clientStreamID,
		"upstreamStreamID", upstreamCh.StreamID(),
	)

	return RunStackSession(ctx, stack, upgradeDial, p, userOpt)
}

// wsHandshakeStreamID returns the per-exchange UUID minted by
// http1.parseRequest (or the per-stream UUID from the h2 aggregator) on
// the wire-observed WS upgrade request, propagated through
// attachWSUpgradeRequest's defensive deep-clone (USK-841). Returns the
// empty string when upgradeReq is nil (test paths that bypass UpgradeStep)
// or when its StreamID is empty (defensive — should not happen with the
// production wiring). USK-848: runUpgradeWS adopts this id as the post-
// swap WS clientStreamID so the post-swap WS Stream is the SAME row as
// the pre-swap HTTP handshake Stream (USK-781 retag flips Protocol to
// "ws"; OnComplete on close finalises the unified Stream).
func wsHandshakeStreamID(upgradeReq *envelope.Envelope) string {
	if upgradeReq == nil {
		return ""
	}
	return upgradeReq.StreamID
}

// wsEnvelopeContextFromUpgradeReq derives the EnvelopeContext template
// stamped on every post-swap WS frame envelope from the pre-swap upgrade
// request envelope captured by UpgradeStep. The connection-scoped fields
// (ConnID, ClientAddr, TargetHost, TLS) are copied verbatim; the request-
// line URL is reshaped into UpgradePath / UpgradeQuery so it surfaces as
// "the URL the WS conversation was bootstrapped against" rather than
// being mistaken for an HTTP request line (the WS envelopes are not HTTP
// transactions — leaving RequestPath / RequestMethod / RequestRawQuery
// zero is intentional). Returns ok=false when upgradeReq is nil (test
// path that bypassed UpgradeStep) or carries no usable connection
// metadata; the caller then constructs the WS Layer without an envelope
// context template (legacy behaviour pre-USK-841).
//
// MITM principle 1 (do not normalize the wire): the Path and RawQuery
// are taken verbatim from the wire-observed HTTPMessage, not from any
// derived URL parser, so case / percent-encoding survives onto the WS
// envelope. (Percent-encoding survives on HTTP/1.x Upgrades too since
// USK-1139, when HTTPMessage.Path became wire form on every protocol.)
func wsEnvelopeContextFromUpgradeReq(upgradeReq *envelope.Envelope) (envelope.EnvelopeContext, bool) {
	if upgradeReq == nil {
		return envelope.EnvelopeContext{}, false
	}
	src := upgradeReq.Context
	out := envelope.EnvelopeContext{
		ConnID:     src.ConnID,
		ClientAddr: src.ClientAddr,
		TargetHost: src.TargetHost,
		TLS:        src.TLS,
		// ReceivedAt is intentionally zero — the per-envelope path stamps
		// the actual frame arrival time on every Envelope it emits.
		// RequestPath / RequestMethod / RequestRawQuery are intentionally
		// zero: those carry HTTP-transaction metadata and a WS frame is
		// not an HTTP transaction. The wire-observed request URL is
		// surfaced via UpgradePath / UpgradeQuery instead.
	}
	if msg, ok := upgradeReq.Message.(*envelope.HTTPMessage); ok && msg != nil {
		out.UpgradePath = msg.Path
		out.UpgradeQuery = msg.RawQuery
	}
	// If none of the carry-forward fields are populated, surface ok=false
	// so the caller can skip appending a no-op Option. Conservative:
	// presence of any one of these fields is enough to be useful to
	// downstream capture_scope / intercept rules.
	if out.ConnID == "" && out.TargetHost == "" && out.TLS == nil &&
		out.UpgradePath == "" && out.UpgradeQuery == "" && out.ClientAddr == nil {
		return envelope.EnvelopeContext{}, false
	}
	return out, true
}

// wsLifecycleOptions translates SessionOptions plumbing into the
// post-Upgrade WebSocket Layer's Option slice. Despite the name, it
// carries both pluginv2 lifecycle wiring (LifecycleEngine /
// StateReleaser) and per-Layer wire-cap knobs (WSMaxFrameSize, USK-806).
// Returns nil when no fields are wired, so callers splat into
// ws.New(... opts...) without conditional branching.
func wsLifecycleOptions(userOpt SessionOptions) []ws.Option {
	var out []ws.Option
	if userOpt.LifecycleEngine != nil {
		out = append(out, ws.WithLifecycleEngine(userOpt.LifecycleEngine))
	}
	if userOpt.StateReleaser != nil {
		out = append(out, ws.WithStateReleaser(userOpt.StateReleaser))
	}
	// USK-806: thread the operator-configured per-frame payload cap into
	// both client- and upstream-facing ws.Layer constructions. The Option
	// is no-op on n <= 0 so the > 0 guard is defensive (avoids appending
	// a noise Option) but not strictly required for correctness.
	if userOpt.WSMaxFrameSize > 0 {
		out = append(out, ws.WithMaxFrameSize(userOpt.WSMaxFrameSize))
	}
	return out
}

// h2StreamIDer is the optional surface a layer.Channel may implement to
// expose its underlying HTTP/2 stream id. Both *http2.channel and
// *httpaggregator.aggregatorChannel implement this; the upgrade
// orchestrator type-asserts via this interface so it does not have to
// import either concrete type (avoids an import cycle from session to
// http2).
type h2StreamIDer interface {
	H2StreamID() uint32
}

// extractH2StreamID returns the h2 stream id carried by ch, or 0 with a
// descriptive error when ch does not expose one. The empty-id case is an
// orchestrator pre-condition violation: an h2 extended-CONNECT upgrade
// cannot be performed without knowing the wire stream id.
func extractH2StreamID(ch layer.Channel, side string) (uint32, error) {
	if ch == nil {
		return 0, fmt.Errorf("session: h2 upgrade: %s channel is nil", side)
	}
	idr, ok := ch.(h2StreamIDer)
	if !ok {
		return 0, fmt.Errorf("session: h2 upgrade: %s channel %T does not expose H2StreamID", side, ch)
	}
	id := idr.H2StreamID()
	if id == 0 {
		return 0, fmt.Errorf("session: h2 upgrade: %s channel reports h2 stream id 0", side)
	}
	return id, nil
}

// h2LayerOwner is the optional surface a layer.Channel implements to
// report the connection-level *http2.Layer that owns its h2 stream.
// *http2.channel and *httpaggregator.aggregatorChannel implement it.
type h2LayerOwner interface {
	H2Layer() *http2.Layer
}

// h2StreamOwner returns the *http2.Layer that owns ch's h2 stream together
// with the stream id, both read from the same Channel. HTTP/2 stream ids
// are per-connection (RFC 9113 §5.1.1): after a GOAWAY redial (USK-991)
// streams of one CONNECT live on different upstream connections whose ids
// restart at 1, so the id is only meaningful against the Layer that
// carries the Channel — never against the stack's pooled Layer (USK-1164).
func h2StreamOwner(ch layer.Channel, side string) (*http2.Layer, uint32, error) {
	id, err := extractH2StreamID(ch, side)
	if err != nil {
		return nil, 0, err
	}
	owner, ok := ch.(h2LayerOwner)
	if !ok {
		return nil, 0, fmt.Errorf("session: h2 upgrade: %s channel %T does not expose H2Layer", side, ch)
	}
	l := owner.H2Layer()
	if l == nil {
		return nil, 0, fmt.Errorf("session: h2 upgrade: %s channel %T reports nil H2Layer", side, ch)
	}
	return l, id, nil
}

// h2UpgradeEndpoints resolves, for each side of an h2 upgrade, the Layer
// that owns the stream and the stream id on that Layer. Both come from the
// Channel carrying the stream (USK-1164).
func h2UpgradeEndpoints(clientCh, upstreamCh layer.Channel) (clientH2 *http2.Layer, clientID uint32, upstreamH2 *http2.Layer, upstreamID uint32, err error) {
	clientH2, clientID, err = h2StreamOwner(clientCh, "client")
	if err != nil {
		return nil, 0, nil, 0, err
	}
	upstreamH2, upstreamID, err = h2StreamOwner(upstreamCh, "upstream")
	if err != nil {
		return nil, 0, nil, 0, err
	}
	return clientH2, clientID, upstreamH2, upstreamID, nil
}

// runUpgradeWSOverH2 performs the per-stream WS-over-h2 swap (RFC-001
// §3.4.1 / §4.5; RFC 8441 extended CONNECT). Distinct from runUpgradeWS:
//
//   - The connection-level Layers stay *http2.Layer for sibling streams.
//     ReplaceClient/UpstreamTop is INTENTIONALLY NOT CALLED — multiplex
//     correctness MUST is preserved by the per-stream sub-stack overlay.
//   - DetachStream(streamID) on each h2 Layer peels framing for the
//     affected stream only; the returned (reader, writer, closer) triple
//     is opaque bytes that ws.New(... ws.WithH2Mode(true) ...) wraps.
//   - The new ws.Layer pair is registered on stack.streamSubStacks.
//     ClientTopmostForStream(streamID) returns the per-stream client
//     ws.Layer; sibling-stream lookups still resolve to the connection-
//     level h2 Layer.
//
// The post-swap session loop runs on the new ws Channels. On terminal
// state, the sub-stack is released so the connection-level h2 Layer is
// the sole reference to the stream id again (RFC-001 §3.4.1 lifetime
// MUST).
func runUpgradeWSOverH2(
	ctx context.Context,
	stack *connector.ConnectionStack,
	p *pipeline.Pipeline,
	userOpt SessionOptions,
	clientCh, upstreamCh layer.Channel,
	upgradeReq *envelope.Envelope,
	extensionHeader string,
) (retErr error) {
	// USK-1164: each side's Layer comes from the Channel that carries the
	// stream, never from the stack. After a GOAWAY redial (USK-991) this
	// CONNECT's upstream streams live on several connections, and the
	// stack's pooled Layer is only the first of them.
	clientH2, clientStreamID, upstreamH2, upstreamStreamID, err := h2UpgradeEndpoints(clientCh, upstreamCh)
	if err != nil {
		return err
	}

	// Stable session-scope identifier — reuse the client channel's
	// envelope StreamID (a UUID) so post-swap flows correlate with the
	// pre-swap CONNECT request and 2xx response in flow records.
	sessionStreamID := clientCh.StreamID()

	// USK-889: build per-direction frame-record callbacks for the
	// WS-over-h2 detach. The record-only Pipeline is derived from p by
	// stripping every policy / transform / plugin Step so only the scope
	// gates + RecordStep survive (design review Q14). WSOverH2 is
	// symmetric (RFC 8441 full-duplex) so both client- and upstream-side
	// detach calls install a callback; the direction is stamped on each
	// envelope at the callback site so the recorder differentiates send
	// vs receive frame rows.
	recPipeline := h2FrameRecordPipeline(p)
	frameFlowCtx := h2FrameFlowContext(upgradeReq, clientCh)
	clientFrameCB := h2FrameRecordCallback(ctx, recPipeline, sessionStreamID, envelope.Send, frameFlowCtx)
	upstreamFrameCB := h2FrameRecordCallback(ctx, recPipeline, sessionStreamID, envelope.Receive, frameFlowCtx)

	cR, cW, cClose, uR, uW, uClose, err := detachBothSides(
		clientH2, upstreamH2, clientStreamID, upstreamStreamID,
		clientFrameCB, upstreamFrameCB,
	)
	if err != nil {
		return err
	}

	// Sequence 0 on the post-swap StreamID is already occupied by the
	// pre-swap CONNECT request (Send) and 2xx response (Receive) flow
	// records. The post-swap WS Channels must skip past 0 so the flow
	// store's (stream_id, sequence, direction, variant) UNIQUE constraint
	// does not reject the first WS frame in either direction. USK-781.
	wsOpts := append([]ws.Option{
		ws.WithH2Mode(true),
		ws.WithInitialSequence(1),
	}, wsLifecycleOptions(userOpt)...)
	// USK-841: propagate the wire-observed EnvelopeContext from the pre-
	// swap extended-CONNECT request onto the post-swap WS Layer pair.
	// Same rationale as runUpgradeWS — without this, per-frame envelopes
	// carry empty Context and capture_scope rejects them as out-of-scope.
	if envCtx, ok := wsEnvelopeContextFromUpgradeReq(upgradeReq); ok {
		wsOpts = append(wsOpts, ws.WithEnvelopeContext(envCtx))
	}
	// USK-847: propagate the wire-observed Sec-WebSocket-Extensions
	// response header from the extended-CONNECT 2xx accept onto the
	// post-swap WS Layer pair. RFC 8441 §5 does not redefine the
	// negotiation surface, so RFC 7692 parameters ride on the same
	// header. WithDeflateFromExtensionHeader is a no-op on empty input.
	wsOpts = append(wsOpts, ws.WithDeflateFromExtensionHeader(extensionHeader))
	clientWS := ws.New(cR, cW, &detachCloserAdapter{f: cClose}, sessionStreamID, ws.RoleServer, wsOpts...)
	upstreamWS := ws.New(uR, uW, &detachCloserAdapter{f: uClose}, sessionStreamID, ws.RoleClient, wsOpts...)

	if regErr := stack.RegisterStreamSubStack(sessionStreamID, clientWS, upstreamWS); regErr != nil {
		_ = clientWS.Close()
		_ = upstreamWS.Close()
		return fmt.Errorf("session: register sub-stack for stream %d (%s): %w", clientStreamID, sessionStreamID, regErr)
	}

	// Lifetime release: when the post-swap session terminates (graceful
	// EOF, error, or context cancel), the sub-stack is removed and the
	// per-stream Layer pair is closed. Sibling streams continue running.
	defer func() {
		// ReleaseStreamSubStack is idempotent — Close inside the session
		// loop's OnComplete may have already torn things down. Errors are
		// joined into retErr only when retErr is nil so we don't shadow
		// the actual session result.
		if relErr := stack.ReleaseStreamSubStack(sessionStreamID); relErr != nil && retErr == nil {
			retErr = relErr
		}
	}()

	clientWSCh, upstreamWSCh, err := pullWSChannels(clientWS, upstreamWS)
	if err != nil {
		return err
	}
	if err := assertSubStackLookups(stack, sessionStreamID, clientWS, upstreamWS); err != nil {
		return err
	}

	// Run a custom WS relay loop instead of recursing into RunSession.
	// USK-781 rationale: the generic RunSession does not know how to
	// propagate a per-stream half-close across the swap. When the client
	// emits HTTP/2 END_STREAM (e.g. half-closing the WS bytestream), the
	// proxy must mirror that signal onto the upstream h2 stream — not by
	// closing the connection (which would kill sibling streams) but by
	// writing an empty END_STREAM DATA frame on the SAME stream id. The
	// detach writers returned by http2.Layer.DetachStream do exactly that
	// on Close (see detachWriter.Close), so the relay calls them on EOF
	// in either direction.
	return runWSOverH2Relay(ctx, p, userOpt, clientWSCh, upstreamWSCh, cW, uW, sessionStreamID)
}

// runWSOverH2Relay drives the post-swap WS-over-h2 session. Two goroutines
// shuttle WS envelopes through the Pipeline in opposite directions; on EOF
// in either direction the corresponding upstream/client h2 detach writer is
// closed so an empty END_STREAM DATA frame propagates the half-close to
// the peer. Without this propagation the upstream HTTP handler stays parked
// on r.Body.Read forever after the client half-closes, even though the
// proxy itself has correctly observed the END_STREAM DATA frame on the
// client side.
//
// Concurrency notes (CLAUDE.md Concurrency Checklist):
//   - Termination: clientToUpstream goroutine exits on clientWSCh.Next EOF
//     OR ctx cancel; same for the reverse direction. Each defers a single
//     Close on the OPPOSITE side's detach writer to half-close the wire,
//     which causes the peer goroutine's Next to surface EOF in turn.
//   - Single-writer close: each io.Closer is a *detachWriter; its Close
//     uses sync.Mutex + closed flag so re-entry is safe even if both
//     directions race to close on errors.
//   - Cascade-close: half-close ONLY on EOF (graceful). On any other
//     terminal error we surface the error to the errgroup which cancels
//     the peer ctx; the deferred sub-stack release closes both detach
//     writers via Layer.Close → closeDetached().
func runWSOverH2Relay(
	ctx context.Context,
	p *pipeline.Pipeline,
	userOpt SessionOptions,
	clientWSCh, upstreamWSCh layer.Channel,
	clientDetachW, upstreamDetachW io.WriteCloser,
	sessionStreamID string,
) (retErr error) {
	origCtx := ctx
	g, ctx := errgroup.WithContext(ctx)

	reg := &bodyBufRegistry{}
	defer reg.drain()

	// client → upstream: read WS frames from client wire, run Pipeline,
	// forward to upstream. On graceful EOF, half-close the upstream write
	// side so the upstream HTTP handler observes EOF on its request body.
	g.Go(func() error {
		err := wsRelayDirection(ctx, p, reg, clientWSCh, upstreamWSCh, userOpt, envelope.Send)
		if err == nil {
			// Graceful EOF on client side: half-close the upstream wire.
			// detachWriter.Close emits empty DATA(END_STREAM) on the
			// upstream h2 stream id. Errors are intentionally swallowed —
			// the writer may already be closed by a concurrent terminal
			// path (Layer.Close cascade), and the detachWriter itself
			// is safe against double-Close (sync.Mutex + closed flag).
			_ = upstreamDetachW.Close()
		}
		return err
	})

	// upstream → client: read WS frames from upstream wire, run Pipeline,
	// forward to client. On graceful EOF, half-close the client write
	// side so the test client observes EOF on the response body (and the
	// h2 stream cleanly transitions to closed).
	g.Go(func() error {
		err := wsRelayDirection(ctx, p, reg, upstreamWSCh, clientWSCh, userOpt, envelope.Receive)
		if err == nil {
			_ = clientDetachW.Close()
		}
		return err
	})

	result := g.Wait()

	// userOpt.OnComplete is invoked exactly once at the end of the post-
	// swap session so the recorder marks the Stream as complete (or
	// error) once both directions have terminated. The orchestrator
	// (RunStackSessionExchange) deliberately suppresses the first-session
	// OnComplete with ErrUpgradePending, so this is the only place the
	// post-swap result surfaces to the user callback.
	if userOpt.OnComplete != nil {
		userOpt.OnComplete(context.WithoutCancel(origCtx), sessionStreamID, result)
	}
	return result
}

// liveConnSettler returns the context a relay loop passes to its
// Pipeline-running calls and the loop's settle function (USK-1196). The
// context carries a HoldPinHandoff, so an intercept hold that resolves in
// a pass hands its live-connection pin to the loop instead of dropping it
// at resolution; settle releases those pins and then settles the
// connection (connector.SettleLiveConn on ctx). Calling settle only after
// the pass's Result was dispatched keeps a revoked connection — shared by
// every stream session of an h2 connection and by both relay directions —
// from being cut by a sibling's Settle while the Result is still on its
// way to the wire. Release precedes Settle so the releasing loop's own
// Settle can cut. Only the Pipeline-running calls get the derived
// context; it adds a value, not a cancellation.
func liveConnSettler(ctx context.Context) (pipelineCtx context.Context, settle func()) {
	pctx, pins := connector.WithHoldPinHandoff(ctx)
	return pctx, func() {
		pins.Release()
		connector.SettleLiveConn(ctx)
	}
}

// wsRelayDirection reads envelopes from src, runs them through the
// Pipeline, and Sends each non-Drop envelope on dst. Returns nil on
// graceful EOF and a wrapped error otherwise. Drop / Respond actions are
// honoured (Respond writes back to src for symmetry with RunSession,
// matching plugin / intercept semantics).
//
// srcDir labels the direction of the envelopes flowing in from src, used
// only by the USK-851 EOF correlation. The other side (Send-side
// envelopes flowing client→upstream OR Receive-side envelopes flowing
// upstream→client) maps directly: a client-side ws.Layer emits Send
// envelopes; an upstream-side ws.Layer emits Receive envelopes. The
// correlation key uses the OPPOSITE direction on the same StreamID — see
// ReleaseTracker.LookupAndForgetOpposite.
func wsRelayDirection(
	ctx context.Context,
	p *pipeline.Pipeline,
	reg *bodyBufRegistry,
	src, dst layer.Channel,
	userOpt SessionOptions,
	srcDir envelope.Direction,
) error {
	// streamID is captured from the first envelope so the EOF-correlation
	// path knows which Stream to attribute on graceful close. The src
	// Channel exposes StreamID() before the first Next on most Channel
	// implementations, but treating the first envelope as the source of
	// truth matches what the rest of the session does (streamCapture
	// pattern in RunSession).
	streamID := src.StreamID()

	// USK-854: wrap the dst Send call site with a per-relay-direction
	// serialiser so the keepalive goroutine can co-Send synthetic Ping
	// frames without violating wsChannel.Send's "caller-serialised"
	// contract. dstDir is the direction the keepalive goroutine stamps on
	// its synthetic envelopes (the WS Layer composes wire frames from
	// env.Message, not env.Direction, so the value is informational).
	//
	// dst-side direction mapping: when the main relay reads from a client
	// ws.Layer (RoleServer) and writes to an upstream ws.Layer (RoleClient),
	// the synthetic Ping leaves the proxy heading toward the upstream —
	// envelope.Send. The keepalive watches the HoldTracker on the same
	// (streamID, srcDir) pair the InterceptStep stamps (because the held
	// envelope was the one we received from src on its way to dst).
	sender := newWSSendSerializer(dst)
	connID := wsRelayConnID(src, dst)
	stop := startWSHoldKeepalive(ctx, userOpt, sender, streamID, srcDir, connID)
	defer stop()

	// USK-860: per-relay-direction "did we forward an envelope?" gate. Set
	// to true after the first successful sender.Send below. Read by
	// wsRelayNextErr inside checkInterceptReleaseEOF to suppress the
	// upstream_closed_after_intercept_release tag when the wire
	// conversation actually completed end-to-end. Single-goroutine read
	// and write (this loop owns the variable) — a plain bool is
	// sufficient; no atomics needed.
	var relayed bool

	// USK-1192: settle a live-connection cut deferred for an intercept
	// hold once that hold's Result was dispatched — at the top of every
	// iteration (after the previous envelope's dispatch, before blocking
	// on the next read) and on every exit path. USK-1196: the Pipeline
	// runs on pctx, so a hold resolved in this loop hands its pin to this
	// loop, and settle releases it only after the Result was dispatched.
	pctx, settle := liveConnSettler(ctx)
	defer settle()
	for {
		settle()
		env, err := src.Next(ctx)
		if err != nil {
			return wsRelayNextErr(ctx, err, userOpt, streamID, srcDir, relayed)
		}
		if streamID == "" {
			streamID = env.StreamID
		}
		env, action, resp, blockedBy, blockTags := runPipelineTracked(pctx, p, env, reg)
		if action == pipeline.Drop || action == pipeline.Respond {
			if serr := wsRelayHandlePolicy(pipeline.WithBlockAnnotations(ctx, blockTags), src, action, env, resp, blockedBy, userOpt.OnPipelineDrop); serr != nil {
				return serr
			}
			continue
		}
		if env == nil {
			continue
		}
		if serr := sender.Send(ctx, env); serr != nil {
			return fmt.Errorf("ws/h2 relay: dst.Send: %w", serr)
		}
		relayed = true
	}
}

// wsRelayConnID derives the EnvelopeContext.ConnID from whichever Channel
// exposes a non-empty value via a ContextSnapshot-like accessor. Today the
// WS Channel does not expose its ctxTmpl directly; we fall back to the
// emitted first-envelope's ConnID if needed (read at relay-loop time).
// The plugin opt-out only requires ConnID to be non-empty when a plugin
// has set stream_state via a (ws, on_upgrade, pre) hook — that hook fires
// with the canonical envelope context populated by the http1 / http2
// upgrade path, so the stream_state lookup at runtime sees the SAME
// ConnID regardless of how the keepalive obtains it.
//
// Returns the empty string when neither Channel exposes a ConnID; the
// keepalive then skips the plugin opt-out lookup (and defaults to "no
// opt-out", which is the conservative behaviour for the opt-in feature).
func wsRelayConnID(src, dst layer.Channel) string {
	if c := wsChannelConnID(src); c != "" {
		return c
	}
	return wsChannelConnID(dst)
}

// wsChannelConnIDSnapshot is the narrow interface a Channel can implement
// to expose its EnvelopeContext.ConnID. Currently only *ws.wsChannel
// implements it via a tiny accessor (see internal/layer/ws/channel.go).
// Test stacks that pass other Channel types fall back to the empty string.
type wsChannelConnIDSnapshot interface {
	EnvelopeConnID() string
}

func wsChannelConnID(ch layer.Channel) string {
	if ch == nil {
		return ""
	}
	if s, ok := ch.(wsChannelConnIDSnapshot); ok {
		return s.EnvelopeConnID()
	}
	return ""
}

// wsRelayNextErr maps an src.Next error into the wsRelayDirection return
// contract. Extracted to keep wsRelayDirection under the gocyclo budget.
//
// relayed is the per-relay-direction "did we forward an envelope?" gate
// owned by wsRelayDirection (USK-860). Forwarded as-is to
// checkInterceptReleaseEOF so the diagnostic tag is suppressed when the
// peer relay completed normally before the EOF observed here.
func wsRelayNextErr(ctx context.Context, err error, userOpt SessionOptions, streamID string, srcDir envelope.Direction, relayed bool) error {
	// USK-851: on either graceful EOF OR a stream-level error (the WS
	// Layer maps a peer-closed TCP into layer.StreamError{Protocol|
	// Aborted}), check the OPPOSITE-direction release tracker. A hit
	// means the upstream stopped talking shortly after we forwarded a
	// long-held frame — surface that via the operator-facing Stream tag.
	// context.Canceled is excluded: it is a normal teardown from the
	// errgroup peer, not a wire-observed event worth attributing.
	if !errors.Is(err, context.Canceled) {
		checkInterceptReleaseEOF(ctx, userOpt, streamID, srcDir, relayed)
	}
	if errors.Is(err, io.EOF) {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return ctx.Err()
	}
	return fmt.Errorf("ws/h2 relay: src.Next: %w", err)
}

// wsRelayHandlePolicy applies a Drop / Respond pipeline action. Returns a
// non-nil error only when src.Send fails on the Respond path. Drop and
// nil-resp Respond both return nil so the caller's loop continues. The
// onDrop attribution mirrors RunSession's dispatchClientAction.
func wsRelayHandlePolicy(
	ctx context.Context,
	src layer.Channel,
	action pipeline.Action,
	env, resp *envelope.Envelope,
	blockedBy string,
	onDrop func(context.Context, *envelope.Envelope, string),
) error {
	if blockedBy != "" && onDrop != nil {
		onDrop(ctx, env, blockedBy)
	}
	if action == pipeline.Drop || resp == nil {
		return nil
	}
	if serr := src.Send(ctx, resp); serr != nil {
		return fmt.Errorf("ws/h2 relay: src.Send (respond): %w", serr)
	}
	return nil
}

// detachBothSides peels per-stream framing on both Layers; rolls back
// the client-side detach if the upstream-side fails, so the wire is not
// left in an inconsistent state.
//
// USK-889: clientFrameCB and upstreamFrameCB are optional frame-record
// callbacks installed via http2.WithFrameRecordCallback. Pass nil for
// either side to suppress frame recording on that direction (today both
// callers pass non-nil for WS-over-h2 symmetric recording).
func detachBothSides(
	clientH2, upstreamH2 *http2.Layer,
	clientStreamID, upstreamStreamID uint32,
	clientFrameCB, upstreamFrameCB func(*envelope.Envelope),
) (
	io.ReadCloser, io.WriteCloser, func() error,
	io.ReadCloser, io.WriteCloser, func() error,
	error,
) {
	var clientOpts []http2.DetachOption
	if clientFrameCB != nil {
		clientOpts = append(clientOpts, http2.WithFrameRecordCallback(clientFrameCB))
	}
	cR, cW, cClose, err := clientH2.DetachStream(clientStreamID, clientOpts...)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, fmt.Errorf("session: detach client h2 stream %d: %w", clientStreamID, err)
	}
	var upstreamOpts []http2.DetachOption
	if upstreamFrameCB != nil {
		upstreamOpts = append(upstreamOpts, http2.WithFrameRecordCallback(upstreamFrameCB))
	}
	uR, uW, uClose, err := upstreamH2.DetachStream(upstreamStreamID, upstreamOpts...)
	if err != nil {
		_ = cClose()
		return nil, nil, nil, nil, nil, nil, fmt.Errorf("session: detach upstream h2 stream %d: %w", upstreamStreamID, err)
	}
	return cR, cW, cClose, uR, uW, uClose, nil
}

// pullWSChannels fetches the single Channel each ws Layer yields.
func pullWSChannels(clientWS, upstreamWS *ws.Layer) (layer.Channel, layer.Channel, error) {
	cCh, ok := <-clientWS.Channels()
	if !ok || cCh == nil {
		return nil, nil, errors.New("session: client ws/h2 layer produced no Channel")
	}
	uCh, ok := <-upstreamWS.Channels()
	if !ok || uCh == nil {
		return nil, nil, errors.New("session: upstream ws/h2 layer produced no Channel")
	}
	return cCh, uCh, nil
}

// assertSubStackLookups defends against a silent registration failure:
// if the stack does not surface the registered ws Layers via *ForStream,
// proceeding would hand the post-swap session the connection-level h2
// Layer — a multiplex-isolation violation.
func assertSubStackLookups(stack *connector.ConnectionStack, streamID string, clientWS, upstreamWS *ws.Layer) error {
	if got := stack.ClientTopmostForStream(streamID); got != clientWS {
		return fmt.Errorf("session: ClientTopmostForStream(%s) returned %T, expected registered ws.Layer", streamID, got)
	}
	if got := stack.UpstreamTopmostForStream(streamID); got != upstreamWS {
		return fmt.Errorf("session: UpstreamTopmostForStream(%s) returned %T, expected registered ws.Layer", streamID, got)
	}
	return nil
}

// detachCloserAdapter adapts a func() error returned by
// http2.Layer.DetachStream into the io.Closer that ws.New expects. The
// underlying h2 connection is NOT closed; only the per-stream framing is.
type detachCloserAdapter struct {
	f    func() error
	once sync.Once
	err  error
}

// Close is idempotent.
func (c *detachCloserAdapter) Close() error {
	c.once.Do(func() {
		if c.f != nil {
			c.err = c.f()
		}
	})
	return c.err
}

// runUpgradeSSE performs the SSE-side swap: the upstream side is replaced
// with sse.Wrap (adapter wrapping the SSE Channel) and the post-swap
// session loop is driven directly here rather than via a recursive
// RunSession. SSE is half-duplex (server→client) so there is no client→
// upstream traffic to plumb; only the SSE event stream from upstream
// needs to flow through the Pipeline (for recording) AND onto the client
// wire (for the browser).
//
// firstResp is the actual response envelope captured by UpgradeStep at
// detection time. When non-nil, it provides real Context (TLS / ConnID)
// and headers to sse.Wrap, and the wrapper is constructed with
// WithSkipFirstEmit so we do not double-record the response that the
// pre-swap Pipeline already projected. When nil (test paths exercising
// runUpgradeSSE directly), a minimal placeholder is synthesized.
//
// The upstream HTTP/1.x Layer must have been built with
// http1.WithStreamingResponseDetect(http1.IsSSEResponse) (USK-655) so the
// streaming response body did not get drained at parse time. The body
// reader is then claimed via Layer.DetachStreamingBody. After USK-883 the
// returned reader is the parser's dechunkedReader for chunked TE
// responses, so the bytes flowing through this loop are already
// dechunked.
//
// USK-890 (C-event redesign): the prior implementation forwarded
// dechunked bytes to the client via io.TeeReader while the pre-swap
// response headers still advertised Transfer-Encoding: chunked. The
// client then attempted to chunked-decode plain SSE bytes, consuming the
// first event's "data: payload-1\n" prefix as a bogus chunk-size line.
// We now drive an explicit per-event loop:
//
//  1. eventBoundaryReader splits the (already-dechunked) upstream body
//     into one raw chunk per SSE event.
//  2. Each raw chunk is parsed to an SSEMessage envelope (the parser may
//     return nil for comment-only blocks per WHATWG HTML §9.2 / USK-886).
//  3. Pipeline.Run dispatches the envelope. Action=Drop blocks the event
//     from reaching the client; otherwise we either write the raw bytes
//     verbatim (unchanged) or sse.EncodeWireBytes output (modified).
//  4. If the pre-swap upstream response declared Transfer-Encoding:
//     chunked, the per-event payload is re-wrapped in chunked framing
//     ("<hex>\r\n<payload>\r\n") before hitting the client wire, and a
//     terminating "0\r\n\r\n" is emitted on graceful exit.
func runUpgradeSSE(
	ctx context.Context,
	stack *connector.ConnectionStack,
	_ DialFunc,
	p *pipeline.Pipeline,
	userOpt SessionOptions,
	upstreamCh layer.Channel,
	firstResp *envelope.Envelope,
) (retErr error) {
	upstreamTop := stack.UpstreamTopmost()
	upstreamHTTP, ok := upstreamTop.(*http1.Layer)
	if !ok {
		return fmt.Errorf("session: sse upgrade requires *http1.Layer upstream topmost, got %T", upstreamTop)
	}

	clientTop := stack.ClientTopmost()
	clientHTTP, ok := clientTop.(*http1.Layer)
	if !ok {
		return fmt.Errorf("session: sse upgrade requires *http1.Layer client topmost, got %T", clientTop)
	}

	if firstResp == nil {
		// Test path: synthesize a minimal placeholder. Production reaches
		// here via UpgradeStep so firstResp is always non-nil there.
		firstResp = &envelope.Envelope{
			StreamID:  upstreamCh.StreamID(),
			Direction: envelope.Receive,
			Protocol:  envelope.ProtocolHTTP,
			Message: &envelope.HTTPMessage{
				Status:  200,
				Headers: []envelope.KeyValue{{Name: "Content-Type", Value: "text/event-stream"}},
			},
		}
	}
	// Detect chunked TE from the pre-swap response headers so the
	// event-relay loop knows whether to re-wrap each event in chunked
	// framing for the client wire AND so we know whether to install the
	// USK-895 chunk-record callback (non-chunked SSE has no chunks to
	// record; the callback would be a no-op).
	chunkedTE := sse.IsHTTPMessageChunked(firstResp)

	// USK-895 chunk-record callback: when the upstream SSE response uses
	// Transfer-Encoding: chunked, install a per-chunk record callback on
	// the streaming-body detach so the chunk-size line, chunk-extension,
	// and trailing CRLF surface as independent wire_level=h1-chunk
	// envelopes. Closes the live diagnostic gap that hid USK-883.
	var detachOpts []http1.StreamingBodyOption
	if chunkedTE {
		recPipeline := h2FrameRecordPipeline(p)
		// firstResp.Context carries the connection-scope identity (ConnID,
		// TLS snapshot, ClientAddr) the chunk envelopes need so scope
		// gates evaluate against the same Context as the semantic
		// envelopes recorded on the main Pipeline.
		chunkFlowCtx := firstResp.Context
		// Defensive clear: the WireLevel discriminator must start at zero
		// so the callback's stamp is the source of truth. The pre-swap
		// firstResp is a semantic envelope; any leakage here is upstream
		// state we want to discard.
		chunkFlowCtx.WireLevel = ""
		if cb := h1ChunkRecordCallback(ctx, recPipeline, firstResp.StreamID, chunkFlowCtx); cb != nil {
			// MaxRawCaptureSize is honored by the parser; passing 0
			// selects the package default.
			detachOpts = append(detachOpts, http1.WithChunkRecordCallback(cb, 0))
		}
	}

	// Streaming-body detach: the http1 channel suppressed body draining
	// for the SSE response (predicate matched), so the body is still
	// pending on the wire. Hand it to sse.Wrap.
	upBody, err := upstreamHTTP.DetachStreamingBody(detachOpts...)
	if err != nil {
		return fmt.Errorf("session: detach upstream http1 streaming body (sse): %w", err)
	}
	// Close is a no-op for the conn after detach (ownership transferred
	// to upBody); kept for parity with the WS path so any observer parked
	// on the inner Channel's Closed() unblocks.
	_ = upstreamHTTP.Close()
	defer func() { _ = upBody.Close() }()

	// Detach the client conn writer so post-swap SSE event bytes can be
	// forwarded to the browser. DetachStream transfers ownership of the
	// conn closer; clientHTTP.Close becomes a no-op for the wire (R21).
	_, clientWriter, clientCloser, err := clientHTTP.DetachStream()
	if err != nil {
		return fmt.Errorf("session: detach client http1 (sse): %w", err)
	}
	_ = clientHTTP.Close()
	defer func() { _ = clientCloser.Close() }()

	// Install the SSE Channel as the upstream topmost. We construct the
	// Channel so the recorded Stream/Flow lineage still flows through
	// the sse.Channel projection path, but the body bytes themselves are
	// consumed by the C-event loop below — NOT by sseCh.Next. The
	// adapter is registered for stack-introspection symmetry with the
	// WS swap path; downstream consumers (UpgradeStep introspection,
	// tests asserting "swap installed") observe a non-http1 top.
	wrapOpts := []sse.Option{sse.WithSkipFirstEmit()}
	if userOpt.SSEMaxEventSize > 0 {
		wrapOpts = append(wrapOpts, sse.WithMaxEventSize(userOpt.SSEMaxEventSize))
	}
	// sse.Wrap takes a body reader; we pass an empty reader because the
	// real body is consumed by the C-event loop and runs the Pipeline
	// directly. The Channel is still installed on the stack so
	// introspection observes a non-http1 top after the swap (parity with
	// the prior implementation).
	sseCh := sse.Wrap(upstreamCh, firstResp, eofReader{}, wrapOpts...)
	adapter := newSSELayerAdapter(sseCh)
	stack.ReplaceUpstreamTop(adapter)

	// Use the unified streamID from firstResp so OnComplete and the
	// SSE event flows recorded by Pipeline all line up under the same
	// flow.Stream the GET created.
	streamID := firstResp.StreamID
	nextSeq := firstResp.Sequence + 1
	flowCtx := firstResp.Context

	maxEvent := sse.DefaultMaxEventSize
	if userOpt.SSEMaxEventSize > 0 {
		maxEvent = userOpt.SSEMaxEventSize
	}

	defer func() {
		if errors.Is(retErr, ErrUpgradePending) {
			// Defensive: SSE has no nested upgrade. If we ever propagate
			// ErrUpgradePending it would be a logic bug and should not
			// surface to userOpt.OnComplete, which expects a terminal
			// session result.
			return
		}
		if userOpt.OnComplete != nil {
			userOpt.OnComplete(context.WithoutCancel(ctx), streamID, retErr)
		}
		// USK-903: ErrClientGoneAcked is an OnComplete-only attribution
		// signal — it must reach the projection layer (so the
		// "terminated_by=client" tag can be stamped) but must NOT
		// surface to RunSession callers as a session-level error. The
		// public RunSession contract is unchanged: a graceful
		// client-mid-stream cancel still returns nil.
		if errors.Is(retErr, ErrClientGoneAcked) {
			retErr = nil
		}
	}()

	br := sse.NewEventBoundaryReader(upBody, maxEvent)
	return driveSSEEventLoop(ctx, p, br, clientWriter, chunkedTE, streamID, flowCtx, &nextSeq, maxEvent)
}

// driveSSEEventLoop is runUpgradeSSE's per-event relay loop, extracted
// so the parent stays under gocyclo's threshold. SSE is server→client
// only, so this is single-goroutine: every termination signal (io.EOF
// from the boundary reader, ctx cancel, client write error) exits the
// loop directly.
//
// Graceful exits (boundary reader io.EOF, client-gone EPIPE/ECONNRESET)
// return nil so OnComplete projects state=complete — preserving the
// USK-885 acceptance gate without the clientWriteEOFSink indirection.
// Other errors (parse failure, MaxEventSize overflow, ctx cancel) surface
// as a non-nil error so the recorder projects state=error.
//
// USK-905: when br.Next reports sse.ErrEventTooLarge, the loop
// synthesises an "event: error" envelope with a JSON payload describing
// the cap and observed size, runs it through the Pipeline (so plugins
// observe and recording captures it), writes it to the client, and then
// emits the framing terminator (h1 chunked / h2 END_STREAM) so the
// client observes a clean shutdown rather than an abrupt TCP close
// after the 200 response headers. The function returns a wrapping
// *layer.StreamError so OnComplete projects state=error +
// FailureReason="internal_error".
func driveSSEEventLoop(
	ctx context.Context,
	p *pipeline.Pipeline,
	br *sse.EventBoundaryReader,
	clientWriter io.Writer,
	chunkedTE bool,
	streamID string,
	flowCtx envelope.EnvelopeContext,
	nextSeq *int,
	maxEventSize int,
) error {
	// USK-1192: settle a live-connection cut deferred for an intercept
	// hold once that hold's Result was dispatched — at the top of every
	// iteration (after the previous envelope's dispatch, before blocking
	// on the next read) and on every exit path. USK-1196: the Pipeline
	// runs on pctx, so a hold resolved in this loop hands its pin to this
	// loop, and settle releases it only after the Result was dispatched.
	pctx, settle := liveConnSettler(ctx)
	defer settle()
	// streamStart marks the first cut of the stream: only its leading
	// UTF-8 BOM is skipped when parsing (WHATWG HTML §9.2.6, USK-1457).
	streamStart := true
	for {
		settle()
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, rerr := br.Next()
		if rerr != nil && errors.Is(rerr, sse.ErrEventTooLarge) {
			return handleSSEEventTooLarge(pctx, p, clientWriter, chunkedTE, streamID, flowCtx, nextSeq, maxEventSize, len(raw), rerr)
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return rerr
		}
		if len(raw) > 0 {
			if err := deliverOneSSEEvent(pctx, p, clientWriter, raw, chunkedTE, streamID, flowCtx, nextSeq, streamStart); err != nil {
				// USK-903: propagate ErrClientGoneAcked to OnComplete
				// so the projection layer can stamp the
				// "terminated_by=client" attribution tag instead of
				// observing an indistinguishable nil. State remains
				// state=complete (buildOnCompleteFunc treats
				// ErrClientGoneAcked as a graceful terminal like nil/EOF).
				return err
			}
			streamStart = false
		}
		if errors.Is(rerr, io.EOF) {
			return finalizeSSEEventLoop(clientWriter, chunkedTE)
		}
	}
}

// handleSSEEventTooLarge implements the USK-905 client-visible failure-
// notification path. When the boundary reader rejects a single event for
// exceeding the configured cap, the upstream byte stream is already
// poisoned (subsequent reads return io.EOF) and the response headers have
// already been forwarded to the client (the SSE upgrade swap happens
// AFTER the 200/text/event-stream response was projected by the pre-swap
// Pipeline). The proxy therefore cannot forward the upstream's too-large
// event verbatim — but a silent close after the headers is
// indistinguishable from an upstream abort, and the EventSource spec
// requires a structured signal for failures the client can act on.
//
// The synthetic envelope shape:
//
//   - Event = "error"
//   - Data  = JSON {"reason":"event-too-large","cap":N,"observed":M}
//   - Anomalies = [{Type: AnomalySSEProxyEventTooLarge, Detail: <human>}]
//     so RecordStep projects sse_anomaly_proxy_event_too_large into
//     the flow row's Metadata, distinguishing it from a genuine
//     upstream-emitted event:error.
//
// The envelope is run through the Pipeline (so plugins observe it and
// RecordStep captures it as a normal Flow row). On Action=Drop the wire
// write is suppressed but the framing terminator is still emitted —
// a Drop choice by a plugin should not leave the connection half-open.
//
// The function returns a *layer.StreamError so the OnComplete projection
// surfaces FailureReason="internal_error", matching the gRPC sibling
// precedent in internal/layer/grpc/channel.go for "message too large".
func handleSSEEventTooLarge(
	ctx context.Context,
	p *pipeline.Pipeline,
	clientWriter io.Writer,
	chunkedTE bool,
	streamID string,
	flowCtx envelope.EnvelopeContext,
	nextSeq *int,
	cap int,
	observed int,
	originalErr error,
) error {
	slog.Warn("session: SSE event exceeded cap, emitting synthetic event:error to client",
		slog.String("stream_id", streamID),
		slog.Int("cap", cap),
		slog.Int("observed", observed))

	if emitErr := emitSSESyntheticEventTooLarge(ctx, p, clientWriter, chunkedTE, streamID, flowCtx, nextSeq, cap, observed); emitErr != nil {
		// Client write failed (or pipeline error) during the synthetic
		// emit. We still want to surface the original "event too large"
		// signal as the terminal error rather than the client-gone
		// surrogate — the stream-terminating cause was the cap exceed.
		if isClientGoneErr(emitErr) {
			slog.Debug("session: SSE synthetic event:error write failed (client gone); still projecting cap-exceed",
				slog.String("err", emitErr.Error()))
		} else {
			slog.Warn("session: SSE synthetic event:error emit failed; falling through to terminator + StreamError",
				slog.String("err", emitErr.Error()))
		}
	}
	// Best-effort: emit framing terminator so the client sees a clean
	// shutdown even if it observes only the headers or a partial
	// synthetic event. We deliberately ignore the terminator error
	// (including isClientGoneErr) — the wire-observed cause we want to
	// surface in OnComplete is the cap-exceed, not the downstream
	// close-on-write.
	_ = finalizeSSEEventLoop(clientWriter, chunkedTE)

	return &layer.StreamError{
		Code:   layer.ErrorInternalError,
		Reason: fmt.Sprintf("sse: event exceeds maximum size (cap=%d, observed=%d): %v", cap, observed, originalErr),
	}
}

// sseEventTooLargePayload is the JSON shape of the synthetic event:error
// data field. Fields are tagged so encoding/json emits a stable
// snake_case shape (deterministic order matches the struct field
// declaration order in Go's encoder).
type sseEventTooLargePayload struct {
	Reason   string `json:"reason"`
	Cap      int    `json:"cap"`
	Observed int    `json:"observed"`
}

// emitSSESyntheticEventTooLarge builds the proxy-originated envelope,
// runs it through the Pipeline (so plugins and RecordStep observe it
// identically to upstream events), and writes its encoded wire bytes to
// the client. Returns the underlying client-write or encoder error if
// any; the caller is responsible for the framing terminator and the
// terminal StreamError return.
func emitSSESyntheticEventTooLarge(
	ctx context.Context,
	p *pipeline.Pipeline,
	clientWriter io.Writer,
	chunkedTE bool,
	streamID string,
	flowCtx envelope.EnvelopeContext,
	nextSeq *int,
	cap int,
	observed int,
) error {
	payload, jerr := json.Marshal(sseEventTooLargePayload{
		Reason:   "event-too-large",
		Cap:      cap,
		Observed: observed,
	})
	if jerr != nil {
		// json.Marshal on a fixed-shape struct cannot fail in practice;
		// surface defensively for the static-analysis path.
		return fmt.Errorf("session: SSE synthetic event:error marshal: %w", jerr)
	}

	msg := &envelope.SSEMessage{
		Event: "error",
		Data:  string(payload),
		Anomalies: []envelope.Anomaly{{
			Type:   envelope.AnomalySSEProxyEventTooLarge,
			Detail: fmt.Sprintf("cap=%d observed=%d", cap, observed),
		}},
	}
	env := &envelope.Envelope{
		StreamID:  streamID,
		FlowID:    uuid.NewString(),
		Sequence:  *nextSeq,
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolSSE,
		Message:   msg,
		Context:   flowCtx,
	}
	*nextSeq++

	encoded, eerr := sse.EncodeWireBytes(env)
	if eerr != nil {
		return fmt.Errorf("session: SSE synthetic event:error encode: %w", eerr)
	}
	env.Raw = encoded

	outEnv, action, _ := p.Run(ctx, env)
	if action == pipeline.Drop {
		// A plugin (or any Step upstream of RecordStep) chose to
		// suppress the synthetic event from the wire. In the production
		// chain (see internal/proxybuild/builder.go: HostScope →
		// HTTPScope → Budget → Safety → PluginPre → Intercept →
		// Transform → PluginPost → Record → UpgradeStep) a Drop emitted
		// by Intercept short-circuits pipeline.RunWithBlockedBy BEFORE
		// RecordStep runs, so the synthetic-event Flow row will be
		// omitted on that Drop; a plugin DROP still records the event
		// (Result.Record, USK-1393). That is acceptable: the synthetic
		// envelope is an emergency operator
		// signal — its primary contract is the client-visible wire
		// notification and the StreamError return, both of which still
		// fire on Drop because the caller emits the framing terminator
		// unconditionally and returns *layer.StreamError regardless of
		// pipeline action. Plugins are partially trusted and may
		// intentionally suppress the wire write; the operator-visible
		// recording is best-effort in that case.
		return nil
	}
	if outEnv == nil {
		outEnv = env
	}

	// A plugin msg["raw"] write that is still the last writer goes out
	// verbatim (RFC-001 §9.3 D4, USK-1239). Otherwise, if the Pipeline
	// mutated the envelope (plugin appended fields, edited the JSON
	// payload, etc.), re-encode so the wire reflects the post-mutation
	// state; else use the encoded bytes we already produced —
	// sse.EncodeWireBytes is pure, so they match.
	wireBytes := encoded
	if outEnv.RawWins() {
		wireBytes = outEnv.Raw
	} else if cur, ok := outEnv.Message.(*envelope.SSEMessage); ok {
		if cur != msg || cur.Event != "error" || cur.Data != string(payload) {
			reEncoded, reErr := sse.EncodeWireBytes(outEnv)
			if reErr == nil {
				wireBytes = reEncoded
			}
		}
	}

	return writeEventToClient(clientWriter, wireBytes, chunkedTE)
}

// deliverOneSSEEvent routes one raw event chunk through relaySSEEvent,
// translating client-gone errors to the ErrClientGoneAcked sentinel so
// the loop control flow stays linear AND the projection layer can
// distinguish client-mid-stream-cancel from natural completion.
//
// Returns ErrClientGoneAcked when the client has gone away and the
// session should terminate gracefully (state=complete + tag).
func deliverOneSSEEvent(
	ctx context.Context,
	p *pipeline.Pipeline,
	clientWriter io.Writer,
	raw []byte,
	chunkedTE bool,
	streamID string,
	flowCtx envelope.EnvelopeContext,
	nextSeq *int,
	streamStart bool,
) error {
	deliverErr := relaySSEEvent(ctx, p, clientWriter, raw, chunkedTE, streamID, flowCtx, nextSeq, streamStart)
	if deliverErr == nil {
		return nil
	}
	if isClientGoneErr(deliverErr) {
		slog.Debug("session: SSE client write failed, projecting graceful client-gone",
			slog.String("err", deliverErr.Error()))
		return ErrClientGoneAcked
	}
	return deliverErr
}

// finalizeSSEEventLoop emits the chunked-TE terminator (if applicable)
// and returns the terminal error for the loop. EPIPE on the terminator
// is mapped to ErrClientGoneAcked — at this point all real events have
// been forwarded successfully; the only thing left is the framing
// terminator, but the client cancelling before observing it still
// counts as a client-mid-stream close for projection purposes.
func finalizeSSEEventLoop(clientWriter io.Writer, chunkedTE bool) error {
	if !chunkedTE {
		return nil
	}
	if _, werr := clientWriter.Write([]byte("0\r\n\r\n")); werr != nil {
		if isClientGoneErr(werr) {
			slog.Debug("session: SSE chunked terminator write failed, projecting graceful client-gone",
				slog.String("err", werr.Error()))
			return ErrClientGoneAcked
		}
		return fmt.Errorf("session: SSE chunked terminator write: %w", werr)
	}
	return nil
}

// ErrClientGoneAcked is an OnComplete-only sentinel signalling that
// the client TCP socket closed mid-stream and the SSE session
// terminated gracefully.
//
// Exported (USK-903) so the projection layer (proxybuild
// buildOnCompleteFunc) can distinguish "client cancelled mid-stream"
// from "stream completed naturally" and stamp tags["terminated_by"]="client"
// without losing the wire-observed cancellation signal.
// driveSSEEventLoop / the SSE chunked-terminator path return this
// sentinel on client-gone; the runUpgradeSSE / runUpgradeSSEOverH2
// orchestrators forward it to userOpt.OnComplete via their deferred
// closure THEN filter it out of their function return so RunSession
// callers continue to observe a graceful nil. The public RunSession
// contract is unchanged.
//
// Mirrors the ErrUpgradePending precedent (also a session-scope
// sentinel exported for an OnComplete-style contract).
var ErrClientGoneAcked = errors.New("session: SSE client gone (acked)")

// eofReader is an io.Reader that immediately returns io.EOF. Used by the
// USK-890 C-event loop to construct sse.Wrap with a placeholder body —
// the real body bytes are consumed by the boundary reader directly, so
// the Channel's parser path must NOT pull from the same source.
type eofReader struct{}

// Read implements io.Reader; it always returns (0, io.EOF).
func (eofReader) Read(_ []byte) (int, error) { return 0, io.EOF }

// runUpgradeSSEOverH2 performs the per-stream SSE-over-h2 swap (RFC-001
// §3.4.1 per-stream sub-stack overlay). The connection-level Layers
// stay *http2.Layer for sibling streams (RFC-001 §3.4.1 multiplex-
// isolation MUST); only the affected stream's DATA byte stream is
// routed to the C-event boundary reader via
// http2.Layer.DetachStream on both sides.
//
// ## Relationship to runUpgradeSSE (h1)
//
// This orchestrator mirrors the post-USK-890 h1 path:
//
//   - sse.NewEventBoundaryReader chunks the upstream byte stream at
//     SSE event boundaries.
//   - Each raw event chunk is parsed to an *envelope.Envelope and run
//     through the Pipeline.
//   - Modification detection is snapshot-based (sseMessageMutated)
//     against the pre-Pipeline *envelope.SSEMessage value, NOT
//     bytes.Equal against sse.EncodeWireBytes output (that would
//     mis-flag every event whose upstream wire order differs from the
//     encoder's canonical order and rewrite unmutated traffic).
//   - Unchanged events emit raw bytes verbatim; modified events
//     re-encode via sse.EncodeWireBytes; Drop events skip the write.
//
// The h2 path consumes the same driveSSEEventLoop helper as h1 with
// chunkedTE=false: HTTP/2 forbids Transfer-Encoding: chunked
// (RFC 9113 §8.2.2) and DATA frames carry their own framing, so the
// per-event chunked rewrap and the "0\r\n\r\n" terminator that h1
// emits do not apply here.
//
// ## Asymmetric sub-stack registration (RFC 8895 §6)
//
// SSE is half-duplex server→client. The client-side h2 stream still
// needs a writer so DATA frames can be forwarded to the browser, but
// the proxy never reads SSE-content from the client side. We therefore:
//
//   - call upstreamH2.DetachStream to peel framing on the upstream
//     side; the returned io.ReadCloser feeds the EventBoundaryReader,
//   - call clientH2.DetachStream solely to obtain the writer for
//     forwarding event bytes; the client reader is closed immediately,
//   - register only the upstream sse.Channel adapter on the sub-stack
//     map via RegisterUpstreamOnlySubStack. ClientTopmostForStream
//     falls through to the connection-level h2 Layer (correct — no
//     traffic to route in the read direction).
//
// This contrasts with runUpgradeWSOverH2 (full-duplex; registers both
// sides) and is the rationale-bearing documentation point a future
// reader should consult before "symmetrising" this code.
//
// ## Wire forwarding
//
// Unlike the prior USK-888 io.TeeReader implementation (deleted along
// with clientWriteEOFSink in USK-890), the C-event base writes one
// complete event at a time via writeEventToClient. The h2 detach
// writer re-frames the bytes as one or more DATA frames on the
// matching client stream id; END_STREAM is propagated on the deferred
// cW.Close so the browser observes graceful end-of-stream rather than
// RST_STREAM(CANCEL).
//
// ## Lifetime
//
// On terminal state (graceful EOF, error, or context cancel), the
// sub-stack is released so the per-stream sse.Channel is closed and
// the connection-level h2 Layer is the sole reference to the stream
// id again (RFC-001 §3.4.1 lifetime MUST). The detach closers
// (client + upstream) fire from defers; the client-side cW.Close
// runs BEFORE cClose so the empty END_STREAM DATA frame is sent
// before the underlying conn-level close cascade.
//
// firstResp must be the cached SSE response envelope captured by
// UpgradeStep at observation time (notice.SSEFirstResponse()). When
// non-nil it provides real Context (TLS / ConnID / Authority) and
// the wire-observed headers to sse.Wrap; the wrapper is constructed
// with WithSkipFirstEmit so the response envelope already projected
// by the pre-swap Pipeline is not re-emitted. A nil firstResp is
// tolerated for the test paths that drive runUpgradeSSEOverH2
// directly.
//
// USK-888 / USK-890.
func runUpgradeSSEOverH2(
	ctx context.Context,
	stack *connector.ConnectionStack,
	p *pipeline.Pipeline,
	userOpt SessionOptions,
	clientCh, upstreamCh layer.Channel,
	firstResp *envelope.Envelope,
) (retErr error) {
	// USK-1164: each side's Layer comes from the Channel that carries the
	// stream, never from the stack. After a GOAWAY redial (USK-991) this
	// CONNECT's upstream streams live on several connections, and the
	// stack's pooled Layer is only the first of them.
	clientH2, clientStreamID, upstreamH2, upstreamStreamID, err := h2UpgradeEndpoints(clientCh, upstreamCh)
	if err != nil {
		return err
	}

	// USK-889: build the upstream-only frame-record callback before the
	// detach call so the H2 channel can install it via the
	// WithFrameRecordCallback option. SSE is half-duplex (RFC 8895 §6),
	// so we only install on the upstream side; the client-side detach
	// below is for the writer only and installs no callback.
	upstreamFrameCB := sseOverH2UpstreamFrameRecordCB(ctx, p, firstResp, upstreamCh)

	// Detach the upstream-side per-stream byte reader. END_STREAM →
	// io.EOF on the reader; RST_STREAM → wrapped *layer.StreamError.
	// The writer side is unused (SSE is server→client) but the closer
	// must run on terminal state.
	uR, _, uClose, err := upstreamH2.DetachStream(upstreamStreamID, sseDetachOptions(upstreamFrameCB)...)
	if err != nil {
		return fmt.Errorf("session: detach upstream h2 stream %d (sse): %w", upstreamStreamID, err)
	}
	defer func() { _ = uClose() }()

	// Detach the client-side writer so SSE event bytes round-trip to
	// the browser. The reader is closed immediately — SSE is server→
	// client only, and the proxy must not read SSE-content from the
	// client side. The multiplex isolation rule lives in
	// http2.Layer.DetachStream itself, so sibling streams are
	// unaffected. USK-888.
	//
	// USK-889 note: no frame-record callback is installed on the
	// client side; SSE is half-duplex (server→client). The proxy never
	// observes client→server DATA frames here, so a callback would
	// never fire even if installed. The asymmetry is documented inline
	// for any future reader contemplating "symmetrising" the path.
	cR, cW, cClose, err := clientH2.DetachStream(clientStreamID)
	if err != nil {
		return fmt.Errorf("session: detach client h2 stream %d (sse): %w", clientStreamID, err)
	}
	_ = cR.Close()
	defer func() {
		// USK-888: cW.Close emits an empty END_STREAM DATA frame on
		// the client stream so the test client / browser observes
		// graceful end-of-stream rather than a RST_STREAM(CANCEL)
		// projected by cClose / inner h2 channel.Close on a stream
		// the proxy has not END_STREAM'd locally. detachWriter.Close
		// is idempotent (sync.Mutex + closed flag) so calling it
		// from this defer is safe even if a future failure path
		// closes the writer earlier. Sequencing matters: half-close
		// before connection close.
		_ = cW.Close()
		_ = cClose()
	}()

	// firstResp placeholder for direct-test paths; production always
	// reaches here via UpgradeStep with a real Receive envelope.
	wrapOpts := []sse.Option{}
	if firstResp == nil {
		firstResp = &envelope.Envelope{
			StreamID:  upstreamCh.StreamID(),
			Direction: envelope.Receive,
			Protocol:  envelope.ProtocolHTTP,
			Message: &envelope.HTTPMessage{
				Status:      200,
				HTTPVersion: envelope.HTTPVersionH2,
				Headers:     []envelope.KeyValue{{Name: "content-type", Value: "text/event-stream"}},
			},
		}
	} else {
		// Production path: the response was already recorded
		// pre-swap; suppress the duplicate emit so the analyst
		// sees one Receive flow per HTTP response, not two.
		wrapOpts = append(wrapOpts, sse.WithSkipFirstEmit())
	}
	if userOpt.SSEMaxEventSize > 0 {
		wrapOpts = append(wrapOpts, sse.WithMaxEventSize(userOpt.SSEMaxEventSize))
	}

	// Install the SSE Channel as the upstream topmost via the
	// per-stream sub-stack. We pass eofReader{} as the body source
	// because the real body bytes are consumed by the C-event
	// boundary reader below — NOT by sseCh.Next. The Channel is
	// still installed for stack-introspection symmetry with the
	// runUpgradeWSOverH2 swap path; downstream consumers
	// (UpgradeStep introspection, tests asserting "swap installed")
	// observe a non-http2 top for this stream.
	sseCh := sse.Wrap(upstreamCh, firstResp, eofReader{}, wrapOpts...)
	adapter := newSSELayerAdapter(sseCh)

	// Stable session-scope identifier — the firstResp.StreamID was
	// minted when the pre-swap aggregator emitted the response
	// HEADERS, so the post-swap SSE event envelopes line up under
	// the same flow.Stream as the GET request and the 2xx response.
	sessionStreamID := firstResp.StreamID
	nextSeq := firstResp.Sequence + 1
	flowCtx := firstResp.Context

	// USK-888 asymmetric sub-stack registration (see function-level
	// doc comment for the RFC 8895 §6 rationale).
	if regErr := stack.RegisterUpstreamOnlySubStack(sessionStreamID, adapter); regErr != nil {
		_ = adapter.Close()
		return fmt.Errorf("session: register upstream-only sub-stack for stream %d (%s): %w", upstreamStreamID, sessionStreamID, regErr)
	}
	defer func() {
		if relErr := stack.ReleaseStreamSubStack(sessionStreamID); relErr != nil && retErr == nil {
			retErr = relErr
		}
	}()

	// Sanity-check that lookups resolve correctly. Defends against a
	// silent registration failure that would otherwise let the
	// post-swap session hand the connection-level h2 Layer back to a
	// consumer — a multiplex-isolation violation invisible at the
	// call site.
	if got := stack.UpstreamTopmostForStream(sessionStreamID); got != adapter {
		return fmt.Errorf("session: UpstreamTopmostForStream(%s) returned %T, expected registered sse adapter", sessionStreamID, got)
	}

	maxEvent := sse.DefaultMaxEventSize
	if userOpt.SSEMaxEventSize > 0 {
		maxEvent = userOpt.SSEMaxEventSize
	}

	defer func() {
		if errors.Is(retErr, ErrUpgradePending) {
			// Defensive: SSE has no nested upgrade. If we ever
			// propagate ErrUpgradePending it would be a logic bug
			// and should not surface to userOpt.OnComplete, which
			// expects a terminal session result.
			return
		}
		if userOpt.OnComplete != nil {
			userOpt.OnComplete(context.WithoutCancel(ctx), sessionStreamID, retErr)
		}
		// USK-903: see runUpgradeSSE's twin defer for the rationale —
		// the ErrClientGoneAcked sentinel is an OnComplete-only signal
		// and must not propagate to RunSession callers.
		if errors.Is(retErr, ErrClientGoneAcked) {
			retErr = nil
		}
	}()

	// HTTP/2 forbids Transfer-Encoding: chunked (RFC 9113 §8.2.2),
	// so chunkedTE is always false on the h2 path. driveSSEEventLoop
	// uses the same per-event write strategy (raw verbatim for
	// unchanged, sse.EncodeWireBytes for modified, skip on Drop)
	// regardless; the only difference is the absence of the chunked
	// hex-length framing prefix and the terminating "0\r\n\r\n".
	br := sse.NewEventBoundaryReader(uR, maxEvent)
	return driveSSEEventLoop(ctx, p, br, cW, false, sessionStreamID, flowCtx, &nextSeq, maxEvent)
}

// relaySSEEvent runs one event's raw bytes through the SSE parser, the
// Pipeline, and (when Action != Drop) the client write path. Caller
// passes the upstream chunked-TE flag and a pointer to the running
// per-stream sequence counter; relaySSEEvent stamps the next Sequence on
// the envelope before the Pipeline run. streamStart is true only for the
// stream's first cut: a leading UTF-8 BOM there is skipped when parsing
// the fields (WHATWG HTML §9.2.6) but stays in Envelope.Raw and on the
// wire; a mutated event's re-encode is canonical and carries no BOM
// (USK-1457).
//
// Comment-only blocks (parser returns (nil, nil) per WHATWG HTML §9.2 /
// USK-886) bypass the Pipeline and pass through to the client verbatim
// so keepalives keep the EventSource connection warm.
//
// Wire-fidelity invariant: unchanged events emit raw bytes verbatim;
// modified events re-encode via sse.EncodeWireBytes. We snapshot the
// pre-Pipeline SSEMessage and compare field-by-field after the run to
// decide modification — comparing the encoder output to raw bytes would
// flag every event whose upstream wire order differs from the encoder's
// canonical order (event → id → retry → data), and a MITM must not
// rewrite unmutated traffic. A plugin msg["raw"] write that is still the
// last writer (Envelope.RawWins) takes precedence over both — see
// sseEventWireBytes.
func relaySSEEvent(
	ctx context.Context,
	p *pipeline.Pipeline,
	clientWriter io.Writer,
	raw []byte,
	chunkedTE bool,
	streamID string,
	flowCtx envelope.EnvelopeContext,
	nextSeq *int,
	streamStart bool,
) error {
	ev, perr := sse.ParseEventBlock(raw, streamStart)
	// Comment-only blocks / parser-only-EOF: pass raw bytes through
	// without Pipeline involvement. Pipeline records nothing for these
	// per the SSE projection contract (they are not events).
	if perr != nil && !errors.Is(perr, io.EOF) {
		// Parse failure on a single event is recorded by the parser's
		// own anomaly path when the envelope is built. For a hard
		// parser error (no envelope produced) we still forward the
		// raw bytes — the wire-observed reality is the upstream sent
		// them, and a MITM proxy should not silently drop traffic.
		return writeEventToClient(clientWriter, raw, chunkedTE)
	}
	if ev == nil {
		return writeEventToClient(clientWriter, raw, chunkedTE)
	}

	// Build envelope from the parsed event so the Pipeline sees a
	// proper SSEMessage. Sequence is stamped from the running counter.
	msg := &envelope.SSEMessage{
		Event:     ev.EventType,
		Data:      ev.Data,
		ID:        ev.ID,
		Retry:     sse.RetryDuration(ev.Retry),
		Anomalies: ev.Anomalies,
	}
	env := &envelope.Envelope{
		StreamID:  streamID,
		FlowID:    uuid.NewString(),
		Sequence:  *nextSeq,
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolSSE,
		Raw:       raw,
		Message:   msg,
		Context:   flowCtx,
	}
	*nextSeq++

	// Pre-Pipeline snapshot — value copy of the SSEMessage fields the
	// Pipeline can mutate. Anomalies and Raw are excluded: Anomalies is
	// record-only metadata, and Raw is intentionally re-stamped by
	// per-protocol engines when they invalidate the wire-encoded form
	// (the SSE engine is N7-scoped-out today, so Raw stays intact for
	// unchanged events).
	snap := *msg

	outEnv, action, _ := p.Run(ctx, env)
	if action == pipeline.Drop {
		return nil
	}
	if outEnv == nil {
		outEnv = env
	}

	return writeEventToClient(clientWriter, sseEventWireBytes(&snap, outEnv, raw, streamID), chunkedTE)
}

// sseEventWireBytes picks the bare event bytes relaySSEEvent writes for
// a Pipeline output envelope; the caller adds the per-transport framing
// (h1 chunked via writeEventToClient, h2 DATA via the detach writer).
//
//   - RFC-001 §9.3 D4 "Raw wins" (USK-1239): while a plugin's msg["raw"]
//     write is still the last writer (outEnv.RawWins()), its bytes are
//     the complete wire event and go out verbatim — no terminator is
//     appended and nothing is validated. A firing Transform or an
//     intercept modify clears the marker and hands the wire back to the
//     Message path.
//   - Otherwise, if the Pipeline did not touch the message fields, the
//     upstream bytes go out verbatim — preserving wire fidelity for
//     unchanged events (field order, comments, unknown fields,
//     "data:value" no-space round-trip).
//   - Otherwise the mutated message is re-encoded.
func sseEventWireBytes(snap *envelope.SSEMessage, outEnv *envelope.Envelope, raw []byte, streamID string) []byte {
	if outEnv.RawWins() {
		return outEnv.Raw
	}
	if !sseMessageMutated(snap, outEnv) {
		return raw
	}
	encoded, eerr := sse.EncodeWireBytes(outEnv)
	if eerr != nil {
		// Encoder failure on a mutated envelope is a programmer
		// error: the Pipeline produced an SSEMessage that
		// EncodeWireBytes cannot serialise. Forward raw bytes so the
		// stream does not stall, and surface the error via slog.Warn
		// (the recorder already saved the modified variant).
		slog.Warn("session: SSE re-encode failed; forwarding raw bytes",
			slog.String("err", eerr.Error()),
			slog.String("stream_id", streamID))
		return raw
	}
	return encoded
}

// sseMessageMutated reports whether the Pipeline's output envelope
// carries different SSE field values from the pre-Pipeline snapshot.
// Mirrors pipeline.sseMessageModified (Event / Data / ID / Retry).
// Returns true if outEnv carries a non-*SSEMessage payload — defensive
// against future plugins that might replace the Message type.
func sseMessageMutated(snap *envelope.SSEMessage, outEnv *envelope.Envelope) bool {
	if snap == nil || outEnv == nil {
		return false
	}
	cur, ok := outEnv.Message.(*envelope.SSEMessage)
	if !ok {
		return true
	}
	return snap.Event != cur.Event ||
		snap.Data != cur.Data ||
		snap.ID != cur.ID ||
		snap.Retry != cur.Retry
}

// writeEventToClient writes one event's wire bytes to the client,
// applying chunked-TE framing when the upstream advertised it. The
// framing uses RFC 9112 §7.1 form ("<hex-size>\r\n<payload>\r\n"); the
// terminating "0\r\n\r\n" is emitted by the caller on graceful exit.
func writeEventToClient(w io.Writer, payload []byte, chunkedTE bool) error {
	if len(payload) == 0 {
		return nil
	}
	if !chunkedTE {
		if _, err := w.Write(payload); err != nil {
			return fmt.Errorf("session: SSE client write: %w", err)
		}
		return nil
	}
	// Chunked framing: "<hex-size>\r\n<payload>\r\n". A single Write
	// call avoids interleaving with concurrent writers — there are
	// none on the SSE post-swap path, but the larger buffer matters
	// for write-throughput on slow links.
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%X\r\n", len(payload))
	buf.Write(payload)
	buf.WriteString("\r\n")
	if _, err := w.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("session: SSE client chunked write: %w", err)
	}
	return nil
}

// isClientGoneErr reports whether err signals that the client TCP socket
// is closed (EPIPE, ECONNRESET, use of closed network connection) so the
// SSE relay should project state=complete rather than state=error. SSE
// is half-duplex; the client cannot signal end-of-stream in-band, so the
// only observable signal that the browser navigated away is a write
// failure on the next event push.
//
// Classification prefers typed-error matching (errors.Is against
// net.ErrClosed / syscall.EPIPE / syscall.ECONNRESET / http2.ErrWriterClosed
// / http2.ErrDetachWriterClosed) so locale-dependent error strings do
// not break the projection. A substring fallback covers wrapped/string-
// form errors from non-syscall paths (e.g. TLS net.OpError) where the
// typed sentinel is not preserved through the wrap chain. State
// classification is the same either way; the original error is preserved
// for slog.Debug.
//
// USK-903: both http2 sentinels must be recognised as client-gone for
// SSE-over-HTTP/2. The per-stream detach writer enqueues writes onto
// the connection-level writer queue, and when the client's TCP closes
// either (a) the writerLoop shuts down → ErrWriterClosed, or (b) the
// detach writer was Closed by a teardown defer → ErrDetachWriterClosed
// surfaces from a late event write race. Both surface as
// fmt.Errorf("session: SSE client write: %w", ...) which preserves the
// errors.Is chain. Without these entries the h2 path recorded
// state=error + tags["error"]="...http2: writer closed" for every curl
// --max-time-style cancellation, asymmetric with H/1.1.
func isClientGoneErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, http2.ErrWriterClosed) ||
		errors.Is(err, http2.ErrDetachWriterClosed) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "broken pipe") ||
		strings.Contains(s, "connection reset by peer") ||
		strings.Contains(s, "use of closed network connection") ||
		strings.Contains(s, "connection reset")
}

// upgradePending returns true when notice has latched a pending UpgradeKind.
// Centralised so the goroutines can express "exit cleanly for upgrade swap"
// without re-implementing the nil-guard at every call site.
func upgradePending(notice *UpgradeNotice) bool {
	return notice != nil && notice.Pending() != ""
}

// upgradeExitOrErr maps a session-goroutine-terminating error to
// ErrUpgradePending when notice has already latched a pending UpgradeKind,
// and returns err unchanged otherwise.
//
// USK-1042: an upgrade is normal control flow, but it is signalled through
// errgroup's error channel — RunSession's errgroup.WithContext cancels the
// shared ctx the moment the peer goroutine returns the (non-nil)
// ErrUpgradePending. Any wire operation in flight at that instant fails with
// "context canceled", which is a handoff artifact and not a genuine failure.
// Classifying it as genuine makes the caller's cascade-close defer Close() an
// upstream Channel that has neither end-stream set — on HTTP/2 that emits
// RST_STREAM(CANCEL) and kills a still-live response body (the SSE
// truncation this guards against).
//
// USK-1042: the guard is deliberately broad — once the notice is latched it
// replaces EVERY dispatch error, not only context.Canceled. The narrow
// errors.Is(err, context.Canceled) form is less robust: only the h2 path
// returns a bare ctx.Err(); other Channels may wrap it, so the narrow form
// would miss the very cancellation this targets. Accepted cost: a genuine
// *layer.StreamError co-occurring with a pending upgrade loses its
// ClassifyError projection into flow.StreamUpdate.FailureReason for this
// result. That is not a silent-success path — the fault re-surfaces in the
// post-swap relay (driveSSEEventLoop / the wsRelay* loop), which still
// records State="error".
//
// Ordering is safe: the notice is latched by the peer BEFORE it returns
// ErrUpgradePending, and the errgroup cancel happens after that return, so
// the latch is always visible by the time the cancellation is observed.
// UpgradeNotice's accessors are mutex-guarded, so the cross-goroutine read
// is properly synchronised.
func upgradeExitOrErr(notice *UpgradeNotice, err error) error {
	if upgradePending(notice) {
		return ErrUpgradePending
	}
	return err
}

// clientDispatchExit is clientToUpstream's exit for a dispatchClientAction
// error. An upstream Send that failed because the upstream stopped reading
// the request body (layer.ErrUpstreamStoppedReadingBody, USK-1415) ends the
// request direction cleanly, like a client EOF: nil, so
// clientToUpstreamExit does not cascade-close the upstream and the errgroup
// is not cancelled. The response the upstream may already have sent (an
// early 413) is then still read and delivered by upstreamToClient; when
// none comes, that direction's read error fails the session as before.
// Upgrade-pending keeps its precedence (upgradeExitOrErr).
func clientDispatchExit(notice *UpgradeNotice, err error) error {
	if errors.Is(err, layer.ErrUpstreamStoppedReadingBody) && !upgradePending(notice) {
		slog.Debug("session: upstream stopped reading the request body; ending the request direction",
			"error", err)
		return nil
	}
	return upgradeExitOrErr(notice, err)
}

// errRPCTerminatedByProxy is returned by dispatchClientAction (and so by
// clientToUpstream) after a Respond carrying a native-gRPC or gRPC-Web
// GRPCEndMessage was delivered to the client (a SafetyFilter / intercept-drop terminator,
// or a plugin RESPOND_GRPC). dispatchUpstreamAction returns it for the same
// Respond on the response-side Start (USK-1392). The
// End closed the client's side of the RPC, so nothing the client sends after
// it may reach the upstream, and the upstream stream — if one was dialed —
// must be torn down instead of left half-open. Returning a non-nil error
// reuses the existing teardown: clientToUpstream's cascade defer closes the
// upstream (RST_STREAM(CANCEL) when open) and the errgroup cancels its ctx so
// upstreamToClient unblocks. RunSession maps it back to nil before OnComplete
// and return, so the session reports a clean end (USK-1202).
var errRPCTerminatedByProxy = errors.New("session: RPC terminated by proxy response")

// errRPCDroppedByProxy is returned by dispatchClientAction (and so by
// clientToUpstream) when the Send GRPCStartMessage of a native-gRPC or
// gRPC-Web RPC was Dropped (USK-1387; see dropsRPC). A Drop answers nothing:
// the RPC ends with no gRPC status, by the transport's own means — the
// client Channel's Close sends RST_STREAM(CANCEL) on HTTP/2 and closes the
// HTTP/1.x connection whose request got no response. The non-nil return
// stops the loop before the RPC's later Data / End are read, so the
// upstream is never dialed, and drives the errgroup cancel so
// upstreamToClient leaves its wait for the upstream. upstreamToClient
// returns it too when the response-side Start was Dropped (USK-1392; see
// upstreamDropExit): the client gets nothing of the upstream response and
// the upstream stream is torn down. Like errRPCTerminatedByProxy,
// RunSession maps it back to nil.
var errRPCDroppedByProxy = errors.New("session: RPC dropped by proxy")

// errRawBlockedByTargetScope is returned by clientToUpstream after a raw
// (bytechunk) Send envelope was Dropped by a target scope verdict
// (USK-1083, user decision U1). A raw byte stream has no protocol-level
// way to refuse one chunk, and silently dropping chunks while relaying
// the rest would corrupt the stream, so the connection is torn down: the
// audit Stream has already been written by OnPipelineDrop, both Channels
// are aborted, and the non-nil return drives the errgroup cancel. Like
// errRPCTerminatedByProxy, RunSession maps it back to nil — the proxy
// ended the session on purpose; it is not a failure of either peer.
var errRawBlockedByTargetScope = errors.New("session: raw connection closed by target scope deny")

// channelAborter is satisfied by Channels that can tear their underlying
// connection down (bytechunk.Channel.Abort). Needed because a bytechunk
// Channel's Close is a no-op (its Layer owns the conn) and its Next does
// not honour ctx cancellation.
type channelAborter interface {
	Abort() error
}

// rawTargetScopeTeardown ends a raw session whose Send envelope a target
// scope verdict Dropped, returning errRawBlockedByTargetScope; for every
// other envelope / action it returns nil and changes nothing. WS / gRPC /
// HTTP keep their existing deny behaviour.
//
// uh.tornDown is set before the aborts so the upstream read error that
// follows ends upstreamToClient as the proxy's own teardown, not as an
// upstream failure; uh.rawBlocked does the same for a client.Send of an
// already-read upstream chunk failing on the aborted client conn.
func rawTargetScopeTeardown(client layer.Channel, uh *upstreamHolder, env *envelope.Envelope, action pipeline.Action, blockedBy string) error {
	if action != pipeline.Drop || blockedBy != pipeline.BlockedByTargetScope ||
		env == nil || env.Protocol != envelope.ProtocolRaw {
		return nil
	}
	slog.Debug("session: raw connection closed by target scope deny",
		"stream_id", env.StreamID, "target", env.Context.TargetHost)
	uh.tornDown.Store(true)
	uh.rawBlocked.Store(true)
	abortChannel(client)
	if uh.ch != nil {
		abortChannel(uh.ch)
	}
	return errRawBlockedByTargetScope
}

// abortChannel aborts ch when it supports it. Errors are ignored: the peer
// may already have closed the socket.
func abortChannel(ch layer.Channel) {
	if a, ok := ch.(channelAborter); ok {
		_ = a.Abort()
	}
}

// endsRPC reports whether a Respond envelope terminates a native-gRPC or
// gRPC-Web RPC. HTTP Respond keeps the session open (HTTP/1.x keep-alive
// carries the next request on the same Channel).
//
// gRPC-Web (USK-1220): the client side already holds the whole request
// (Start, Data*, then the Layer's synthetic Send End sentinel) and the
// upstream grpcweb Channel only writes the request when that sentinel is
// sent. Ending the session here keeps the remaining Data and the sentinel
// from being forwarded, and the cascade-close discards whatever the
// upstream Channel buffered, so no request byte reaches the upstream. The
// session is per request on both transports (one HTTP/1.x exchange, one
// HTTP/2 stream), so the client connection stays usable.
func endsRPC(resp *envelope.Envelope) bool {
	if resp == nil {
		return false
	}
	if resp.Protocol != envelope.ProtocolGRPC && resp.Protocol != envelope.ProtocolGRPCWeb {
		return false
	}
	_, ok := resp.Message.(*envelope.GRPCEndMessage)
	return ok
}

// dropsRPC reports whether a Drop of env refuses a whole native-gRPC or
// gRPC-Web RPC: env is a GRPCStartMessage in either direction (USK-1387,
// USK-1392). The Start is the only gRPC envelope whose Drop leaves the RPC
// without a head — on Send every later Data / End would reach an upstream
// stream that was never opened, on Receive every later response Data / End
// would reach a client that never got the response headers — so the session
// ends there instead of looping. The key is the envelope, not the Step: a
// plugin DROP on on_start (request or response side), a BudgetStep
// exhaustion and an intercept Drop of a held Start all take this path.
// Data / End Drops keep the loop going (plugins cannot DROP them; a Drop of
// a mid-stream message skips just that message).
func dropsRPC(env *envelope.Envelope) bool {
	if env == nil {
		return false
	}
	if env.Protocol != envelope.ProtocolGRPC && env.Protocol != envelope.ProtocolGRPCWeb {
		return false
	}
	_, ok := env.Message.(*envelope.GRPCStartMessage)
	return ok
}

// clientToUpstream reads Envelopes from the client, runs them through the
// Pipeline, and forwards them to the upstream Channel. It creates the upstream
// Channel lazily on the first forwarded Envelope and signals uh.ready.
func clientToUpstream(
	ctx context.Context,
	client layer.Channel,
	dial DialFunc,
	p *pipeline.Pipeline,
	uh *upstreamHolder,
	sc *streamCapture,
	reg *bodyBufRegistry,
	opt SessionOptions,
) (err error) {
	onDrop := opt.OnPipelineDrop
	// Cascade-close discipline (feedback_session_cascade_pattern.md):
	//   * Genuine err → close upstream so peer goroutine unblocks promptly.
	//   * Normal EOF (err == nil) → leave open; the response may still arrive.
	//   * ErrUpgradePending → leave open; RunStackSession owns the wire.
	//   * USK-1171: SessionOptions.onClientEnd may tear the upstream
	//     down on any non-upgrade exit (see clientToUpstreamExit).
	defer func() { clientToUpstreamExit(uh, opt, err) }()

	notice := UpgradeNoticeFromContext(ctx)

	// USK-860: per-relay-direction "did we forward an envelope upstream?"
	// gate. Set to true after dispatchClientAction reports a successful
	// upstream.Send. Read inside checkInterceptReleaseEOF below to
	// suppress the upstream_closed_after_intercept_release tag when the
	// proxy actually relayed the post-release client envelope (e.g.
	// modify_and_forward of an HTTP request) before the EOF here.
	// Single-goroutine read and write — plain bool is sufficient.
	var relayed bool

	// USK-1192: settle a live-connection cut deferred for an intercept
	// hold once that hold's Result was dispatched — at the top of every
	// iteration (after the previous envelope's dispatch, before blocking
	// on the next read) and on every exit path. USK-1196: the Pipeline
	// runs on pctx, so a hold resolved in this loop hands its pin to this
	// loop, and settle releases it only after the Result was dispatched.
	pctx, settle := liveConnSettler(ctx)
	defer settle()
	for {
		settle()
		env, nerr := client.Next(ctx)
		if nerr != nil {
			// Upgrade-pending takes precedence over EOF/errors: when the
			// peer goroutine latched a Pending UpgradeKind, the only
			// correct exit code is ErrUpgradePending so RunStackSession
			// can run the swap. Otherwise a client half-close (the SSE
			// case where the browser sends FIN after the GET, or the WS
			// case where the client conn closes on Upgrade) would silently
			// degrade to a normal "session ended" return and the swap
			// would never run.
			if upgradePending(notice) {
				return ErrUpgradePending
			}
			// USK-851: on client teardown (graceful EOF or stream-level
			// error), surface the "upstream-closed-after-intercept-release"
			// tag when a recent release on the Receive side correlates.
			// Symmetric with the upstreamToClient path so either side
			// observing the teardown attributes it to the long-hold cause.
			// USK-860: the relayed gate suppresses the callback when this
			// loop already forwarded the released envelope upstream.
			checkInterceptReleaseEOF(ctx, opt, sc.get(), envelope.Send, relayed)
			if errors.Is(nerr, io.EOF) {
				return nil
			}
			return fmt.Errorf("client.Next: %w", nerr)
		}
		sc.set(env.StreamID)
		// USK-1414 R7: the upstream Send owns a streamed request body once
		// it starts reading it; until then — and for a Respond / Drop or a
		// dial failure, which never read it — the session does.
		reg.trackBodyStream(env)

		env, action, resp, blockedBy, blockTags := runPipelineTracked(pctx, p, env, reg)
		// USK-782 / USK-829: surface the BlockedBy attribution to the
		// session-side recorder before continuing the loop. Wire
		// forwarding still short-circuits on Drop (dispatchClientAction
		// returns nil); on Respond the synthetic 403 is delivered via
		// client.Send below. The recorder fires synchronously so the
		// audit Stream is persisted while the goroutine is still
		// scheduled. Respond carries blockedBy only when emitted by a
		// policy Step (Intercept / HostScope / HTTPScope / Safety); a
		// plugin RESPOND passes blockedBy="" through unchanged, a plugin
		// DROP carries "plugin". A plugin outcome's request and response
		// rows were already written by RecordStep inside RunDetailed
		// (USK-1393); the recorder then only stamps state / blocked_by.
		if blockedBy != "" && onDrop != nil &&
			(action == pipeline.Drop || action == pipeline.Respond) {
			onDrop(pipeline.WithBlockAnnotations(ctx, blockTags), env, blockedBy)
		}
		if terr := rawTargetScopeTeardown(client, uh, env, action, blockedBy); terr != nil {
			return terr
		}
		forwarded, perr := dispatchClientAction(ctx, client, uh, dial, env, resp, action)
		if perr != nil {
			// USK-1042: upgrade-pending takes precedence over dispatch
			// errors, symmetric with the client.Next branch above. A
			// Send that was in flight when the upgrade handoff cancelled
			// the errgroup ctx must not be mistaken for a genuine
			// failure — see upgradeExitOrErr. USK-1415: an upstream that
			// stopped reading the request body ends only this direction.
			return clientDispatchExit(notice, perr)
		}
		if forwarded {
			relayed = true
		}
		// UpgradeStep may have flipped the notice during Pipeline.Run or
		// the receive-side goroutine may have flipped it concurrently.
		if upgradePending(notice) {
			return ErrUpgradePending
		}
	}
}

// clientToUpstreamExit is clientToUpstream's deferred teardown, extracted
// to keep that loop under the gocyclo budget. On an upgrade handoff it
// does nothing (RunStackSession owns the wires). Otherwise it first lets
// SessionOptions.onClientEnd tear the upstream down — marking uh.tornDown
// BEFORE the Close so upstreamToClient attributes the resulting read
// error to the proxy — and then applies the cascade-close discipline:
// close the upstream Channel on a genuine error only, never on EOF.
func clientToUpstreamExit(uh *upstreamHolder, opt SessionOptions, err error) {
	if errors.Is(err, ErrUpgradePending) {
		return
	}
	if opt.onClientEnd != nil {
		if c := opt.onClientEnd(); c != nil {
			uh.tornDown.Store(true)
			_ = c.Close()
		}
	}
	if uh.ch == nil {
		return
	}
	if err == nil {
		// USK-1216: the client sent FIN. Pass it on as a half-close so
		// the upstream reads EOF too (no-op for Channels that cannot
		// half-close); the response direction keeps flowing.
		halfCloseWrite(uh.ch)
		return
	}
	_ = uh.ch.Close()
}

// halfCloser is implemented by Channels that can half-close their write
// side while staying readable — today only bytechunk.Channel (FIN on TCP,
// close_notify on TLS). RunSession uses it to relay one peer's clean EOF
// to the other peer, so a raw relay behaves like a direct TCP connection
// (USK-1216). Channels of framed protocols do not implement it: their end
// of stream is a protocol event, not a socket half-close.
type halfCloser interface {
	CloseWrite() error
}

// halfCloseWrite half-closes ch when it supports it. Errors are ignored:
// the peer may already have closed the socket, which is exactly the state
// the half-close would have produced.
func halfCloseWrite(ch layer.Channel) {
	if hc, ok := ch.(halfCloser); ok {
		if err := hc.CloseWrite(); err != nil {
			slog.Debug("session: half-close failed", "stream_id", ch.StreamID(), "error", err)
		}
	}
}

// dispatchClientAction performs the post-Pipeline action on a client-side
// envelope: Drop, Respond (client.Send), or Continue (upstream.Send). It
// also handles the lazy dial-and-publish on first forwarded envelope.
//
// Returning a non-nil error terminates clientToUpstream; returning nil
// loops to the next iteration. A delivered native-gRPC or gRPC-Web End
// terminator returns errRPCTerminatedByProxy so the RPC ends there
// (USK-1202, USK-1220; see endsRPC). The
// "should I exit for upgrade?" check stays in the caller because it must
// run AFTER this returns nil so the final envelope (the WS upgrade request)
// reaches upstream first (Friction 2-C).
//
// USK-860: forwarded reports whether the envelope was actually sent
// upstream (action == Continue and uh.ch.Send succeeded). The caller
// uses this to update the per-relay-direction "did we relay?" gate that
// suppresses the upstream_closed_after_intercept_release diagnostic
// tag when the post-release wire conversation completed normally. Drop
// and Respond return forwarded=false because neither produces a
// proxy-to-upstream envelope on the relay's natural direction.
func dispatchClientAction(
	ctx context.Context,
	client layer.Channel,
	uh *upstreamHolder,
	dial DialFunc,
	env *envelope.Envelope,
	resp *envelope.Envelope,
	action pipeline.Action,
) (forwarded bool, err error) {
	switch action {
	case pipeline.Drop:
		if dropsRPC(env) {
			// USK-1387: same latch as a delivered terminator — the RPC is
			// over, so consequential errors of the teardown (a pre-dialed
			// upstream closed under upstreamToClient, a client RST) must
			// not win the errgroup's first-error slot.
			uh.endingRPC.Store(true)
			return false, errRPCDroppedByProxy
		}
		return false, nil
	case pipeline.Respond:
		if endsRPC(resp) {
			uh.endingRPC.Store(true)
		}
		if serr := client.Send(ctx, resp); serr != nil {
			return false, fmt.Errorf("client.Send (respond): %w", serr)
		}
		if endsRPC(resp) {
			return false, errRPCTerminatedByProxy
		}
		return false, nil
	}

	if uh.ch == nil {
		u, derr := dial(ctx, env)
		if derr != nil {
			uh.dialErr = derr
			return false, fmt.Errorf("dial: %w", derr)
		}
		uh.ch = u
		close(uh.ready)
	}

	// USK-854: when uh.ch is the serializedSendChannel wrapper installed
	// by runUpgradeWS, .Send routes through the shared sync.Mutex so the
	// keepalive goroutine and this main path co-Send without violating
	// wsChannel.Send's "caller-serialised" contract. Non-WS sessions
	// see the bare Channel and incur no overhead.
	if serr := uh.ch.Send(ctx, env); serr != nil {
		return false, fmt.Errorf("upstream.Send: %w", serr)
	}
	return true, nil
}

// upstreamToClient waits for the upstream Channel to be established, then reads
// Envelopes from it, runs them through the Pipeline, and sends them to the
// client Channel. It returns nil on io.EOF (normal termination) or if goroutine 1
// exits without establishing upstream.
func upstreamToClient(
	ctx context.Context,
	client layer.Channel,
	p *pipeline.Pipeline,
	uh *upstreamHolder,
	sc *streamCapture,
	reg *bodyBufRegistry,
	opt SessionOptions,
) error {
	onDrop := opt.OnPipelineDrop
	if !waitUpstreamReady(ctx, uh) {
		return nil
	}

	// Unify StreamID across the exchange. The upstream Channel generates
	// its own identifier (HTTP/2 ServerRole and ClientRole Layers each
	// allocate independent UUIDs per stream; HTTP/1.x leaves the upstream
	// Receive channel's per-request ID unset). Without this rewrite the
	// Receive flow is recorded under an identifier with no matching
	// flow.Stream — MITM analysts can no longer retrieve both halves of
	// one logical exchange from a single Stream record.
	//
	// sc is populated by clientToUpstream via sc.set on its first client
	// envelope; happens-before is enforced by streamCapture's mutex plus
	// the uh.ready close that gates this loop's entry. streamCapture is
	// set-once, so hoist the read out of the per-envelope loop.
	clientID := sc.get()

	notice := UpgradeNoticeFromContext(ctx)

	// USK-860: per-relay-direction "did we forward an envelope downstream?"
	// gate. Set to true after the first successful client.Send below.
	// Read inside upstreamToClientFinish to suppress the
	// upstream_closed_after_intercept_release tag when the wire response
	// completed end-to-end (the canonical user-reported bug:
	// modify_and_forward request → 200 OK relayed back → upstream closes
	// with Connection: close). Single-goroutine read and write — plain
	// bool is sufficient.
	var relayed bool

	// USK-1192: settle a live-connection cut deferred for an intercept
	// hold once that hold's Result was dispatched — at the top of every
	// iteration (after the previous envelope's dispatch, before blocking
	// on the next read) and on every exit path. USK-1196: the Pipeline
	// runs on pctx, so a hold resolved in this loop hands its pin to this
	// loop, and settle releases it only after the Result was dispatched.
	pctx, settle := liveConnSettler(ctx)
	defer settle()
	for {
		settle()
		env, err := upstreamNext(ctx, uh.ch, notice)
		if err != nil || env == nil {
			return upstreamToClientFinish(ctx, opt, uh, client, clientID, err, relayed)
		}
		// USK-1409: client.Send owns a streamed body once it is called;
		// until then the session does.
		reg.trackBodyStream(env)

		if clientID != "" {
			env.StreamID = clientID
		}

		lastOnStream := h2ResponseEndsStream(notice, env)
		env, action, resp, blockedBy, blockTags := runPipelineTracked(pctx, p, env, reg)
		if action == pipeline.Drop || action == pipeline.Respond {
			exit, derr := dispatchUpstreamAction(ctx, client, uh, notice, onDrop,
				upstreamOutcome{env: env, action: action, resp: resp, blockedBy: blockedBy, blockTags: blockTags})
			if exit {
				return derr
			}
			continue
		}

		// USK-823: defense in depth. The HTTP/2 upstream Layer no longer
		// surfaces PUSH_PROMISE as synthetic envelopes — server-push
		// recording was retired; anomalous PUSH_PROMISE is rejected at
		// the reader as PROTOCOL_ERROR before any envelope is built. A
		// plugin could still synthesize a Message carrying the
		// H2PushPromise anomaly, and forwarding such a request-shaped
		// envelope to the client Layer would emit a malformed response.
		// Continue past it rather than relay.
		if m, ok := env.Message.(*envelope.HTTPMessage); ok && envelope.HasPushPromiseAnomaly(m) {
			continue
		}

		// USK-715: when the Pipeline flipped the upgrade notice, prime
		// the post-Upgrade side-buffer capture on the client Channel
		// BEFORE Send(101) writes the response. This closes the race
		// window where the test client receives 101, writes a WS frame,
		// and the proxy's parker.conn.Read returns successfully with
		// those WS bytes BEFORE Interrupt can set the read deadline (and
		// thus before capture is enabled). With PrepareSwap pre-Send,
		// any post-101 byte arrival is recorded for replay by
		// http1.Layer.DetachStream regardless of which goroutine wins
		// the netpoll-vs-deadline race.
		//
		// USK-841 Phase B: also prime the upstream-side capture
		// symmetrically. When the upstream pushes WS frame bytes
		// immediately after flushing its 101 (Fly.io edge behavior),
		// those bytes can land in the kernel TCP buffer for the upstream
		// conn before runUpgradeWS detaches. Without an active capture
		// the upstream-side detachStream returns the bare bufio.Reader;
		// any post-101 bytes the parser had already pulled past the
		// 101's CRLFCRLF into bufio's buffered remainder are recoverable
		// (bufio.Reader serves them on its next Read), but the explicit
		// capture mirrors the client side so the operator-visible
		// upstreamReaderType trace transitions from *bufio.Reader to
		// io.MultiReader and any future bufio-bypass change cannot
		// silently strand bytes.
		if upgradePending(notice) {
			prepareChannelSwap(client)
			prepareChannelSwap(uh.ch)
		}

		if err := client.Send(ctx, env); err != nil {
			return relaySendErr(uh, err)
		}
		relayed = true

		// Friction 2-C strict ordering: the 101 response (or first SSE
		// event-stream response) MUST be delivered to the client BEFORE
		// the goroutine exits. After Send returns we are safe to surface
		// ErrUpgradePending so the errgroup ctx cancels the peer
		// goroutine and RunStackSession can reclaim both wires.
		if upgradePending(notice) {
			// USK-701: also poke the peer goroutine awake. clientToUpstream
			// is parked inside client.Next which, for HTTP/1.x, does not
			// honor ctx (parser.ParseRequest → bufio.Reader → conn.Read).
			// Without an active wake the errgroup ctx cancellation cannot
			// propagate and g.Wait() never returns, so the swap orchestrator
			// (runUpgradeWS / runUpgradeSSE) cannot reclaim the wires.
			// Interrupt is idempotent + a no-op for Channels that don't need
			// it (h2 / ws / sse / httpaggregator are already ctx-aware).
			interruptChannel(client)
			return ErrUpgradePending
		}
		if lastOnStream {
			// The upstream stream was handed off for an SSE / extended-
			// CONNECT swap that the Pipeline cancelled by replacing or
			// mutating the head (USK-1392): the upstream Channel parks
			// and yields nothing more for this exchange, so end it here.
			return upstreamToClientFinish(ctx, opt, uh, client, clientID, nil, relayed)
		}
	}
}

// h2ResponseEndsStream reports whether env, an upstream envelope as read
// (before the Pipeline runs), is an HTTP/2 response head the httpaggregator
// emits as the last envelope of its stream: a 2xx text/event-stream head or
// the 2xx accept of an extended CONNECT. The aggregator then parks, leaving
// the stream's later frames to the SSE / WebSocket swap. When the Pipeline
// cancels that swap (the delivered head no longer triggers it), no further
// upstream envelope comes for the exchange.
func h2ResponseEndsStream(notice *UpgradeNotice, env *envelope.Envelope) bool {
	if env == nil || env.Direction != envelope.Receive {
		return false
	}
	msg, ok := env.Message.(*envelope.HTTPMessage)
	if !ok || (msg.HTTPVersion != envelope.HTTPVersionH2 && msg.HTTPVersion != envelope.HTTPVersionH2C) {
		return false
	}
	if isSSEResponse(msg) {
		return true
	}
	return notice != nil && notice.hasSendUpgradeH2() && isExtendedConnectAccept(msg)
}

// upstreamOutcome is the Pipeline result for one upstream envelope that
// dispatchUpstreamAction acts on.
type upstreamOutcome struct {
	env       *envelope.Envelope
	action    pipeline.Action
	resp      *envelope.Envelope
	blockedBy string
	blockTags map[string]string
}

// dispatchUpstreamAction performs a Drop or Respond the Pipeline returned for
// an upstream (Receive-direction) envelope — the counterpart of
// dispatchClientAction. The upstream envelope is never forwarded. exit
// reports that upstreamToClient must return err; otherwise the loop
// continues with the next upstream envelope.
//
//   - BlockedBy attribution (a policy Step) reaches OnPipelineDrop for both
//     actions, symmetrically with the Send direction (USK-782 / USK-829).
//   - Respond delivers resp to the client. A native-gRPC / gRPC-Web End
//     (plugin RESPOND_GRPC on the response-side on_start) ends the RPC like
//     a Send-side terminator: endingRPC latches, the Layer renders it
//     Trailers-Only (HTTP 200 + trailer frame on gRPC-Web), and
//     errRPCTerminatedByProxy tears the upstream down. Any other Respond
//     (an intercept drop of a held HTTP response answered with the policy
//     403) ends this exchange: nothing the upstream sends after the
//     replaced envelope — e.g. the final response behind a held-and-dropped
//     1xx — may reach the client as a second response.
//   - A Respond without a response is logged at Warn and handled as a Drop,
//     so no path silently forwards the envelope it was meant to replace.
//   - Drop: see upstreamDropExit.
//
// A plugin RESPOND on an HTTP response never reaches here: the plugin
// dispatcher substitutes the response in place and the Pipeline continues.
func dispatchUpstreamAction(
	ctx context.Context,
	client layer.Channel,
	uh *upstreamHolder,
	notice *UpgradeNotice,
	onDrop func(ctx context.Context, env *envelope.Envelope, blockedBy string),
	o upstreamOutcome,
) (exit bool, err error) {
	if o.blockedBy != "" && onDrop != nil {
		onDrop(pipeline.WithBlockAnnotations(ctx, o.blockTags), o.env, o.blockedBy)
	}
	if o.action == pipeline.Respond && o.resp == nil {
		slog.Warn("session: receive-direction Respond without response; dropping",
			"stream_id", o.env.StreamID, "protocol", string(o.env.Protocol),
			"message_type", fmt.Sprintf("%T", o.env.Message))
		o.action = pipeline.Drop
	}
	if o.action == pipeline.Drop {
		return upstreamDropExit(uh, notice, o.env)
	}
	ends := endsRPC(o.resp)
	if ends {
		uh.endingRPC.Store(true)
	}
	if serr := client.Send(ctx, o.resp); serr != nil {
		return true, fmt.Errorf("client.Send (respond): %w", serr)
	}
	if ends {
		return true, errRPCTerminatedByProxy
	}
	return true, nil
}

// upstreamDropExit decides how upstreamToClient proceeds after dropping an
// upstream envelope:
//
//   - a gRPC / gRPC-Web Start (response-side on_start DROP, or an intercept
//     drop of a held response Start) ends the RPC with no status, like a
//     dropped Send Start (see dropsRPC): errRPCDroppedByProxy;
//   - a pending upgrade surfaces as ErrUpgradePending;
//   - an HTTP response (ws.on_upgrade DROP on the 101) ends this exchange:
//     the client got no response for it, so the HTTP/1.x Layer closes the
//     client connection and HTTP/2 resets the stream;
//   - anything else (a streamed gRPC Data, a WS / SSE / raw chunk) skips
//     just that envelope.
func upstreamDropExit(uh *upstreamHolder, notice *UpgradeNotice, env *envelope.Envelope) (exit bool, err error) {
	if dropsRPC(env) {
		uh.endingRPC.Store(true)
		return true, errRPCDroppedByProxy
	}
	if upgradePending(notice) {
		return true, ErrUpgradePending
	}
	if _, ok := env.Message.(*envelope.HTTPMessage); ok {
		return true, nil
	}
	return false, nil
}

// relaySendErr maps a failed client.Send of a relayed upstream envelope to
// upstreamToClient's return value. Once the proxy started ending the RPC with
// its own gRPC terminator (uh.endingRPC), the client Channel refuses anything
// after it; that refusal is a consequence of the clean termination, not a
// session failure (USK-1202). Likewise once a raw target scope deny aborted
// the client conn (uh.rawBlocked, USK-1083).
func relaySendErr(uh *upstreamHolder, err error) error {
	if uh.endingRPC.Load() || uh.rawBlocked.Load() {
		return nil
	}
	return fmt.Errorf("client.Send: %w", err)
}

// upstreamToClientFinish is the EOF / terminal-error tail of
// upstreamToClient. Extracted so the main loop stays under the gocyclo
// budget and so the USK-851 detection runs on every path the read loop
// returns through.
//
// Contract:
//   - err == nil (env was nil): graceful EOF; relay it to the client as
//     a half-close where the client Channel supports one (USK-1216),
//     check release tracker and return nil so the caller's errgroup sees
//     a clean exit.
//   - err == ErrUpgradePending: control-flow signal from upstreamNext;
//     surface verbatim WITHOUT touching the tracker (it is not a wire
//     teardown).
//   - any other err: stream-level error (e.g. WS Layer's mapped
//     StreamError on peer-reset); record it on uh.recvErr (USK-1157:
//     RunSession reads it to tell an upstream refusal from a client-side
//     one), check the tracker (same reasoning as EOF — the upstream
//     stopped talking) and return the original err.
//
// USK-860: relayed reflects whether the upstream→client relay loop
// successfully forwarded at least one envelope before this terminal
// outcome. Forwarded as-is to checkInterceptReleaseEOF so the
// diagnostic tag is suppressed on the canonical false-positive path
// (modify_and_forward request → 200 OK relayed end-to-end → normal
// upstream close).
func upstreamToClientFinish(ctx context.Context, opt SessionOptions, uh *upstreamHolder, client layer.Channel, clientID string, err error, relayed bool) error {
	if errors.Is(err, ErrUpgradePending) {
		return err
	}
	if err == nil {
		// USK-1216: the upstream sent FIN. Relay it to the client as a
		// half-close (no-op for Channels that cannot half-close); the
		// client may still send, so the request direction stays open.
		halfCloseWrite(client)
	}
	if err != nil && (uh.tornDown.Load() || uh.endingRPC.Load()) {
		// tornDown: the read failed because the client direction ended
		// and the session tore the upstream down (onClientEnd); the
		// upstream did nothing wrong.
		//
		// Accepted race (USK-1171 review F-4/S-2): once tornDown is set,
		// ANY upstream read error is treated as teardown-caused, so a
		// genuine upstream failure that happens to land in the same
		// instant as the client's end is recorded as a clean end. The
		// mask cannot be narrowed to the teardown's own error
		// (net.ErrClosed): the ws Layer's mapReadError flattens the
		// cause into a layer.StreamError Reason string with no Unwrap,
		// so errors.Is cannot see it. The window is bounded by the
		// client having already left, and the wire bytes the upstream
		// did send are still recorded.
		//
		// endingRPC (USK-1202): the cascade-close of an RPC the proxy
		// ended with its own terminator, not an upstream failure.
		err = nil
	}
	if err != nil {
		uh.recvErr = err
	}
	checkInterceptReleaseEOF(ctx, opt, clientID, envelope.Receive, relayed)
	return err
}

// channelInterrupter is satisfied by Channels (currently only http1) that
// expose a cancel-the-parked-Next primitive. The session orchestrator uses
// it to wake a peer goroutine that would otherwise stay parked because the
// underlying Channel.Next does not honor ctx.
//
// Implementations: http1.channel.Interrupt (SetReadDeadline(time.Now())).
type channelInterrupter interface {
	Interrupt() error
}

// interruptChannel is the type-assertion wrapper used by the session
// orchestrator. Cheap no-op for Channels that do not implement
// channelInterrupter.
func interruptChannel(ch layer.Channel) {
	if ic, ok := ch.(channelInterrupter); ok {
		_ = ic.Interrupt()
	}
}

// channelSwapPreparer is satisfied by Channels (currently only http1) that
// support priming an Interrupt-time side-buffer BEFORE the deadline arms.
// The session orchestrator calls PrepareSwap right after the Pipeline
// flips the upgrade notice and BEFORE client.Send(101). See
// http1.channel.PrepareSwap for the rationale (USK-715).
type channelSwapPreparer interface {
	PrepareSwap()
}

// prepareChannelSwap is the type-assertion wrapper for channelSwapPreparer.
// Cheap no-op for Channels that do not implement the interface.
func prepareChannelSwap(ch layer.Channel) {
	if sp, ok := ch.(channelSwapPreparer); ok {
		sp.PrepareSwap()
	}
}

// waitUpstreamReady blocks until the client-to-upstream goroutine has
// established the upstream Channel (uh.ready closes), or it exits without
// establishing one (uh.done closes), or ctx is cancelled. Returns true
// when upstream is ready and the loop should proceed; false when the loop
// should return nil immediately.
//
// Priority handling: goroutine 1 closes uh.ready before uh.done, so if we
// see uh.done we must re-check uh.ready before bailing out — the
// select-random-choice rule means a naive select could pick uh.done even
// when uh.ready was closed first. The outer non-blocking probe handles
// the common fast-path where ready is already closed on entry; the inner
// re-check handles the case where ready closes just before done while we
// are waiting.
func waitUpstreamReady(ctx context.Context, uh *upstreamHolder) bool {
	select {
	case <-uh.ready:
		return true
	default:
	}
	select {
	case <-uh.ready:
		return true
	case <-uh.done:
		select {
		case <-uh.ready:
			return true
		default:
			return false
		}
	case <-ctx.Done():
		return false
	}
}

// upstreamNext encapsulates the read-from-upstream + EOF / upgrade-pending /
// other-error classification. Returns:
//
//	(env, nil)   — successful read; caller proceeds.
//	(nil, nil)   — normal EOF; caller returns nil.
//	(nil, err)   — wrap-and-return; either ErrUpgradePending or wrapped err.
func upstreamNext(ctx context.Context, ch layer.Channel, notice *UpgradeNotice) (*envelope.Envelope, error) {
	env, err := ch.Next(ctx)
	if err == nil {
		return env, nil
	}
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	if upgradePending(notice) {
		return nil, ErrUpgradePending
	}
	return nil, fmt.Errorf("upstream.Next: %w", err)
}

// lateClientErrorWatcher observes late non-EOF errors on the client Channel
// after clientToUpstream has already exited on EOF.
//
// Rationale: the client Channel's main read path can miss a RST_STREAM that
// arrives just after the request half-closed. For HTTP/2 with a GET request,
// the client sends HEADERS(endStream=true), the Channel's recv is closed by
// the assembler, and Next returns io.EOF on the session's next iteration.
// Any RST_STREAM that arrives after that point is stored on the Channel
// but is not observed because nobody calls Next anymore. Without this
// watcher, upstreamToClient would block on upstream.Next forever while the
// upstream server still holds the response.
//
// The watcher starts after uh.done and waits on the Channel's Closed
// signal. Implementations populate the terminal error (Err) before closing
// the signal, so when Closed fires a non-EOF value from Err indicates a
// late abnormal event. On such an error the watcher closes the upstream
// Channel (HTTP/2: RST_STREAM(CANCEL)) and returns the wrapped error so
// the errgroup classifies the session as an error result and OnComplete
// can surface the StreamError for MITM classification.
//
// See USK-616, USK-625.
func lateClientErrorWatcher(
	ctx context.Context,
	client layer.Channel,
	uh *upstreamHolder,
	upstreamDone <-chan struct{},
) error {
	// Hold until clientToUpstream finishes. Until then, the main loop owns
	// client.Next and a concurrent read would race for envelopes.
	select {
	case <-uh.done:
	case <-ctx.Done():
		return nil
	case <-upstreamDone:
		// Response side already terminated; no cascade is possible or useful.
		return nil
	}

	// No cascade needed if no upstream was ever established.
	if uh.ch == nil {
		return nil
	}

	select {
	case <-client.Closed():
		if err := client.Err(); err != nil && !errors.Is(err, io.EOF) {
			if uh.endingRPC.Load() {
				// USK-1202: the client reset a stream the proxy already
				// ended with its own terminator. Expected, not a failure;
				// clientToUpstream already cascade-closed the upstream.
				return nil
			}
			// Late abnormal event (e.g., RST_STREAM) arrived after the
			// client's recv half-closed. Propagate the cancel to the
			// response side and surface the error for classification.
			_ = uh.ch.Close()
			return fmt.Errorf("client late cancel: %w", err)
		}
		return nil
	case <-upstreamDone:
		return nil
	case <-ctx.Done():
		return nil
	}
}
