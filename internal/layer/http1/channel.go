package http1

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
)

// StaleUpstreamError is returned by [channel.Send] (Receive direction)
// when an upstream wire Write fails with a classifier-recognised "peer
// closed the keep-alive connection" error and the request is structurally
// safe to replay on a fresh upstream Layer (USK-999 / USK-998 Phase 2).
//
// The proxybuild HTTP/1.x exchange wrapper inspects this error via
// [errors.As], consults ReplaySafe, and — when true and the wrapper's
// 1-retry budget has not been consumed — force-redials the upstream Layer
// (via h1Chain.Redial) and replays the Send exactly once. Stage tracks
// where the failed Write happened so the wrapper can refuse replay after
// any wire-visible body bytes (RFC 9112 §9.5 "client cannot retry a
// request after observing any response", strengthened to "after any body
// bytes" because partial body emission desynchronises persistent
// connections regardless of method idempotency).
//
// Defined here (rather than in proxybuild) because the wire-Write classifier
// lives inside the send-path goroutine and the wrapper must remain a thin
// adaptor — keeping the type in the http1 package preserves the MITM
// principle "data-path stays close to its protocol" and matches the way
// HTTP/2 surfaces refused-stream errors via *layer.StreamError.
type StaleUpstreamError struct {
	// Underlying is the original net write error (EPIPE/ECONNRESET/EOF/net.ErrClosed),
	// possibly wrapped in *net.OpError → *os.SyscallError → syscall.Errno.
	Underlying error
	// ReplaySafe reports whether the caller may retry this request after
	// a fresh upstream redial. False when partial body bytes were already
	// emitted, when the original body was truncated by MaxRawCaptureSize,
	// or when the method's idempotency profile disallows replay.
	ReplaySafe bool
	// Stage identifies the wire-Write call that failed:
	//   - "header" — the first Write of the request (request line + headers
	//     in patched-header / synthetic paths; rawReq.RawBytes in the
	//     zero-copy fast path, which is header-only).
	//   - "body"   — a subsequent Write of body bytes (writeOpaqueBody /
	//     writeBody).
	Stage string
}

// Error implements error.
func (e *StaleUpstreamError) Error() string {
	return fmt.Sprintf("http1 upstream stale (%s): %v", e.Stage, e.Underlying)
}

// Unwrap returns the wrapped underlying error so errors.Is / errors.As
// reach the syscall sentinels in callers' classifiers.
func (e *StaleUpstreamError) Unwrap() error { return e.Underlying }

// isStaleConnErr reports whether err is a known stale-connection write
// error class. The four sentinels cover the FIN/RST race window left by
// USK-998 Phase 1's HealthCheck-then-Write gap:
//
//   - syscall.EPIPE — Linux/macOS write after peer FIN (most common).
//   - syscall.ECONNRESET — peer sent RST mid-write (TCP reset).
//   - io.EOF — surfaces from some net stacks (rare; defensive).
//   - net.ErrClosed — local conn already closed (e.g. parser goroutine
//     observed FIN and Closed before this Send acquired writeMu).
//
// io.ErrUnexpectedEOF is deliberately NOT included — that sentinel is a
// parser-side EOF marker, not a Write classifier; treating it as stale
// would over-match into the response-read path.
//
// errors.Is unwraps *net.OpError → *os.SyscallError → syscall.Errno
// natively on Linux/macOS, so wrapped forms are detected.
func isStaleConnErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, net.ErrClosed)
}

// replaySafeMethods is the set of HTTP methods whose retry is allowed
// before any body bytes have been written. PUT/DELETE/TRACE are
// idempotent per RFC 9110 §9.2.2; GET/HEAD/OPTIONS are safe per §9.2.1.
//
// POST and PATCH are excluded (non-idempotent unless an Idempotency-Key
// is present — Issue body defers that policy to a follow-up).
//
// CONNECT is excluded as a transport method (no per-exchange replay
// semantic; CONNECT tunnels live above this Layer).
var replaySafeMethods = map[string]struct{}{
	"GET":     {},
	"HEAD":    {},
	"OPTIONS": {},
	"DELETE":  {},
	"TRACE":   {},
	"PUT":     {},
}

// isReplaySafe decides whether a Send that failed with a stale-conn
// classifier may be replayed on a fresh upstream Layer.
//
// Truth table:
//
//	stage="body"                            → false (partial body emitted)
//	rawReq.RawBodyTruncated == true         → false (cannot reconstruct full body)
//	method ∈ {GET,HEAD,OPTIONS,DELETE,TRACE}→ true
//	method == PUT                           → true (any body shape, see below)
//	method == POST/PATCH (any body shape)   → false (no Idempotency-Key v1)
//	other (CONNECT, custom verbs)           → false
//
// The body shape is not consulted. A memory []byte is re-emitted as is and
// a BodyBuffer hands out a fresh independent reader per call, so a replay
// is wire-byte equivalent. A streamed body (HTTPMessage.BodyStream,
// USK-1414) is one-shot, but stage "header" means no byte of it was read:
// the failed Send left it untouched, so the replay sends it whole. Once a
// body byte was read the stage is "body" and the answer is false — also
// when the upstream stopped reading the body after answering early
// (USK-1415): its response is delivered instead of replaying the request.
func isReplaySafe(msg *envelope.HTTPMessage, opaque *opaqueHTTP1, stage string) bool {
	if stage == "body" {
		return false
	}
	if opaque != nil && opaque.rawReq != nil && opaque.rawReq.RawBodyTruncated {
		return false
	}
	if msg == nil {
		return false
	}
	if _, ok := replaySafeMethods[strings.ToUpper(msg.Method)]; !ok {
		return false
	}
	// Every body shape replays whole at stage "header": see the doc comment.
	return true
}

// wrapStaleErr translates a wire-Write error into a *StaleUpstreamError
// when isStaleConnErr matches. Non-stale errors pass through verbatim so
// the regular error path stays unchanged. msg / opaque / stage drive the
// ReplaySafe decision.
//
// Callers wrap the result with fmt.Errorf("http1: send X: %w", ...) when
// they would have done so on the original error — that preserves the
// existing error-text shape AND keeps errors.As(err, &*StaleUpstreamError{})
// reachable through the wrap.
func wrapStaleErr(err error, msg *envelope.HTTPMessage, opaque *opaqueHTTP1, stage string) error {
	if !isStaleConnErr(err) {
		return err
	}
	return &StaleUpstreamError{
		Underlying: err,
		ReplaySafe: isReplaySafe(msg, opaque, stage),
		Stage:      stage,
	}
}

// wrapSendBodyStaleErr applies stale-conn classification to an error
// returned by a body write on the request-Send path (writeOpaqueBody /
// writeBody, and the streamed path's forward flush). The inner write
// helpers already wrap with fmt.Errorf("http1: …: %w", err), so
// isStaleConnErr unwraps through that wrap to reach the syscall
// sentinels. ReplaySafe is forced false (stage="body") — any body byte
// already on the wire desynchronises persistent connections.
//
// USK-1415: a failure the peer caused — EPIPE or ECONNRESET: the upstream
// closed or reset the connection after reading the head, typically after
// answering early (413) — is additionally marked
// layer.ErrUpstreamStoppedReadingBody, composed here and only here, so
// errors.Is(err, layer.ErrUpstreamStoppedReadingBody) and errors.As to the
// *StaleUpstreamError both hold. The session then ends only the request
// direction and the response the upstream sent is still delivered.
// net.ErrClosed (the proxy's own teardown) and io.EOF stay plain stale
// errors.
//
// When the original error is not a stale sentinel, the wrapped error is
// returned verbatim so the regular session error path is unchanged.
func wrapSendBodyStaleErr(err error, msg *envelope.HTTPMessage, opaque *opaqueHTTP1) error {
	if err == nil {
		return nil
	}
	if !isStaleConnErr(err) {
		return err
	}
	stale := &StaleUpstreamError{
		Underlying: err,
		ReplaySafe: isReplaySafe(msg, opaque, "body"),
		Stage:      "body",
	}
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		return fmt.Errorf("%w: %w", layer.ErrUpstreamStoppedReadingBody, stale)
	}
	return stale
}

// opaqueHTTP1 holds Layer-specific data stored in Envelope.Opaque.
// Pipeline Steps must not type-assert on this.
type opaqueHTTP1 struct {
	rawReq         *parser.RawRequest
	rawResp        *parser.RawResponse
	origKV         []envelope.KeyValue // header snapshot at Next() time
	origBody       []byte              // body snapshot at Next() time (nil for buffer-backed)
	origBodyBuffer *bodybuf.BodyBuffer // buffer-backed body snapshot (nil for memory-backed)

	// USK-1148: start-line snapshot at Next() time — the Message values
	// the Layer derived from the wire line. The opaque send path compares
	// the outgoing Message against these to decide whether the request /
	// status line must be rebuilt (RFC-001 §9.3 item 2). Comparing against
	// the snapshot rather than rawReq.RequestURI matters: the Message form
	// is not always a substring of the wire target (net/url fallback,
	// bare trailing "?").
	origMethod   string
	origPath     string
	origRawQuery string
	// targetPrefix is the wire "scheme://authority" of an absolute-form
	// request-target ("" for origin-form and asterisk-form).
	// targetSpliceable reports whether targetPrefix + origPath
	// [+ "?" + origRawQuery] reproduces rawReq.RequestURI, i.e. whether a
	// rewritten path / query can be spliced behind the wire prefix.
	targetPrefix     string
	targetSpliceable bool
	// USK-1117: forwardOriginForm is set on requests parsed by the
	// plain-HTTP forward proxy's ingress Layer (WithForwardProxyOriginForm):
	// the request is sent upstream in origin-form without Proxy-* headers.
	// forwardRewrite reports that the wire form needs that conversion
	// (absolute-form target or a Proxy-* header); when false the zero-copy
	// path still applies. forwardTarget reports that the absolute-form
	// target is sent in origin-form (false without a Host header, where
	// the target is kept as received). See setForwardOriginForm.
	forwardOriginForm bool
	forwardTarget     bool
	forwardRewrite    bool
	// USK-1430: replayReframed is set on a replay request
	// (BuildReplaySendEnvelope) whose recorded raw body is incomplete:
	// origBody is the recorded decoded body, so an unchanged body is sent
	// with Content-Length (Transfer-Encoding dropped) instead of the
	// recorded framing.
	replayReframed   bool
	origStatus       int
	origStatusReason string
}

// snapshotRequestLine records the request-line fields msg was built from.
// Called once at parse time; msg must be the Message emitted with this
// Opaque.
func (o *opaqueHTTP1) snapshotRequestLine(msg *envelope.HTTPMessage) {
	o.origMethod, o.origPath, o.origRawQuery = msg.Method, msg.Path, msg.RawQuery
	uri := o.rawReq.RequestURI
	o.targetPrefix = absoluteFormPrefix(uri)
	base := o.targetPrefix + msg.Path
	o.targetSpliceable = uri == base || uri == base+"?"+msg.RawQuery
}

// snapshotStatusLine records the status-line fields msg was built from.
func (o *opaqueHTTP1) snapshotStatusLine(msg *envelope.HTTPMessage) {
	o.origStatus, o.origStatusReason = msg.Status, msg.StatusReason
}

// requestLine returns the method and request-target to emit for msg.
// Parts whose Message field still equals the parse-time snapshot are
// taken from the wire verbatim: an unchanged target is rawReq.RequestURI
// byte-for-byte even when only the method changed. A changed target is
// msg.Path [+ "?" + msg.RawQuery], behind the wire absolute-form prefix
// when the original target was spliceable. msg.Authority / msg.Scheme are
// never written here: on HTTP/1.x the Host header carries the authority.
//
// On the plain-HTTP forward proxy (forwardTarget, USK-1117) an
// unchanged absolute-form target is sent in origin-form (originFormTarget,
// a wire substring), and a changed target is msg.Path [+ "?" +
// msg.RawQuery] as written — never spliced behind the prefix, so an
// absolute URI written into Path is honoured. A Host-less request is not
// forwardTarget: its target is handled as on any other Layer.
//
// Values are not validated (USK-1148 user decision): a plugin can already
// put arbitrary bytes on the wire via msg["raw"], so CR / LF / SP in a
// structured field go out verbatim.
func (o *opaqueHTTP1) requestLine(msg *envelope.HTTPMessage) (method, target string, changed bool) {
	rawReq := o.rawReq
	methodChanged := msg.Method != o.origMethod
	targetChanged := msg.Path != o.origPath || msg.RawQuery != o.origRawQuery
	forwardTarget := o.forwardTarget
	if !methodChanged && !targetChanged {
		if forwardTarget {
			return rawReq.Method, originFormTarget(rawReq.Method, rawReq.RequestURI, o.targetPrefix), true
		}
		return rawReq.Method, rawReq.RequestURI, false
	}
	method = rawReq.Method
	if methodChanged {
		method = msg.Method
	}
	target = rawReq.RequestURI
	if !targetChanged && forwardTarget {
		target = originFormTarget(method, rawReq.RequestURI, o.targetPrefix)
	}
	if targetChanged {
		target = msg.Path
		if msg.RawQuery != "" {
			target += "?" + msg.RawQuery
		}
		if o.targetSpliceable && !o.forwardTarget {
			target = o.targetPrefix + target
		}
		if target == "" {
			target = "/"
		}
	}
	return method, target, true
}

// statusLine returns the status ("<code> <reason>") to emit for msg. An
// unchanged status / reason pair keeps rawResp.Status verbatim. Otherwise
// it is msg.Status followed by msg.StatusReason as written — a status-only
// change keeps the Message's (wire) reason, and an empty reason emits no
// reason phrase. Not validated, see requestLine.
func (o *opaqueHTTP1) statusLine(msg *envelope.HTTPMessage) (status string, changed bool) {
	if msg.Status == o.origStatus && msg.StatusReason == o.origStatusReason {
		return o.rawResp.Status, false
	}
	status = strconv.Itoa(msg.Status)
	if msg.StatusReason != "" {
		status += " " + msg.StatusReason
	}
	return status, true
}

// absoluteFormPrefix returns the "scheme://authority" prefix of an
// absolute-form request-target exactly as it appears on the wire, or ""
// for any other form.
func absoluteFormPrefix(requestURI string) string {
	i := strings.Index(requestURI, "://")
	if i <= 0 || !isURIScheme(requestURI[:i]) {
		return ""
	}
	rest := requestURI[i+3:]
	end := strings.IndexAny(rest, "/?")
	if end < 0 {
		end = len(rest)
	}
	return requestURI[:i+3+end]
}

// absoluteFormAuthority returns the authority of an absolute-form
// request-target exactly as it appears on the wire (userinfo included),
// or "" for any other form. It is the part of absoluteFormPrefix after
// "://" — the same prefix requestLine splices a rewritten path behind, so
// the judged authority is the one that reaches the wire.
func absoluteFormAuthority(requestURI string) string {
	prefix := absoluteFormPrefix(requestURI)
	if prefix == "" {
		return ""
	}
	return prefix[strings.Index(prefix, "://")+3:]
}

// syntheticRequestTarget is the request-target sendRequestSynthetic writes
// for msg: Path, then "?" RawQuery when RawQuery is non-empty, "/" when
// both are empty. Neither part is validated or re-encoded.
func syntheticRequestTarget(msg *envelope.HTTPMessage) string {
	requestURI := msg.Path
	if msg.RawQuery != "" {
		requestURI += "?" + msg.RawQuery
	}
	if requestURI == "" {
		requestURI = "/"
	}
	return requestURI
}

// syntheticRequestProto is the HTTP-version a synthetic send of msg
// writes: HTTP/1.0 when msg.HTTPVersion is http/1.0, HTTP/1.1 otherwise
// (USK-1430: a resend of an HTTP/1.0 recording keeps its version).
func syntheticRequestProto(msg *envelope.HTTPMessage) string {
	if msg.HTTPVersion == envelope.HTTPVersion10 {
		return "HTTP/1.0"
	}
	return "HTTP/1.1"
}

// SyntheticAbsoluteFormAuthority returns the URI authority (verbatim,
// userinfo included) of the request-target a synthetic send of msg
// writes, when that target is absolute-form, or "" otherwise. It reads
// the target exactly as sendRequestSynthetic builds it and splits it with
// the parser's absoluteFormPrefix, so MCP resend / fuzz scope checks judge
// the authority that reaches the wire (USK-1274).
func SyntheticAbsoluteFormAuthority(msg *envelope.HTTPMessage) string {
	return absoluteFormAuthority(syntheticRequestTarget(msg))
}

// bodyOpts are the per-channel body assembly options inherited from the Layer.
type bodyOpts struct {
	spillDir       string
	spillThreshold int64
	maxBody        int64
	// maxRawCapture caps memory-mode raw-bytes capture (header + body).
	// Zero means use parser.MaxRawCaptureSize / config.DefaultMaxRawCaptureSize.
	// Spill-mode body capture honors maxBody instead.
	maxRawCapture int64
}

// channel implements layer.Channel for one HTTP/1.x request-response exchange.
// Multiple exchanges on a keep-alive connection produce multiple channel
// instances, all sharing the parent Layer's net.Conn / bufio.Reader / writer.
type channel struct {
	layer     *Layer
	streamID  string // connection-level identifier for diagnostics
	direction envelope.Direction
	scheme    string
	ctxTmpl   envelope.EnvelopeContext
	bodyOpts  bodyOpts

	// streamingDetect, when non-nil and direction == Receive, decides
	// whether to bypass body draining for a parsed response. See
	// [WithStreamingResponseDetect] / [Channel.DetachStreamingBody].
	streamingDetect StreamingResponsePredicate

	// bodyMode, when non-nil, decides whether a message body is buffered or
	// streamed: a final response's on a Receive Channel (USK-1409,
	// [WithResponseBodyMode]), a request's on a Send Channel (USK-1414,
	// [WithRequestBodyMode]).
	bodyMode layer.BodyModeFunc

	// streamingBody holds the pending response body io.Reader after the
	// predicate matched. detachStreamingBody claims it.
	streamingBody io.Reader

	// queuedEnv is the request envelope pre-parsed by the spawn loop for
	// Send direction (when deferredParse=false). The first Next() call
	// drains it; subsequent calls return io.EOF.
	queuedEnv *envelope.Envelope
	queuedErr error // terminal error to surface on first Next (Send direction)
	delivered bool  // Send direction only: Next already returned queuedEnv

	// deferredParse indicates this Channel was pre-yielded by the Layer
	// without a pre-parsed envelope. On the first Next() call the Channel
	// itself does the parser.ParseRequest call, then signals readerReleased
	// so the parent Layer's spawn loop can take over for subsequent
	// keep-alive requests. Used only for the auto-yielded initial Channel
	// of Send-direction Layers (test/MCP back-compat).
	deferredParse bool

	// readerReleased is closed when this Channel relinquishes exclusive
	// access to the parent Layer's bufio.Reader: after a deferred Next()
	// finishes its parse, or on Close when no deferred parse is in flight.
	// Only meaningful when deferredParse=true.
	//
	// USK-1184: the New() goroutine waits on readerReleased (after
	// termDone) before reading parseFailed / connClosed and before starting
	// spawnLoopSend. termDone alone is not enough: Layer.Close (and
	// Channel.Close) can fire it while the deferred parse is still running
	// on the Next caller's goroutine. close(readerReleased) runs after the
	// parse wrote those flags, so it is the happens-before edge for them.
	readerReleased    chan struct{}
	readerReleaseOnce sync.Once

	// readerState arbitrates bufio.Reader ownership between the deferred
	// Next() and Close (USK-1184): readerIdle → readerParsing (Next owns
	// the reader) → readerDone; or readerIdle → readerDone (Close or a
	// terminated Channel's Next won). Only the transition into readerDone
	// closes readerReleased, so Close never hands the reader to the spawn
	// loop while a deferred parse is still using it. It is a CAS rather
	// than a mutex because Channel.Close does not close the conn and must
	// not block behind a silent client.
	readerState atomic.Int32

	// parseFailed is set when the deferred-parse Next() returned a
	// parser error (vs successful parse + later Close). The deferred-parse
	// goroutine in Layer.New() reads this to decide whether to enter
	// spawnLoopSend; entering after a parse error would just compound
	// the failure on a wedged bufio.Reader. Written by the Next caller's
	// goroutine before releaseReader; read by the New() goroutine only
	// after readerReleased is closed.
	parseFailed bool

	// responseReady carries response deliveries from spawnLoopReceive to
	// Next() for the Receive direction. Buffered to allow 1xx + final to
	// queue without blocking the spawn loop. Closed when no more responses
	// will be delivered (final received, EOF, error).
	//
	// USK-798: responseReadyMu serializes close(responseReady) against sends
	// from spawnLoopReceive (deliverResponse). The producer holds it for the
	// duration of a send-select; closeResponseReady acquires it before closing.
	// Close() sequences markTerminated → closeResponseReady so a producer
	// blocked in the send-select unblocks via the termDone case and releases
	// responseReadyMu before close runs — no deadlock. Mirrors the HTTP/2
	// recvMu pattern (USK-739/USK-740).
	responseReady       chan responseDelivery
	responseReadyMu     sync.Mutex
	responseReadyClosed atomic.Bool
	closeOnce           sync.Once

	// Per-exchange state.
	//
	// currentStreamID is minted in parseRequest (Send) or inherited via
	// response delivery (Receive). On the Send side the parsing goroutine
	// writes it under termMu, and releaseStreamState reads it under termMu,
	// because Layer.Close can terminate the Channel from another goroutine
	// while the request body is still being read (USK-1184).
	currentStreamID string
	sequence        int  // 0=request; 1+=responses (1xx-aware)
	connClosed      bool // peer signalled Connection: close on this exchange

	// rawWinsSent is set by sendRequest when it wrote a raw-authoritative
	// envelope's Raw verbatim (RFC-001 §9.3 D4, USK-1079). Stored before
	// appendPending and read by spawnLoopReceive, which then retires the
	// Layer after this exchange's final response.
	rawWinsSent atomic.Bool

	// USK-1229 exchange-completion tracking.
	//
	// Send direction (client-facing): requestDelivered is set when Next
	// returned the request to the consumer; finalResponseSent when Send
	// wrote a final response (status >= 200, 101, or raw-authoritative);
	// responseIncomplete when the response written carried the
	// TruncatedBody anomaly (the upstream cut its body). All are written
	// before the consumer's Close fires termDone and read by the Layer's
	// spawn goroutine after it, which then ends the connection when the
	// request was not answered completely (see exchangeUnanswered).
	requestDelivered   atomic.Bool
	finalResponseSent  atomic.Bool
	responseIncomplete atomic.Bool
	// closeAfterResponse is set with finalResponseSent when the head of
	// the final response written makes the connection non-reusable
	// (USK-1470): a Connection: close token, HTTP/1.0 without keep-alive,
	// or a body delimited by the connection close. The spawn goroutine
	// then half-closes the client connection and parses no further
	// request (RFC 9112 §9.3, §9.6).
	closeAfterResponse atomic.Bool

	// Receive direction (upstream-facing): requestSent is set by
	// sendRequest before appendPending, so the parser knows a peer close
	// left a written request unanswered. postFinalErr is the terminal
	// error Next returns after the final response was delivered — set when
	// that response's body was cut by the upstream closing (USK-1229).
	requestSent  atomic.Bool
	postFinalErr atomic.Pointer[layer.StreamError]

	// respCloseDelimited is set by parseResponse when it buffered a final
	// response whose body ended with the upstream connection (RFC 9112
	// §6.3 rule 8, USK-1470). Written and read on the receive goroutine.
	respCloseDelimited bool

	// requestMethod is the method sendRequest wrote, read by the response
	// parser once the response head is in (USK-1229 review F-1: HEAD
	// responses are bodyless). Atomic because the parse can start before
	// the Send (Next-before-Send registration).
	requestMethod atomic.Pointer[string]

	// requestContentType is the Content-Type of the request sendRequest
	// wrote; a gRPC-Web request keeps its response buffered (USK-1409).
	requestContentType atomic.Pointer[string]

	// bodyStream is the streamed body of this exchange: the final
	// response's on a Receive Channel (USK-1409), set by the receive loop
	// before the head is delivered; the request's on a Send Channel
	// (USK-1414), set by the parse before the request is delivered. Close /
	// Layer.Close end it so an unclaimed body never pins the receive loop or
	// the next request parse.
	bodyStream atomic.Pointer[envelope.BodyStream]

	// requestBodyIncomplete is set (Send direction, USK-1414) when the
	// streamed request body ended other than cleanly — closed unread, cut by
	// the client, a framing or read error. Written by the body's Finish
	// before the BodyStream's Done is closed; read by the Layer after it.
	// The connection then carries no further request.
	requestBodyIncomplete atomic.Bool

	// USK-721: priorRespWasInformational tracks whether the previous response
	// emitted on this Channel was 1xx, so the next response advances Sequence.
	priorRespWasInformational bool

	// stateReleaser, when non-nil, is invoked once per emitted FlowID at
	// terminal state (RFC §9.3 D6 / Q26 — HTTP transaction scope).
	stateReleaser pluginv2.StateReleaser

	// emittedFlowIDs accumulates the FlowID of every envelope this Channel
	// emitted via Next. Drained by releaseTransactionStates at termination.
	emittedFlowIDs []string

	// Terminal-state tracking.
	termMu   sync.Mutex
	termErr  error
	termOnce sync.Once
	termDone chan struct{}

	// pendingOnce makes appendPending idempotent per Channel. The two
	// registration paths (Send-time appendPending, and the back-compat
	// "Channels() consumed" hook for tests) must not double-append.
	pendingOnce sync.Once
}

// StreamID returns the connection-level identifier for this channel.
func (c *channel) StreamID() string { return c.streamID }

// Interrupt unblocks any goroutine currently parked inside the parent
// Layer's parser on the underlying conn. Mechanism is
// conn.SetReadDeadline(time.Now()) — the in-flight Read inside
// parser.ParseRequest → bufio.Reader → conn.Read surfaces
// os.ErrDeadlineExceeded so the parse returns and the session-level
// upgrade-pending precedence rule maps the parse-error to ErrUpgradePending.
//
// USK-715: Interrupt also enables a side-buffer capture on the conn read
// wrapper so that any post-Upgrade bytes the kernel hands the in-flight
// conn.Read syscall — between the Send(101) returning and the read deadline
// taking effect — are recorded for replay by [channel.detachStream].
//
// Idempotent.
func (c *channel) Interrupt() error {
	if c.layer == nil || c.layer.conn == nil {
		return nil
	}
	if c.layer.captureReader != nil {
		c.layer.captureReader.StartCapture()
	}
	return c.layer.conn.SetReadDeadline(time.Now())
}

// PrepareSwap enables the post-Upgrade side-buffer capture WITHOUT arming
// the read deadline. The session orchestrator calls this BEFORE Send(101)
// when a Pipeline UpgradeStep has flipped the upgrade notice.
//
// Idempotent.
func (c *channel) PrepareSwap() {
	if c.layer != nil && c.layer.captureReader != nil {
		c.layer.captureReader.StartCapture()
	}
}

// detachStream tears down the HTTP/1 layer after an Upgrade response and
// returns the buffered reader, writer, and underlying closer for the
// successor (ws) Layer. Marks the parent Layer detached so its spawn loop
// exits and Close becomes a conn-close no-op.
//
// USK-715: drains any post-Interrupt capture and prepends to the returned
// reader to rebuild wire-order under a slow CI runner race.
func (c *channel) detachStream() (io.Reader, io.Writer, io.Closer, error) {
	if c.layer == nil || c.layer.conn == nil {
		return nil, nil, nil, errors.New("http1: channel has no underlying conn")
	}
	c.layer.markDetached()
	// Clear any past-deadline a prior Interrupt installed.
	_ = c.layer.conn.SetReadDeadline(time.Time{})
	c.markTerminated(io.EOF)

	// USK-715: drain capture and replay any "lost" bytes the parser pulled
	// from bufio and discarded on parse failure.
	var reader io.Reader = c.layer.reader
	if c.layer.captureReader != nil {
		captured := c.layer.captureReader.Drain()
		if n := len(captured); n > 0 {
			buffered := c.layer.reader.Buffered()
			if buffered < n {
				lost := captured[:n-buffered]
				reader = io.MultiReader(bytes.NewReader(lost), c.layer.reader)
			}
		}
	}
	return reader, c.layer.conn, c.layer.conn, nil
}

// detachStreamingBody hands the still-open response body io.ReadCloser to
// the swap orchestrator. Pre-condition: the most recent Channel.Next()
// emitted a response Envelope whose body draining was suppressed by the
// configured [WithStreamingResponseDetect] predicate.
//
// opts carries per-detach configuration (USK-895). When opts.chunkRecordCB
// is non-nil AND the streaming body reader satisfies parser.ChunkRecordSetter
// (i.e. the response used Transfer-Encoding: chunked), the callback is
// installed on the reader so the consumer's reads emit per-chunk callbacks.
// Non-chunked responses (Content-Length / HTTP/1.0 / Connection: close)
// silently bypass the option — there are no chunks to record.
func (c *channel) detachStreamingBody(opts *streamingBodyOptions) (io.ReadCloser, error) {
	if c.layer == nil {
		return nil, errors.New("http1: channel has no parent layer")
	}
	if c.streamingBody == nil {
		return nil, errors.New("http1: no streaming body pending (predicate did not match or channel never read)")
	}
	body := c.streamingBody
	if opts != nil && opts.chunkRecordCB != nil {
		if setter, ok := body.(parser.ChunkRecordSetter); ok {
			setter.SetChunkRecordCallback(opts.chunkRecordCB, opts.chunkRecordMaxBytes)
		}
	}
	c.streamingBody = nil
	c.layer.markDetached()
	_ = c.layer.conn.SetReadDeadline(time.Time{})
	if c.layer.captureReader != nil {
		_ = c.layer.captureReader.Drain()
	}
	c.markTerminated(io.EOF)
	return &streamingBodyCloser{r: body, conn: c.layer.conn}, nil
}

// Next reads the next HTTP message from the wire and returns it as an
// Envelope.
//
// Send direction: returns the request envelope queued by the spawn loop on
// the first call; subsequent calls return io.EOF (each Channel handles
// exactly one exchange).
//
// Receive direction: returns the next response envelope delivered by the
// spawn loop. Multiple calls may return 1xx informationals before the final
// response; after the final response (or on error/EOF) subsequent calls
// return io.EOF.
func (c *channel) Next(ctx context.Context) (*envelope.Envelope, error) {
	switch c.direction {
	case envelope.Send:
		return c.nextSend(ctx)
	case envelope.Receive:
		return c.nextReceive(ctx)
	default:
		err := fmt.Errorf("http1: unknown direction %d", c.direction)
		c.markTerminated(err)
		return nil, err
	}
}

func (c *channel) nextSend(_ context.Context) (*envelope.Envelope, error) {
	// USK-730: a second Next on a per-exchange Channel after the request was
	// already returned must NOT fire markTerminated. The session loop calls
	// Next in a loop and treats EOF as "consumer is done reading from this
	// Channel for this exchange"; firing markTerminated here would close
	// termDone before the session has decided whether the exchange ended
	// normally (defer client.Close → spawn next request) or escalated to an
	// Upgrade (runUpgradeWS → DetachStream → ws.Layer takes the conn). The
	// premature termDone wakes the spawn-loop goroutine to parse another
	// request from the bufio.Reader, racing the post-Upgrade ws.Layer reads.
	// termDone is now fired exclusively by Close / detachStream / Layer.Close
	// / parse error — i.e., by the consumer or by an actual terminal event.

	// Deferred-parse path: the back-compat auto-yielded initial Channel
	// did not have a pre-parsed envelope. Parse synchronously now, then
	// release the parent Layer's reader so the spawn loop can take over
	// for additional keep-alive requests.
	if c.deferredParse {
		return c.nextSendDeferred()
	}

	if err := c.takeQueuedErr(); err != nil {
		return nil, err
	}
	if c.delivered {
		return nil, io.EOF
	}
	if c.queuedEnv == nil {
		// Defensive — spawn loop should always set queuedEnv before yielding.
		// markTerminated is safe here because reaching this branch means the
		// spawn loop yielded a Channel without a queuedEnv (parse error path
		// already markTerminated'd; this is fail-loud for any future bug that
		// yields without queuedEnv or queuedErr).
		c.markTerminated(io.EOF)
		return nil, io.EOF
	}
	c.delivered = true
	c.requestDelivered.Store(true)
	return c.queuedEnv, nil
}

// Reader ownership states for channel.readerState (USK-1184).
const (
	readerIdle int32 = iota
	readerParsing
	readerDone
)

// nextSendDeferred is nextSend for the auto-yielded initial Channel: it
// parses the request on the caller's goroutine, then releases the parent
// Layer's reader so the spawn loop can take over.
//
// USK-1184: once the Channel is terminated (Close, Layer.Close, a prior
// parse error) Next returns the terminal error without parsing, per the
// layer.Channel Closed() contract. A Close that lands mid-parse does not
// release the reader; this function does, after the parse wrote
// parseFailed / connClosed.
func (c *channel) nextSendDeferred() (*envelope.Envelope, error) {
	if c.delivered {
		return nil, io.EOF
	}
	select {
	case <-c.termDone:
		c.tryReleaseIdleReader()
		return nil, c.terminalErr()
	default:
	}
	if !c.readerState.CompareAndSwap(readerIdle, readerParsing) {
		return nil, c.terminalErr()
	}
	env, err := c.parseRequest()
	if err != nil {
		c.parseFailed = true
	}
	c.readerState.Store(readerDone)
	c.releaseReader()
	if err != nil {
		c.markTerminated(err)
		return nil, err
	}
	c.delivered = true
	c.requestDelivered.Store(true)
	return env, nil
}

// tryReleaseIdleReader releases the parent Layer's reader unless a
// deferred parse currently owns it (USK-1184). Idempotent.
func (c *channel) tryReleaseIdleReader() {
	if c.readerState.CompareAndSwap(readerIdle, readerDone) {
		c.releaseReader()
	}
}

// terminalErr returns Err(), falling back to io.EOF for the defensive case
// where the reader was released without a terminal error being recorded.
func (c *channel) terminalErr() error {
	if err := c.Err(); err != nil {
		return err
	}
	return io.EOF
}

// releaseReader signals to the parent Layer's deferred-parse goroutine that
// this Channel has finished accessing the bufio.Reader and the spawn loop
// can take over. Idempotent.
func (c *channel) releaseReader() {
	if c.readerReleased == nil {
		return
	}
	c.readerReleaseOnce.Do(func() {
		close(c.readerReleased)
	})
}

func (c *channel) nextReceive(ctx context.Context) (*envelope.Envelope, error) {
	ctx = ctxOrBackground(ctx)
	// USK-730: legacy single-shot consumers (tests, MCP resend) call Next
	// without first calling Send. Register this Channel in the parent Layer's
	// pendingQ so spawnLoopReceive parses the next response into it. The
	// appendPending is idempotent per Channel (sync.Once-guarded) so a later
	// Send-driven append (production sendRequest) is a no-op.
	if c.layer != nil {
		c.layer.appendPending(c)
	}
	select {
	case d, ok := <-c.responseReady:
		if !ok {
			if se := c.postFinalErr.Load(); se != nil {
				c.markTerminated(se)
				return nil, se
			}
			c.markTerminated(io.EOF)
			return nil, io.EOF
		}
		if d.err != nil {
			c.markTerminated(d.err)
			return nil, d.err
		}
		return d.env, nil
	case <-ctx.Done():
		err := ctx.Err()
		c.markTerminated(err)
		return nil, err
	}
}

// deliverResponse routes a parsed response envelope (or error) to this
// Channel's Next() call. Called by the parent Layer's spawnLoopReceive.
// On nil err with 1xx status, the head Channel stays in pendingQ; on final
// response or error, this is the last delivery and responseReady is closed
// after the send.
//
// USK-798 race-safety: Channel.Close (via Layer.Close or session.go's defer)
// may attempt to close c.responseReady concurrently with this send. The
// previous recover()-based guard suppressed the resulting panic but did not
// eliminate the underlying memory data race that -race flags. We now hold
// c.responseReadyMu around the send-select and re-check c.responseReadyClosed
// under the lock so close-vs-send is mutually exclusive. Close() sequences
// markTerminated (closes termDone) → closeResponseReady (acquires the mutex)
// so any send-select blocked here observes termDone first, releases the
// lock, and lets close proceed — no deadlock. Mirrors HTTP/2 deliverEnvelope
// (USK-739/USK-740).
//
// It reports whether env was handed to the Channel (false when the Channel
// was already closed, or for an error delivery).
func (c *channel) deliverResponse(env *envelope.Envelope, err error) bool {
	if err != nil {
		c.responseReadyMu.Lock()
		if c.responseReadyClosed.Load() {
			c.responseReadyMu.Unlock()
			return false
		}
		select {
		case c.responseReady <- responseDelivery{err: err}:
		default:
		}
		c.responseReadyMu.Unlock()
		c.closeResponseReady()
		return false
	}
	c.responseReadyMu.Lock()
	// Re-check under the lock; Close() may have closed responseReady between
	// the producer's entry and lock acquisition.
	if c.responseReadyClosed.Load() {
		c.responseReadyMu.Unlock()
		return false
	}
	select {
	case c.responseReady <- responseDelivery{env: env}:
	case <-c.termDone:
		c.responseReadyMu.Unlock()
		return false
	}
	c.responseReadyMu.Unlock()
	if env == nil {
		c.closeResponseReady()
		return true
	}
	if msg, ok := env.Message.(*envelope.HTTPMessage); ok {
		if msg.Status < 100 || msg.Status >= 200 {
			c.closeResponseReady()
		}
	}
	return true
}

// closeResponseReady idempotently closes c.responseReady. Acquires
// c.responseReadyMu so the close cannot race deliverResponse's send.
//
// USK-798: callers MUST close termDone (via markTerminated) before invoking
// closeResponseReady — otherwise a producer parked on the send-select can
// hold responseReadyMu indefinitely (it has no other unblock signal once
// the buffer is full). Close() and Layer.Close obey this ordering.
func (c *channel) closeResponseReady() {
	c.responseReadyMu.Lock()
	defer c.responseReadyMu.Unlock()
	c.closeOnce.Do(func() {
		c.responseReadyClosed.Store(true)
		close(c.responseReady)
	})
}

// Send writes an Envelope to the wire under the parent Layer's writeMu so
// concurrent Sends across Channels never interleave (HTTP/1.1 wire
// serialization, RFC 9112 §9.5).
//
// For direction=Send (server-facing), it serializes responses.
// For direction=Receive (upstream-facing), it serializes requests.
func (c *channel) Send(ctx context.Context, env *envelope.Envelope) error {
	ctx = ctxOrBackground(ctx)

	msg, ok := env.Message.(*envelope.HTTPMessage)
	if !ok {
		return fmt.Errorf("http1: Send requires *HTTPMessage, got %T", env.Message)
	}
	if c.layer == nil {
		return errors.New("http1: channel has no parent layer")
	}

	c.layer.writeMu.Lock()
	defer c.layer.writeMu.Unlock()

	switch c.direction {
	case envelope.Send:
		// Server-facing layer: Next parsed a request, Send writes the response.
		if withholdOverMaxResponse(ctx, env, msg) {
			return nil
		}
		if err := c.sendResponse(msg, env); err != nil {
			return err
		}
		c.stopRequestBodyAfterResponse(msg, env)
		return nil
	case envelope.Receive:
		// Upstream-facing layer: Next parses responses, Send writes the request.
		return c.sendRequest(ctx, msg, env)
	default:
		return fmt.Errorf("http1: unknown direction %d", c.direction)
	}
}

// Close marks this exchange's Channel terminated. The underlying conn is
// owned by the parent Layer and survives Channel.Close so the next
// exchange's Channel can keep using it.
//
// USK-798 ordering: markTerminated MUST run before closeResponseReady so
// any producer (spawnLoopReceive's deliverResponse) blocked in the
// send-select observes termDone, releases responseReadyMu, and then lets
// closeResponseReady acquire the mutex to close the channel. Reversing
// this order would deadlock against a full responseReady buffer.
//
// USK-1184: if a deferred Next is parsing, Close leaves the reader with it;
// nextSendDeferred releases the reader once the parse returns.
func (c *channel) Close() error {
	c.markTerminated(io.EOF)
	c.releaseQueuedErr()
	c.closeResponseReady()
	c.tryReleaseIdleReader()
	c.closeBodyStream()
	return nil
}

// closeBodyStream ends this exchange's streamed body, if any. A body
// already read to its end is unaffected; an unread one is abandoned: a
// response's (USK-1409) marks the upstream Layer dead, a request's
// (USK-1414) ends the client connection after this exchange (both conns
// are mid-body).
func (c *channel) closeBodyStream() {
	if bs := c.bodyStream.Load(); bs != nil {
		_ = bs.Close()
	}
}

// Closed returns a channel closed when this Channel has reached its terminal
// state. See layer.Channel for the contract.
func (c *channel) Closed() <-chan struct{} { return c.termDone }

// Err returns the terminal error. See layer.Channel for the contract.
func (c *channel) Err() error {
	c.termMu.Lock()
	defer c.termMu.Unlock()
	return c.termErr
}

// markTerminated stores err (first-writer-wins) and closes termDone exactly
// once. Callers must guarantee err is non-nil.
//
// On the first call we also fire pluginv2 state release in two waves:
// per-transaction first (via releaseTransactionStates — one fire per
// emitted FlowID), then per-stream (via releaseStreamState — one fire
// for the Channel's minted StreamID). The stream release is gated to
// the Send-direction owner and suppressed when the Layer has been
// detached so ownership of the StreamID transfers to the post-swap
// Layer (USK-853 / RFC §9.3 D6).
func (c *channel) markTerminated(err error) {
	c.termMu.Lock()
	if c.termErr == nil {
		c.termErr = err
	}
	c.termMu.Unlock()
	c.termOnce.Do(func() {
		close(c.termDone)
		c.releaseTransactionStates()
		c.releaseStreamState()
	})
}

// recordEmittedFlowID appends flowID to the set of envelopes the Channel
// emitted via Next.
func (c *channel) recordEmittedFlowID(flowID string) {
	if flowID == "" {
		return
	}
	c.termMu.Lock()
	c.emittedFlowIDs = append(c.emittedFlowIDs, flowID)
	c.termMu.Unlock()
}

// releaseTransactionStates fires the configured pluginv2.StateReleaser for
// every FlowID this Channel emitted.
func (c *channel) releaseTransactionStates() {
	if c.stateReleaser == nil {
		return
	}
	if c.ctxTmpl.ConnID == "" {
		return
	}
	c.termMu.Lock()
	if len(c.emittedFlowIDs) == 0 {
		c.termMu.Unlock()
		return
	}
	snapshot := make([]string, len(c.emittedFlowIDs))
	copy(snapshot, c.emittedFlowIDs)
	c.termMu.Unlock()

	connID := c.ctxTmpl.ConnID
	for _, flowID := range snapshot {
		c.stateReleaser.ReleaseTransaction(connID, flowID)
	}
}

// releaseStreamState fires the configured pluginv2.StateReleaser for the
// Channel's minted per-exchange StreamID exactly once at terminal state
// (USK-853). The HTTP/1.x Channel is the canonical owner of
// currentStreamID, so the release here mirrors the http2 Channel pattern
// at internal/layer/http2/channel.go:157.
//
// Gates (USK-853 design D3/D4/D5):
//   - Send-direction only: avoids a double-fire across the proxy
//     round-trip; the Receive-direction Channel inherits a peer's
//     StreamID rather than minting its own.
//   - Suppress when the Layer is detached: post-Upgrade ownership of
//     the StreamID transferred to the successor (ws / sse) Layer, which
//     fires its own release at terminal — Option (a) per Issue
//     acceptance #3.
//   - Empty ConnID / empty StreamID short-circuit (scopeStore.release is
//     idempotent on these, but the Layer should not issue spurious
//     calls).
func (c *channel) releaseStreamState() {
	if c.stateReleaser == nil {
		return
	}
	if c.direction != envelope.Send {
		return
	}
	if c.layer != nil && c.layer.isDetached() {
		return
	}
	// USK-1184: Layer.Close can run this while parseRequest is still
	// reading the body on another goroutine; copy the ID under termMu and
	// call the releaser outside the lock.
	c.termMu.Lock()
	streamID := c.currentStreamID
	c.termMu.Unlock()
	if streamID == "" || c.ctxTmpl.ConnID == "" {
		return
	}
	c.stateReleaser.ReleaseStream(c.ctxTmpl.ConnID, streamID)
}

// --- Parse implementations (called by Layer.spawnLoop) ---

// parseRequestHead parses the request line and header section, bounded by
// the Layer's request-head deadline when configured (USK-1162: idle wait,
// then request line + headers). The deadline is cleared before returning,
// so the body read that follows is not covered. Returns io.EOF for a clean
// peer close.
//
// USK-1181: when the Layer itself ends the connection after bytes of the
// request arrived — header deadline expiry, or an over-limit request line
// (414) / header section (431) — the error is a *RequestHeadError carrying
// the received bytes. A zero-byte idle expiry, a peer close and a Layer
// shutdown are returned as plain errors.
func (c *channel) parseRequestHead() (*parser.RawRequest, error) {
	armed, err := c.layer.awaitRequestHead()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("http1: wait for request: %w", err)
	}
	started := time.Now()
	rawReq, err := parser.ParseRequestWithOptions(c.layer.reader, parser.ParseOptions{
		MaxRawCapture: c.bodyOpts.maxRawCapture,
	})
	if armed > 0 {
		_ = c.layer.conn.SetReadDeadline(time.Time{})
	}
	if err == nil {
		return rawReq, nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, io.EOF
	}
	wrapped := fmt.Errorf("http1: parse request: %w", err)

	var head *RequestHeadError
	switch {
	case armed > 0 && errors.Is(err, os.ErrDeadlineExceeded):
		c.layer.logRequestHeadTimeout("header", err)
		head = &RequestHeadError{Reason: RequestHeadTimeout}
	case errors.Is(err, parser.ErrRequestLineTooLong):
		// USK-1137: answer 414 instead of an empty reply. parseRequest
		// runs only on the client-facing (Send) side.
		head = &RequestHeadError{Reason: RequestHeadLineTooLong, Status: 414}
		head.Response, head.ResponseWritten = c.layer.rejectRequestHead(uriTooLongResponse)
	case errors.Is(err, parser.ErrHeaderSectionTooLarge):
		// USK-1181: answer 431 (RFC 6585 §5) instead of an empty reply.
		head = &RequestHeadError{Reason: RequestHeadHeaderTooLarge, Status: 431}
		head.Response, head.ResponseWritten = c.layer.rejectRequestHead(headerTooLargeResponse)
	default:
		return nil, wrapped
	}
	head.Scheme = c.scheme
	head.Timeout = armed
	head.Started = started
	head.Err = wrapped
	head.Phase = RequestHeadPhaseRequestLine
	var perr *parser.PartialRequestError
	if errors.As(err, &perr) {
		head.ApplyPartialRequest(perr)
	}
	if head.Reason == RequestHeadTimeout && len(head.Raw) == 0 {
		// Zero bytes of the request: not a proxy-closed request head
		// (unreachable while awaitRequestHead peeks the first byte, kept
		// so the recording rule does not depend on that).
		return nil, wrapped
	}
	return nil, head
}

// parseRequest reads one HTTP request from the parent Layer's bufio.Reader
// and returns the envelope. Sets c.connClosed if the request had
// Connection: close.
func (c *channel) parseRequest() (*envelope.Envelope, error) {
	rawReq, err := c.parseRequestHead()
	if err != nil {
		return nil, err
	}
	// USK-1410: on the plain-HTTP forward proxy each request is routed to
	// the host it names. Resolved before the body is read so an
	// unroutable request is refused without buffering it.
	if resolve := c.layer.opts.forwardTarget; resolve != nil {
		target, rerr := resolve(rawReq.Method, rawReq.RequestURI, rawReq.Headers)
		if rerr != nil {
			return nil, c.refuseForwardTarget(rawReq, rerr)
		}
		c.ctxTmpl.TargetHost = target
	}

	// Mint per-exchange identity. currentStreamID is written under termMu
	// because Layer.Close may read it concurrently via releaseStreamState
	// while the body below is still being read (USK-1184).
	streamID := uuid.New().String()
	c.termMu.Lock()
	c.currentStreamID = streamID
	c.termMu.Unlock()
	c.sequence = 0

	path, rawQuery, authority := parseRequestURI(rawReq.RequestURI, rawReq.Headers)

	// USK-833: stash the wire-observed request line on the per-Channel ctxTmpl
	// so the response envelope built by parseResponse can carry forward the
	// paired request's path/method/query for direction:"both" rule matching.
	// One HTTP/1.x Channel handles exactly one exchange, so this is safe to
	// overwrite without coordination.
	c.ctxTmpl.RequestPath = path
	c.ctxTmpl.RequestMethod = rawReq.Method
	c.ctxTmpl.RequestRawQuery = rawQuery
	// USK-1199: the authority HTTPMessage.Authority carries, so a
	// Message-less overlay of this exchange (grpcweb-base64) matches
	// capture_scope hostname rules the way the semantic envelope does.
	c.ctxTmpl.RequestAuthority = authority

	env, msg := c.requestHeadEnvelope(rawReq, streamID, path, rawQuery, authority)
	// USK-1414: stream the body unless the predicate needs it whole. The
	// probe of a BufferUpTo decision reads up to its limit here.
	framing := parser.RequestFraming(rawReq.Headers, rawReq.Proto)
	mode := c.requestBodyMode(rawReq, env, msg)
	// USK-1420: a buffered body is read before anything is forwarded, so
	// a client waiting for 100 Continue gets the proxy's own.
	if c.needsProxyContinue(rawReq, framing, mode) {
		if err := c.sendProxyContinue(msg); err != nil {
			return nil, err
		}
	}
	probe, src, err := c.applyBodyMode(mode, rawReq.Body, framing.ContentLength)
	if err != nil {
		return nil, fmt.Errorf("http1: read request body: %w", err)
	}
	if src != nil {
		c.streamRequest(rawReq, env, msg, src)
	} else if err := c.bufferRequestBody(rawReq, env, msg, probe); err != nil {
		return nil, err
	}

	c.connClosed = rawReq.Close
	c.recordEmittedFlowID(env.FlowID)
	return env, nil
}

// bufferRequestBody reads the whole request body — behind a BufferUpTo
// probe when there is one — and completes the head-only env / msg with it.
func (c *channel) bufferRequestBody(rawReq *parser.RawRequest, env *envelope.Envelope, msg *envelope.HTTPMessage, probe *probedBody) error {
	// USK-772: configure raw-body disk-spill on the parser body reader before
	// drain so chunked / identity bodies above BodySpillThreshold are captured
	// to a temp file rather than truncated at MaxRawCaptureSize.
	configureRawBodySpill(rawReq.Body, c.bodyOpts)

	bb, body, err := c.drainBody(rawReq.Body, probe)
	var tooLarge *bodyTooLargeError
	if errors.As(err, &tooLarge) {
		// USK-1422: refuse with 413; the error owns the body read so far
		// and the raw-body capture, so the refusal can be recorded.
		return c.refuseBodyTooLarge(rawReq, env, msg, tooLarge)
	}
	if err != nil {
		// USK-772: the parser body reader's bodyCaptureSink may have
		// promoted to a temp file before readBodyWithThreshold tripped its
		// cap. Release that orphan so it is not left for the startup
		// orphan sweep.
		releaseOrphanRawBodyBuffer(rawReq.Body)
		return fmt.Errorf("http1: read request body: %w", err)
	}

	// USK-769: populate RawBody from the body reader's RawBodyProvider after
	// the body has been fully drained. RawBody preserves the on-wire bytes
	// (chunk framing for chunked TE, identity bytes otherwise) so opaque
	// pass-through send paths re-emit them verbatim.
	// USK-772: when the captured body crossed the spill threshold, the disk-
	// backed bodybuf is returned alongside; in that case RawBody is nil and
	// RawBodyBuffer holds the wire bytes.
	rawReq.RawBody, rawReq.RawBodyBuffer, rawReq.RawBodyTruncated = extractRawBody(rawReq.Body)
	anomalies := msg.Anomalies
	if rawReq.RawBodyTruncated {
		cap := capForTruncationDetail(c.bodyOpts, rawReq.RawBodyBuffer != nil)
		anomalies = append(anomalies, envelope.Anomaly{
			Type:   envelope.AnomalyRawBodyTruncated,
			Detail: fmt.Sprintf("RawBody capped at %d bytes", cap),
		})
	}
	trailers, trailerAnomalies := extractTrailers(rawReq.Body)
	anomalies = append(anomalies, trailerAnomalies...)
	// USK-1229: a client that closed mid-body. The request is still
	// forwarded exactly as received; the anomaly makes the cut visible.
	if a, ok := bodyTruncationAnomaly(rawReq.Body); ok {
		anomalies = append(anomalies, a)
	}

	msg.Trailers = trailers
	msg.Body = body
	msg.BodyBuffer = bb
	msg.Anomalies = anomalies

	// A buffered request is received when its body is.
	env.Context.ReceivedAt = time.Now()
	// USK-773: Envelope.Raw is the complete wire snapshot (header section
	// + on-wire body section). For chunked TE the body section preserves
	// chunk framing, extensions, trailers, and the terminating
	// "0\r\n\r\n"; for identity bodies it is the verbatim body bytes.
	// rawReq.RawBytes (header-only) remains the source of truth for
	// header-section-only consumers (e.g. opaque send fast path).
	// USK-772: when the body was disk-spilled, Raw is nil and RawBuffer
	// carries the disk-backed wire bytes; consumers must call WireBytes(ctx)
	// to read the snapshot uniformly.
	env.Raw = concatRawWireBytes(rawReq.RawBytes, rawReq.RawBody, rawReq.RawBodyBuffer)
	env.RawBuffer = rawReq.RawBodyBuffer
	env.Opaque = c.newRequestOpaque(rawReq, msg, body, bb)
	return nil
}

// parseResponse reads one HTTP response from the parent Layer's bufio.Reader
// and returns the envelope. isInformational is true when the response is a
// 1xx informational (the parent Layer must keep parsing on the same channel
// for the final response). truncated is true when the upstream closed the
// connection before the response body was complete (USK-1229); the
// envelope then carries the bytes received and AnomalyTruncatedBody.
//
// stream is non-nil when the body is streamed (USK-1409, [WithResponseBodyMode]):
// env then carries HTTPMessage.BodyStream and the body is read by its
// consumer; the caller must not parse the next response before stream.done.
//
// endErr non-nil means the buffered response env ends the exchange: the
// receive loop delivers it, then fails the exchange with endErr (see
// responseEndErr).
func (c *channel) parseResponse() (env *envelope.Envelope, isInformational bool, endErr *layer.StreamError, stream *h1BodySource, err error) {
	rawResp, err := parser.ParseResponseWithOptions(c.layer.reader, parser.ParseOptions{
		MaxRawCapture: c.bodyOpts.maxRawCapture,
		// USK-1229 review F-1: the paired request's method makes a HEAD
		// response bodyless. Read through an atomic after the response
		// head arrived: on the Next-before-Send path the parse starts
		// before sendRequest stored it.
		RequestMethod: c.pairedRequestMethod,
	})
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, false, nil, nil, io.EOF
		}
		return nil, false, nil, nil, fmt.Errorf("http1: parse response: %w", err)
	}

	unbuffered, prefix, err := c.unbufferedResponse(rawResp)
	if err != nil {
		return nil, false, nil, nil, err
	}
	if unbuffered != nil {
		return unbuffered.env, false, nil, unbuffered.src, nil
	}

	bb, body, anomalies, trailers, err := c.assembleResponseBody(rawResp, prefix)
	if err != nil {
		return nil, false, nil, nil, err
	}
	anomalies, endErr = responseEndErr(rawResp.Body, anomalies)
	defer func() {
		if err != nil && bb != nil {
			_ = bb.Release()
		}
		if err != nil && rawResp.RawBodyBuffer != nil {
			_ = rawResp.RawBodyBuffer.Release()
		}
	}()
	anomalies = append(anomalies, convertAnomalies(rawResp.Anomalies)...)

	statusReason := extractStatusReason(rawResp.Status)
	msg := &envelope.HTTPMessage{
		Status:       rawResp.StatusCode,
		StatusReason: statusReason,
		HTTPVersion:  envelope.HTTPVersionFromProto(rawResp.Proto),
		Headers:      rawHeadersToKV(rawResp.Headers),
		Trailers:     trailers,
		Body:         body,
		BodyBuffer:   bb,
		Anomalies:    anomalies,
	}

	envCtx := c.ctxTmpl
	envCtx.ReceivedAt = time.Now()

	emitSeq, isInformational := c.advanceResponseSequence(rawResp.StatusCode)
	if isInformational {
		// 1xx responses have no body (RFC 9112 §6.3); never truncated.
		endErr = nil
	} else {
		c.respCloseDelimited = c.responseFraming(rawResp).CloseDelimited
	}

	opaque := &opaqueHTTP1{
		rawResp:        rawResp,
		origKV:         cloneKV(msg.Headers),
		origBody:       cloneBytes(body),
		origBodyBuffer: bb,
	}
	opaque.snapshotStatusLine(msg)

	// Mint per-exchange StreamID on first response if Send direction never
	// ran (Receive-direction Channel obtained via OpenExchange inherits the
	// StreamID assigned on the request side via Send; otherwise mint here).
	if c.currentStreamID == "" {
		c.currentStreamID = uuid.New().String()
	}

	env = &envelope.Envelope{
		StreamID:  c.currentStreamID,
		FlowID:    uuid.New().String(),
		Sequence:  emitSeq,
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		// USK-773: Envelope.Raw is the complete wire snapshot (header section
		// + on-wire body section). See parseRequest for rationale. USK-772:
		// when the body was disk-spilled, Raw is nil and RawBuffer carries
		// the disk-backed wire bytes; consumers should call WireBytes(ctx)
		// to read the snapshot uniformly.
		Raw:       concatRawWireBytes(rawResp.RawBytes, rawResp.RawBody, rawResp.RawBodyBuffer),
		RawBuffer: rawResp.RawBodyBuffer,
		Message:   msg,
		Context:   envCtx,
		Opaque:    opaque,
	}

	c.recordEmittedFlowID(env.FlowID)
	return env, isInformational, endErr, nil, nil
}

// unbufferedResponse handles the responses whose body is not drained here:
// the SSE bypass first (USK-655: when the configured predicate matches,
// e.g. text/event-stream, the Envelope is emitted with an empty body and
// the still-open body reader is stashed for the swap orchestrator to claim
// via detachStreamingBody; such responses are by definition final), then
// the USK-1409 body mode (src non-nil for a streamed body). prefix is the
// body a BufferUpTo probe read when it fit; the caller buffers it.
func (c *channel) unbufferedResponse(rawResp *parser.RawResponse) (out *streamedResponse, prefix *probedBody, err error) {
	if c.streamingDetect != nil && c.streamingDetect(rawResp) {
		return &streamedResponse{env: c.buildStreamingResponseEnvelope(rawResp)}, nil, nil
	}
	prefix, streamed, err := c.maybeStreamResponse(rawResp)
	if err != nil {
		return nil, nil, err
	}
	return streamed, prefix, nil
}

// buildStreamingResponseEnvelope assembles the response Envelope for the
// streaming-body bypass path. The body is NOT drained; the post-headers
// byte stream is stashed on c.streamingBody for the swap orchestrator
// to claim via detachStreamingBody.
//
// USK-883: when the response uses Transfer-Encoding: chunked, the body
// source must be the parser's already-constructed dechunked reader
// (rawResp.Body), not the parent Layer's raw bufio.Reader. Earlier code
// stashed the raw reader unconditionally, so chunked framing
// (e.g. "D\r\n", "F\r\n", "9A\r\n") leaked into the streaming consumer
// (e.g. the SSE parser) as if it were body data — surfacing a literal
// hex-length prefix at the start of small events.
//
// For the open-ended HTTP/1.1 SSE case (no Content-Length, no chunked
// TE, no Connection: close) the body is delimited by the connection
// close (RFC 9112 §6.3 rule 8); servers stream events on such a
// connection indefinitely, and the raw bufio.Reader is used there — the
// same bytes the parser's close-delimited reader would yield. For Content-Length / Connection: close streamed
// responses, rawResp.Body is also the correct reader.
func (c *channel) buildStreamingResponseEnvelope(rawResp *parser.RawResponse) *envelope.Envelope {
	statusReason := extractStatusReason(rawResp.Status)
	anomalies := convertAnomalies(rawResp.Anomalies)

	msg := &envelope.HTTPMessage{
		Status:       rawResp.StatusCode,
		StatusReason: statusReason,
		HTTPVersion:  envelope.HTTPVersionFromProto(rawResp.Proto),
		Headers:      rawHeadersToKV(rawResp.Headers),
		Anomalies:    anomalies,
	}

	envCtx := c.ctxTmpl
	envCtx.ReceivedAt = time.Now()

	c.streamingBody = pickStreamingBody(rawResp, c.layer.reader)

	if c.priorRespWasInformational {
		c.sequence++
	}
	emitSeq := c.sequence + 1
	c.priorRespWasInformational = false

	if c.currentStreamID == "" {
		c.currentStreamID = uuid.New().String()
	}

	opaque := &opaqueHTTP1{
		rawResp: rawResp,
		origKV:  cloneKV(msg.Headers),
	}
	opaque.snapshotStatusLine(msg)

	env := &envelope.Envelope{
		StreamID:  c.currentStreamID,
		FlowID:    uuid.New().String(),
		Sequence:  emitSeq,
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       rawResp.RawBytes,
		Message:   msg,
		Context:   envCtx,
		Opaque:    opaque,
	}
	c.recordEmittedFlowID(env.FlowID)
	return env
}

// pickStreamingBody returns the appropriate body reader for a streaming
// (body-drain-bypassed) response. See [buildStreamingResponseEnvelope]
// for the USK-883 rationale.
//
//   - Transfer-Encoding: chunked → rawResp.Body (the parser's dechunked
//     reader). Using the raw bufio.Reader would feed chunk-size lines
//     into the consumer as body bytes.
//   - HTTP/1.0 / Connection: close → rawResp.Body (the parser's
//     EOF-delimited identity reader is correct).
//   - Content-Length → rawResp.Body (LimitReader-wrapped). In practice
//     streaming responses do not use Content-Length, but if a peer does,
//     we honor the framing.
//   - HTTP/1.1 with no length indicators (the open-ended SSE case) →
//     the raw bufio.Reader. The parser's reader is close-delimited there
//     too (RFC 9112 §6.3 rule 8, USK-1470) and would read the same bytes;
//     the raw reader is kept so this long-lived path is unchanged.
func pickStreamingBody(rawResp *parser.RawResponse, rawReader io.Reader) io.Reader {
	if rawResp == nil {
		return rawReader
	}
	// Chunked TE: per RFC 7230 §3.3.1 chunked is only valid on HTTP/1.1
	// and above. parser.IsChunked is a pure header check (does not
	// consider Proto); the HTTP/1.0 short-circuit below routes
	// HTTP/1.0 responses to rawResp.Body regardless of any
	// Transfer-Encoding header — that matches parser.resolveResponseBody
	// which skips chunked decode on HTTP/1.0.
	if rawResp.Proto != "HTTP/1.0" && parser.IsChunked(rawResp.Headers) {
		return rawResp.Body
	}
	if rawResp.Proto == "HTTP/1.0" || responseConnectionClose(rawResp) {
		return rawResp.Body
	}
	if rawResp.Headers.Get("Content-Length") != "" {
		return rawResp.Body
	}
	// HTTP/1.1, no chunked TE, no Content-Length, no Connection: close.
	// Open-ended SSE: keep using the raw bufio.Reader so the stream
	// continues until the upstream closes.
	return rawReader
}

// responseConnectionClose reports whether the response carries a
// Connection: close token (case-insensitive, any comma-separated value).
func responseConnectionClose(rawResp *parser.RawResponse) bool {
	for _, v := range rawResp.Headers.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "close") {
				return true
			}
		}
	}
	return false
}

// --- Send() implementation: write helpers (write under c.layer.writeMu) ---

func (c *channel) sendRequest(ctx context.Context, msg *envelope.HTTPMessage, env *envelope.Envelope) error {
	opaque, _ := env.Opaque.(*opaqueHTTP1)

	// Capture the StreamID into this Receive-direction Channel so the
	// response we later parse adopts the same StreamID — preserves the
	// "request and response share one exchange identifier" invariant
	// without the session-level StreamID rewrite that pre-USK-730 had.
	if c.currentStreamID == "" && env.StreamID != "" {
		c.currentStreamID = env.StreamID
	}

	// USK-833: capture the paired request line on this upstream-facing
	// Channel so the matching response we later parse stamps Context with
	// the paired request's path/method/query (parseResponse copies ctxTmpl).
	// Mirror of the parseRequest stamping on the client-facing channel,
	// applied here because the upstream-facing Channel's ctxTmpl is not
	// populated by parseRequest (this Channel never parses a request — it
	// forwards one).
	c.ctxTmpl.RequestPath = msg.Path
	c.ctxTmpl.RequestMethod = msg.Method
	method := msg.Method
	c.requestMethod.Store(&method)
	reqCT := headerKVValue(msg.Headers, "Content-Type")
	c.requestContentType.Store(&reqCT)
	c.ctxTmpl.RequestRawQuery = msg.RawQuery
	c.ctxTmpl.RequestAuthority = msg.Authority

	// USK-1079: a Layer retired after a raw-authoritative exchange has an
	// unparsed response stream; nothing has been written for this
	// request, so the retry wrapper may replay it on a fresh Layer
	// (never a raw-authoritative one, see sendRawWins).
	if c.layer.dead.Load() {
		// USK-1229 review F-2: the receive loop ended; nothing would read
		// this request's response. Nothing has been written, so the retry
		// wrapper may replay it on a fresh Layer.
		return fmt.Errorf("http1: send request: %w", &StaleUpstreamError{
			Underlying: errUpstreamDead,
			ReplaySafe: !env.RawWins() && isReplaySafe(msg, opaque, "header"),
			Stage:      "header",
		})
	}
	if c.layer.retired.Load() {
		return fmt.Errorf("http1: send request: %w", &StaleUpstreamError{
			Underlying: errUpstreamRetired,
			ReplaySafe: !env.RawWins() && isReplaySafe(msg, opaque, "header"),
			Stage:      "header",
		})
	}

	rawWins := env.RawWins()
	if rawWins {
		// Before appendPending: pendingMu orders this store before
		// spawnLoopReceive's read for this Channel.
		c.rawWinsSent.Store(true)
	}

	// USK-730: register this Channel in the parent Layer's pendingQ
	// atomically with the wire write so the response FIFO matches the
	// on-wire request order. Caller (Send) holds writeMu, so this append
	// is serialized with respect to other Channels' sendRequest invocations.
	c.requestSent.Store(true)
	if c.layer != nil {
		c.layer.appendPending(c)
	}

	if rawWins {
		if msg.BodyStream != nil {
			// The verbatim bytes replace the whole request; the streamed
			// body is not read.
			defer msg.BodyStream.Close()
		}
		return c.sendRawWins(env.Raw, "request")
	}
	if msg.BodyStream != nil {
		return c.sendRequestStreamed(ctx, msg, env, opaque)
	}
	if opaque != nil && opaque.rawReq != nil {
		return c.sendRequestOpaque(msg, opaque)
	}
	return c.sendRequestSynthetic(msg)
}

func (c *channel) sendResponse(msg *envelope.HTTPMessage, env *envelope.Envelope) error {
	if msg.BodyStream != nil {
		return c.sendResponseStreamed(msg, env)
	}
	opaque, _ := env.Opaque.(*opaqueHTTP1)

	var err error
	var written writtenHead
	rawWins := env.RawWins()
	switch {
	case rawWins:
		err = c.sendRawWins(env.Raw, "response")
	case opaque != nil && opaque.rawResp != nil:
		written, err = c.sendResponseOpaque(msg, opaque)
	default:
		written, err = c.sendResponseSynthetic(msg)
	}
	if err == nil {
		c.noteResponseWritten(msg, rawWins, written)
	}
	return err
}

// writtenHead is the status-line protocol and header section a response
// was written with — what the client sees, so what decides whether the
// connection is reusable after it (USK-1470).
type writtenHead struct {
	proto   string
	headers parser.RawHeaders
}

// endsConnection reports whether a complete final response with status,
// written with head h to a request with method, makes the connection
// non-reusable: the head carries a Connection: close token or is HTTP/1.0
// without keep-alive (RFC 9112 §9.3), or the body it frames is delimited
// by the connection close (RFC 9112 §6.3 rule 8). A zero head (nothing
// evaluated) never does.
func (h writtenHead) endsConnection(status int, method string) bool {
	if h.proto == "" {
		return false
	}
	if parser.ShouldClose(h.headers, h.proto) {
		return true
	}
	return parser.ResponseFraming(h.headers, h.proto, status, method).CloseDelimited
}

// pairedRequestMethod returns the method of the request this Receive
// Channel sent, or "" when none was sent yet (USK-1229 review F-1).
func (c *channel) pairedRequestMethod() string {
	if p := c.requestMethod.Load(); p != nil {
		return *p
	}
	return ""
}

// noteResponseWritten records, for the USK-1229 keep-alive rule, what a
// successfully written response did for this exchange. A raw-authoritative
// response is treated as final: the plugin owns its bytes, so its head is
// not evaluated (written is zero). For any other final response (101
// excluded), written — the head as sent — decides whether the connection ends
// after it (USK-1470).
func (c *channel) noteResponseWritten(msg *envelope.HTTPMessage, rawWins bool, written writtenHead) {
	if hasAnomalyType(msg.Anomalies, envelope.AnomalyTruncatedBody) {
		c.responseIncomplete.Store(true)
	}
	if rawWins || msg.Status >= 200 || msg.Status == 101 {
		c.finalResponseSent.Store(true)
	}
	if !rawWins && msg.Status >= 200 && written.endsConnection(msg.Status, c.ctxTmpl.RequestMethod) {
		c.closeAfterResponse.Store(true)
	}
}

// exchangeUnanswered reports whether this Send-direction exchange delivered
// its request but did not write a complete final response (USK-1229). The
// Layer must then not parse another request on the connection: HTTP/1.1
// answers in request order (RFC 9112 §9.3), so a later response would be
// taken as the answer to this request. Read only after termDone.
func (c *channel) exchangeUnanswered() bool {
	if !c.requestDelivered.Load() {
		return false
	}
	return !c.finalResponseSent.Load() || c.responseIncomplete.Load()
}

func hasAnomalyType(anomalies []envelope.Anomaly, typ envelope.AnomalyType) bool {
	for _, a := range anomalies {
		if a.Type == typ {
			return true
		}
	}
	return false
}

// responseEndErr returns the error that ends the exchange once a buffered
// response is delivered, with anomalies updated: a body over max_body_size
// (USK-1486; assembleResponseBody added BodyTooLarge — the client-facing
// Send withholds the response) or an upstream that closed the connection
// mid-body (USK-1229; AnomalyTruncatedBody is appended — the client gets
// exactly the bytes received). nil when the body ended normally.
func responseEndErr(parserBody io.Reader, anomalies []envelope.Anomaly) ([]envelope.Anomaly, *layer.StreamError) {
	if hasAnomalyType(anomalies, envelope.AnomalyBodyTooLarge) {
		return anomalies, bodyTooLargeStreamError()
	}
	if a, ok := bodyTruncationAnomaly(parserBody); ok {
		return append(anomalies, a), &layer.StreamError{
			Code:   layer.ErrorAborted,
			Reason: "http1: upstream closed the connection mid-body",
		}
	}
	return anomalies, nil
}

// bodyTruncationAnomaly returns the AnomalyTruncatedBody anomaly when the
// drained parser body reader reports the connection ended mid-body
// (USK-1229).
func bodyTruncationAnomaly(parserBody io.Reader) (envelope.Anomaly, bool) {
	tp, ok := parserBody.(parser.BodyTruncationProvider)
	if !ok {
		return envelope.Anomaly{}, false
	}
	truncated, detail := tp.BodyTruncated()
	if !truncated {
		return envelope.Anomaly{}, false
	}
	return envelope.Anomaly{Type: envelope.AnomalyTruncatedBody, Detail: detail}, true
}

// --- Send Path 0: raw wins (RFC-001 §9.3 D4) ---

// sendRawWins writes a raw-authoritative envelope's Raw to the wire exactly
// as given (USK-1079): no framing fix-up, no Content-Length /
// Transfer-Encoding rewrite, no header patch — the plugin that assigned
// msg["raw"] owns every byte, including malformed or multi-message
// payloads (smuggling tests, RFC-001 §1.4 / §4.2). Message is ignored.
// Caller holds writeMu.
//
// A stale-conn write failure on the request side surfaces as a
// *StaleUpstreamError with ReplaySafe=false regardless of method: the
// Message does not describe these bytes, and a replay could duplicate a
// smuggled request.
//
// Response framing still follows the Message: the request side's
// ctxTmpl.RequestMethod (stamped from msg.Method in sendRequest above) is
// what the receive path consults for HEAD / CONNECT body rules (RFC 9112
// §6.3), not the method in the verbatim bytes. A plugin whose raw changes
// the method (e.g. GET → HEAD) must change msg["method"] to match, or the
// response is framed as for the Message's method (USK-1079 review F-3).
func (c *channel) sendRawWins(raw []byte, kind string) error {
	if _, err := c.layer.conn.Write(raw); err != nil {
		if kind == "request" && isStaleConnErr(err) {
			err = &StaleUpstreamError{Underlying: err, ReplaySafe: false, Stage: "header"}
		}
		return fmt.Errorf("http1: send %s raw-wins: %w", kind, err)
	}
	return nil
}

// --- Send Path 1: Opaque-based (raw-first patching) ---

// opaqueSendDecision summarises the four-way classification on which the
// opaque HTTP/1.x send paths dispatch:
//
//   - useRawBody: the upstream wire was chunked-Transfer-Encoded and the
//     captured RawBody fits in MaxRawCaptureSize, so it can be re-emitted
//     verbatim (preserves chunk framing).
//   - rewriteTEToCL: the upstream wire was chunked but RawBody overflowed
//     the capture cap. We must drop Transfer-Encoding and re-stamp
//     Content-Length from the dechunked body so the wire stays internally
//     consistent. The truncation surfaces as AnomalyRawBodyTruncated on
//     the envelope.
//   - headersChanged / bodyChanged are also reported here so callers can
//     skip the zero-copy fast path when either is set.
//   - lineChanged: the Message's request line (method / path / raw_query)
//     or status line (status / status_reason) differs from the parse-time
//     snapshot, so the start line is rebuilt (USK-1148).
//   - zeroCopy: none of the above forces a re-serialization, so the
//     header section is the parser's WireHead verbatim (the complete head;
//     RawBytes is only the capped record copy, USK-1320).
//
// USK-769.
type opaqueSendDecision struct {
	headersChanged bool
	bodyChanged    bool
	useRawBody     bool
	rewriteTEToCL  bool
	lineChanged    bool
	zeroCopy       bool
}

// canZeroCopy reports whether the header section can be re-emitted as the
// parser captured it.
func (d opaqueSendDecision) canZeroCopy(rawBytes []byte) bool {
	return !d.headersChanged && !d.bodyChanged && !d.rewriteTEToCL && !d.lineChanged && len(rawBytes) > 0
}

// lineOnly reports whether the start line is the only part of the head
// that must change: no header patch and no framing rewrite. The header
// section can then be re-emitted verbatim after the rebuilt start line
// (USK-1148 review F-1).
func (d opaqueSendDecision) lineOnly() bool {
	return d.lineChanged && !d.headersChanged && !d.bodyChanged && !d.rewriteTEToCL
}

// headerSectionAfterStartLine returns the bytes of a captured head that
// follow the start line: every header line and the terminating blank line
// exactly as the wire carried them, including the forms parser.RawHeaders
// cannot reproduce (obs-fold continuations, orphan continuation lines,
// colon-less lines, bare-LF terminators). The parser reads the start line
// with bufio.Reader.ReadSlice('\n'), so its terminator is the first LF in
// raw. raw must be the complete head (WireHead), never the capped record
// copy. ok is false when raw holds no LF (a partial start line or a
// hand-built envelope without WireHead); the caller must then re-serialize.
func headerSectionAfterStartLine(raw []byte) ([]byte, bool) {
	i := bytes.IndexByte(raw, '\n')
	if i < 0 {
		return nil, false
	}
	return raw[i+1:], true
}

// opaqueRequestHead renders the header section (request line + headers +
// CRLF) an opaque request is sent with, and the body decision. It is the
// single source of truth for both channel.sendRequestOpaque and
// EncodeWireBytes, so the recorded modified variant's Raw equals the wire
// (RFC-001 §9.3 item 2).
//
// When nothing forces a re-serialization the head is rawReq.WireHead
// itself (d.zeroCopy) — the complete head as read, never the RawBytes
// record copy, which may be capped at max_raw_capture_size (USK-1320);
// callers must not mutate it. When only the request
// line changed (d.lineOnly) the head is the rebuilt line followed by the
// wire header section verbatim. Otherwise the head is
// freshly serialized from a clone of the wire headers patched toward
// msg.Headers (OWS preserved on untouched headers), with the request line
// from opaque.requestLine. opaque is never mutated, so a StaleUpstream
// replay of the same envelope renders the same bytes.
//
// On the plain-HTTP forward proxy (opaque.forwardOriginForm, USK-1117)
// the request line is origin-form (see requestLine) and Proxy-Connection /
// Proxy-Authorization are dropped on every branch: by the byte-level line
// filter (stripForwardProxyHeaders) when the wire header section is
// re-emitted — an unchanged start line is then kept verbatim from
// WireHead — and from the patched headers when the head is re-serialized,
// including a Proxy-* header an edit added. A request that needs no
// conversion (!opaque.forwardRewrite) still takes the zero-copy path.
func opaqueRequestHead(msg *envelope.HTTPMessage, opaque *opaqueHTTP1) ([]byte, opaqueSendDecision) {
	rawReq := opaque.rawReq
	method, target, lineChanged := opaque.requestLine(msg)
	d := classifyOpaqueSend(rawReq.Headers, rawReq.RawBody, rawReq.RawBodyBuffer != nil, rawReq.RawBodyTruncated,
		!kvEqual(msg.Headers, opaque.origKV), isBodyChanged(msg, opaque))
	d.lineChanged = lineChanged
	if opaque.replayReframed && !d.bodyChanged {
		d.rewriteTEToCL, d.useRawBody = true, false
	}
	if d.canZeroCopy(rawReq.WireHead) && !opaque.forwardRewrite {
		d.zeroCopy = true
		return rawReq.WireHead, d
	}
	// USK-1541: the CR / LF bytes the parser skipped before the request
	// line are emitted verbatim ahead of the start line on every branch.
	prefix, startHead := splitLeadingEmptyLines(rawReq)
	if d.lineOnly() || d.canZeroCopy(rawReq.WireHead) {
		if tail, ok := headerSectionAfterStartLine(startHead); ok {
			var buf bytes.Buffer
			buf.Write(prefix)
			if lineChanged {
				_ = serializeRequestLine(&buf, method, target, rawReq.Proto)
			} else {
				// Only the forward-proxy header filter applies: keep the
				// start line as the wire carried it.
				buf.Write(startHead[:len(startHead)-len(tail)])
			}
			if opaque.forwardOriginForm {
				tail = stripForwardProxyHeaders(tail)
			}
			buf.Write(tail)
			return buf.Bytes(), d
		}
	}
	headers := patchOpaqueHeaders(msg, opaque, rawReq.Headers, d)
	if opaque.forwardOriginForm {
		delForwardProxyHeaders(&headers)
	}
	head := parser.RawRequest{
		Method:     method,
		RequestURI: target,
		Proto:      rawReq.Proto,
		Headers:    headers,
	}
	serialized := serializeRequestHeader(&head)
	if len(prefix) == 0 {
		return serialized, d
	}
	return append(bytes.Clone(prefix), serialized...), d
}

// splitLeadingEmptyLines splits rawReq.WireHead at StartLineOffset into
// the CR / LF bytes the parser skipped before the request line (RFC 9112
// §2.2) and the head from the request line on (USK-1541). An offset
// outside WireHead (a hand-built RawRequest) yields no prefix.
func splitLeadingEmptyLines(rawReq *parser.RawRequest) (prefix, startHead []byte) {
	off := rawReq.StartLineOffset
	if off <= 0 || off > len(rawReq.WireHead) {
		return nil, rawReq.WireHead
	}
	return rawReq.WireHead[:off], rawReq.WireHead[off:]
}

// opaqueResponseHead is the response-side twin of opaqueRequestHead. It
// also returns the protocol and headers the head carries (the wire headers
// unless they were patched).
func opaqueResponseHead(msg *envelope.HTTPMessage, opaque *opaqueHTTP1) ([]byte, opaqueSendDecision, writtenHead) {
	rawResp := opaque.rawResp
	status, lineChanged := opaque.statusLine(msg)
	d := classifyOpaqueSend(rawResp.Headers, rawResp.RawBody, rawResp.RawBodyBuffer != nil, rawResp.RawBodyTruncated,
		!kvEqual(msg.Headers, opaque.origKV), isBodyChanged(msg, opaque))
	d.lineChanged = lineChanged
	wire := writtenHead{proto: rawResp.Proto, headers: rawResp.Headers}
	if d.canZeroCopy(rawResp.WireHead) {
		d.zeroCopy = true
		return rawResp.WireHead, d, wire
	}
	if d.lineOnly() {
		if tail, ok := headerSectionAfterStartLine(rawResp.WireHead); ok {
			var buf bytes.Buffer
			_ = serializeStatusLine(&buf, rawResp.Proto, status, msg.Status)
			buf.Write(tail)
			return buf.Bytes(), d, wire
		}
	}
	head := parser.RawResponse{
		Proto:      rawResp.Proto,
		StatusCode: msg.Status,
		Status:     status,
		Headers:    patchOpaqueHeaders(msg, opaque, rawResp.Headers, d),
	}
	return serializeResponseHeader(&head), d, writtenHead{proto: head.Proto, headers: head.Headers}
}

// patchOpaqueHeaders returns a copy of the wire headers with the header
// patch and the TE→CL rewrite applied as d requires. wire is not mutated.
func patchOpaqueHeaders(msg *envelope.HTTPMessage, opaque *opaqueHTTP1, wire parser.RawHeaders, d opaqueSendDecision) parser.RawHeaders {
	headers := wire.Clone()
	if d.headersChanged {
		headers = applyHeaderPatch(opaque.origKV, msg.Headers, headers)
	}
	if d.bodyChanged || d.rewriteTEToCL {
		applyTEToCLRewrite(&headers, msg)
	}
	return headers
}

// classifyOpaqueSend computes the decision for a request/response opaque send.
// The wire chunked check is shared via parser.IsChunked.
//
// USK-772: rawBodyBuffered signals that the on-wire body was captured to a
// disk-backed bodybuf because it crossed the spill threshold. The chunked
// passthrough path streams from the buffer instead of copying memory bytes —
// see writeOpaqueBody.
func classifyOpaqueSend(headers parser.RawHeaders, rawBody []byte, rawBodyBuffered, rawBodyTruncated, headersChanged, bodyChanged bool) opaqueSendDecision {
	wireChunked := parser.IsChunked(headers)
	d := opaqueSendDecision{
		headersChanged: headersChanged,
		bodyChanged:    bodyChanged,
	}
	if !bodyChanged && wireChunked {
		if rawBodyTruncated {
			d.rewriteTEToCL = true
		} else if len(rawBody) > 0 || rawBodyBuffered {
			d.useRawBody = true
		}
	}
	return d
}

// applyTEToCLRewrite drops Transfer-Encoding and re-stamps Content-Length on
// rawHeaders based on msg's body. Used by the bodyChanged and
// rewriteTEToCL paths in the opaque send branches.
func applyTEToCLRewrite(rawHeaders *parser.RawHeaders, msg *envelope.HTTPMessage) {
	rawHeaders.Del("Transfer-Encoding")
	switch {
	case msg.Body != nil:
		rawHeaders.Set("Content-Length", strconv.Itoa(len(msg.Body)))
	case msg.BodyBuffer != nil:
		rawHeaders.Set("Content-Length", strconv.FormatInt(msg.BodyBuffer.Len(), 10))
	default:
		rawHeaders.Set("Content-Length", "0")
	}
}

func (c *channel) sendRequestOpaque(msg *envelope.HTTPMessage, opaque *opaqueHTTP1) error {
	rawReq := opaque.rawReq
	head, d := opaqueRequestHead(msg, opaque)

	// The head is header-only; the body flows through writeOpaqueBody
	// separately. The header Write may hit EPIPE/ECONNRESET in the USK-999
	// race window (server FIN between HealthCheck and Write) — wrapStaleErr
	// converts the error into *StaleUpstreamError so the proxybuild retry
	// wrapper can replay on a fresh upstream Layer.
	if _, err := c.layer.conn.Write(head); err != nil {
		what := "send request"
		if d.zeroCopy {
			what = "send request raw"
		}
		return fmt.Errorf("http1: %s: %w", what, wrapStaleErr(err, msg, opaque, "header"))
	}
	if err := c.writeOpaqueBody(msg, rawReq.RawBody, rawReq.RawBodyBuffer, d.useRawBody, "request"); err != nil {
		c.layer.markDead("request body write failed mid-send", err)
		return wrapSendBodyStaleErr(err, msg, opaque)
	}
	return nil
}

func (c *channel) sendResponseOpaque(msg *envelope.HTTPMessage, opaque *opaqueHTTP1) (writtenHead, error) {
	rawResp := opaque.rawResp
	head, d, written := opaqueResponseHead(msg, opaque)
	if _, err := c.layer.conn.Write(head); err != nil {
		what := "send response"
		if d.zeroCopy {
			what = "send response raw"
		}
		return writtenHead{}, fmt.Errorf("http1: %s: %w", what, err)
	}
	return written, c.writeOpaqueBody(msg, rawResp.RawBody, rawResp.RawBodyBuffer, d.useRawBody, "response")
}

// writeOpaqueBody writes either the on-wire RawBody (preserving chunk
// framing) or the dechunked semantic body via writeBody. When rawBodyBuffer
// is non-nil and useRawBody is true, the body is streamed from the disk-
// backed buffer via io.Copy; the in-memory rawBody is preferred otherwise.
// kind is "request" or "response" — used purely for error wrapping.
//
// USK-772: rawBodyBuffer streaming preserves byte-level wire fidelity for
// chunked bodies that exceeded MaxRawCaptureSize. The body cap (MaxBodySize)
// already bounded what was captured; the relay path itself does not apply
// further truncation.
func (c *channel) writeOpaqueBody(msg *envelope.HTTPMessage, rawBody []byte, rawBodyBuffer *bodybuf.BodyBuffer, useRawBody bool, kind string) error {
	if useRawBody {
		if rawBodyBuffer != nil {
			r, err := rawBodyBuffer.Reader()
			if err != nil {
				return fmt.Errorf("http1: open %s raw body buffer: %w", kind, err)
			}
			defer r.Close()
			if _, err := io.Copy(c.layer.conn, r); err != nil {
				return fmt.Errorf("http1: send %s raw body: %w", kind, err)
			}
			return nil
		}
		if _, err := c.layer.conn.Write(rawBody); err != nil {
			return fmt.Errorf("http1: send %s raw body: %w", kind, err)
		}
		return nil
	}
	return c.writeBody(msg)
}

// --- Send Path 2: Synthetic (no Opaque) ---

// syntheticRequestHead is the request-line and header section a synthetic
// send of msg writes: the request-target from syntheticRequestTarget, the
// method verbatim (an empty method is not defaulted), msg.Headers in order
// and Content-Length stamped from Body / BodyBuffer when absent. Both
// sendRequestSynthetic and EncodeWireBytes build from it, so the bytes an
// MCP producer records for a synthetic request are the bytes sent.
func syntheticRequestHead(msg *envelope.HTTPMessage) ([]byte, error) {
	var buf bytes.Buffer
	if err := serializeRequestLine(&buf, msg.Method, syntheticRequestTarget(msg), syntheticRequestProto(msg)); err != nil {
		return nil, fmt.Errorf("http1: synthetic request line: %w", err)
	}
	headers := kvToRawHeaders(msg.Headers)
	if headers.Get("Content-Length") == "" {
		switch {
		case msg.Body != nil:
			headers.Set("Content-Length", strconv.Itoa(len(msg.Body)))
		case msg.BodyBuffer != nil:
			headers.Set("Content-Length", strconv.FormatInt(msg.BodyBuffer.Len(), 10))
		}
	}
	if err := serializeHeaders(&buf, headers); err != nil {
		return nil, fmt.Errorf("http1: synthetic request headers: %w", err)
	}
	return buf.Bytes(), nil
}

func (c *channel) sendRequestSynthetic(msg *envelope.HTTPMessage) error {
	head, err := syntheticRequestHead(msg)
	if err != nil {
		return fmt.Errorf("http1: send %w", err)
	}

	if _, err := c.layer.conn.Write(head); err != nil {
		// USK-999: synthetic request path is structurally header-only
		// at this Write (body follows via writeBody). The error map for
		// the EPIPE race is identical to the opaque path.
		return fmt.Errorf("http1: send synthetic request: %w", wrapStaleErr(err, msg, nil, "header"))
	}

	if err := c.writeBody(msg); err != nil {
		c.layer.markDead("request body write failed mid-send", err)
		return wrapSendBodyStaleErr(err, msg, nil)
	}
	return nil
}

func (c *channel) sendResponseSynthetic(msg *envelope.HTTPMessage) (writtenHead, error) {
	var buf bytes.Buffer

	status := fmt.Sprintf("%d %s", msg.Status, msg.StatusReason)
	if msg.StatusReason == "" {
		text := statusText(msg.Status)
		if text == "" {
			text = "Unknown"
		}
		status = fmt.Sprintf("%d %s", msg.Status, text)
	}
	if err := serializeStatusLine(&buf, "HTTP/1.1", status, msg.Status); err != nil {
		return writtenHead{}, fmt.Errorf("http1: send synthetic status line: %w", err)
	}

	headers := kvToRawHeaders(msg.Headers)
	if headers.Get("Content-Length") == "" {
		switch {
		case msg.Body != nil:
			headers.Set("Content-Length", strconv.Itoa(len(msg.Body)))
		case msg.BodyBuffer != nil:
			headers.Set("Content-Length", strconv.FormatInt(msg.BodyBuffer.Len(), 10))
		}
	}

	if err := serializeHeaders(&buf, headers); err != nil {
		return writtenHead{}, fmt.Errorf("http1: send synthetic response headers: %w", err)
	}

	if _, err := c.layer.conn.Write(buf.Bytes()); err != nil {
		return writtenHead{}, fmt.Errorf("http1: send synthetic response: %w", err)
	}

	return writtenHead{proto: "HTTP/1.1", headers: headers}, c.writeBody(msg)
}

// --- Helpers (unchanged from pre-refactor; preserved as channel methods or
// package functions where they were before). ---

func (c *channel) writeBody(msg *envelope.HTTPMessage) error {
	if msg.Body != nil {
		if _, err := c.layer.conn.Write(msg.Body); err != nil {
			return fmt.Errorf("http1: write body: %w", err)
		}
		return nil
	}
	if msg.BodyBuffer != nil {
		r, err := msg.BodyBuffer.Reader()
		if err != nil {
			return fmt.Errorf("http1: open body buffer: %w", err)
		}
		defer r.Close()
		if _, err := io.Copy(c.layer.conn, r); err != nil {
			return fmt.Errorf("http1: write body buffer: %w", err)
		}
	}
	return nil
}

// readBodyWithThreshold reads r into memory, or into a BodyBuffer file
// past spillThreshold. parserBody is the parser body reader r reads from
// (r itself, or behind a probe's prefix): a read error it flagged as a cut
// (bodyEndedOrCut; USK-1412) ends the body with the bytes received. nil
// parserBody treats only io.EOF / io.ErrUnexpectedEOF as the end. A body
// over maxBody yields a *bodyTooLargeError holding its leading maxBody
// bytes (USK-1422).
func readBodyWithThreshold(r, parserBody io.Reader, spillDir string, spillThreshold, maxBody int64) (*bodybuf.BodyBuffer, []byte, error) {
	if r == nil {
		return nil, nil, nil
	}
	if spillThreshold <= 0 {
		spillThreshold = config.DefaultBodySpillThreshold
	}
	if maxBody <= 0 {
		maxBody = config.MaxBodySize
	}
	// A body that ends before the in-memory read fills is returned as is,
	// so that read must not outrun maxBody: past it, a body between
	// maxBody and the threshold would escape the limit (USK-1422 review
	// F-1). maxBody+1 bytes read then proves the overflow below.
	spillThreshold = min(spillThreshold, maxBody)

	scratch := make([]byte, spillThreshold+1)
	n, readErr := io.ReadFull(r, scratch)

	if readErr != nil && bodyEndedOrCut(parserBody, readErr) {
		if n == 0 {
			return nil, []byte{}, nil
		}
		out := make([]byte, n)
		copy(out, scratch[:n])
		return nil, out, nil
	}
	if readErr != nil {
		return nil, nil, fmt.Errorf("http1: read body: %w", readErr)
	}
	if int64(n) > maxBody {
		// spillThreshold == maxBody: the in-memory read already proved
		// the overflow (USK-1422). Keep only the leading maxBody bytes.
		return nil, nil, &bodyTooLargeError{body: append([]byte(nil), scratch[:maxBody]...), max: maxBody}
	}

	bb, err := bodybuf.NewFile(spillDir, config.BodySpillPrefix, maxBody)
	if err != nil {
		return nil, nil, fmt.Errorf("http1: create body file: %w", err)
	}
	if _, werr := bb.Write(scratch[:n]); werr != nil {
		_ = bb.Release()
		return nil, nil, fmt.Errorf("http1: write body: %w", werr)
	}
	// USK-1422: bb never receives a byte past maxBody, so a body over the
	// limit keeps its leading maxBody bytes (bodybuf would discard the
	// whole file on an over-cap write).
	if err := fillCapped(bb, r, parserBody, maxBody); err != nil {
		var tooLarge *bodyTooLargeError
		if !errors.As(err, &tooLarge) {
			_ = bb.Release()
		}
		return nil, nil, err
	}
	return bb, nil, nil
}

// parseRequestURI splits an HTTP/1.x request-target into the wire-form path,
// the raw query and the authority (USK-1139). The path is returned exactly as
// the client wrote it — percent-encoding is never decoded — split at the
// first '?', the same rule the HTTP/2 assembler applies to :path, so
// HTTPMessage.Path means the same thing on both protocols (MITM Principles
// 1 and 3). As on HTTP/2, a bare trailing '?' is not distinguishable from
// no query afterwards (RFC-001 §11 accepted residual).
//
//   - origin-form ("/p?q"): split at the first '?'.
//   - absolute-form ("http://h/p?q", RFC 9112 §3.2.2): the authority comes
//     from net/url applied to "scheme://authority" only (so a path net/url
//     rejects, such as "%zz", cannot lose the authority); the raw remainder
//     is split at the first '?'. The Host header still wins when present.
//   - asterisk-form ("*"): unchanged.
//   - anything else (authority-form, garbage): the pre-USK-1139 net/url
//     fallback, unchanged.
func parseRequestURI(requestURI string, headers parser.RawHeaders) (path, rawQuery, authority string) {
	authority = headers.Get("Host")

	if requestURI == "*" {
		return "*", "", authority
	}

	if strings.HasPrefix(requestURI, "/") {
		path, rawQuery = splitWireTarget(requestURI)
		return path, rawQuery, authority
	}

	if i := strings.Index(requestURI, "://"); i > 0 && isURIScheme(requestURI[:i]) {
		afterScheme := requestURI[i+3:]
		end := strings.IndexAny(afterScheme, "/?")
		if end < 0 {
			end = len(afterScheme)
		}
		if u, err := url.ParseRequestURI(requestURI[:i+3] + afterScheme[:end]); err == nil {
			path, rawQuery = splitWireTarget(afterScheme[end:])
			if u.Host != "" && authority == "" {
				authority = u.Host
			}
			return path, rawQuery, authority
		}
	}

	u, err := url.ParseRequestURI(requestURI)
	if err != nil {
		return requestURI, "", authority
	}

	path = u.Path
	rawQuery = u.RawQuery

	if u.Host != "" && authority == "" {
		authority = u.Host
	}

	return path, rawQuery, authority
}

// splitWireTarget splits a wire request-target remainder at the first '?'.
func splitWireTarget(s string) (path, rawQuery string) {
	if i := strings.IndexByte(s, '?'); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// isURIScheme reports whether s is an RFC 3986 §3.1 scheme
// (ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )).
func isURIScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z':
		case i > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return s != ""
}

func extractStatusReason(status string) string {
	if idx := strings.IndexByte(status, ' '); idx >= 0 {
		return status[idx+1:]
	}
	return ""
}

func rawHeadersToKV(raw parser.RawHeaders) []envelope.KeyValue {
	kv := make([]envelope.KeyValue, len(raw))
	for i, h := range raw {
		kv[i] = envelope.KeyValue{Name: h.Name, Value: h.Value}
	}
	return kv
}

func kvToRawHeaders(kv []envelope.KeyValue) parser.RawHeaders {
	raw := make(parser.RawHeaders, len(kv))
	for i, h := range kv {
		raw[i] = parser.RawHeader{Name: h.Name, Value: h.Value}
	}
	return raw
}

func cloneKV(kv []envelope.KeyValue) []envelope.KeyValue {
	if kv == nil {
		return nil
	}
	out := make([]envelope.KeyValue, len(kv))
	copy(out, kv)
	return out
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func kvEqual(a, b []envelope.KeyValue) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Value != b[i].Value {
			return false
		}
	}
	return true
}

func isBodyChanged(msg *envelope.HTTPMessage, opaque *opaqueHTTP1) bool {
	if msg.BodyBuffer != opaque.origBodyBuffer {
		return true
	}
	if opaque.origBodyBuffer != nil {
		return msg.Body != nil
	}
	if msg.Body == nil && opaque.origBody == nil {
		return false
	}
	if opaque.origBody == nil {
		return true
	}
	if msg.Body == nil {
		return true
	}
	return !bytes.Equal(msg.Body, opaque.origBody)
}

func convertAnomalies(parserAnomalies []parser.Anomaly) []envelope.Anomaly {
	if len(parserAnomalies) == 0 {
		return nil
	}
	anomalies := make([]envelope.Anomaly, len(parserAnomalies))
	for i, a := range parserAnomalies {
		anomalies[i] = envelope.Anomaly{
			Type:   envelope.AnomalyType(a.Type),
			Detail: a.Detail,
		}
	}
	return anomalies
}

func extractTrailers(parserBody io.Reader) ([]envelope.KeyValue, []envelope.Anomaly) {
	tp, ok := parserBody.(parser.TrailerProvider)
	if !ok {
		return nil, nil
	}
	var trailers []envelope.KeyValue
	if raw := tp.Trailers(); len(raw) > 0 {
		trailers = rawHeadersToKV(raw)
	}
	anomalies := convertAnomalies(tp.TrailerAnomalies())
	return trailers, anomalies
}

// extractRawBody returns the on-wire body bytes captured by the parser body
// reader (chunked framing for chunked TE, identity bytes otherwise). The
// second return value is the disk-backed bodybuf when the body crossed the
// spill threshold (USK-772), nil otherwise. The third return value is true
// when capture was capped at the absolute byte cap.
//
// USK-769: opaque pass-through send paths use these bytes to re-emit the
// body verbatim, satisfying RFC-001 §3.1 (wire-observed raw bytes must not
// be destroyed or modified). For bodies whose reader does not implement
// RawBodyProvider (e.g. legacy test fixtures), returns (nil, nil, false).
func extractRawBody(parserBody io.Reader) ([]byte, *bodybuf.BodyBuffer, bool) {
	rp, ok := parserBody.(parser.RawBodyProvider)
	if !ok {
		return nil, nil, false
	}
	return rp.RawBody(), rp.RawBodyBuffer(), rp.RawBodyTruncated()
}

// releaseOrphanRawBodyBuffer is the error-path companion of extractRawBody:
// it pulls the disk-backed bodybuf off the parser body reader (if any) and
// Releases it. Used when the dechunked-body assembler errors before
// extractRawBody runs — without this the spill file would only be reaped on
// the next-process startup orphan sweep.
//
// USK-772.
func releaseOrphanRawBodyBuffer(parserBody io.Reader) {
	if parserBody == nil {
		return
	}
	rp, ok := parserBody.(parser.RawBodyProvider)
	if !ok {
		return
	}
	if buf := rp.RawBodyBuffer(); buf != nil {
		_ = buf.Release()
	}
}

// configureRawBodySpill installs USK-772 disk-spill on the parser body
// reader (when it satisfies the optional rawBodySpiller interface), so the
// captured RawBody can survive bodies larger than MaxRawCaptureSize. Body
// readers backed by *parser.dechunkedReader / *parser.identityBodyReader
// (the production paths) implement the interface; legacy test fixtures may
// not, in which case this is a no-op.
func configureRawBodySpill(parserBody io.Reader, opts bodyOpts) {
	if parserBody == nil {
		return
	}
	type rawBodySpiller interface {
		EnableRawBodySpill(dir, prefix string, threshold, maxSize int64)
	}
	sp, ok := parserBody.(rawBodySpiller)
	if !ok {
		return
	}
	threshold := opts.spillThreshold
	if threshold <= 0 {
		threshold = config.DefaultBodySpillThreshold
	}
	maxSize := opts.maxBody
	if maxSize <= 0 {
		maxSize = config.MaxBodySize
	}
	// rawSpillPrefix is distinct from BodySpillPrefix so analysts (and
	// orphan-sweep observers) can tell apart dechunked-body spill files
	// (yorishiro-body-*) from raw-body spill files (yorishiro-body-*-raw).
	// The prefix bodybuf appends "-*" to is "yorishiro-body-raw-" so the
	// generated name is e.g. "yorishiro-body-raw-12345678". Both spill
	// types share the BodySpillPrefix substring "yorishiro-body-" so the
	// orphan sweep (config.SweepOrphanBodyFiles) cleans both without code
	// changes — verified in TestSweepOrphanBodyFiles_RawSpillPrefix.
	sp.EnableRawBodySpill(opts.spillDir, config.BodySpillPrefix+"raw-", threshold, maxSize)
}

// concatWireBytes returns the full wire snapshot of an HTTP/1.x message:
// the header section bytes captured by the parser concatenated with the
// on-wire body bytes (chunk framing for chunked TE, identity bytes
// otherwise). Returns headerBytes verbatim (no allocation) when bodyBytes
// is empty.
//
// USK-773: this is the projection point that promotes Envelope.Raw from
// "header section only" to "complete wire bytes" so Flow Store / WebUI /
// `query` MCP tool consumers see chunked frames + trailers + extensions.
func concatWireBytes(headerBytes, bodyBytes []byte) []byte {
	if len(bodyBytes) == 0 {
		return headerBytes
	}
	out := make([]byte, 0, len(headerBytes)+len(bodyBytes))
	out = append(out, headerBytes...)
	out = append(out, bodyBytes...)
	return out
}

// drainBody reads a message body into memory or a spilled
// BodyBuffer (readBodyWithThreshold), continuing behind a BufferUpTo probe
// when there is one. On error a probe's spilled copy is released, except
// that a *bodyTooLargeError (USK-1422) holds it.
func (c *channel) drainBody(r io.Reader, probe *probedBody) (*bodybuf.BodyBuffer, []byte, error) {
	switch {
	case probe == nil:
		return readBodyWithThreshold(r, r, c.bodyOpts.spillDir, c.bodyOpts.spillThreshold, c.bodyOpts.maxBody)
	case probe.ended:
		return probe.bb, probe.body, nil
	case probe.bb != nil:
		bb := probe.bb
		if err := fillCapped(bb, r, r, c.maxBodySize()); err != nil {
			var tooLarge *bodyTooLargeError
			if !errors.As(err, &tooLarge) {
				_ = bb.Release()
			}
			return nil, nil, err
		}
		return bb, nil, nil
	default:
		return readBodyWithThreshold(io.MultiReader(bytes.NewReader(probe.body), r), r,
			c.bodyOpts.spillDir, c.bodyOpts.spillThreshold, c.bodyOpts.maxBody)
	}
}

// assembleResponseBody drains the body, configures USK-772 disk-spill, and
// returns the dechunked-body BodyBuffer/bytes plus the anomalies and
// trailers that the caller must merge into the resulting HTTPMessage.
//
// Pulled out of parseResponse to keep that function under the
// gocyclo threshold (15) — the body extraction + anomaly accumulation
// is a single logical concern.
//
// probe holds body bytes already read from rawResp.Body by a USK-1409
// BufferUpTo probe (nil when none). When the probe reached the body's end
// it is the body as is; otherwise the rest of the body is read behind it.
func (c *channel) assembleResponseBody(rawResp *parser.RawResponse, probe *probedBody) (*bodybuf.BodyBuffer, []byte, []envelope.Anomaly, []envelope.KeyValue, error) {
	// USK-772: configure raw-body disk-spill on the parser body reader before
	// drain. See parseRequest for rationale.
	configureRawBodySpill(rawResp.Body, c.bodyOpts)

	bb, body, err := c.drainBody(rawResp.Body, probe)
	var tooLarge *bodyTooLargeError
	if errors.As(err, &tooLarge) {
		// USK-1486: a buffered response over max_body_size is emitted with
		// its leading max_body_size bytes (the buffer moves to the
		// message) and the raw bytes read so far, so it is recorded; the
		// exchange then ends with the internal error (responseEndErr).
		bb, body, err = tooLarge.bb, tooLarge.body, nil
	}
	if err != nil {
		// USK-772: same rationale as parseRequest — release any spilled
		// raw-body temp file the parser sink had already promoted before
		// readBodyWithThreshold tripped its cap.
		releaseOrphanRawBodyBuffer(rawResp.Body)
		return nil, nil, nil, nil, fmt.Errorf("http1: read response body: %w", err)
	}

	// USK-769: populate RawBody from the body reader's RawBodyProvider after
	// drain. USK-772: capture RawBodyBuffer when the on-wire body crossed
	// the spill threshold.
	rawResp.RawBody, rawResp.RawBodyBuffer, rawResp.RawBodyTruncated = extractRawBody(rawResp.Body)

	var anomalies []envelope.Anomaly
	if tooLarge != nil {
		anomalies = append(anomalies, tooLarge.anomaly())
	}
	if rawResp.RawBodyTruncated {
		cap := capForTruncationDetail(c.bodyOpts, rawResp.RawBodyBuffer != nil)
		anomalies = append(anomalies, envelope.Anomaly{
			Type:   envelope.AnomalyRawBodyTruncated,
			Detail: fmt.Sprintf("RawBody capped at %d bytes", cap),
		})
	}
	if tooLarge != nil {
		// The body did not end: there are no trailers to read.
		return bb, body, anomalies, nil, nil
	}
	trailers, trailerAnomalies := extractTrailers(rawResp.Body)
	anomalies = append(anomalies, trailerAnomalies...)
	return bb, body, anomalies, trailers, nil
}

// advanceResponseSequence applies the USK-721 1xx-aware sequence accounting
// for the next response on this Channel and returns the Sequence to emit.
// USK-730: 101 Switching Protocols is excluded from "informational" because
// it is the final HTTP message on the wire.
func (c *channel) advanceResponseSequence(statusCode int) (emitSeq int, isInformational bool) {
	isInformational = statusCode >= 100 && statusCode < 200 && statusCode != 101
	if c.priorRespWasInformational {
		c.sequence++
	}
	emitSeq = c.sequence + 1
	c.priorRespWasInformational = isInformational
	return emitSeq, isInformational
}

// concatRawWireBytes assembles the in-memory portion of Envelope.Raw for an
// HTTP/1.x message. When the body was disk-spilled (rawBodyBuffer non-nil),
// only the header section bytes are kept in Raw and the body section lives
// in Envelope.RawBuffer; Envelope.WireBytes(ctx) stitches the two for
// callers that want the full wire snapshot.
//
// USK-772: introduced to express the memory/disk split for Raw vs RawBuffer.
// See concatWireBytes for the memory-only path.
func concatRawWireBytes(headerBytes, bodyBytes []byte, rawBodyBuffer *bodybuf.BodyBuffer) []byte {
	if rawBodyBuffer != nil {
		// Disk-spill path: keep just the header section in Raw; WireBytes
		// concatenates Raw with RawBuffer.Bytes(ctx) on demand.
		out := make([]byte, len(headerBytes))
		copy(out, headerBytes)
		return out
	}
	return concatWireBytes(headerBytes, bodyBytes)
}

// capForTruncationDetail returns the byte cap that a truncation anomaly
// detail string should reference. The value depends on whether the capture
// path was memory-only (the per-Layer maxRawCapture, falling back to
// parser.MaxRawCaptureSize) or disk-spill (MaxBodySize). Reading from the
// per-Layer cap keeps the anomaly Detail accurate when the operator has
// reconfigured the knob via WithMaxRawCaptureSize / Config.MaxRawCaptureSize.
func capForTruncationDetail(opts bodyOpts, spilled bool) int64 {
	if !spilled {
		if opts.maxRawCapture > 0 {
			return opts.maxRawCapture
		}
		return int64(parser.MaxRawCaptureSize)
	}
	if opts.maxBody > 0 {
		return opts.maxBody
	}
	return config.MaxBodySize
}
