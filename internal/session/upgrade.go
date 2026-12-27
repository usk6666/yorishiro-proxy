package session

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// UpgradeKind identifies which protocol upgrade was observed mid-Pipeline.
//
// The empty string is a valid zero-value meaning "no upgrade observed".
type UpgradeKind string

const (
	// UpgradeWS marks an HTTP→WebSocket Upgrade (RFC 6455). Both the
	// client side and the upstream side swap to ws.Layer over the
	// HTTP/1.x detached byte stream.
	UpgradeWS UpgradeKind = "ws"
	// UpgradeWSOverH2 marks an RFC 8441 extended-CONNECT → WebSocket
	// transition over an HTTP/2 stream. Only the affected stream swaps
	// (per-stream sub-stack overlay, RFC-001 §3.4.1); sibling streams
	// on the same h2 connection continue with standard h2 framing.
	// The client and upstream Layers remain *http2.Layer at the
	// connection level — the swap installs ws.Layer pairs in h2 mode
	// on the per-stream sub-stack. Distinct from UpgradeWS so the
	// orchestrator can dispatch to runUpgradeWSOverH2 instead of
	// runUpgradeWS (which detaches the entire HTTP/1.x connection).
	UpgradeWSOverH2 UpgradeKind = "ws-h2"
	// UpgradeSSE marks an HTTP→Server-Sent-Events response (text/event-stream).
	// Only the upstream side swaps; the client side keeps its http1.Layer
	// because the response body is server-to-client only (RFC 8895, RFC-001
	// N7 D-U3).
	UpgradeSSE UpgradeKind = "sse"
	// UpgradeSSEOverH2 marks a Server-Sent-Events response carried over an
	// HTTP/2 stream (Content-Type: text/event-stream, status 2xx, on a
	// stream whose pseudo-header :scheme is "https" or "http"; the
	// orchestrator inspects HTTPMessage.HTTPVersion at trySetPending time
	// to discriminate this from h1 SSE — USK-888).
	//
	// Only the affected stream swaps (per-stream sub-stack overlay,
	// RFC-001 §3.4.1); sibling streams on the same h2 connection continue
	// with standard HTTP/2 framing. The connection-level Layers remain
	// *http2.Layer; the swap installs an sse.Channel adapter on the
	// upstream side of the per-stream sub-stack only (SSE is half-duplex
	// server→client per RFC 8895 §6, so the client side has no upstream-
	// direction byte stream that needs framing). Distinct from UpgradeSSE
	// so the orchestrator can dispatch to runUpgradeSSEOverH2 instead of
	// runUpgradeSSE (which detaches an entire HTTP/1.x connection).
	UpgradeSSEOverH2 UpgradeKind = "sse-h2"
	// UpgradeConnectTunnel marks an HTTP/1.x CONNECT request answered with
	// a 2xx (RFC 9110 §9.3.6): the client tunnels through an upstream
	// proxy that yorishiro relays as HTTP/1.x. Both sides swap to
	// bytechunk Layers over the detached HTTP/1.x byte streams and the
	// tunnel is relayed (and recorded) as raw bytes (USK-1504).
	UpgradeConnectTunnel UpgradeKind = "connect"
)

// ErrUpgradePending is the sentinel returned by clientToUpstream /
// upstreamToClient when an UpgradeNotice has been latched. RunStackSession
// detects this via errors.Is to distinguish upgrade-driven session exit
// from genuine errors / EOF.
//
// ErrUpgradePending must NOT cascade as a "real" error: clientToUpstream's
// upstream-Close defer skips it (see session.go), and RunStackSession's
// OnComplete wrapper suppresses the first session's OnComplete callback
// when this sentinel is observed.
var ErrUpgradePending = errors.New("session: upgrade pending")

// UpgradeNotice is the session-scoped state machine the UpgradeStep mutates
// when it observes an HTTP→WS Upgrade or HTTP→SSE response. It is plumbed
// through the request context (mirroring pipeline.withSnapshot) so the Step
// can update it without the Pipeline knowing about the session.
//
// All accessors are mutex-guarded (sync.Mutex; Set/Pending are infrequent
// per RFC-001 N7 — at most a handful of calls per upgraded session).
type UpgradeNotice struct {
	mu              sync.Mutex
	seenSendUpgrade bool // saw a Send envelope carrying Upgrade: websocket + Connection: upgrade (HTTP/1.1)
	// seenSendUpgradeH2 is set when UpgradeStep observes a Send envelope
	// shaped like RFC 8441 extended CONNECT (Method=="CONNECT" +
	// ConnectProtocol=="websocket"). Tracked independently from
	// seenSendUpgrade so the Receive-side trigger can pick the right
	// UpgradeKind without re-inspecting the request.
	seenSendUpgradeH2 bool
	pending           UpgradeKind // empty until the swap is required
	// upstreamCh holds the live upstream Channel at the moment the first
	// session exited with ErrUpgradePending. RunStackSession reads it back
	// to construct the post-upgrade Layer without re-dialing. Set exactly
	// once by RunSession before OnComplete fires.
	upstreamCh layer.Channel
	// sseFirstResp caches the actual SSE first response envelope captured
	// by UpgradeStep when it latches pending=UpgradeSSE. runUpgradeSSE
	// hands this to sse.Wrap together with WithSkipFirstEmit so the
	// production swap path uses real headers and Context (not a synthesized
	// placeholder) without re-recording the response post-swap.
	sseFirstResp *envelope.Envelope

	// wsUpgradeReq caches the WebSocket upgrade request envelope captured
	// when UpgradeStep observed a Send envelope shaped like an RFC 6455
	// HTTP/1.1 Upgrade request OR an RFC 8441 extended CONNECT request.
	// runUpgradeWS / runUpgradeWSOverH2 read this back to propagate the
	// connection-scoped EnvelopeContext (ConnID, ClientAddr, TargetHost,
	// TLS) and the request-line URL (UpgradePath, UpgradeQuery) onto the
	// post-swap WS Layer's per-frame envelope template. Without this, every
	// WS frame envelope emerges with an empty Context, and the
	// capture_scope evaluator in RecordStep rejects them as out-of-scope
	// because the hostname is unknown (USK-841).
	wsUpgradeReq *envelope.Envelope

	// wsExtensionHeader caches the raw wire-observed value of the
	// Sec-WebSocket-Extensions header from the upgrade response (the
	// HTTP/1.1 101 Switching Protocols response OR the HTTP/2 RFC 8441
	// extended-CONNECT 2xx response). runUpgradeWS / runUpgradeWSOverH2
	// pass this verbatim into ws.WithDeflateFromExtensionHeader so the
	// post-swap ws.Layer pair is wired with the negotiated permessage-
	// deflate (RFC 7692) parameters. Without this propagation, every
	// compressed frame observed on the wire is treated as an opaque
	// payload, leaving plugins / intercept / record with un-decoded data
	// (USK-847).
	//
	// The header value is stored as the raw string per MITM Principle #3
	// (lossless representation) — parsing into structured params happens
	// inside ws.WithDeflateFromExtensionHeader, where the canonical
	// per-protocol form already lives. Empty string means "no extension
	// header observed on the response"; downstream the Option is a no-op
	// on empty input.
	wsExtensionHeader string

	// seenSendConnect is set when UpgradeStep observes an HTTP/1.x CONNECT
	// request (USK-1504); only a 2xx answer then latches
	// UpgradeConnectTunnel.
	seenSendConnect bool
	// connectReq caches a defensive deep-clone of that CONNECT request so
	// runUpgradeConnect can reuse its StreamID and connection-scoped
	// EnvelopeContext for the tunnel's raw envelopes.
	connectReq *envelope.Envelope
	// connectRespCtx is the Context of the 2xx that latched
	// UpgradeConnectTunnel: the upstream leg's TLS snapshot for the
	// tunnel's upstream bytechunk Layer.
	connectRespCtx envelope.EnvelopeContext
}

// ConnectRequest returns the cached HTTP/1.x CONNECT request envelope, or
// nil if no CONNECT was observed on this exchange.
func (n *UpgradeNotice) ConnectRequest() *envelope.Envelope {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.connectReq
}

// markSendConnect records an HTTP/1.x CONNECT request and caches a
// deep clone of it (latch-once, like attachWSUpgradeRequest) so
// runUpgradeConnect can reuse its StreamID and connection Context.
func (n *UpgradeNotice) markSendConnect(env *envelope.Envelope) {
	if n == nil || env == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seenSendConnect = true
	if n.connectReq == nil {
		n.connectReq = cloneEnvelope(env)
	}
}

// attachConnectResponse records the Context of the latching 2xx.
func (n *UpgradeNotice) attachConnectResponse(env *envelope.Envelope) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.connectRespCtx = env.Context
}

// connectResponseContext returns the Context recorded by
// attachConnectResponse.
func (n *UpgradeNotice) connectResponseContext() envelope.EnvelopeContext {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.connectRespCtx
}

// hasSendConnect reports whether markSendConnect has been called.
func (n *UpgradeNotice) hasSendConnect() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.seenSendConnect
}

// markSendUpgrade is called by UpgradeStep when it observes a Send envelope
// that requests a WebSocket upgrade. The pending kind is NOT set yet —
// only the corresponding 101 response on the Receive side flips pending.
func (n *UpgradeNotice) markSendUpgrade() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seenSendUpgrade = true
}

// hasSendUpgrade reports whether the WS request side has been observed.
func (n *UpgradeNotice) hasSendUpgrade() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.seenSendUpgrade
}

// markSendUpgradeH2 is called by UpgradeStep when it observes a Send
// envelope shaped like RFC 8441 extended CONNECT (Method=="CONNECT" +
// ConnectProtocol=="websocket"). The pending kind is NOT set yet — only
// the matching 2xx response on the Receive side flips pending to
// UpgradeWSOverH2.
func (n *UpgradeNotice) markSendUpgradeH2() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seenSendUpgradeH2 = true
}

// hasSendUpgradeH2 reports whether the h2 extended-CONNECT request side
// has been observed.
func (n *UpgradeNotice) hasSendUpgradeH2() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.seenSendUpgradeH2
}

// trySetPending records the upgrade kind exactly once. Returns true if
// this call latched the value, false if a prior call already did. Idempotent
// from the caller's viewpoint: subsequent calls are no-ops.
func (n *UpgradeNotice) trySetPending(k UpgradeKind) (set bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending != "" {
		return false
	}
	n.pending = k
	return true
}

// Pending returns the latched UpgradeKind, or the empty string if no upgrade
// has been observed yet.
func (n *UpgradeNotice) Pending() UpgradeKind {
	if n == nil {
		return ""
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.pending
}

// attachUpstream caches the live upstream Channel at upgrade time. Called by
// RunSession after g.Wait() observed ErrUpgradePending so RunStackSession
// can reuse the wire for the post-upgrade Layer.
func (n *UpgradeNotice) attachUpstream(ch layer.Channel) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.upstreamCh = ch
}

// Upstream returns the cached upstream Channel set by attachUpstream, or nil
// if no upgrade was observed.
func (n *UpgradeNotice) Upstream() layer.Channel {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.upstreamCh
}

// attachSSEFirstResponse caches a defensive deep-clone of the first SSE
// response envelope so runUpgradeSSE can supply real headers / Context to
// sse.Wrap. Called by UpgradeStep when it latches pending=UpgradeSSE.
//
// We deep-clone because the Pipeline may mutate env.Message downstream of
// UpgradeStep (e.g. Transform Step swapping headers); the cache must
// remain stable for the post-swap consumer.
func (n *UpgradeNotice) attachSSEFirstResponse(env *envelope.Envelope) {
	if n == nil || env == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sseFirstResp = cloneEnvelope(env)
}

// attachWSUpgradeRequest caches a defensive deep-clone of the WS upgrade
// request envelope (HTTP/1.1 RFC 6455 Upgrade or HTTP/2 RFC 8441 extended
// CONNECT) so runUpgradeWS / runUpgradeWSOverH2 can propagate the
// connection-scoped EnvelopeContext (ConnID, ClientAddr, TargetHost, TLS)
// and the request-line URL (UpgradePath, UpgradeQuery) onto the post-swap
// WS Layer's per-frame envelope template.
//
// Called by UpgradeStep when it observes a WS-shaped Send envelope. Latch-
// once semantics: subsequent calls are ignored so a malformed re-send (or a
// chained upgrade — not supported) does not overwrite the original wire-
// observed context.
//
// We deep-clone because the Pipeline may mutate env.Message downstream
// (Transform Step header swap, etc.); the cache must remain stable for the
// post-swap consumer.
func (n *UpgradeNotice) attachWSUpgradeRequest(env *envelope.Envelope) {
	if n == nil || env == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.wsUpgradeReq != nil {
		return
	}
	n.wsUpgradeReq = cloneEnvelope(env)
}

// WSUpgradeRequest returns the cached WS upgrade request envelope set by
// attachWSUpgradeRequest, or nil if no WS upgrade was observed. The
// envelope's Context carries ConnID / TargetHost / TLS for the originating
// connection; the embedded *HTTPMessage carries Path / RawQuery from the
// wire-observed request line.
func (n *UpgradeNotice) WSUpgradeRequest() *envelope.Envelope {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.wsUpgradeReq
}

// attachWSExtensionHeader caches the wire-observed Sec-WebSocket-Extensions
// response header value so runUpgradeWS / runUpgradeWSOverH2 can propagate
// it (verbatim) into ws.WithDeflateFromExtensionHeader. Called by
// processUpgradeReceive immediately after each successful
// trySetPending(UpgradeWS|UpgradeWSOverH2) call.
//
// Latch-once semantics: subsequent non-empty calls are ignored so a
// re-entry under racing observation cannot overwrite the originally-
// negotiated value. An empty value is a no-op.
func (n *UpgradeNotice) attachWSExtensionHeader(value string) {
	if n == nil || value == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.wsExtensionHeader != "" {
		return
	}
	n.wsExtensionHeader = value
}

// WSExtensionHeader returns the cached Sec-WebSocket-Extensions response
// header value, or the empty string if the upgrade response did not carry
// one (or attachWSExtensionHeader was never called). The value is the raw
// wire string; callers pass it through ws.WithDeflateFromExtensionHeader
// which performs the RFC 7692 parameter parsing.
func (n *UpgradeNotice) WSExtensionHeader() string {
	if n == nil {
		return ""
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.wsExtensionHeader
}

// SSEFirstResponse returns the cached first SSE response envelope, or
// nil if attachSSEFirstResponse was never called.
func (n *UpgradeNotice) SSEFirstResponse() *envelope.Envelope {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.sseFirstResp
}

// cloneEnvelope returns a defensive deep clone of env. Message is cloned
// via its CloneMessage method; Raw is byte-copied. Opaque is dropped — the
// cached envelope is for read-only consumption, not for re-sending on the
// wire.
func cloneEnvelope(env *envelope.Envelope) *envelope.Envelope {
	if env == nil {
		return nil
	}
	out := &envelope.Envelope{
		StreamID:  env.StreamID,
		FlowID:    env.FlowID,
		Sequence:  env.Sequence,
		Direction: env.Direction,
		Protocol:  env.Protocol,
		Context:   env.Context,
	}
	if len(env.Raw) > 0 {
		out.Raw = make([]byte, len(env.Raw))
		copy(out.Raw, env.Raw)
	}
	if env.Message != nil {
		out.Message = env.Message.CloneMessage()
	}
	return out
}

// upgradeNoticeKey is the unique context key under which the UpgradeNotice
// pointer is stored. Empty struct keeps the key allocation-free.
type upgradeNoticeKey struct{}

// WithUpgradeNotice attaches n to ctx so UpgradeStep can retrieve it
// without taking a reference at construction time. Returns ctx unchanged
// if n is nil (callers that opt out of upgrade detection — RunSession used
// directly without RunStackSession — never plumb a notice and the Step
// becomes a no-op via UpgradeNoticeFromContext returning nil).
func WithUpgradeNotice(ctx context.Context, n *UpgradeNotice) context.Context {
	if n == nil {
		return ctx
	}
	return context.WithValue(ctx, upgradeNoticeKey{}, n)
}

// UpgradeNoticeFromContext returns the UpgradeNotice stored in ctx, or nil
// if no notice was attached. Steps that do not find a notice should treat
// this as "session does not care about upgrades" and skip mutation.
func UpgradeNoticeFromContext(ctx context.Context) *UpgradeNotice {
	if v, ok := ctx.Value(upgradeNoticeKey{}).(*UpgradeNotice); ok {
		return v
	}
	return nil
}

// UpgradeStep is an Envelope-only Pipeline Step that observes HTTP messages
// for protocol-upgrade signals (HTTP→WS Upgrade, HTTP→SSE response). When a
// signal is observed, the Step mutates the session-scoped UpgradeNotice
// stored in ctx — it never modifies the envelope or returns Drop/Respond.
//
// Per RFC-001 N7 D-U3 and the design review (R1), UpgradeStep MUST run
// AFTER RecordStep so the 101 / first SSE response is recorded as a normal
// HTTP envelope before the session swaps Layers.
//
// The Step is purely observational: it never mutates Headers (the wire-
// fidelity rule MITM-1 forbids normalization or rewriting) and never
// short-circuits the Pipeline.
type UpgradeStep struct{}

// NewUpgradeStep returns a new UpgradeStep. The Step has no configuration —
// detection rules are fixed by RFC 6455 / RFC 8895.
func NewUpgradeStep() *UpgradeStep { return &UpgradeStep{} }

// Process implements pipeline.Step. It type-switches on env.Message: only
// HTTPMessage envelopes carry upgrade signals, all other Message types are
// ignored. The Step never returns Drop or Respond.
func (s *UpgradeStep) Process(ctx context.Context, env *envelope.Envelope) pipeline.Result {
	notice := UpgradeNoticeFromContext(ctx)
	if notice == nil || env == nil || env.Message == nil {
		return pipeline.Result{}
	}
	msg, ok := env.Message.(*envelope.HTTPMessage)
	if !ok || msg == nil {
		return pipeline.Result{}
	}
	switch env.Direction {
	case envelope.Send:
		processUpgradeSend(notice, env, msg)
	case envelope.Receive:
		processUpgradeReceive(notice, env, msg)
	}
	return pipeline.Result{}
}

// processUpgradeSend latches the appropriate Send-side flag on notice
// when msg matches an h1 RFC 6455 upgrade request OR an h2 RFC 8441
// extended CONNECT request. No-op for any other Send envelope.
//
// On match the envelope is also stashed via attachWSUpgradeRequest so the
// post-swap WS Layer can recover the connection-scoped Context (ConnID /
// TargetHost / TLS) and the wire-observed request-line URL when it is
// constructed in runUpgradeWS / runUpgradeWSOverH2. USK-841.
func processUpgradeSend(notice *UpgradeNotice, env *envelope.Envelope, msg *envelope.HTTPMessage) {
	// USK-1504: an HTTP/1.x CONNECT relayed to an upstream proxy. A 2xx
	// answer turns the connection into a byte tunnel. Checked first: a
	// CONNECT carrying Upgrade: websocket is still a CONNECT (its 2xx is
	// bodiless, so the WebSocket branch would leave the tunnel hanging).
	if isHTTP1ConnectRequest(msg) {
		// Only a CONNECT the client-facing Layer parsed as one — whose
		// target HTTPScopeStep checked (Context.ConnectAuthority) — opens
		// a tunnel; a method rewritten to CONNECT later does not (review
		// S-1). It then stays HTTP/1.x, as before USK-1504.
		if env.Context.ConnectAuthority != "" {
			notice.markSendConnect(env)
		}
		return
	}
	// HTTP/1.1 RFC 6455 Upgrade.
	if isWSUpgradeRequest(msg) {
		notice.markSendUpgrade()
		notice.attachWSUpgradeRequest(env)
		return
	}
	// RFC 8441 §4 extended CONNECT (HTTP/2): :method=CONNECT +
	// :protocol=websocket. The HTTPMessage carries the parsed :protocol
	// value in ConnectProtocol (USK-764). We mark the send-side upgrade
	// AND remember it was h2-shaped so the matching 2xx flips the kind
	// to UpgradeWSOverH2 rather than UpgradeWS.
	if isExtendedConnectWSRequest(msg) {
		notice.markSendUpgradeH2()
		notice.attachWSUpgradeRequest(env)
	}
}

// processUpgradeReceive flips notice.pending to the matching UpgradeKind
// when the incoming response completes a previously-observed Send-side
// trigger. The h2-extended-CONNECT branch is checked before the h1 101
// branch because UpgradeStep cannot distinguish the two from the response
// shape alone — the corresponding Send-side flag is the discriminator.
//
// On WS / WS-over-h2 latch, the wire-observed Sec-WebSocket-Extensions
// response header value is stashed on notice so the upgrade orchestrator
// can propagate the negotiated permessage-deflate (RFC 7692) parameters
// onto the post-swap ws.Layer pair (USK-847).
func processUpgradeReceive(notice *UpgradeNotice, env *envelope.Envelope, msg *envelope.HTTPMessage) {
	if notice.hasSendUpgradeH2() && isExtendedConnectAccept(msg) {
		if notice.trySetPending(UpgradeWSOverH2) {
			notice.attachWSExtensionHeader(lookupHeader(msg.Headers, "Sec-WebSocket-Extensions"))
		}
		return
	}
	if notice.hasSendUpgrade() && isWS101Response(msg) {
		if notice.trySetPending(UpgradeWS) {
			notice.attachWSExtensionHeader(lookupHeader(msg.Headers, "Sec-WebSocket-Extensions"))
		}
		return
	}
	// USK-1504: a 2xx to an HTTP/1.x CONNECT is a tunnel, whatever its
	// headers say — checked before SSE so a text/event-stream 200 to a
	// CONNECT still tunnels (the response has no body to parse as SSE).
	if notice.hasSendConnect() {
		if msg.Status >= 200 && msg.Status < 300 && notice.trySetPending(UpgradeConnectTunnel) {
			notice.attachConnectResponse(env)
		}
		return
	}
	if isSSEResponse(msg) {
		kind := sseUpgradeKindFor(msg)
		if notice.trySetPending(kind) {
			notice.attachSSEFirstResponse(env)
		}
	}
}

// sseUpgradeKindFor selects UpgradeSSE (HTTP/1.x) or UpgradeSSEOverH2
// (HTTP/2 / HTTP/2 cleartext) based on the recorded wire HTTPVersion of
// msg. The httpaggregator stamps msg.HTTPVersion from the :scheme pseudo-
// header at the moment HEADERS are absorbed; HTTP/1.x parsers stamp
// "http/1.1" or "http/1.0". Any unknown / empty value falls through to
// UpgradeSSE so legacy tests (which construct HTTPMessage without
// setting HTTPVersion) continue to exercise the h1 path.
//
// USK-888.
func sseUpgradeKindFor(msg *envelope.HTTPMessage) UpgradeKind {
	if msg == nil {
		return UpgradeSSE
	}
	switch msg.HTTPVersion {
	case envelope.HTTPVersionH2, envelope.HTTPVersionH2C:
		return UpgradeSSEOverH2
	default:
		return UpgradeSSE
	}
}

// isHTTP1ConnectRequest reports whether msg is an HTTP/1.x CONNECT whose
// 2xx answer opens a tunnel (RFC 9110 §9.3.6): the method is exactly
// "CONNECT" — the case parser.ResponseFraming gives a bodiless 2xx, so the
// tunnel bytes are still unread when the swap runs — and it is not an
// RFC 8441 extended CONNECT. HTTP/2 CONNECT tunnels are out of scope; an
// empty HTTPVersion counts as HTTP/1.x.
func isHTTP1ConnectRequest(msg *envelope.HTTPMessage) bool {
	if msg == nil || msg.Method != "CONNECT" || msg.ConnectProtocol != "" {
		return false
	}
	switch msg.HTTPVersion {
	case envelope.HTTPVersionH2, envelope.HTTPVersionH2C:
		return false
	}
	return true
}

// isWSUpgradeRequest reports whether msg looks like an HTTP request that
// initiates a WebSocket upgrade per RFC 6455 §4.1: it must carry an
// Upgrade header whose token includes "websocket" (case-insensitive) AND
// a Connection header whose token includes "upgrade" (case-insensitive).
//
// We do NOT validate Sec-WebSocket-Key / Sec-WebSocket-Version here: the
// proxy's job is to detect the wire-observed pattern, not enforce client
// correctness. A malformed upgrade request that the upstream rejects with
// non-101 will not flip pending=UpgradeWS because the Receive-side check
// requires Status==101.
func isWSUpgradeRequest(msg *envelope.HTTPMessage) bool {
	if msg == nil {
		return false
	}
	if !headerHasToken(msg.Headers, "Upgrade", "websocket") {
		return false
	}
	if !headerHasToken(msg.Headers, "Connection", "upgrade") {
		return false
	}
	return true
}

// isWS101Response reports whether msg is an HTTP/1.1 101 Switching Protocols
// response carrying the same Upgrade/Connection token pattern. The Send-side
// match (notice.hasSendUpgrade) is checked by the caller — this helper only
// looks at the response shape.
func isWS101Response(msg *envelope.HTTPMessage) bool {
	if msg == nil {
		return false
	}
	if msg.Status != 101 {
		return false
	}
	if !headerHasToken(msg.Headers, "Upgrade", "websocket") {
		return false
	}
	if !headerHasToken(msg.Headers, "Connection", "upgrade") {
		return false
	}
	return true
}

// isExtendedConnectWSRequest reports whether msg looks like an HTTP/2
// RFC 8441 extended CONNECT request bootstrapping WebSocket: Method=="CONNECT"
// AND ConnectProtocol (parsed from the :protocol pseudo-header by USK-764)
// case-insensitive equals "websocket".
//
// The case-insensitive comparison matches RFC 8441 §4 ("The :protocol
// pseudo-header field includes the value of the Upgrade token" — RFC 6455
// itself treats Upgrade tokens as case-insensitive). Empty ConnectProtocol
// or non-CONNECT method does not match.
//
// Headers Upgrade / Connection are NOT consulted: those HTTP/1.1 hop-by-
// hop tokens have no place over HTTP/2 (the assembler tags them with
// H2ConnectionSpecificHeader anomalies but does not strip them). We rely
// on the parsed pseudo-header alone.
func isExtendedConnectWSRequest(msg *envelope.HTTPMessage) bool {
	if msg == nil {
		return false
	}
	if !strings.EqualFold(msg.Method, "CONNECT") {
		return false
	}
	return strings.EqualFold(msg.ConnectProtocol, "websocket")
}

// isExtendedConnectAccept reports whether msg is a 2xx HTTP response on
// the stream that initiated the extended CONNECT — RFC 8441 §5 says "a
// 2xx response indicates that the WebSocket connection has been
// established", with 200 the typical and recommended value.
//
// The proxy proxies whatever the server says, so we accept any 2xx
// (including 201/204/206 which a non-standard server might use). The
// caller has already gated this on hasSendUpgradeH2 so we do not need to
// inspect Content-Type or any other header.
func isExtendedConnectAccept(msg *envelope.HTTPMessage) bool {
	if msg == nil {
		return false
	}
	return msg.Status >= 200 && msg.Status < 300
}

// isSSEResponse reports whether msg is a 2xx HTTP response whose
// Content-Type media type is text/event-stream (case-insensitive token
// match; parameters such as ";charset=utf-8" are ignored).
//
// Per RFC 8895 the canonical content-type for SSE is text/event-stream;
// we accept any 2xx status because servers occasionally use 200, 206,
// 207 etc. for streamed responses (and the wire-fidelity principle says
// the proxy reports what the server sent).
func isSSEResponse(msg *envelope.HTTPMessage) bool {
	if msg == nil {
		return false
	}
	if msg.Status < 200 || msg.Status >= 300 {
		return false
	}
	ct := lookupHeader(msg.Headers, "Content-Type")
	if ct == "" {
		return false
	}
	// Strip parameters (everything after the first ';') and trim spaces.
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.TrimSpace(ct)
	return strings.EqualFold(ct, "text/event-stream")
}

// lookupHeader returns the first header value whose name matches needle
// case-insensitively, or the empty string if absent. READ-ONLY — never
// mutates the slice (MITM principle: do not normalize the wire).
func lookupHeader(headers []envelope.KeyValue, needle string) string {
	for _, kv := range headers {
		if strings.EqualFold(kv.Name, needle) {
			return kv.Value
		}
	}
	return ""
}

// headerHasToken returns true when any header named needle (case-insensitive)
// carries a comma-separated token that case-insensitive-equals token.
//
// Multiple headers with the same name (or different casing) are scanned
// independently — duplicates are NOT merged, preserving wire fidelity.
func headerHasToken(headers []envelope.KeyValue, needle, token string) bool {
	for _, kv := range headers {
		if !strings.EqualFold(kv.Name, needle) {
			continue
		}
		for _, part := range strings.Split(kv.Value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// drainedChannel is a no-op layer.Channel used as the client-side "still
// here, but no traffic" stand-in during SSE upgrades. SSE swaps only the
// upstream side (per N7 D-U3); the second RunStackSession invocation needs
// SOMETHING to read from the client side, so we hand it a Channel whose
// Next returns io.EOF immediately and whose Send is a no-op.
//
// drainedChannel does NOT touch the actual underlying connection — the
// post-upgrade client-side traffic on SSE is conceptually empty (SSE is
// half-duplex server→client), so a permanently-EOF reader is correct.
type drainedChannel struct {
	streamID string
	closed   chan struct{}
	once     sync.Once
}

// newDrainedChannel constructs a drainedChannel whose Closed() signal is
// already fired so observers see the terminal state immediately.
func newDrainedChannel(streamID string) *drainedChannel {
	closed := make(chan struct{})
	close(closed)
	return &drainedChannel{streamID: streamID, closed: closed}
}

// StreamID returns the captured stream identifier.
func (d *drainedChannel) StreamID() string { return d.streamID }

// Next always returns io.EOF — the client side has no more traffic to deliver.
func (d *drainedChannel) Next(ctx context.Context) (*envelope.Envelope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, io.EOF
}

// Send is a silent no-op. SSE is server→client only; the upstream side's
// upstreamToClient goroutine still calls client.Send for forwarded events,
// but the only consumer here is the test harness or a dropped recursive
// call. Errors would surface as session failures, which is wrong: drained
// is "intentionally empty", not "broken".
func (d *drainedChannel) Send(_ context.Context, _ *envelope.Envelope) error { return nil }

// Close is idempotent.
func (d *drainedChannel) Close() error {
	d.once.Do(func() {})
	return nil
}

// Closed returns a pre-closed channel — observers fire immediately.
func (d *drainedChannel) Closed() <-chan struct{} { return d.closed }

// Err always returns io.EOF (the terminal state is normal stream end).
func (d *drainedChannel) Err() error { return io.EOF }

// sseLayerAdapter wraps an SSE layer.Channel as a layer.Layer so it can be
// installed into ConnectionStack via ReplaceUpstreamTop. sse.Wrap returns
// a Channel rather than a Layer because SSE has no independent layer
// lifecycle of its own — the inner http1.Layer is detached at swap time
// and the SSE Channel takes ownership of the body io.Reader.
//
// The adapter yields exactly one Channel (the wrapped sse.Channel) and is
// then closed; Layer.Close cascades to channel.Close.
type sseLayerAdapter struct {
	ch        layer.Channel
	channels  chan layer.Channel
	closeOnce sync.Once
}

// newSSELayerAdapter constructs an sseLayerAdapter over the given SSE
// Channel. The Channels() output is one-shot.
func newSSELayerAdapter(ch layer.Channel) *sseLayerAdapter {
	out := make(chan layer.Channel, 1)
	out <- ch
	close(out)
	return &sseLayerAdapter{ch: ch, channels: out}
}

// Channels returns the one-shot Channel output.
func (a *sseLayerAdapter) Channels() <-chan layer.Channel { return a.channels }

// Close cascades to the wrapped Channel.
func (a *sseLayerAdapter) Close() error {
	var err error
	a.closeOnce.Do(func() {
		if a.ch != nil {
			err = a.ch.Close()
		}
	})
	return err
}
