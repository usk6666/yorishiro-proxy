package proxybuild

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/bytechunk"
	grpclayer "github.com/usk6666/yorishiro-proxy/internal/layer/grpc"
	"github.com/usk6666/yorishiro-proxy/internal/layer/grpcweb"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/httpaggregator"
	"github.com/usk6666/yorishiro-proxy/internal/layer/sse"
	"github.com/usk6666/yorishiro-proxy/internal/layer/ws"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
	"github.com/usk6666/yorishiro-proxy/internal/rules/common"
	grpcrules "github.com/usk6666/yorishiro-proxy/internal/rules/grpc"
	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
	sserules "github.com/usk6666/yorishiro-proxy/internal/rules/sse"
	wsrules "github.com/usk6666/yorishiro-proxy/internal/rules/ws"
	"github.com/usk6666/yorishiro-proxy/internal/session"
)

// Deps carries every dependency BuildLiveStack needs. Required fields are
// validated; optional fields default to nil-safe behavior (the corresponding
// Pipeline Step or handler hook is a no-op).
//
// Engines (HTTPSafety/HTTPIntercept/HTTPTransform, WS variants, GRPC variants)
// are passed in rather than constructed here so proxybuild stays import-thin
// and the caller (USK-690 production wiring) owns engine lifecycle.
type Deps struct {
	// --- Required ---

	// Logger is used by the listener, manager, and pipeline Steps.
	Logger *slog.Logger

	// ListenerName is the listener's logical name. Empty string is
	// treated as DefaultListenerName.
	ListenerName string

	// ListenAddr is the TCP listen address, e.g. "127.0.0.1:8080".
	ListenAddr string

	// FlowStore receives Stream + Flow records from RecordStep. nil
	// disables Pipeline-level recording.
	FlowStore flow.Writer

	// PluginV2Engine drives RFC §9.3 plugin hooks. nil disables all
	// pluginv2 hook firing.
	PluginV2Engine *pluginv2.Engine

	// --- Stack-builder configuration (passes into connector.BuildConfig) ---

	// BuildConfig configures per-connection ConnectionStack construction
	// (TLS MITM, ALPN cache, HTTP/2 pool, host TLS overrides, body spill,
	// etc.). proxybuild ensures BuildConfig.PluginV2Engine is set to
	// PluginV2Engine before stack construction so tls.on_handshake fires
	// at the existing wire site.
	BuildConfig *connector.BuildConfig

	// --- Optional listener tunables (zero = defaults) ---

	// PeekTimeout overrides connector.DefaultPeekTimeout. Zero = default.
	PeekTimeout time.Duration

	// RequestTimeout bounds the HTTP request header read deadline once
	// protocol detection completes (USK-844). It is the configurable
	// override for the hardcoded forward-handler defaults
	// (connector.forwardPeekTimeout, connector.DefaultInnerPeekTimeout)
	// used by:
	//   - the plain-HTTP forward handler waiting for the first request's
	//     header section, and
	//   - the CONNECT / SOCKS5 inner-byte peek that waits for the first
	//     client byte after the tunnel reply.
	// Zero means the handler-side defaults remain in effect. Mirrors the
	// PeekTimeout fan-out: a runtime SetRequestTimeout on the Manager
	// reaches every wrapped listener via the same atomic-Int64 plumbing
	// (see Manager.SetRequestTimeout / FullListener.SetRequestTimeout).
	RequestTimeout time.Duration

	// MaxConnections overrides connector.DefaultMaxConnections. Zero =
	// default. Negative = unlimited.
	MaxConnections int

	// --- Optional connector policy ---

	// Scope is the per-target capture/pass policy applied to CONNECT and
	// SOCKS5 negotiations, the plain-HTTP forward gate and TCP forward
	// listeners (USK-1161, via Stack.Scope). nil = allow all.
	Scope *connector.TargetScope

	// LiveConns is the process-wide live-connection registry (USK-1160).
	// The CONNECT, SOCKS5, plain-HTTP-forward and TCP forward handlers
	// register every connection they admit, so a policy change that no longer admits its
	// target closes it. nil disables tracking.
	LiveConns *connector.LiveConns

	// RecordScope is the recording-only observability filter applied by
	// RecordStep (USK-776). nil = capture every flow (current default).
	// When non-nil, the same pointer is shared with the MCP control
	// plane (proxy_start_tool / configure_tool / query_tool) so runtime
	// updates take effect on the live data path without rebuilding the
	// Pipeline.
	RecordScope *flow.RecordScope

	// RateLimiter is the rate-limit policy applied per connection at the
	// CONNECT, plain-HTTP forward and SOCKS5 gates, on every
	// transparent-listener route (USK-1374) and at every tcp_forwards
	// accept (carried to the forward listeners on Stack.RateLimiter).
	// nil = unlimited.
	RateLimiter *connector.RateLimiter

	// BudgetManager enforces the diagnostic-session budget
	// (MaxTotalRequests / MaxDuration) on every Send envelope flowing
	// through the live data path's Pipeline. nil = no budget enforcement
	// (BudgetStep no-ops). Wired by the MCP control plane (mcpserver)
	// so the same instance is shared with the security-tool reads and
	// the resend/fuzz dispatch helpers; runtime mutations via
	// `security set_budget` therefore reach the live Pipeline without
	// rebuilding the Stack (USK-818).
	BudgetManager *connector.BudgetManager

	// PassthroughList lists hosts whose TLS traffic is relayed without
	// MITM (bidirectional io.Copy). nil = no passthrough.
	PassthroughList *connector.PassthroughList

	// SOCKS5Negotiator is the process-singleton SOCKS5 handshake driver
	// used by every SOCKS5 listener built from this Deps. When non-nil,
	// BuildLiveStack uses the supplied negotiator instead of constructing
	// a fresh one — so the MCP control plane (mcpserver) can hold a
	// reference and mutate Authenticator / ListenerAuthOverride at runtime
	// via SOCKS5Negotiator.SetAuthenticator / SetListenerAuth /
	// ClearListenerAuth (USK-770). When nil, BuildLiveStack constructs a
	// negotiator scoped to this listener (legacy single-listener path
	// retained for tests).
	SOCKS5Negotiator *connector.SOCKS5Negotiator

	// --- Optional Pipeline rule engines ---

	HTTPSafetyEngine    *httprules.SafetyEngine
	HTTPInterceptEngine *httprules.InterceptEngine
	HTTPTransformEngine *httprules.TransformEngine
	WSSafetyEngine      *wsrules.SafetyEngine
	WSInterceptEngine   *wsrules.InterceptEngine
	WSTransformEngine   *wsrules.TransformEngine
	GRPCSafetyEngine    *grpcrules.SafetyEngine
	GRPCInterceptEngine *grpcrules.InterceptEngine
	GRPCTransformEngine *grpcrules.TransformEngine
	SSEInterceptEngine  *sserules.InterceptEngine
	SSETransformEngine  *sserules.TransformEngine

	// SafetyInputLogOnly puts the live SafetyStep in log_only mode
	// (safety_filter.input.action "log_only", USK-1109): matches are
	// logged and tagged on the Stream but never block.
	SafetyInputLogOnly bool

	// HoldQueue receives held envelopes from InterceptStep. nil disables
	// hold-and-dispatch (matched envelopes still drop, but no async
	// resolution from MCP intercept tools).
	HoldQueue *common.HoldQueue

	// InterceptReleaseTracker records the timestamps the MCP intercept
	// tool's Release path stamps each time a held envelope is unblocked.
	// The same pointer is shared with mcp.Pipeline (so the MCP tool can
	// MarkRelease) and threaded into session.SessionOptions (so the relay
	// goroutines can detect upstream EOF shortly after a long hold). nil
	// disables the USK-851 detection without affecting wire behaviour.
	InterceptReleaseTracker *common.ReleaseTracker

	// InterceptHoldTracker is the shared HoldTracker stamped by
	// InterceptStep on hold-enter and consulted by the session's USK-854
	// WS hold-window keepalive goroutine on each tick. Wired via
	// pipeline.InterceptStep.WithHoldTracker during Pipeline construction
	// (the same pointer flows into SessionOptions for the keepalive). nil
	// disables the USK-854 feature without affecting wire behaviour.
	InterceptHoldTracker *common.HoldTracker

	// --- Optional wire encoder registries ---

	// WireEncoderRegistry is shared between PluginStepPost and RecordStep
	// for the **non-h2** route (OnStack callback) — its HTTP encoder slot
	// holds http1.EncodeWireBytes. When nil, BuildLiveStack constructs a
	// default registry that registers the 4 non-conflicting encoders
	// (ws / grpc / grpc-web / sse) plus http1.EncodeWireBytes for
	// envelope.ProtocolHTTP.
	WireEncoderRegistry *pipeline.WireEncoderRegistry

	// WireEncoderRegistryH2 is the parallel registry used for the **h2**
	// route (OnHTTP2Stack callback). Its HTTP encoder slot holds
	// httpaggregator.EncodeWireBytes (HPACK re-emission via offline
	// streamID=1) so plugin-mutated HTTPMessage envelopes round-trip back
	// to wire as H2 frames. When nil, BuildLiveStack constructs a default
	// registry registering the 4 non-conflicting encoders plus
	// httpaggregator.EncodeWireBytes for envelope.ProtocolHTTP. Two
	// registries are required because http1.EncodeWireBytes and
	// httpaggregator.EncodeWireBytes are mutually exclusive in a single
	// registry (both target envelope.ProtocolHTTP).
	WireEncoderRegistryH2 *pipeline.WireEncoderRegistry

	// --- Optional record options ---

	// RecordMaxBodySize caps the body bytes RecordStep persists. Zero
	// uses the RecordStep default.
	RecordMaxBodySize int64

	// RecordGRPCMaxMessagesPerStream caps the number of GRPCDataMessage
	// envelopes RecordStep persists per stream (USK-802). Zero uses the
	// RecordStep default (config.MaxGRPCMessagesPerStream). Wire forwarding
	// is unaffected — the Channel layer is untouched.
	RecordGRPCMaxMessagesPerStream int

	// RecordSSEMaxEventsPerStream caps the number of SSEMessage envelopes
	// RecordStep persists per stream (USK-802). Zero uses the RecordStep
	// default (config.MaxSSEEventsPerStream). Wire forwarding is unaffected.
	RecordSSEMaxEventsPerStream int

	// RecordHTTP2FrameMaxPerStream caps the number of frame-level
	// envelopes (WireLevel=h2-frame, H2 DATA frames recorded as a
	// per-stream sub-stack overlay under WS-over-h2 / SSE-over-h2)
	// RecordStep persists per stream (USK-889). Zero uses
	// config.MaxHTTP2FrameRecordsPerStream. Wire forwarding is
	// unaffected — the frame-record callback fires BEFORE pipe.Write
	// inside http2.runDetachDrain, and the cap suppresses only the
	// downstream RecordStep dispatch.
	RecordHTTP2FrameMaxPerStream int

	// RecordHTTP1ChunkMaxPerStream caps the number of chunk-level
	// envelopes (WireLevel=h1-chunk, HTTP/1.x Transfer-Encoding chunk
	// boundaries recorded on the SSE-over-h1-chunked streaming detach
	// path) RecordStep persists per stream (USK-895). Zero uses
	// config.MaxHTTP1ChunkRecordsPerStream. Wire forwarding is
	// unaffected — the chunk-record callback fires inside the parser's
	// dechunked-read loop BEFORE the dechunked payload is forwarded to
	// the SSE event-boundary reader, and the cap suppresses only the
	// downstream RecordStep dispatch.
	RecordHTTP1ChunkMaxPerStream int

	// RecordGRPCLPMFrameMaxPerStream caps the number of gRPC LPM
	// (Length-Prefixed Message) wire envelopes
	// (WireLevel=grpc-lpm-frame, per-LPM wire bytes captured by the grpc
	// Layer's per-LPM record callback) RecordStep persists per stream
	// (USK-896). Zero uses config.MaxGRPCLPMFrameRecordsPerStream. Wire
	// forwarding is unaffected — the LPM-record callback fires inside
	// grpcChannel.absorbData BEFORE the semantic GRPCDataMessage envelope
	// is queued, and the cap suppresses only the downstream RecordStep
	// dispatch.
	RecordGRPCLPMFrameMaxPerStream int

	// H1UpstreamMetrics aggregates USK-998 Phase 1 + USK-999 Phase 2 +
	// USK-1000 HTTP/1.x upstream redial / replay counters. nil-safe —
	// every emit point inside h1Chain / retryingUpstreamChannel
	// short-circuits on a nil pointer. The production wiring
	// (internal/mcpserver/init.go) constructs a single h1UpstreamMetrics
	// on Manager and threads the same pointer through Deps so all
	// per-CONNECT chains under one Manager share the counter set.
	H1UpstreamMetrics *H1UpstreamMetrics

	// ConnectionRejections is the Manager-level aggregator of connections
	// refused because max_connections was saturated (USK-1142). When
	// non-nil, BuildLiveStack wires its Record method into the
	// FullListener's OnReject. The production wiring constructs one
	// instance and shares it with ManagerConfig.ConnectionRejections so
	// the status accessor reports what the listener produced. nil keeps
	// the pre-USK-1142 behaviour (log only).
	ConnectionRejections *ConnectionRejections

	// H2UpstreamMetrics aggregates USK-991 (reactive redial) + USK-992
	// (pre-warm) + USK-993 (Refused retry) + USK-1001 HTTP/2 upstream
	// counters. nil-safe — every emit point inside redialChain /
	// openUpstreamStreamWithRetryFn short-circuits on a nil pointer.
	// The production wiring (internal/mcpserver/init.go) constructs a
	// single H2UpstreamMetrics on Manager and threads the same pointer
	// through Deps so all per-CONNECT chains under one Manager share
	// the counter set.
	H2UpstreamMetrics *H2UpstreamMetrics

	// RecordGRPCWebBase64MaxPerStream caps the number of gRPC-Web
	// text-variant body wire envelopes (WireLevel=grpcweb-base64,
	// pre-decode base64 body bytes captured by the grpcweb Layer's
	// per-body record callback) RecordStep persists per stream (USK-898).
	// Zero uses config.MaxGRPCWebBase64RecordsPerStream. Wire forwarding
	// is unaffected — the base64-record callback fires inside
	// grpcweb.channel.refillFromHTTPMessage BEFORE the in-place base64
	// decode + LPM parse, and the cap suppresses only the downstream
	// RecordStep dispatch.
	RecordGRPCWebBase64MaxPerStream int

	// --- Optional manager-level state (consumed by Manager wiring) ---

	// UpstreamProxy is the initial upstream proxy URL. Stored on the
	// stack for read-back via Manager.UpstreamProxy(). Runtime updates
	// installed via Manager.SetUpstreamProxy now flow into
	// BuildConfig's dynamic slot so the live dial path picks them up
	// (USK-734).
	UpstreamProxy *url.URL

	// --- Optional transparent mode (USK-1316) ---

	// TransparentMode selects the listener mode: "" / "none" for the
	// explicit proxy (CONNECT / SOCKS5 / plain-HTTP forward), "redirect"
	// for a transparent listener that accepts REDIRECTed connections and
	// routes every TCP connection to its original destination by its
	// first bytes (plain HTTP → L7, everything else → metadata-only
	// passthrough). Any other value is a BuildLiveStack error.
	TransparentMode string

	// OriginalDstResolver resolves a transparent listener's original
	// destinations. Nil uses connector.PlatformOriginalDstResolver, which
	// is a BuildLiveStack error on a platform without REDIRECT support.
	// Tests inject a fake (a real REDIRECT needs root + nftables).
	OriginalDstResolver connector.OriginalDstResolver

	// TransparentPeekTimeout is the transparent first-bytes peek
	// deadline. Zero = connector.DefaultTransparentPeekTimeout.
	TransparentPeekTimeout time.Duration

	// NameResolver resolves SNI / Host names for the transparent
	// name-binding check. Nil = net.DefaultResolver.
	NameResolver connector.NameResolver

	// ForwardAsReceived turns off the plain-HTTP forward-proxy egress form
	// for this listener (USK-1117, forward_as_received): false (default)
	// sends the upstream origin-form without Proxy-Connection /
	// Proxy-Authorization, true relays the request verbatim. Only the
	// plain-HTTP forward handler reads it; on a transparent listener it is
	// a no-op.
	ForwardAsReceived bool
}

// Stack holds the per-listener live RFC-001 assembly produced by
// BuildLiveStack. Lifetime is tied to the Manager entry that owns it.
//
// PluginV2Engine, WireEncoderRegistry, and HoldQueue are typically
// process-singletons supplied via Deps (not owned by the Stack). The
// Stack holds references so callers (and tests) can introspect them
// without re-discovery from elsewhere.
type Stack struct {
	// Listener is the per-listener wrapper exposing PluginV2Engine() and
	// the underlying connector.FullListener.
	Listener *Listener

	// Pipeline is the canonical 8-step Pipeline (HostScope → HTTPScope →
	// Safety → PluginPre → Intercept → Transform → PluginPost → Record),
	// followed by UpgradeStep for the WS/SSE layer-swap path, applied to
	// non-h2 routes (OnStack callback). HTTP wire encoder is
	// http1.EncodeWireBytes. Steps with nil engines act as no-ops.
	Pipeline *pipeline.Pipeline

	// PipelineH2 is the parallel Pipeline applied to h2 routes
	// (OnHTTP2Stack callback). Composition matches Pipeline; the only
	// difference is the HTTP wire encoder slot which holds
	// httpaggregator.EncodeWireBytes.
	PipelineH2 *pipeline.Pipeline

	// PluginV2Engine is the engine wired into the Listener and Pipeline
	// Steps. May be nil.
	PluginV2Engine *pluginv2.Engine

	// WireEncoderRegistry is the registry consumed by Pipeline (non-h2
	// route). May be nil.
	WireEncoderRegistry *pipeline.WireEncoderRegistry

	// WireEncoderRegistryH2 is the registry consumed by PipelineH2 (h2
	// route). May be nil.
	WireEncoderRegistryH2 *pipeline.WireEncoderRegistry

	// HoldQueue receives held envelopes from InterceptStep. May be nil.
	HoldQueue *common.HoldQueue

	// BuildConfig is the per-connection stack-construction configuration
	// passed to connector.BuildConnectionStack inside the per-protocol
	// handlers.
	BuildConfig *connector.BuildConfig

	// FlowStore is the flow.Writer wired into the canonical RecordStep.
	// Held on the Stack so collaborators that share this Stack's Pipeline
	// (notably TCP forward listeners — USK-711 — which piggyback on the
	// parent Stack's recording surface) can build SessionOptions.OnComplete
	// callbacks that finalise Stream state. May be nil when no recording
	// is configured.
	FlowStore flow.Writer

	// requestHeadRecorder records request heads the proxy closed before an
	// Envelope existed (USK-1181). Shared with TCP forward listeners that
	// piggyback on this Stack. Nil when FlowStore is nil.
	requestHeadRecorder requestHeadRecorder

	// Scope is the TargetScope the listener's gates and HostScopeStep
	// consult. TCP forward listeners piggybacking on this Stack check it
	// at listener start and at every accept (USK-1161). May be nil
	// (allow all).
	Scope *connector.TargetScope

	// LiveConns is the live-connection registry (USK-1160). TCP forward
	// connections admitted by the accept-time gate are registered in it
	// so a policy change that no longer admits the target closes them
	// (USK-1161). May be nil (no tracking).
	LiveConns *connector.LiveConns

	// RateLimiter is the Policy / Agent rate-limit policy (the same
	// instance as Deps.RateLimiter). TCP forward listeners piggybacking on
	// this Stack check it once per accepted connection, after the scope
	// gate. May be nil (unlimited).
	RateLimiter *connector.RateLimiter

	// blockedRecorder records connections a gate refused before any
	// Envelope existed (the tcp_forwards rate-limit refusals). Nil when
	// FlowStore is nil.
	blockedRecorder *blockedConnRecorder

	// TransparentMode is "redirect" for a transparent listener, empty
	// otherwise (USK-1316).
	TransparentMode string
}

// BuildLiveStack assembles a per-listener Stack from deps. Validates
// required fields, constructs the WireEncoderRegistry default when needed,
// builds the canonical Pipeline, wires CONNECT/SOCKS5 handlers with
// pluginv2 lifecycle hooks, and returns the assembled *Stack.
//
// BuildLiveStack does NOT start the listener — call (*Manager).StartNamed
// (or directly stack.Listener.Start) to begin accepting connections.
func BuildLiveStack(_ context.Context, deps Deps) (*Stack, error) {
	if err := validateDeps(deps); err != nil {
		return nil, err
	}
	transparent, err := transparentEnabled(deps)
	if err != nil {
		return nil, err
	}

	logger := deps.Logger
	listenerName := deps.ListenerName
	if listenerName == "" {
		listenerName = DefaultListenerName
	}

	// Wire pluginv2.Engine into BuildConfig so the existing
	// tls.on_handshake hook site fires (already wired in
	// connector.fireTLSHandshakeHook). Mutating the caller's BuildConfig
	// is acceptable here because BuildConfig is a per-listener
	// configuration value owned by Deps.
	deps.BuildConfig.PluginV2Engine = deps.PluginV2Engine

	// USK-1409: the body-mode predicate every upstream-facing HTTP/1.x
	// Layer consults per response — stream the body unless a live rule
	// engine or plugin hook needs it whole. A caller-provided predicate
	// (tests) is kept.
	// USK-1414: the same predicate decides per request on every
	// client-facing HTTP/1.x Layer (it branches on the Envelope's
	// Direction).
	if deps.BuildConfig.ResponseBodyMode == nil || deps.BuildConfig.RequestBodyMode == nil {
		bodyMode := NewHTTPBodyModeFunc(HTTPBodyModeEngines{
			Safety:    deps.HTTPSafetyEngine,
			Intercept: deps.HTTPInterceptEngine,
			Transform: deps.HTTPTransformEngine,
			Plugin:    deps.PluginV2Engine,
		})
		if deps.BuildConfig.ResponseBodyMode == nil {
			deps.BuildConfig.ResponseBodyMode = bodyMode
		}
		if deps.BuildConfig.RequestBodyMode == nil {
			deps.BuildConfig.RequestBodyMode = bodyMode
		}
	}

	// Select / construct the per-route WireEncoderRegistries. Defaults
	// register the 4 non-conflicting encoders (ws/grpc/grpc-web/sse) plus
	// the route-appropriate HTTP encoder for envelope.ProtocolHTTP.
	encodersH1 := deps.WireEncoderRegistry
	if encodersH1 == nil {
		encodersH1 = defaultHTTP1WireEncoderRegistry()
	}
	encodersH2 := deps.WireEncoderRegistryH2
	if encodersH2 == nil {
		encodersH2 = defaultHTTP2WireEncoderRegistry()
	}

	// Build the canonical Pipeline twice — once per route. Both pipelines
	// share Steps but bind different WireEncoderRegistry instances so the
	// HTTP encoder slot resolves to the correct (http1.EncodeWireBytes vs
	// httpaggregator.EncodeWireBytes) implementation.
	p := buildPipeline(deps, encodersH1, logger)
	pH2 := buildPipeline(deps, encodersH2, logger)

	// USK-784: shared upstream-TLS-error recorder for the CONNECT and
	// SOCKS5 handlers so HTTPS-path stack-build failures (most commonly
	// upstream cert reject) land in the flow store as state="error" rather
	// than disappearing silently. Nil store yields a nil callback so the
	// connector's drop path engages — matches the pre-USK-784 behaviour
	// for tests that omit a flow store.
	//
	// USK-791: the recorder also consults RecordScope so out-of-scope hosts
	// (e.g. HSTS-pinned services the browser tries on its own) are not
	// recorded when the operator scoped capture to a specific host. The
	// CONNECT/SOCKS5 authority carries the host even when no L7 message
	// reached the proxy.
	upstreamTLSErrorRecorder := buildTLSStackBuildErrorRecorder(deps.FlowStore, deps.RecordScope, listenerName, deps.BuildConfig, logger)

	// USK-790: passthrough audit-flow observer. Persists a Stream + Flow
	// per TLS passthrough connection with SNI / 4-tuple / byte counters
	// so the audit trail surfaces pinned-host contacts even when MITM is
	// disabled. Nil store yields a nil observer; the connector then uses
	// the no-observer io.Copy hot path.
	passthroughObserver := newPassthroughRecorder(deps.FlowStore, listenerName, logger, deps.RecordScope)

	// USK-1181: recorder for request heads the HTTP/1 Layer closes itself
	// (header deadline with bytes received, 414, 431) before any Envelope
	// exists. Called from every HTTP/1 exchange loop.
	headRecorder := buildRequestHeadRecorder(deps.FlowStore, deps.RecordScope, listenerName, deps.RecordMaxBodySize, logger)

	// Recorder for connections a listener-level gate refuses before any
	// Envelope exists: the tcp_forwards scope and rate-limit gates, and the
	// CONNECT / SOCKS5 / plain-HTTP forward scope and rate-limit gates via
	// onGateRefusal (USK-1381 / USK-1403).
	blockedRecorder := newBlockedConnRecorder(deps.FlowStore, listenerName, logger, deps.RecordScope)
	onGateRefusal := gateRefusalCallback(blockedRecorder)
	// USK-1482: a failed plain upstream dial (plain-HTTP forward, CONNECT /
	// SOCKS5 inner plaintext) is recorded by the same recorder.
	onUpstreamDialFailure := upstreamDialFailureCallback(blockedRecorder)

	// proxybuild.Listener wraps the FullListener so it can interpose
	// connection.on_connect / on_disconnect lifecycle hooks AND host the
	// runtime request_timeout_ms slot (USK-844). The wrapper is
	// constructed BEFORE the per-protocol handlers so each handler's
	// timeout-provider closure can capture the same atomic Int64 state.
	wrapper := &Listener{
		engine:   deps.PluginV2Engine,
		name:     listenerName,
		logger:   logger,
		buildCfg: deps.BuildConfig,
	}
	// Seed the runtime request-timeout slot from Deps so the config-file /
	// boot-time value reaches handler invocations until a runtime
	// SetRequestTimeout overrides it.
	if deps.RequestTimeout > 0 {
		wrapper.SetRequestTimeout(deps.RequestTimeout)
	}

	// Construct the per-protocol HandlerFunc closures.
	connectHandler := connector.NewCONNECTHandler(connector.CONNECTHandlerConfig{
		Negotiator:          connector.NewCONNECTNegotiator(logger),
		BuildCfg:            deps.BuildConfig,
		Scope:               deps.Scope,
		RateLimiter:         deps.RateLimiter,
		LiveConns:           deps.LiveConns,
		PassthroughList:     deps.PassthroughList,
		PassthroughObserver: passthroughObserver,
		OnStack:             buildOnStack(p, deps, headRecorder, logger),
		OnHTTP2Stack:        buildOnHTTP2Stack(pH2, deps, logger),
		OnUpstreamTLSError:  upstreamTLSErrorRecorder,
		// USK-1189: CONNECT requests the handler cuts off (deadline or
		// parser limit, after bytes arrived) share the USK-1181 recorder.
		OnRequestHeadFailure: connectorRequestHeadCallback(headRecorder),
		// USK-1381: a rate-limit refusal is recorded as a blocked_by
		// rate_limit Stream.
		OnGateRefusal:         onGateRefusal,
		OnUpstreamDialFailure: onUpstreamDialFailure,
		// USK-844: thread the configured request timeout into the inner-byte
		// peek deadline. The provider closure reads the wrapper's atomic
		// slot so a runtime configure { request_timeout_ms } reaches the
		// next CONNECT without rebuilding the handler. Zero from the
		// provider falls back to InnerPeekTimeout → DefaultInnerPeekTimeout
		// inside resolveInnerPeekTimeout. Setting both InnerPeekTimeout
		// and InnerPeekTimeoutProvider is intentional belt-and-suspenders:
		// the wrapper atomic is also seeded with deps.RequestTimeout so
		// the provider tier normally wins, but the static field preserves
		// the boot-time value as a fallback if the atomic is ever cleared
		// to zero by a future caller.
		InnerPeekTimeout:         deps.RequestTimeout,
		InnerPeekTimeoutProvider: wrapper.RequestTimeout,
		// USK-1185: request_timeout_ms: 0 arms no inner-peek deadline.
		InnerPeekTimeoutDisabled: wrapper.RequestTimeoutDisabled,
		Logger:                   logger,
	})
	// USK-770: prefer the process-singleton SOCKS5Negotiator supplied via
	// Deps (owned by mcpserver) so MCP control-plane Set*Auth calls reach
	// the live data path. Fresh construction is retained for tests that
	// build a Stack without going through mcpserver.
	socks5Negotiator := deps.SOCKS5Negotiator
	if socks5Negotiator == nil {
		socks5Negotiator = connector.NewSOCKS5Negotiator(logger)
	}
	socks5Negotiator.Scope = deps.Scope
	// USK-1130: refuse a path-scoped-only target with REP=0x02 when its
	// route (TLS passthrough / raw_passthrough_hosts) never yields a path.
	socks5Negotiator.OpaqueRoute = func(target string) bool {
		return connector.TunnelRouteOpaque(deps.PassthroughList, deps.BuildConfig, target)
	}
	socks5Negotiator.RateLimiter = deps.RateLimiter
	socks5Handler := connector.NewSOCKS5Handler(connector.SOCKS5HandlerConfig{
		Negotiator:            socks5Negotiator,
		BuildCfg:              deps.BuildConfig,
		LiveConns:             deps.LiveConns,
		PassthroughList:       deps.PassthroughList,
		PassthroughObserver:   passthroughObserver,
		OnStack:               buildOnStack(p, deps, headRecorder, logger),
		OnHTTP2Stack:          buildOnHTTP2Stack(pH2, deps, logger),
		OnUpstreamTLSError:    upstreamTLSErrorRecorder,
		OnGateRefusal:         onGateRefusal,
		OnUpstreamDialFailure: onUpstreamDialFailure,
		// USK-844: thread the configured request timeout into the inner-byte
		// peek deadline (SOCKS5 mirrors CONNECT). See the comment above
		// CONNECTHandlerConfig.InnerPeekTimeoutProvider for the precedence.
		InnerPeekTimeout:         deps.RequestTimeout,
		InnerPeekTimeoutProvider: wrapper.RequestTimeout,
		// USK-1185: request_timeout_ms: 0 arms no inner-peek deadline.
		InnerPeekTimeoutDisabled: wrapper.RequestTimeoutDisabled,
		Logger:                   logger,
		PluginV2Engine:           deps.PluginV2Engine,
	})
	// USK-710: plain-HTTP forward proxy. Plain HTTP cannot route to h2 (no
	// ALPN, no TLS), so OnHTTP2Stack is intentionally omitted — the handler
	// always invokes OnStack.
	// USK-844: thread the configured request timeout via the same
	// wrapper-slot provider used for CONNECT/SOCKS5 inner peek.
	http1ForwardHandler := connector.NewHTTP1ForwardHandler(connector.HTTP1ForwardHandlerConfig{
		BuildCfg:               deps.BuildConfig,
		Scope:                  deps.Scope,
		RateLimiter:            deps.RateLimiter,
		LiveConns:              deps.LiveConns,
		OnStack:                buildOnStack(p, deps, headRecorder, logger),
		RequestTimeout:         deps.RequestTimeout,
		RequestTimeoutProvider: wrapper.RequestTimeout,
		// USK-1185: request_timeout_ms: 0 arms no target-peek deadline.
		RequestTimeoutDisabled: wrapper.RequestTimeoutDisabled,
		// USK-1189: a target peek cut off by its deadline is recorded
		// with the 400 the handler returns.
		OnRequestHeadFailure:  connectorRequestHeadCallback(headRecorder),
		OnGateRefusal:         onGateRefusal,
		OnUpstreamDialFailure: onUpstreamDialFailure,
		// USK-1117: origin-form + Proxy-* removal unless forward_as_received.
		ForwardAsReceived: deps.ForwardAsReceived,
		Logger:            logger,
	})

	flCfg := connector.FullListenerConfig{
		Name:           listenerName,
		Addr:           deps.ListenAddr,
		Logger:         logger,
		PeekTimeout:    deps.PeekTimeout,
		MaxConnections: deps.MaxConnections,
		OnCONNECT:      wrapper.wrapHandler(connectHandler),
		OnSOCKS5:       wrapper.wrapHandler(socks5Handler),
		OnHTTP1:        wrapper.wrapHandler(http1ForwardHandler),
		// USK-1142: surface capacity rejections to the Manager-level
		// aggregator (status + rate-capped audit Streams).
		OnReject: rejectCallback(deps.ConnectionRejections),
		// USK-710: OnHTTP1 wired for plain-HTTP forward proxy. OnHTTP2
		// (h2c) and OnTCP (raw TCP forward) remain scaffold-deferred —
		// the h2c entry point has no Linear issue today and TCP forward
		// orchestration belongs to USK-711.
	}
	if transparent {
		// USK-1316: a transparent listener routes every connection by its
		// first bytes; the explicit-proxy handlers are not reachable.
		configureTransparentListener(&flCfg, deps, wrapper, p, pH2, headRecorder, listenerName, logger)
	}
	wrapper.full = connector.NewFullListener(flCfg)

	return &Stack{
		Listener:              wrapper,
		Pipeline:              p,
		PipelineH2:            pH2,
		PluginV2Engine:        deps.PluginV2Engine,
		WireEncoderRegistry:   encodersH1,
		WireEncoderRegistryH2: encodersH2,
		HoldQueue:             deps.HoldQueue,
		BuildConfig:           deps.BuildConfig,
		FlowStore:             deps.FlowStore,
		requestHeadRecorder:   headRecorder,
		Scope:                 deps.Scope,
		LiveConns:             deps.LiveConns,
		RateLimiter:           deps.RateLimiter,
		blockedRecorder:       blockedRecorder,
		TransparentMode:       transparentModeOf(transparent),
	}, nil
}

// validateDeps enforces the required-field contract.
func validateDeps(deps Deps) error {
	switch {
	case deps.Logger == nil:
		return errors.New("proxybuild: BuildLiveStack: Logger is required")
	case deps.ListenAddr == "":
		return errors.New("proxybuild: BuildLiveStack: ListenAddr is required")
	case deps.BuildConfig == nil:
		return errors.New("proxybuild: BuildLiveStack: BuildConfig is required")
	case deps.BuildConfig.ProxyConfig == nil:
		return errors.New("proxybuild: BuildLiveStack: BuildConfig.ProxyConfig is required")
	case deps.BuildConfig.Issuer == nil:
		return errors.New("proxybuild: BuildLiveStack: BuildConfig.Issuer is required")
	}
	return nil
}

// defaultSharedEncoders registers the 4 non-conflicting per-protocol
// encoders (ws / grpc / grpc-web / sse) on r, plus the gRPC / gRPC-Web
// raw-wins policies (RFC-001 §9.3 D4: msg["raw"] on a Start/End header
// block is refused, on Data honoured). The HTTP encoder is left unset;
// route-specific helpers add it.
func defaultSharedEncoders(r *pipeline.WireEncoderRegistry) {
	r.Register(envelope.ProtocolWebSocket, ws.EncodeWireBytes)
	r.Register(envelope.ProtocolGRPC, grpclayer.EncodeWireBytes)
	r.RegisterRawWinsPolicy(envelope.ProtocolGRPC, grpclayer.RawWinsSupported)
	r.Register(envelope.ProtocolGRPCWeb, grpcweb.EncodeWireBytes)
	r.RegisterRawWinsPolicy(envelope.ProtocolGRPCWeb, grpcweb.RawWinsSupported)
	r.Register(envelope.ProtocolSSE, sse.EncodeWireBytes)
}

// defaultHTTP1WireEncoderRegistry returns a registry for the non-h2 route:
// 4 shared encoders plus http1.EncodeWireBytes for envelope.ProtocolHTTP.
func defaultHTTP1WireEncoderRegistry() *pipeline.WireEncoderRegistry {
	r := pipeline.NewWireEncoderRegistry()
	defaultSharedEncoders(r)
	r.Register(envelope.ProtocolHTTP, http1.EncodeWireBytes)
	return r
}

// defaultHTTP2WireEncoderRegistry returns a registry for the h2 route:
// 4 shared encoders plus httpaggregator.EncodeWireBytes for
// envelope.ProtocolHTTP. Plugin-mutated HTTPMessage envelopes round-trip
// to wire as HPACK-encoded H2 frames. A plugin msg["raw"] on an
// HTTPMessage is refused on this route (httpaggregator.RawWinsSupported,
// RFC-001 §9.3 D4): h2 Raw is unframed HPACK and cannot be written.
func defaultHTTP2WireEncoderRegistry() *pipeline.WireEncoderRegistry {
	r := pipeline.NewWireEncoderRegistry()
	defaultSharedEncoders(r)
	r.Register(envelope.ProtocolHTTP, httpaggregator.EncodeWireBytes)
	r.RegisterRawWinsPolicy(envelope.ProtocolHTTP, httpaggregator.RawWinsSupported)
	return r
}

// buildPipeline assembles the canonical 8-step RFC-001 Pipeline followed
// by UpgradeStep for the WS/SSE layer-swap path. Steps tolerate nil
// engines and degrade to no-ops; no conditional skipping is required at
// assembly time.
func buildPipeline(deps Deps, encoders *pipeline.WireEncoderRegistry, logger *slog.Logger) *pipeline.Pipeline {
	// USK-1116: every Stream this listener records carries the listener's
	// configured name. tcp_forwards share this Pipeline (parentStack), so
	// they inherit the parent listener's name.
	recordListenerName := deps.ListenerName
	if recordListenerName == "" {
		recordListenerName = DefaultListenerName
	}
	recordOpts := []pipeline.Option{
		pipeline.WithWireEncoderRegistry(encoders),
		pipeline.WithListenerName(recordListenerName),
	}
	if deps.RecordMaxBodySize > 0 {
		recordOpts = append(recordOpts, pipeline.WithMaxBodySize(deps.RecordMaxBodySize))
	}
	if deps.RecordScope != nil {
		recordOpts = append(recordOpts, pipeline.WithRecordScope(deps.RecordScope))
	}
	// USK-1494: the record copies of a streamed HTTP body spill like the
	// buffered bodies the Layers hold (body_spill_dir / body_spill_threshold).
	// BuildConfig is non-nil here (validated by BuildLiveStack); an empty dir
	// or a zero threshold resolves to the same defaults the Layers use.
	if deps.BuildConfig != nil {
		recordOpts = append(recordOpts,
			pipeline.WithBodySpillDir(deps.BuildConfig.BodySpillDir),
			pipeline.WithBodySpillThreshold(deps.BuildConfig.BodySpillThreshold),
		)
	}
	// USK-802: per-Stream record caps for streaming protocols. The Options
	// silently no-op on zero / negative input, so passing the unresolved
	// Deps fields directly is safe — the production wiring in
	// mcpserver/init.go always resolves to a positive default through
	// config.Resolve*PerStream helpers.
	if deps.RecordGRPCMaxMessagesPerStream > 0 {
		recordOpts = append(recordOpts, pipeline.WithGRPCMaxMessagesPerStream(deps.RecordGRPCMaxMessagesPerStream))
	}
	if deps.RecordSSEMaxEventsPerStream > 0 {
		recordOpts = append(recordOpts, pipeline.WithSSEMaxEventsPerStream(deps.RecordSSEMaxEventsPerStream))
	}
	// USK-889: per-stream cap for h2 frame envelopes (WS-over-h2 /
	// SSE-over-h2 detach paths). Zero falls back to the package default
	// so synthetic test stacks that omit the field still observe a
	// positive cap consistent with the gRPC / SSE pattern.
	h2FrameCap := deps.RecordHTTP2FrameMaxPerStream
	if h2FrameCap <= 0 {
		h2FrameCap = config.MaxHTTP2FrameRecordsPerStream
	}
	recordOpts = append(recordOpts, pipeline.WithHTTP2FrameMaxPerStream(h2FrameCap))
	// USK-895: per-stream cap for h1 chunk envelopes (SSE-over-h1-chunked
	// streaming detach path). Zero falls back to the package default so
	// synthetic test stacks that omit the field still observe a positive
	// cap consistent with the USK-889 pattern.
	h1ChunkCap := deps.RecordHTTP1ChunkMaxPerStream
	if h1ChunkCap <= 0 {
		h1ChunkCap = config.MaxHTTP1ChunkRecordsPerStream
	}
	recordOpts = append(recordOpts, pipeline.WithHTTP1ChunkMaxPerStream(h1ChunkCap))
	// USK-896: per-stream cap for gRPC LPM wire envelopes (grpc data
	// path). Zero falls back to the package default so synthetic test
	// stacks that omit the field still observe a positive cap consistent
	// with the USK-889 / USK-895 pattern.
	grpcLPMCap := deps.RecordGRPCLPMFrameMaxPerStream
	if grpcLPMCap <= 0 {
		grpcLPMCap = config.MaxGRPCLPMFrameRecordsPerStream
	}
	recordOpts = append(recordOpts, pipeline.WithGRPCLPMFrameMaxPerStream(grpcLPMCap))
	// USK-898: per-stream cap for gRPC-Web base64 body wire envelopes
	// (grpc-web text-variant data path). Zero falls back to the package
	// default so synthetic test stacks that omit the field still observe
	// a positive cap consistent with the USK-889 / USK-895 / USK-896 /
	// USK-897 pattern.
	grpcWebBase64Cap := deps.RecordGRPCWebBase64MaxPerStream
	if grpcWebBase64Cap <= 0 {
		grpcWebBase64Cap = config.MaxGRPCWebBase64RecordsPerStream
	}
	recordOpts = append(recordOpts, pipeline.WithGRPCWebBase64MaxPerStream(grpcWebBase64Cap))

	safetyStep := pipeline.NewSafetyStep(deps.HTTPSafetyEngine, deps.WSSafetyEngine, deps.GRPCSafetyEngine, logger).WithLogOnly(deps.SafetyInputLogOnly)
	hostScopeStep := pipeline.NewHostScopeStep(deps.Scope)
	httpScopeStep := pipeline.NewHTTPScopeStep(deps.Scope)
	return pipeline.New(
		hostScopeStep,
		httpScopeStep,
		// USK-818: BudgetStep at position #3 — after the scope checks
		// (those are operator-policy denials, not chargeable) and
		// before SafetyStep / Intercept / Transform / PluginPost / Record
		// (so over-budget envelopes short-circuit the expensive Steps
		// and the audit Stream is recorded by the session
		// OnPipelineDrop callback).
		pipeline.NewBudgetStep(deps.BudgetManager),
		safetyStep,
		pipeline.NewPluginStepPre(deps.PluginV2Engine, encoders, logger),
		// safetyStep is shared with InterceptStep so a modify_and_forward
		// release re-runs the same per-protocol input checks (USK-702).
		// The scope Steps are shared so every release (manual, timeout
		// auto-release, modify_and_forward) re-checks the envelope it
		// forwards against the live TargetScope (USK-1159).
		pipeline.NewInterceptStep(deps.HTTPInterceptEngine, deps.WSInterceptEngine, deps.GRPCInterceptEngine, deps.SSEInterceptEngine, deps.HoldQueue, safetyStep, logger).
			WithHoldTracker(deps.InterceptHoldTracker).
			WithScopeRecheck(hostScopeStep, httpScopeStep),
		// The scope Steps are shared so an HTTP request a Transform rule
		// modified (e.g. set_header Host) is re-checked against the live
		// TargetScope before it is forwarded (USK-1167).
		pipeline.NewTransformStep(deps.HTTPTransformEngine, deps.WSTransformEngine, deps.GRPCTransformEngine, deps.SSETransformEngine).
			WithScopeRecheck(hostScopeStep, httpScopeStep),
		pipeline.NewPluginStepPost(deps.PluginV2Engine, encoders, logger),
		pipeline.NewRecordStep(deps.FlowStore, logger, recordOpts...),
		// UpgradeStep MUST run AFTER RecordStep so the 101 response is
		// recorded as a normal HTTP envelope before the layer swap (RFC-001
		// §3.5). Without it, runUpgradeWS / runUpgradeSSE never fire and
		// (ws, on_message) / (sse, on_event) plugin hooks never reach the
		// pipeline. USK-690 omitted this step; USK-691 AC 1.4 surfaces the gap.
		session.NewUpgradeStep(),
	)
}

// buildOnStack returns the OnStackFunc invoked for non-h2 ConnectionStack
// routes (http1, bytechunk, ws-via-http1-upgrade). The closure runs the
// canonical session loop wired to the supplied Pipeline. The session
// receives SessionOptions carrying the pluginv2.Engine so post-Upgrade
// Layer constructors (runUpgradeWS) attach WithLifecycleEngine /
// WithStateReleaser. h2 routes are dispatched separately via
// buildOnHTTP2Stack.
//
// USK-710 ctx-cancellation cleanup: a watcher goroutine closes the stack
// (and therefore the underlying client + upstream conns) when ctx is
// cancelled. http1.Channel.Next is parked in conn.Read which does not
// observe ctx; without this active close the Read stays parked until the
// peer closes the socket, and listener shutdown via Manager.shutdownEntry
// times out (30 s) waiting for the handler goroutine to exit. The CONNECT
// integration tests don't exercise this because they send Connection:
// close, but a normal HTTP keep-alive client (Go's default http.Transport)
// hits this every time. Closing the stack on ctx.Done is idempotent —
// stack.Close is also called from this function's defer when the session
// returns normally.
//
// Pattern mirrors the proven recipe in
// internal/connector/full_listener_integration_test.go.
func buildOnStack(p *pipeline.Pipeline, deps Deps, headRecorder requestHeadRecorder, logger *slog.Logger) connector.OnStackFunc {
	sessOpts := buildSessionOptions(deps, deps.ListenerName)
	return func(ctx context.Context, stack *connector.ConnectionStack, _, _ *envelope.TLSSnapshot, target string) {
		defer stack.Close()

		// Watcher: close the stack when the parent ctx is cancelled so that
		// any goroutine parked inside http1.Channel.Next (conn.Read) is
		// unblocked. doneCh is closed by the deferred wg.Wait below before
		// stack.Close runs again, so the watcher exits cleanly even when
		// the session returns naturally.
		doneCh := make(chan struct{})
		var watcherWG sync.WaitGroup
		watcherWG.Add(1)
		go func() {
			defer watcherWG.Done()
			select {
			case <-ctx.Done():
				_ = stack.Close()
			case <-doneCh:
			}
		}()
		defer func() {
			close(doneCh)
			watcherWG.Wait()
		}()

		// USK-730: HTTP/1.x keep-alive runs one session per request-response
		// exchange, mirroring the H2 per-stream pattern. Other routes
		// (bytechunk Raw TCP) fall back to a single-Channel session
		// (runSingleChannelSession; pre-dialed for raw, USK-1216).
		if clientH1, ok := stack.ClientTopmost().(*http1.Layer); ok {
			upstreamH1, ok := stack.UpstreamTopmost().(*http1.Layer)
			if !ok {
				logger.Debug("proxybuild: http1 client topmost without http1 upstream", "target", target,
					"upstream_type", fmt.Sprintf("%T", stack.UpstreamTopmost()))
				return
			}
			runHTTP1ExchangeLoop(ctx, stack, clientH1, upstreamH1, p, deps, sessOpts, target, headRecorder, logger)
			return
		}

		dial := func(dctx context.Context, env *envelope.Envelope) (layer.Channel, error) {
			upL := stack.UpstreamTopmost()
			ch, ok := <-upL.Channels()
			if !ok {
				return nil, fmt.Errorf("proxybuild: upstream topmost closed before yielding a channel for %s", target)
			}
			recordUpstreamLayerPeer(dctx, p, env, upL)
			return ch, nil
		}
		if err := runSingleChannelSession(ctx, stack, dial, p, sessOpts); err != nil && !errors.Is(err, context.Canceled) {
			logger.Debug("proxybuild: session ended with error", "target", target, "error", err)
		}
	}
}

// recordUpstreamPeer records on env's Stream the upstream socket it has
// just been handed to (USK-1302): envCtx is the chosen upstream Layer's
// envelope context template, carrying ServerAddr / UpstreamProxy. Called
// from the lazy upstream dial closures after the Layer is picked and
// before the first Send goes upstream, so a Stream that never receives
// anything still names the socket it went to. A dial that fails never
// gets here, so its Stream keeps both fields empty.
func recordUpstreamPeer(ctx context.Context, p *pipeline.Pipeline, env *envelope.Envelope, envCtx envelope.EnvelopeContext) {
	if env == nil || env.StreamID == "" {
		return
	}
	p.RecordUpstreamPeer(ctx, env.StreamID, envCtx)
}

// recordUpstreamLayerPeer is recordUpstreamPeer for an upstream Layer
// known only through the layer.Layer interface: it reads the Layer's
// envelope context template when the Layer exposes one.
func recordUpstreamLayerPeer(ctx context.Context, p *pipeline.Pipeline, env *envelope.Envelope, l layer.Layer) {
	switch v := l.(type) {
	case interface {
		EnvelopeContextTemplate() envelope.EnvelopeContext
	}:
		recordUpstreamPeer(ctx, p, env, v.EnvelopeContextTemplate())
	case interface {
		EnvelopeContext() envelope.EnvelopeContext
	}:
		recordUpstreamPeer(ctx, p, env, v.EnvelopeContext())
	}
}

// isRawRelayStack reports whether stack is a [bytechunk → bytechunk] raw
// relay: both topmost Layers are bytechunk Layers over connections that
// already exist.
func isRawRelayStack(stack *connector.ConnectionStack) bool {
	_, clientRaw := stack.ClientTopmost().(*bytechunk.Layer)
	_, upstreamRaw := stack.UpstreamTopmost().(*bytechunk.Layer)
	return clientRaw && upstreamRaw
}

// runSingleChannelSession runs the session for a non-HTTP/1.x stack. A raw
// relay runs pre-dialed so both directions are read from the start and a
// server-speaks-first protocol (SMTP / MySQL / FTP / IMAPS banner) is
// relayed without waiting for the client (USK-1216); any other stack
// keeps the lazy dial of session.RunStackSession.
func runSingleChannelSession(ctx context.Context, stack *connector.ConnectionStack, dial session.DialFunc, p *pipeline.Pipeline, opts session.SessionOptions) error {
	if isRawRelayStack(stack) {
		return runRawRelaySession(ctx, stack, p, opts)
	}
	return session.RunStackSession(ctx, stack, dial, p, opts)
}

// runRawRelaySession runs the pre-dialed session for a [bytechunk →
// bytechunk] raw relay and then releases the client Layer's plugin scopes
// once more (USK-1083 review S-2). The client Layer releases them on its
// first Close, but when the ctx-cancel watcher makes that Close, a
// PluginStep dispatch already in flight re-creates the (ConnID, client
// StreamID) scope, and the deferred stack.Close no longer reaches the
// Layers. Once RunPreDialedStackSession has returned no session goroutine
// can dispatch again, so this release is the last one.
//
// The client Layer is captured before the session runs: stack.Close
// clears the stack's Layer list, so ClientTopmost is nil afterwards.
//
// Before relaying anything it refuses a relay the target scope does not
// admit for raw bytes (refuseRawRelay, USK-1130 review S-1).
func runRawRelaySession(ctx context.Context, stack *connector.ConnectionStack, p *pipeline.Pipeline, opts session.SessionOptions) error {
	clientRaw, _ := stack.ClientTopmost().(*bytechunk.Layer)
	if clientRaw != nil && refuseRawRelay(ctx, clientRaw.EnvelopeContext(), p, opts) {
		clientRaw.ReleaseState()
		return nil
	}
	// USK-1302: a raw relay has no lazy dial, so the upstream socket's
	// peer is recorded when the session ends — a Stream whose upstream
	// sent nothing gets it there; when upstream did send, the Receive
	// projection already wrote the same value and this is write-free.
	// Captured now: stack.Close clears the stack's Layer list.
	if upstreamRaw, ok := stack.UpstreamTopmost().(*bytechunk.Layer); ok {
		onComplete := opts.OnComplete
		opts.OnComplete = func(cbCtx context.Context, streamID string, err error) {
			p.RecordUpstreamPeer(cbCtx, streamID, upstreamRaw.EnvelopeContext())
			if onComplete != nil {
				onComplete(cbCtx, streamID, err)
			}
		}
	}
	err := session.RunPreDialedStackSession(ctx, stack, p, opts)
	if clientRaw != nil {
		clientRaw.ReleaseState()
	}
	return err
}

// refuseRawRelay reports whether a raw relay must be refused before its
// first byte is relayed (USK-1130 review S-1). The connection gates admit
// a host that only a path-scoped allow names provisionally on routes that
// may still carry HTTP (tcp_forwards auto, CONNECT / SOCKS5 inner peek,
// TLS MITM); a route that resolved to raw bytes never yields a request
// path, so U1(a)'s strict rule applies once the route is known:
//
//   - the admitting gate's check re-run strictly, with the gate's own
//     scheme (connector.LiveConnHandle.ResolveOpaque). It also marks the
//     live connection resolved, before the check and so before the relay
//     starts, so every later policy-change re-evaluation (Reconcile /
//     Settle) is strict too and narrowing the scope to a path-scoped
//     allow cuts the relay (USK-1283);
//   - HostScopeStep's verdict on the first client chunk, evaluated now
//     rather than when the client first writes (Pipeline.AdmitsRawRelay),
//     since a server-first upstream would otherwise reach a silent client.
//
// A refusal is recorded as a payload-free audit Stream (blocked_by
// target_scope) through the session's OnPipelineDrop hook; the caller
// returns without relaying and its deferred stack.Close drops both legs.
func refuseRawRelay(ctx context.Context, envCtx envelope.EnvelopeContext, p *pipeline.Pipeline, opts session.SessionOptions) bool {
	allowed, reason := connector.LiveConnFromContext(ctx).ResolveOpaque()
	if allowed && p.AdmitsRawRelay(ctx, envCtx) {
		return false
	}
	if reason == "" {
		reason = "target scope does not admit a raw relay"
	}
	connector.LoggerFromContext(ctx, slog.Default()).Info("raw relay target blocked by scope",
		"target", envCtx.TargetHost, "reason", reason)
	if opts.OnPipelineDrop != nil {
		opts.OnPipelineDrop(ctx, &envelope.Envelope{
			Direction: envelope.Send,
			Protocol:  envelope.ProtocolRaw,
			Context:   envCtx,
			Message:   &envelope.RawMessage{},
		}, pipeline.BlockedByTargetScope)
	}
	return true
}

// runHTTP1ExchangeLoop iterates the HTTP/1.x client Layer's Channels()
// (one per request-response exchange) and spawns one goroutine per
// exchange running session.RunStackSessionExchange. Mirrors the H2
// per-stream dispatch (buildOnHTTP2Stack). The upstream HTTP/1.x Layer is
// shared across all exchanges; each goroutine's dial closure calls
// upstreamH1.OpenExchange() to register its per-exchange response slot.
//
// USK-934: each exchange is run through connector.DispatchH1Channel
// before entering RunStackSessionExchange. When the request's content-
// type matches application/grpc-web[-text][+proto|...], the client-side
// per-exchange Channel is wrapped with grpcweb.Wrap (RoleServer) and the
// upstream-side Channel is wrapped via connector.WrapH1UpstreamForDispatch
// (RoleClient). Envelopes emitted by these wraps carry
// Protocol=ProtocolGRPCWeb so the canonical record_step.maybeRetagProtocol
// re-tags Stream.Protocol from "http" to "grpc-web". For any non-grpc-web
// content-type the dispatch is a no-op and the exchange flows through
// unchanged.
//
// Upgrade flow (WS / SSE) is owned by RunStackSessionExchange; on detach
// the http1 Layer's spawn loop closes Channels() and the loop exits.
func runHTTP1ExchangeLoop(
	ctx context.Context,
	stack *connector.ConnectionStack,
	clientH1, upstreamH1 *http1.Layer,
	p *pipeline.Pipeline,
	deps Deps,
	sessOpts session.SessionOptions,
	target string,
	headRecorder requestHeadRecorder,
	logger *slog.Logger,
) {
	grpcwebOpts := connector.GRPCWebOptionsFromBuildConfig(deps.BuildConfig)
	// USK-998: wrap the per-CONNECT upstream Layer in a chain so each
	// per-exchange dial closure can detect a stale keep-alive conn
	// (server idle FIN / RST) and transparently redial. closeAll on
	// CONNECT exit tears down every redial step (original + successors).
	chain := newH1Chain(upstreamH1, connector.UpstreamTargetOf(stack, target), connector.UpstreamTLSShapeOf(stack), deps.BuildConfig, logger, deps.H1UpstreamMetrics)
	// USK-1410: keep the stack's upstream topmost on the chain's live
	// Layer, and route per request on a plain-HTTP forward stack.
	chain.attachStack(stack)
	defer chain.closeAll()
	var wg sync.WaitGroup
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case clientCh, ok := <-clientH1.Channels():
			if !ok {
				wg.Wait()
				return
			}
			wg.Add(1)
			go func(ch layer.Channel) {
				defer wg.Done()
				runHTTP1Exchange(ctx, stack, clientH1, ch, chain, p, sessOpts, target, grpcwebOpts, headRecorder, logger, deps.H1UpstreamMetrics)
			}(clientCh)
		}
	}
}

// runHTTP1Exchange runs one HTTP/1.x per-exchange Channel through the
// H1 dispatcher (content-type-based grpc-web auto-classify, USK-934) and
// then into session.RunStackSessionExchange. Extracted from
// runHTTP1ExchangeLoop for readability — the wrap + dial-closure
// composition has grown beyond the inline goroutine body it used to be.
//
// Per-exchange grpc-web record callback: when the request matches
// application/grpc-web[-text][+proto|...], the per-exchange
// session.GRPCWebBase64RecordOption installs the WireLevel=grpcweb-base64
// overlay producer on BOTH the client-side and upstream-side
// grpcweb.Wrap calls. Same closure → independent per-direction sequence
// counters → distinct (StreamID, Direction, sequence, wire_level) tuples
// per the schemaV14 UNIQUE constraint. Mirrors the H2 pattern in
// buildOnHTTP2Stack (USK-898).
func runHTTP1Exchange(
	ctx context.Context,
	stack *connector.ConnectionStack,
	clientH1 *http1.Layer,
	clientCh layer.Channel,
	chain *h1Chain,
	p *pipeline.Pipeline,
	sessOpts session.SessionOptions,
	target string,
	baseGRPCWebOpts []grpcweb.Option,
	headRecorder requestHeadRecorder,
	logger *slog.Logger,
	metrics *H1UpstreamMetrics,
) {
	// Per-exchange wire-record Option for the gRPC-Web text-variant
	// base64 wire bytes. The same closure is installed on both the
	// client-side and upstream-side grpcweb wraps; the closure runs
	// independent per-direction sequence counters and rewrites
	// env.StreamID to clientCh.StreamID() for unification (mirroring
	// the H2 wiring in buildOnHTTP2Stack).
	streamFlowCtx := envelope.EnvelopeContext{ConnID: stack.ConnID, TargetHost: target}
	grpcWebBase64Opt := session.GRPCWebBase64RecordOption(ctx, p, clientCh.StreamID(), streamFlowCtx)
	streamGRPCWebOpts := make([]grpcweb.Option, 0, len(baseGRPCWebOpts)+1)
	streamGRPCWebOpts = append(streamGRPCWebOpts, baseGRPCWebOpts...)
	streamGRPCWebOpts = append(streamGRPCWebOpts, grpcWebBase64Opt)

	dispatchedCh, err := connector.DispatchH1Channel(ctx, clientCh, grpcweb.RoleServer, streamGRPCWebOpts, logger)
	if err != nil {
		// Peer hung up before sending a request, or the client Channel
		// produced a non-HTTPMessage first envelope (programmer error
		// elsewhere). Drop the exchange; the session loop normally
		// surfaces these as state="error" but the dispatcher consumed
		// the first Next so there's no envelope to drive the record
		// path. The http1 layer cleans up its own state on Close.
		// USK-1181: a request head the Layer itself closed (deadline,
		// 414, 431) never became an envelope; record it here.
		_ = clientCh.Close()
		// USK-1410: on a forward stack, name the upstream the connection
		// is bound to now, which a switch may have moved off target.
		recordH1RequestHead(ctx, headRecorder, stack.ConnID, chain.boundTarget(target), err)
		if !errors.Is(err, context.Canceled) {
			logger.Debug("proxybuild: http1 dispatch failed",
				"target", target, "stream_id", clientCh.StreamID(), "error", err)
		}
		return
	}

	// dialFailed records that this exchange never reached an upstream, so
	// the client will receive no response for it.
	var dialFailed atomic.Bool
	dial := func(dctx context.Context, env *envelope.Envelope) (layer.Channel, error) {
		// USK-998: probe the current upstream Layer for staleness (peer
		// idle-FIN / RST during keep-alive) and transparently redial when
		// stale. Returns the same Layer fast when alive.
		// USK-1410: on a plain-HTTP forward stack, a request naming
		// another target (its TargetHost, stamped by the client Layer
		// from the received request) switches the upstream first. Only a
		// request the Pipeline let through gets here, so a dropped, held
		// or answered request never dials its target.
		var reqTarget string
		if env != nil {
			reqTarget = env.Context.TargetHost
		}
		upstreamH1, err := chain.Acquire(dctx, reqTarget)
		if err != nil {
			dialFailed.Store(true)
			refuseForwardExchange(dctx, clientH1, sessOpts, env, err)
			return nil, fmt.Errorf("dial: %w", err)
		}
		upCh := upstreamH1.OpenExchange()
		if upCh == nil {
			dialFailed.Store(true)
			return nil, fmt.Errorf("proxybuild: upstream http1 layer closed before opening exchange for %s", target)
		}
		// USK-934: wrap the upstream channel with the same per-protocol
		// layer the client side chose. Without this dispatch the upstream
		// stays a bare http1 Channel and rejects GRPCStartMessage on the
		// first Send (the http1 Channel only accepts *envelope.HTTPMessage),
		// aborting the exchange before any envelope reaches the Pipeline.
		// Mirrors USK-771's H2 symmetry fix.
		var reqProto envelope.Protocol
		if env != nil {
			reqProto = env.Protocol
		}
		// Capture the dispatch closure so the USK-999 retry wrapper can
		// re-apply the same per-protocol wrapping on the fresh
		// OpenExchange channel produced by chain.Redial.
		dispatchWrap := func(ch layer.Channel) layer.Channel {
			return connector.WrapH1UpstreamForDispatch(ch, reqProto, streamGRPCWebOpts)
		}
		dispatched := dispatchWrap(upCh)
		// USK-1302: the Stream now has an upstream socket; record its
		// peer whether or not anything is ever received on it.
		recordUpstreamPeer(dctx, p, env, upstreamH1.EnvelopeContextTemplate())
		// USK-999: wrap in a retrying upstream channel that absorbs the
		// ~5% race window left by USK-998 Phase 1 (server FIN between
		// HealthCheck and Write). On *http1.StaleUpstreamError{ReplaySafe:true}
		// the wrapper force-redials the chain and replays the Send once.
		retrying := newRetryingUpstreamChannel(dispatched, chain, dispatchWrap, logger, target, metrics)
		retrying.recordPeer = p.RecordUpstreamPeer
		return retrying, nil
	}
	if err := session.RunStackSessionExchange(ctx, stack, dispatchedCh, dial, p, sessOpts); err != nil && !errors.Is(err, context.Canceled) {
		logger.Debug("proxybuild: http1 exchange ended with error", "target", target, "error", err)
	}
	if dialFailed.Load() {
		// USK-1079 review F-1: no upstream (e.g. the redial replacing a
		// retired raw-authoritative upstream failed), so this request gets
		// no response. HTTP/1.x answers in request order, so the client
		// connection cannot continue past a missing response: end it now
		// rather than leave the client waiting until its own timeout. The
		// close unblocks the exchange loop, which tears the stack down.
		_ = clientH1.Close()
	}
}

// refuseForwardExchange answers the request of a forward-proxy exchange
// whose upstream switch was refused (err wraps *connector.ForwardRefusal,
// USK-1410) the way the forward handler's first-request gate answers a
// refused connection: the refusal's response (403 / 429 / 400 / 502,
// Connection: close) is written and the client connection closed. A
// policy refusal (target_scope / rate_limit) is recorded on the request's
// Stream through the session's OnPipelineDrop recorder — State=error with
// blocked_by and the gate's audit tags — which also keeps the session's
// OnComplete from overwriting it. A 502 / 400 is left to OnComplete,
// which records State=error from the dial error. Any other err (a
// same-target redial failure) is not answered: unchanged behavior, the
// client connection is closed without a response.
func refuseForwardExchange(ctx context.Context, clientH1 *http1.Layer, opts session.SessionOptions, env *envelope.Envelope, err error) {
	var refusal *connector.ForwardRefusal
	if !errors.As(err, &refusal) {
		return
	}
	clientH1.RefuseExchange(refusal.Response)
	if refusal.BlockedBy != "" && opts.OnPipelineDrop != nil && env != nil {
		opts.OnPipelineDrop(withStreamRecordedBeforeDrop(pipeline.WithBlockAnnotations(ctx, refusal.Tags)), env, refusal.BlockedBy)
	}
}

// buildOnHTTP2Stack handles the h2 ALPN route. Per the recipe in
// internal/layer/http2/http2_integration_test.go, it iterates the client
// HTTP/2 Layer's Channels(), dispatches each stream through
// connector.DispatchH2StreamWithOpts (so plugin lifecycle hooks reach
// grpc / grpcweb / httpaggregator wrappers), and runs
// session.RunStackSessionExchange per stream against the upstream Layer's
// OpenStream-issued Channel. RunStackSessionExchange is the upgrade-aware
// entry point — it detects ErrUpgradePending and dispatches to
// runUpgradeWSOverH2 (RFC 8441 extended CONNECT → per-stream WS swap) so
// the wss-over-h2 swap orchestrator (USK-765) is reachable on the live
// data path. Mirrors the per-exchange h1 dispatch in runHTTP1ExchangeLoop.
//
// The connector's dispatch path returns the h2 Layer to the HTTP/2 pool on
// exit (handler-config-level guarantee), so this closure must not Close
// upstreamH2; only the per-stream channels and the WaitGroup ordering matter.
func buildOnHTTP2Stack(p *pipeline.Pipeline, deps Deps, logger *slog.Logger) connector.OnHTTP2StackFunc {
	sessOpts := buildSessionOptions(deps, deps.ListenerName)
	grpcOpts := connector.GRPCOptionsFromBuildConfig(deps.BuildConfig)
	grpcwebOpts := connector.GRPCWebOptionsFromBuildConfig(deps.BuildConfig)
	return func(ctx context.Context, stack *connector.ConnectionStack, upstreamH2 *http2.Layer, _, _ *envelope.TLSSnapshot, target string) {
		clientL, ok := stack.ClientTopmost().(*http2.Layer)
		if !ok {
			logger.Debug("proxybuild: h2 OnStack: client topmost is not *http2.Layer",
				"target", target, "type", fmt.Sprintf("%T", stack.ClientTopmost()))
			return
		}
		clientLOpts, upstreamLOpts := h2AggregatorOptions(clientL, upstreamH2, deps.PluginV2Engine,
			deps.BuildConfig, deps.RecordMaxBodySize)

		// USK-816 / USK-991: when the pooled upstreamH2 (or a previously
		// redialed Layer) goes stale during a long intercept hold — server
		// GOAWAY / idle FIN — per-stream dial closures transparently
		// fall back to a fresh dial. The fresh Layer is shared across all
		// subsequent streams in this CONNECT lifecycle via redialChain.current
		// + mutex-serialised dial, so concurrent streams do not each open a
		// new upstream conn. The fresh Layers are owned by this handler — all
		// chain steps are closed in the deferred cleanup below.
		//
		// USK-991: the reactive chain is unbounded (browser-equivalent
		// transparency: each request that finds the head stale may redial,
		// with at most one retry; the per-CONNECT lifetime is the natural
		// bound). The speculative pre-warm is not: it stops after a
		// pre-warmed head goes away without carrying a stream (USK-1179),
		// so an upstream that GOAWAYs every connection cannot make an
		// idle CONNECT redial in a loop. Prior
		// Layers are retained for the CONNECT's lifetime so in-flight
		// streams on them drain naturally up to GOAWAY's last_stream_id
		// (RFC 9113 §6.8) — close-on-CONNECT-exit, not close-on-swap.
		//
		// USK-992 / USK-994: GOAWAY on the current chain head (chain[0] =
		// the pooled upstreamH2, or the latest fresh step) wakes the
		// per-CONNECT pre-warm worker, which dials the next step off the
		// wire-read hot path. startH2UpstreamRedial owns that wiring and is
		// shared with the tcp_forward h2 path (USK-1165); only the mint
		// function is CONNECT-specific. stopRedial closes every fresh step,
		// stops the worker and unregisters the chain[0] observer — it runs
		// after wg.Wait() so in-flight streams drain first.
		chain := newRedialChain(deps.H2UpstreamMetrics)
		// USK-1315: redial with the stack's dial target / TLS authority
		// split, not the callback's single target.
		upstreamTarget := connector.UpstreamTargetOf(stack, target)
		mint := func(dctx context.Context, _ string, stale *http2.Layer, generation int, onGoAway func()) (*http2.Layer, error) {
			return connector.RedialUpstreamH2(dctx, upstreamTarget, stale, deps.BuildConfig, generation, onGoAway)
		}
		redialFn, stopRedial := startH2UpstreamRedial(ctx, target, upstreamH2, chain, mint, logger)
		defer stopRedial()

		var wg sync.WaitGroup
		for {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case clientCh, ok := <-clientL.Channels():
				if !ok {
					wg.Wait()
					return
				}
				wg.Add(1)
				go func(ch layer.Channel) {
					defer wg.Done()
					// USK-896: per-stream gRPC LPM wire-record Option. Built
					// inside the per-stream goroutine because the LPM
					// record-only Pipeline closure captures per-stream
					// scope (target → flowCtx.TargetHost; client-side
					// StreamID → session-scope identity used for the
					// upstream-side StreamID rewrite mirroring
					// session.upstreamToClient). The Option is a no-op
					// when p is nil; client-side and upstream-side share
					// the same closure so both directions of a bidi RPC's
					// LPMs are recorded under the same sequence counters
					// and the same Stream row.
					// USK-910 defense-in-depth: pre-populate ConnID alongside
					// TargetHost. The wire-record callbacks no longer use this
					// template to overwrite env.Context (the inner envelope's
					// Context populated by the producing Layer wins), but
					// keeping ConnID here preserves the parameter's documented
					// semantics for any future caller that does consult it.
					streamFlowCtx := envelope.EnvelopeContext{ConnID: stack.ConnID, TargetHost: target}
					lpmOpt := session.GRPCLPMRecordOption(ctx, p, ch.StreamID(), streamFlowCtx)
					// USK-899: per-stream native-gRPC h2 DATA frame
					// wire-record Option. Closes the wire_level=h2-frame
					// producer gap left by USK-897 — native gRPC over
					// h2 bypasses httpaggregator.Wrap, so the
					// aggregator's h2-frame callback never fires here.
					// Wiring shape mirrors the LPM Option above (single
					// closure shared across client-side + upstream-side
					// grpc.Wrap calls; per-direction atomic counters in
					// the closure keep Send / Receive in independent
					// sequence spaces; StreamID unification mirrors
					// session.upstreamToClient). With this Option,
					// native-gRPC streams record three wire_level rows
					// per direction: semantic + grpc-lpm-frame +
					// h2-frame.
					grpcH2FrameOpt := session.GRPCH2DataFrameRecordOption(ctx, p, ch.StreamID(), streamFlowCtx)
					streamGRPCOpts := make([]grpclayer.Option, 0, len(grpcOpts)+2)
					streamGRPCOpts = append(streamGRPCOpts, grpcOpts...)
					streamGRPCOpts = append(streamGRPCOpts, lpmOpt)
					streamGRPCOpts = append(streamGRPCOpts, grpcH2FrameOpt)

					// USK-897: per-stream aggregator-path h2 DATA frame
					// wire-record Option. Same wiring shape as the gRPC
					// LPM Option above (single closure shared across
					// client-side + upstream-side wraps; the closure's
					// per-direction counters keep Send / Receive in
					// independent sequence spaces; the closure rewrites
					// upstream-side env.StreamID to the client-side
					// session-scope StreamID for unification). Covers the
					// gRPC-Web and default (plain HTTP/2 + httpaggregator)
					// branches of DispatchH2StreamFull; the native-gRPC
					// branch ignores aggregatorOpts and records LPM
					// envelopes instead via streamGRPCOpts above.
					aggH2FrameOpt := session.AggregatorH2FrameRecordOption(ctx, p, ch.StreamID(), streamFlowCtx)
					streamAggOpts := []httpaggregator.WrapOption{aggH2FrameOpt}
					// USK-1485: the client-side wrap also records a
					// buffered request it refused over max_body_size (the
					// request never reaches the Pipeline).
					clientAggOpts := []httpaggregator.WrapOption{aggH2FrameOpt,
						session.AggregatorRefusedRequestRecordOption(ctx, p, ch.StreamID())}

					// USK-898: per-stream gRPC-Web base64 body wire-
					// record Option. Same wiring shape as the gRPC LPM
					// Option above — single closure shared across
					// client-side + upstream-side grpcweb wraps; the
					// closure's per-direction counters keep Send / Receive
					// in independent sequence spaces; the closure rewrites
					// upstream-side env.StreamID to the client-side
					// session-scope StreamID for unification. Fires only
					// on text variants (application/grpc-web-text[+proto])
					// — binary variants do not pass through the layer's
					// base64 decode branch and the channel does not fire
					// the callback by construction.
					grpcWebBase64Opt := session.GRPCWebBase64RecordOption(ctx, p, ch.StreamID(), streamFlowCtx)
					streamGRPCWebOpts := make([]grpcweb.Option, 0, len(grpcwebOpts)+1)
					streamGRPCWebOpts = append(streamGRPCWebOpts, grpcwebOpts...)
					streamGRPCWebOpts = append(streamGRPCWebOpts, grpcWebBase64Opt)

					aggCh, derr := connector.DispatchH2StreamFull(
						ctx, ch, httpaggregator.RoleServer,
						clientLOpts, logger, streamGRPCOpts, streamGRPCWebOpts, clientAggOpts,
					)
					if derr != nil {
						logger.Debug("proxybuild: h2 dispatch failed",
							"target", target, "stream_id", ch.StreamID(), "error", derr)
						_ = ch.Close()
						return
					}
					dial := func(dctx context.Context, env *envelope.Envelope) (layer.Channel, error) {
						upL, upCh, oerr := openUpstreamStreamWithRetry(
							dctx, target, upstreamH2, chain, redialFn, logger,
						)
						if oerr != nil {
							return nil, oerr
						}
						// Project the upstream Layer's BodyOpts onto the
						// per-stream wrap so a fresh-dialed Layer's body
						// configuration matches the original.
						lopts := upstreamLOpts
						if upL != upstreamH2 {
							lopts = upstreamLOpts.WithLayer(upL)
						}
						// USK-771: wrap the upstream channel with the same
						// per-protocol layer the client side chose. Without
						// this dispatch the upstream stayed httpaggregator-
						// wrapped and rejected GRPCStartMessage on the first
						// Send, which the session translated into an upstream
						// stream Close → RST_STREAM(CANCEL) before any
						// envelope reached the Pipeline.
						var reqProto envelope.Protocol
						if env != nil {
							reqProto = env.Protocol
						}
						// USK-1302: record the peer of the Layer this
						// stream actually opened on (pooled or redialed).
						recordUpstreamPeer(dctx, p, env, upL.EnvelopeContextTemplate())
						return connector.WrapH2UpstreamForDispatchFull(
							upCh, reqProto, lopts, streamGRPCOpts, streamGRPCWebOpts, streamAggOpts,
						), nil
					}
					if err := session.RunStackSessionExchange(ctx, stack, aggCh, dial, p, withStreamIDFallback(sessOpts, ch.StreamID())); err != nil && !errors.Is(err, context.Canceled) {
						logger.Debug("proxybuild: h2 stream exchange ended with error",
							"target", target, "stream_id", ch.StreamID(), "error", err)
					}
				}(clientCh)
			}
		}
	}
}

// registerPooledChainHeadObserver attaches a GOAWAY observer onto the
// pooled chain[0] Layer (the upstreamH2 *http2.Layer handed to
// buildOnHTTP2Stack) so the first GOAWAY observed inside a CONNECT
// also triggers the proactive pre-warm worker — closing the
// chain[0]-only latency-distortion gap PR #67 (USK-992) explicitly
// left open. See USK-994 for the design and the chain[1+] symmetry.
//
// The observer applies the head-comparison guard (design review Q5):
// wake fires only while chain[0] is the current head. Once
// selectUpstreamForDialWithTrigger or the pre-warm worker swaps chain.current to
// chain[1+], subsequent GOAWAYs on chain[0] (RFC 9113 §6.8 multi-
// GOAWAY permitted) are gated out — those streams are draining under
// browser-equivalent semantics and the chain has moved on.
//
// The returned cancel func MUST run at CONNECT exit — the pooled Layer
// outlives this CONNECT (it is returned to the pool by dispatchStack),
// so leaving the registration in place would (a) leak the per-CONNECT
// closure capture across CONNECTs and (b) cause a future CONNECT's
// GOAWAY observation to tickle this CONNECT's already-stale wake
// channel.
func registerPooledChainHeadObserver(pooled *http2.Layer, chain *redialChain) (cancel func()) {
	return pooled.RegisterGoAwayObserver(func() {
		if chain.current.Load() != nil {
			return
		}
		chain.tickleWake()
	})
}

// mintH2Func mints a fresh upstream HTTP/2 Layer for one redial chain
// step and wires onGoAway as its GOAWAY observer (http2.WithGoAwayObserver).
// It is the only path-specific piece of the redial machinery: the CONNECT
// path wraps connector.RedialUpstreamH2 (per-host TLS, uTLS, ALPN [h2]),
// the tcp_forward path re-runs the forward upstream dial (USK-1165).
// stale may be the chain's previous head or chain[0]; implementations must
// not assume it is non-nil.
type mintH2Func func(ctx context.Context, target string, stale *http2.Layer, generation int, onGoAway func()) (*http2.Layer, error)

// startH2UpstreamRedial wires the USK-991 / USK-992 / USK-994 upstream
// redial machinery around chain0, the upstream Layer a connection started
// with, and returns the redialFunc the per-stream dial closures hand to
// openUpstreamStreamWithRetry plus the teardown func.
//
//   - chain0 gets a head-gated GOAWAY observer
//     (registerPooledChainHeadObserver) so its first GOAWAY wakes the
//     pre-warm worker.
//   - Every Layer mint produces gets a GOAWAY observer that wakes the
//     worker only while that Layer is the current chain head
//     (headGatedRedialFunc).
//   - The pre-warm worker runs until ctx is done or teardown runs.
//
// The returned stop func MUST run once the connection's streams have
// finished (after the per-stream WaitGroup): it closes every fresh chain
// step, stops the worker, and unregisters the chain0 observer (chain0 may
// outlive the connection — the CONNECT path returns it to the pool).
// chain0 itself is not closed; its owner closes it.
func startH2UpstreamRedial(
	ctx context.Context,
	target string,
	chain0 *http2.Layer,
	chain *redialChain,
	mint mintH2Func,
	logger *slog.Logger,
) (redialFunc, func()) {
	unregister := registerPooledChainHeadObserver(chain0, chain)
	redialFn := headGatedRedialFunc(chain, mint)
	chain.startPrewarmWorker(ctx, target, redialFn, chain0, logger)
	return redialFn, func() {
		chain.closeAll()
		unregister()
	}
}

// headGatedRedialFunc adapts mint into a redialFunc whose minted Layers
// wake the pre-warm worker on GOAWAY only while they are the current chain
// head. A GOAWAY on a no-longer-current (drained-out) chain step must not
// trigger pre-warm: those streams drain under browser-equivalent semantics
// (RFC 9113 §6.8) and the chain has already moved on (USK-992 design
// review Q5).
func headGatedRedialFunc(chain *redialChain, mint mintH2Func) redialFunc {
	return func(dctx context.Context, t string, stale *http2.Layer, generation int) (*http2.Layer, error) {
		// firingLayerCell breaks the chicken-and-egg: the observer closure
		// is passed to the mint before the fresh Layer pointer exists; we
		// assign the pointer immediately after the mint returns
		// (atomic.Pointer for safe publication across goroutines — the
		// observer fires on readerLoop, this assignment runs on the
		// selectUpstreamForDialWithTrigger slow-path or pre-warm worker goroutine).
		var firingLayerCell atomic.Pointer[http2.Layer]
		fresh, err := mint(dctx, t, stale, generation, func() {
			firing := firingLayerCell.Load()
			if firing == nil {
				// Race: observer fired before the dial-completion store.
				// ClientRole http2.New does not wait for the peer's
				// SETTINGS, so an upstream that sends GOAWAY immediately
				// can land here; the wake is dropped and the head stays
				// stale until the reactive path (or a later wake) replaces
				// it. That is safe — at worst one pre-warm is skipped — and
				// it can only reduce the dial rate USK-1179 bounds.
				return
			}
			if firing != chain.current.Load() {
				return
			}
			chain.tickleWake()
		})
		if err != nil {
			return nil, err
		}
		firingLayerCell.Store(fresh)
		return fresh, nil
	}
}

// redialFunc is the closure proxybuild hands to selectUpstreamForDialWithTrigger.
// generation is 1 for the first redial off the pooled upstreamH2, 2 for
// the next chain step, etc. (USK-991). Implementations stamp the fresh
// Layer's ConnID with a generation-aware suffix so per-step diagnostics
// stay readable.
type redialFunc func(ctx context.Context, target string, stale *http2.Layer, generation int) (*http2.Layer, error)

// redialChain holds the chain of fresh *http2.Layer instances produced
// by recursive GOAWAY-driven redials within a single CONNECT lifecycle
// (USK-991). The pooled upstreamH2 is the implicit chain[0] and is
// managed separately by dispatchStack (Pool.Put/Close).
//
// Invariants:
//   - mu serialises append-to-layers + current.Store. Single-writer-on-
//     append guarantees no in-flight goroutine observes a partially
//     constructed slice and that current always points to a Layer
//     already inserted into layers.
//   - current is a pointer to the most recently appended fresh Layer or
//     nil before the first redial; readers (selectUpstreamForDialWithTrigger) use
//     it on the fast path without acquiring mu.
//   - layers retains every fresh Layer for the connection's lifetime.
//     They are all closed by closeAll() via the stop func returned by
//     startH2UpstreamRedial, which the connection owner runs at exit
//     (buildOnHTTP2Stack for CONNECT, runTCPForwardH2Loop for
//     tcp_forward, USK-1165).
//     Browser-equivalent semantics: prior chain steps drain their in-
//     flight streams naturally up to GOAWAY's last_stream_id (RFC 9113
//     §6.8); the proxy does not tear them down on swap.
//
// USK-992 — proactive pre-warm:
//   - wake is a cap=1 buffered channel tickled (via non-blocking send)
//     from the WithGoAwayObserver callback wired onto each fresh chain
//     step. The cap=1 + non-blocking-send idiom collapses N rapid
//     GOAWAY observations into at most one in-flight pre-warm dial per
//     CONNECT (sibling of *http2.Layer.windowUpdated/signalWindowUpdate).
//   - prewarmDone is closed by closeAll under closeOnce so the worker
//     goroutine exits exactly once. Single-writer close ownership of
//     prewarmDone belongs to closeAll (CLAUDE.md Concurrency Checklist).
//   - The worker goroutine is started by startPrewarmWorker from
//     startH2UpstreamRedial (called by buildOnHTTP2Stack and
//     runTCPForwardH2Loop) and exits on ctx.Done() OR prewarmDone close.
//     A pre-warm dial in flight when teardown begins still honors ctx
//     (RedialUpstreamH2's dial helper); the worker checks ctx.Err()
//     after each dial before appending to chain.layers, immediately
//     closing any Layer that returns after teardown so no goroutine
//     leak.
//
// USK-1179 — pre-warm cap:
//   - The worker does not replace a head it dialed itself that never
//     carried a locally initiated stream (http2.Layer.InitiatedStreams).
//     The wake is consumed and counted as prewarm_suppressed; the head
//     stays in place and the reactive path redials when a request needs
//     it. chain[0] and reactive-minted heads are exempt, and a
//     pre-warmed head that served a stream is pre-warmed past as before,
//     so an idle connection costs at most chain[0] plus one speculative
//     upstream connection however often the upstream sends GOAWAY.
//   - Each client request adds at most four upstream connections.
//     Normally it is three: the reactive dial, at most one
//     refused-stream retry dial, and one pre-warm off a head that
//     carried the stream. A fourth is possible in a narrow race: the
//     reactive head's GOAWAY lands after it is published as the head
//     but before OpenStream, so the stream is refused while that head
//     is unused, and the worker still pre-warms off it because
//     reactive-minted heads are exempt from suppression. The bound is
//     constant and request-driven either way.
type redialChain struct {
	mu      sync.Mutex
	layers  []*http2.Layer
	current atomic.Pointer[http2.Layer]

	wake        chan struct{}
	prewarmDone chan struct{}
	closeOnce   sync.Once

	// metrics receives counter updates for the USK-1001 h2 upstream
	// redial / refused-retry surface. Mirrors h1Chain.metrics — nil-safe
	// (every emit helper guards on a nil receiver) so tests that
	// construct a redialChain directly without a Manager continue to
	// work unchanged.
	metrics *H2UpstreamMetrics

	// liveGen is the number of redial steps this chain currently
	// contributes to the manager-wide chainGenerationLive gauge. Bumped
	// under c.mu on every redial-append (both the reactive
	// selectUpstreamForDialWithTrigger slow path and the pre-warm worker);
	// consumed by closeAll so the manager's live counter is decremented
	// by the exact contribution of this chain. Tracking the
	// contribution here (rather than recomputing from len(c.layers) at
	// close time) keeps the counter stable if future evolutions change
	// how layers are accounted.
	liveGen int64

	// closed is set under mu by closeAll; the pre-warm worker checks it
	// before appending so a dial completing after teardown is closed
	// rather than leaked.
	closed bool
}

// newRedialChain constructs a redialChain. metrics may be nil — every
// counter emit helper short-circuits on a nil receiver. Production
// callers thread the Manager-level [H2UpstreamMetrics] pointer here so
// every per-CONNECT chain emits into the same struct (mirrors
// newH1Chain). Tests that don't care about counters pass nil.
func newRedialChain(metrics *H2UpstreamMetrics) *redialChain {
	return &redialChain{
		wake:        make(chan struct{}, 1),
		prewarmDone: make(chan struct{}),
		metrics:     metrics,
	}
}

// tickleWake performs the canonical non-blocking send on c.wake. Mirrors
// *http2.Layer.signalWindowUpdate (internal/layer/http2/reader.go:622).
// Safe to call concurrently from any goroutine, including the
// WithGoAwayObserver callback firing on readerLoop. A wake already
// buffered is the dedup signal: the next wake observation will drain
// it and dial once for the run of inputs that arrived while the wake
// was pending.
func (c *redialChain) tickleWake() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// startPrewarmWorker launches the per-CONNECT pre-warm worker goroutine.
// The worker blocks on c.wake; each drain runs one dialFresh and, on
// success, appends the fresh Layer to chain.layers and atomically swaps
// chain.current under chain.mu. The worker exits on ctx.Done() (CONNECT
// teardown) or c.prewarmDone close (closeAll).
//
// The pre-warm dial uses generation = len(chain.layers)+1 so the
// fresh Layer's ConnID suffix mirrors the reactive path
// (selectUpstreamForDialWithTrigger). Both worker-driven and reactive paths share
// chain.mu so they serialise cleanly at the append step. The reactive
// path's own re-check under chain.mu means if it wins the race and
// dials first, the worker's pre-dial isStaleH2 check on the now-fresh
// head skips the redundant dial. Conversely if pre-warm wins, the
// reactive path's selectUpstreamForDialWithTrigger sees the pre-warmed Layer as
// the new head and bypasses its own dial.
//
// chain0 is the Layer the connection started with (the implicit
// chain[0]: the pooled upstreamH2 on the CONNECT path, the stack's
// upstream Layer on the tcp_forward path). While no redial has happened
// yet chain.current is nil, so chain0 is the head the worker checks for
// staleness and hands to dialFresh as stale (USK-1178: passing nil made
// connector.RedialUpstreamH2 fail with "stale is nil", so the USK-994
// chain[0] pre-warm never succeeded). nil is accepted for tests that
// drive the worker without a chain[0].
func (c *redialChain) startPrewarmWorker(
	ctx context.Context,
	target string,
	dialFresh redialFunc,
	chain0 *http2.Layer,
	logger *slog.Logger,
) {
	go c.runPrewarmWorker(ctx, target, dialFresh, chain0, logger)
}

// runPrewarmWorker is the worker body. Extracted so startPrewarmWorker
// composes cleanly with the goroutine launch.
func (c *redialChain) runPrewarmWorker(
	ctx context.Context,
	target string,
	dialFresh redialFunc,
	chain0 *http2.Layer,
	logger *slog.Logger,
) {
	// activeHead is the Layer new streams would use right now: the latest
	// fresh step, or chain0 before the first redial.
	activeHead := func() *http2.Layer {
		if h := c.headLayer(); h != nil {
			return h
		}
		return chain0
	}
	// lastSpeculative is the Layer this worker most recently dialed and
	// published (USK-1179). Read and written only on this goroutine.
	var lastSpeculative *http2.Layer
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.prewarmDone:
			return
		case <-c.wake:
		}

		// USK-1001: count GOAWAY observations at the CONSUMER (worker
		// drain) rather than the observer callback. Each drained wake
		// event represents one peer GOAWAY (or pooled-Layer GOAWAY
		// observation) that reached the prewarm path — head-mismatched
		// observer callbacks short-circuit at the callsite before
		// tickleWake, so a drained wake is by construction a relevant
		// GOAWAY for the current chain head.
		c.metrics.incGoAwayObservedPrewarm()

		head, nextGen, stale := c.staleHeadForPrewarm(activeHead)
		if !stale {
			continue
		}

		// USK-1179: do not replace a head this worker produced itself
		// that never carried a locally initiated stream. Against an
		// upstream that answers every connection with GOAWAY, replacing
		// it would redial every RTT for the connection's lifetime with
		// nothing to show for it. The reactive path dials when a request
		// actually needs the upstream; a head that carried a stream (or
		// was minted by the reactive path, or is chain[0]) is still
		// pre-warmed past. Because reactive heads are exempt even when
		// unused, one request can cost up to four upstream dials (see
		// redialChain).
		if head != nil && head == lastSpeculative && !head.InitiatedStreams() {
			c.metrics.incPrewarmSuppressed()
			logger.Debug("proxybuild: pre-warm suppressed: speculative head GOAWAY'd unused",
				"target", target, "generation", nextGen-1)
			continue
		}

		fresh, err := dialFresh(ctx, target, head, nextGen)
		if err != nil {
			// USK-1001: count failed pre-warm dials.
			c.metrics.incRedialFailedPrewarm()
			// Speculative diagnostic only — the reactive path picks up on
			// the next request. Worker keeps running for subsequent wake
			// events (the failed dial is NOT appended; chain.current is
			// unchanged).
			logger.Debug("proxybuild: pre-warm h2 redial failed",
				"target", target, "generation", nextGen, "error", err)
			continue
		}

		// Ctx may have canceled while we were dialing. If so, close the
		// fresh Layer immediately — append after teardown would leak
		// both the Layer's goroutines and its memory across the CONNECT
		// boundary.
		if ctx.Err() != nil {
			_ = fresh.Close()
			return
		}
		// Append + swap under mu. selectUpstreamForDialWithTrigger readers see the
		// new head via chain.current.Load() on their next call.
		c.mu.Lock()
		if c.closed {
			// closeAll already ran (it can race the ctx check above when
			// ctx outlives the connection's streams): appending now would
			// leave a Layer nobody closes.
			c.mu.Unlock()
			_ = fresh.Close()
			return
		}
		c.layers = append(c.layers, fresh)
		c.current.Store(fresh)
		// USK-1001: bump the per-chain liveGen and emit the
		// chain-generation gauges under mu — the same single-writer
		// invariant that protects c.layers protects c.liveGen.
		c.bumpGenerationLocked()
		c.mu.Unlock()
		lastSpeculative = fresh
		// USK-1001: count successful pre-warm dials. Emitted after mu
		// is released so a slow downstream emit cannot stall the
		// next reactive selectUpstreamForDialWithTrigger picking up the fresh
		// head.
		c.metrics.incRedialPrewarm()
		logger.Debug("proxybuild: pre-warm h2 dialed successfully",
			"target", target, "generation", nextGen)
	}
}

// staleHeadForPrewarm returns the head the pre-warm worker would replace
// and the generation of the replacement. stale is false when the head is
// already healthy (spurious wake — e.g. observer tickled but the reactive
// path already replaced the head), in which case the worker skips the
// dial.
//
// The generation is computed under mu, then the lock is dropped for the
// blocking dial. The reactive path may interleave and increment
// chain.layers concurrently; the worker's post-dial re-check under mu
// handles that gracefully.
func (c *redialChain) staleHeadForPrewarm(activeHead func() *http2.Layer) (head *http2.Layer, nextGen int, stale bool) {
	head = activeHead()
	if head != nil && !isStaleH2(head) {
		return nil, 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	nextGen = len(c.layers) + 1
	head = activeHead()
	if head != nil && !isStaleH2(head) {
		return nil, 0, false
	}
	return head, nextGen, true
}

// bumpGenerationLocked updates the chain-generation gauges after a
// successful redial-append. Caller MUST hold c.mu — both the layer
// slice and the local liveGen are mutated. The generation value
// reported to the metrics struct is the number of redial steps
// (len(layers) - 1 for the reactive path that appends BEFORE this
// call; len(layers) for the prewarm worker which appends inside the
// same critical section that calls us — both yield the same "steps"
// count because the pre-warm worker appends THEN bumps). Mirrors
// h1Chain.bumpGenerationLocked.
//
// In the production wiring, callers append THEN call bumpGenerationLocked,
// so the chain step count reported to the gauge is len(layers) - 0 = N
// for the Nth fresh Layer. The implicit pooled chain[0] is generation 0
// (NOT counted here); the first fresh redial is generation 1, the
// second is generation 2, etc.
func (c *redialChain) bumpGenerationLocked() {
	gen := int64(len(c.layers))
	c.liveGen = gen
	c.metrics.observeChainGeneration(gen)
}

// headLayer returns the current chain head (current.Load() if
// non-nil). The atomic Load means callers do not need c.mu; the head
// is only Stored after layers append under c.mu so an observer
// reading current sees a Layer already inserted into layers.
func (c *redialChain) headLayer() *http2.Layer {
	return c.current.Load()
}

// closeAll closes every fresh Layer accumulated in the chain. Called
// from the stop func startH2UpstreamRedial returns, which the connection
// owner runs at exit (buildOnHTTP2Stack at CONNECT exit,
// runTCPForwardH2Loop at tcp_forward connection exit). Idempotent on
// repeated calls because http2.Layer.Close() is itself idempotent (the
// USK-739/798 patterns establish this for both directions).
//
// USK-992: closeAll also signals the pre-warm worker to exit via
// closeOnce on prewarmDone. The worker honors prewarmDone in the same
// select arm as ctx.Done() so it returns promptly. A pre-warm dial
// still in flight when closeAll runs honors ctx via its dial helper
// (the CONNECT ctx is canceled before closeAll's defer runs in the
// caller, or will be shortly after); the worker's post-dial ctx.Err()
// check Closes any returned Layer to prevent leaks across CONNECT
// boundaries.
func (c *redialChain) closeAll() {
	c.closeOnce.Do(func() {
		if c.prewarmDone != nil {
			close(c.prewarmDone)
		}
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, l := range c.layers {
		_ = l.Close()
	}
	// USK-1001: release this chain's contribution to the manager-wide
	// chainGenerationLive gauge so it stays meaningful across many
	// CONNECTs (otherwise it would grow monotonically forever). The
	// gauge max is untouched — it tracks the all-time high-water
	// mark by design.
	if c.liveGen > 0 {
		c.metrics.releaseChainGeneration(c.liveGen)
		c.liveGen = 0
	}
	// Hand back the empty slot so a CONNECT that somehow re-enters
	// (it does not today) would not double-close.
	c.layers = nil
	c.current.Store(nil)
}

// dialTrigger discriminates the call-site context for
// selectUpstreamForDialWithTrigger so the USK-1001 metrics emit point
// can attribute redials to the correct trigger label
// (reactive vs refused_stream). The pre-warm worker dials via
// dialFresh directly and does NOT call selectUpstreamForDialWithTrigger, so
// "prewarm" is not part of this enum.
type dialTrigger uint8

const (
	// dialTriggerReactive is the normal selectUpstreamForDialWithTrigger call from
	// the per-stream dial closure (USK-991 / USK-993 first-attempt
	// path). Maps to {goaway_observed,redial,redial_failed}_reactive.
	dialTriggerReactive dialTrigger = iota
	// dialTriggerRefusedStream is the retry call from
	// openUpstreamStreamWithRetryFn after the first OpenStream
	// returned a Refused error (USK-993 race-recovery path). Maps to
	// {redial,redial_failed}_refused_stream — the goaway-observed
	// counter is NOT incremented from this trigger because the
	// race that drives it is OpenStream-side, not GOAWAY-observation.
	dialTriggerRefusedStream
)

// selectUpstreamForDialWithTrigger returns the *http2.Layer to use for OpenStream on
// this dial attempt. It walks the redial chain and re-checks the
// currently-active Layer's liveness via GoAwayClosed / IsShutdown each
// call (USK-816 for the 1st step, USK-991 for the recursive case).
// When the active Layer is stale, it fresh-dials a replacement Layer
// under chain.mu, appends to chain.layers, atomically swaps
// chain.current, and returns the fresh Layer. The same fresh Layer is
// observed by concurrent streams via chain.current.Load() so they do
// not each open a new upstream conn.
//
// Active-Layer selection rule:
//   - chain.current.Load() if non-nil (we've already redialed at least
//     once in this CONNECT)
//   - else the pooled upstreamH2
//
// Why GoAwayClosed/IsShutdown at dial-closure time: USK-796 added the same
// check at Pool.Get to evict stale entries before handing them out, but
// that check fires when the CONNECT begins. A long intercept hold can
// span server GOAWAY / idle-close mid-CONNECT — the pool already gave us
// the Layer, so the dial closure must re-check.
//
// Why we do NOT Pool.Evict the stale pooled Layer here: the surrounding
// dispatchStack flow runs `Pool.Put(poolKey, upstreamH2)` deferred at
// handler exit, and the still-running clientToUpstream goroutines on
// other concurrent streams may still hold references. Single-writer
// close ownership (CLAUDE.md Concurrency Checklist) belongs to the
// pool's selectLocked path on the next Pool.Get — it is the canonical
// stale-entry evictor (USK-796) and runs after our handler has returned.
//
// Why we hold prior chain steps until CONNECT exit (USK-991): browser-
// equivalent semantics. A GOAWAY tells the client "no new streams" but
// existing streams up to last_stream_id complete normally (RFC 9113
// §6.8). Closing prior chain steps on swap would abort their in-flight
// streams; holding them lets those streams drain and only NEW streams
// fall through to the fresh chain step. The slice is bounded in
// practice by the CONNECT's lifetime — there is no cap on reactive
// redials; this is a deliberate decision for diagnostic transparency,
// see USK-991. Each reactive redial is driven by a request (at most
// one fresh dial plus one refused-stream retry per stream). The
// speculative pre-warm worker is capped separately (USK-1179, see
// redialChain).
//
// The chain.mu serialises the fresh-dial attempt so concurrent streams
// observing staleness produce one upstream conn (not N). On dial
// failure, the previous (stale) Layer is returned — never nil, so the
// caller always has a Layer to OpenStream on. The failed dial is NOT
// cached, so the next call retries cleanly. The dial error is returned
// alongside the stale Layer so openUpstreamStreamWithRetryFn reports a
// failed redial as itself rather than as the stale Layer's refusal
// (USK-1404).
//
// trigger is the explicit call-site discriminator so the USK-1001
// redial metrics can distinguish the two call sites (reactive vs
// refused_stream).
//
// dialErr is non-nil only when THIS call attempted a fresh dial and it
// failed; the returned Layer is then the stale active Layer. It is nil
// when no dial was needed, when a concurrent goroutine (or the pre-warm
// worker) had already swapped in a healthy head, and when the dial
// succeeded.
func selectUpstreamForDialWithTrigger(
	dctx context.Context,
	target string,
	upstreamH2 *http2.Layer,
	chain *redialChain,
	dialFresh redialFunc,
	trigger dialTrigger,
	logger *slog.Logger,
) (_ *http2.Layer, dialErr error) {
	// Fast path: lock-free read of the active Layer. current.Load() is
	// either nil (no redial yet — use pooled) or points to a Layer that
	// was appended to chain.layers under chain.mu prior to the swap, so
	// readers observing it are guaranteed to see a valid entry.
	active := upstreamH2
	if l := chain.current.Load(); l != nil {
		active = l
	}
	if !isStaleH2(active) {
		return active, nil
	}

	// USK-1001: count GOAWAY observations at the CONSUMER (slow-path
	// entry, after isStaleH2 has already returned true on the fast
	// path). One stale observation per slow-path entry on the
	// reactive trigger only — the refused_stream trigger represents
	// the OpenStream-side race-recovery path and is not a fresh
	// stale-conn observation. The under-mu re-check below may see
	// the staleness already resolved by a concurrent goroutine, but
	// the divergence-point semantics (matches h1's
	// incStaleDetectedHealthcheck) means we count what THIS goroutine
	// observed.
	if trigger == dialTriggerReactive {
		chain.metrics.incGoAwayObservedReactive()
	}

	// Slow path: race to fresh-dial the next chain step. The mutex
	// serialises both the re-check and the append+swap, so concurrent
	// streams observing the same stale Layer collapse into a single
	// fresh dial — and at most one per stale step.
	chain.mu.Lock()
	defer chain.mu.Unlock()
	// Re-check under lock — another goroutine may have already swapped in
	// the next chain step while we were spinning on mu.
	active = upstreamH2
	if l := chain.current.Load(); l != nil {
		active = l
	}
	if !isStaleH2(active) {
		return active, nil
	}

	// Generation = number of fresh Layers already appended + 1. The
	// pooled upstreamH2 is implicit chain[0] (generation 0); the first
	// fresh dial is generation 1, the second is generation 2, etc. The
	// connector helper translates generation into the ConnID suffix
	// (`/upstream-redial` for gen 1; `/upstream-redial-N` for gen >= 2).
	nextGen := len(chain.layers) + 1
	fresh, err := dialFresh(dctx, target, active, nextGen)
	if err != nil {
		// USK-1001: attribute the failed dial to the calling trigger.
		switch trigger {
		case dialTriggerReactive:
			chain.metrics.incRedialFailedReactive()
		case dialTriggerRefusedStream:
			chain.metrics.incRedialFailedRefusedStream()
		}
		logger.Warn("proxybuild: upstream h2 redial failed",
			"target", target, "generation", nextGen, "error", err)
		// Return the (stale) active Layer together with the dial error.
		// OpenStream on the stale Layer will refuse, but that refusal is
		// a symptom of this proxy-local failure, not an upstream
		// signal: openUpstreamStreamWithRetryFn reports the dial error
		// instead (USK-1404), so the session resets the client stream
		// with CANCEL rather than the retryable REFUSED_STREAM and
		// records state=error with the dial error text. The failed dial
		// is NOT appended to chain.layers, so the next call retries
		// cleanly.
		return active, err
	}
	chain.layers = append(chain.layers, fresh)
	chain.current.Store(fresh)
	// USK-1001: bump the per-chain liveGen + emit chain-generation
	// gauges under mu (the single-writer invariant that protects
	// chain.layers also protects chain.liveGen).
	chain.bumpGenerationLocked()
	// USK-1001: attribute the successful dial to the calling trigger.
	switch trigger {
	case dialTriggerReactive:
		chain.metrics.incRedialReactive()
	case dialTriggerRefusedStream:
		chain.metrics.incRedialRefusedStream()
	}
	logger.Debug("proxybuild: upstream h2 redialed after stale-conn detection",
		"target", target, "generation", nextGen)
	return fresh, nil
}

// isStaleH2 returns true when the layer has emitted GOAWAY-close or
// been observed shutdown (USK-796 surfaces). Used by both the fast and
// slow paths of selectUpstreamForDialWithTrigger; the slow path re-checks under
// chain.mu so concurrent stream redials still single-flight.
func isStaleH2(l *http2.Layer) bool {
	return l.GoAwayClosed() || l.IsShutdown()
}

// openStreamFunc is the OpenStream signature, injected so the unit test
// can drive Refused-then-succeed sequences deterministically without
// staging real layer.Shutdown transitions. The production caller uses
// http2OpenStream which adapts (*http2.Layer).OpenStream verbatim.
type openStreamFunc func(ctx context.Context, l *http2.Layer) (layer.Channel, error)

// http2OpenStream is the production binding of openStreamFunc.
func http2OpenStream(ctx context.Context, l *http2.Layer) (layer.Channel, error) {
	return l.OpenStream(ctx)
}

// openUpstreamStreamWithRetry resolves the active upstream Layer via
// selectUpstreamForDialWithTrigger and calls OpenStream on it. When OpenStream
// returns a `*layer.StreamError{Code: ErrorRefused}` (USK-993 residual
// race: the Layer was healthy at selectUpstreamForDialWithTrigger time but
// transitioned to shutdown / GOAWAY before the OpenStream syscall), the
// helper retries exactly once. The retry re-calls selectUpstreamForDialWithTrigger,
// which detects the staleness via isStaleH2 and fresh-dials under
// chain.mu single-flight (so concurrent streams sharing the same race
// converge on a single new Layer).
//
// Retry budget:
//   - Exactly 1 retry per dial closure invocation. If the second attempt
//     also returns Refused (or any other error), the underlying error is
//     returned verbatim — session records state=error / failure_reason=
//     refused, matching the pre-fix observable. The retry budget is
//     stack-local, so it cannot accumulate across requests.
//   - Failed redial (USK-1404): when the selection for an attempt tried a
//     fresh dial and it failed, the Layer handed to OpenStream is the
//     stale one and its refusal says nothing about the upstream. The
//     helper then returns a plain error wrapping the dial error
//     (redialFailedError) instead of the Refused StreamError, so the
//     session resets the client stream with CANCEL rather than the
//     retryable REFUSED_STREAM (which made clients loop on the dead
//     target until their own timeout) and records state=error with an
//     empty failure_reason and the dial error in tags["error"]. If that
//     failed dial happened on the FIRST attempt, no retry follows — the
//     request dials exactly once. The retry still runs (and may redial)
//     when the first attempt's refusal came without a failed dial in
//     this call: the OpenStream-side race, or a head another goroutine
//     swapped in.
//
// Idempotency:
//   - OpenStream returns ErrorRefused before any HEADERS frame is
//     enqueued (see internal/layer/http2/layer.go:481-498: the three
//     Refused emission sites — "layer shutdown", "GOAWAY sent",
//     "GOAWAY received" — all return before sendHeadersEvent /
//     allocateAndEnqueueFirstHeaders ever runs). No stream_id is
//     allocated; no bytes hit the wire. Retry is byte-for-byte
//     equivalent to a fresh request regardless of HTTP method, so POST/
//     PUT/DELETE etc. are safe (stronger than RFC 9113 §6.8 needs).
//   - The retry covers OpenStream only. A GOAWAY that lands AFTER
//     OpenStream returned but before the first HEADERS Send is refused
//     by allocateAndEnqueueFirstHeaders (USK-1175), still before any id
//     is allocated or bytes hit the wire; that refusal surfaces from
//     the session's first Send, not here, and is propagated to the
//     client as RST_STREAM(REFUSED_STREAM) (USK-1157) — the client
//     retries, and its next OpenStream finds the Layer stale and
//     redials. A proxy-side re-send of it is out of scope (USK-1190).
//
// Classifier:
//   - We match by Code (layer.ErrorRefused), not by Reason string. All
//     three Refused emission sites are pre-HEADERS races with identical
//     retry-safety; Reason-string matching would be brittle.
//
// Browser parity:
//   - Without the retry, the residual race window between
//     selectUpstreamForDialWithTrigger and OpenStream surfaces as state=error to
//     operators even though zero wire bytes were sent — diagnostic
//     distortion (see CLAUDE.md feedback memory: MITM browser-parity
//     north star). The retry absorbs the failure transparently when a
//     fresh dial succeeds.
func openUpstreamStreamWithRetry(
	dctx context.Context,
	target string,
	upstreamH2 *http2.Layer,
	chain *redialChain,
	dialFresh redialFunc,
	logger *slog.Logger,
) (*http2.Layer, layer.Channel, error) {
	return openUpstreamStreamWithRetryFn(
		dctx, target, upstreamH2, chain, dialFresh, http2OpenStream, logger,
	)
}

// openUpstreamStreamWithRetryFn is the OpenStream-injectable form used
// by tests. Production code calls openUpstreamStreamWithRetry which
// passes http2OpenStream.
func openUpstreamStreamWithRetryFn(
	dctx context.Context,
	target string,
	upstreamH2 *http2.Layer,
	chain *redialChain,
	dialFresh redialFunc,
	openStream openStreamFunc,
	logger *slog.Logger,
) (*http2.Layer, layer.Channel, error) {
	// First attempt: reactive-trigger selectUpstreamForDialWithTrigger. Stale-conn
	// observations attributed to {goaway_observed,redial,redial_failed}_reactive.
	upL, dialErr := selectUpstreamForDialWithTrigger(
		dctx, target, upstreamH2, chain, dialFresh, dialTriggerReactive, logger,
	)
	upCh, err := openStream(dctx, upL)
	if err == nil {
		return upL, upCh, nil
	}
	if !isRefusedStreamError(err) {
		return nil, nil, err
	}
	if dialErr != nil {
		// USK-1404: this call already tried to redial the stale head
		// and failed; the refusal is the stale Layer's, a consequence
		// of that failure rather than the OpenStream-side race the
		// retry below recovers from. Re-dialing a target that just
		// refused us only doubles the dead dials, so report the dial
		// failure now. Not counted as refused / retry_*: the failure is
		// already counted once as redial_failed_reactive.
		return nil, nil, redialFailedError(target, dialErr, err)
	}
	// USK-1001: count every observed Refused at the FIRST OpenStream
	// attempt. Counted before the retry decision so retry-success vs
	// retry-fail outcomes (incRetry*) form a separate partition of
	// this counter.
	chain.metrics.incRefused()
	// Attempt 1 returned Refused. Retry exactly once. The second
	// selectUpstreamForDialWithTrigger sees the now-stale Layer (the very Refused
	// codes imply shutdown/GOAWAY on upL) and fresh-dials under
	// chain.mu. Concurrent streams hitting the same race converge on
	// the same fresh Layer through chain.current.
	//
	// USK-1001: dispatch the retry's selectUpstreamForDialWithTrigger with
	// dialTriggerRefusedStream so the redial attribution lands under
	// the refused_stream label instead of reactive — they are different
	// races (GOAWAY-observed vs OpenStream-side Refused) and the MCP
	// status surface keeps them distinct.
	logger.Debug("proxybuild: OpenStream refused, retrying after fresh dial",
		"target", target, "reason", refusedReason(err))
	upL2, dialErr2 := selectUpstreamForDialWithTrigger(
		dctx, target, upstreamH2, chain, dialFresh, dialTriggerRefusedStream, logger,
	)
	upCh2, err2 := openStream(dctx, upL2)
	// USK-1001 Q9 heuristic: classify the retry OUTCOME by (upL == upL2)
	// + err2. The redial COUNT is already accounted by the trigger
	// dispatch inside selectUpstreamForDialWithTrigger, so this switch
	// only updates retry_total — no double-counting of redials.
	//
	// Approximate caveat: a concurrent pre-warm worker may have
	// already swapped chain.current to a fresh Layer between the two
	// calls, so upL2 != upL even though this goroutine's retry path
	// did not itself dial (selectUpstreamForDialWithTrigger took the
	// "active is no longer stale under mu" early-return). That case
	// classifies as fail_redial_retry / success even though no
	// refused_stream redial was performed — over-counting the retry
	// path. The under-count is symmetric (a prewarm stalemate that
	// resolves at the same time can also mask a real retry-path
	// success). See design review Q9.
	switch {
	case err2 == nil:
		chain.metrics.incRetrySuccess()
	case upL2 != upL:
		// Retry path's selectUpstream returned a different Layer (a
		// redial succeeded or pre-warm intervened) but the post-redial
		// OpenStream still failed.
		chain.metrics.incRetryFailRedialRetry()
	default:
		// err2 != nil && upL2 == upL: selectUpstream fell back to the
		// same stale Layer (its dial failed) AND OpenStream failed on
		// it again.
		chain.metrics.incRetryFailRedial()
	}
	if err2 != nil {
		if dialErr2 != nil && isRefusedStreamError(err2) {
			// The retry's own redial failed and the stale Layer refused:
			// report the dial failure, not the refusal (USK-1404).
			return nil, nil, redialFailedError(target, dialErr2, err2)
		}
		return nil, nil, err2
	}
	return upL2, upCh2, nil
}

// redialFailedError reports a failed upstream h2 redial. It wraps dialErr
// (so errors.Is / errors.As reach the dial error) and only quotes
// openErr, the stale Layer's refusal, as text: openErr must NOT be
// wrapped, otherwise isRefusedStreamError / session.ClassifyError would
// still see an upstream ErrorRefused and the session would reset the
// client stream with the retryable REFUSED_STREAM. A plain error makes
// the session reset it with CANCEL (the RFC-001 rule for proxy-local
// failures) and record state=error with this text in tags["error"].
func redialFailedError(target string, dialErr, openErr error) error {
	return fmt.Errorf("proxybuild: upstream h2 redial to %s failed: %w (stale upstream connection: %v)",
		target, dialErr, openErr)
}

// isRefusedStreamError reports whether err is a *layer.StreamError whose
// Code is layer.ErrorRefused. Matches all three OpenStream Refused
// emission sites (layer shutdown / GOAWAY sent / GOAWAY received) — all
// pre-HEADERS, so all retry-safe regardless of HTTP method.
func isRefusedStreamError(err error) bool {
	var se *layer.StreamError
	if !errors.As(err, &se) {
		return false
	}
	return se.Code == layer.ErrorRefused
}

// refusedReason returns the Reason field of a refused StreamError for
// logging. Returns the error's string form if Reason is unavailable.
func refusedReason(err error) string {
	var se *layer.StreamError
	if errors.As(err, &se) {
		return se.Reason
	}
	return err.Error()
}

// buildSessionOptions populates the SessionOptions threaded into every
// session.RunSession / RunStackSession call from the live data path:
//
//   - LifecycleEngine + StateReleaser carry the pluginv2 Engine so that
//     post-Upgrade Layer constructors (currently runUpgradeWS) attach
//     WithLifecycleEngine / WithStateReleaser. Both fields are nil when
//     deps.PluginV2Engine is nil (matches the pre-USK-690 behavior).
//
//   - OnComplete finalises the recorded Stream's State + FailureReason via
//     deps.FlowStore. RecordStep is documented as not managing Stream state
//     transitions ("That is Session's responsibility via OnComplete" — see
//     internal/pipeline/record_step.go), so without this callback every
//     Stream recorded via the live path would stay at State="active"
//     indefinitely. Mirrors the pattern in
//     internal/layer/http2/http2_integration_test.go.
//     OnComplete is omitted when FlowStore is nil (e.g. test stacks that do
//     not record).
//
//   - OnPipelineDrop persists an audit Stream when the Pipeline Drops an
//     envelope with a BlockedBy attribution (USK-782). This bypasses the
//     RecordScope filter — blocked envelopes are always recorded so the
//     operator can see what was rejected even when capture_scope hides
//     normal traffic.
func buildSessionOptions(deps Deps, listenerName string) session.SessionOptions {
	opts := session.SessionOptions{}
	if deps.PluginV2Engine != nil {
		opts.LifecycleEngine = deps.PluginV2Engine
		opts.StateReleaser = deps.PluginV2Engine
	}
	// USK-851: thread the intercept-release tracker + a Stream-tag-append
	// callback into every session built by this listener. The tracker is
	// stamped by the MCP intercept tool's Release path; the callback fires
	// inside the relay goroutine when src.Next returns EOF within the
	// detection window of a recent release on the OPPOSITE direction. The
	// tag value is appended via flow.Store.UpdateStream.AppendTags so any
	// tags previously written (TLS metadata, RecordStep cap markers) are
	// preserved. nil store or nil tracker disables detection silently.
	if deps.InterceptReleaseTracker != nil {
		opts.InterceptReleaseTracker = deps.InterceptReleaseTracker
		if deps.FlowStore != nil {
			store := deps.FlowStore
			opts.OnInterceptReleaseEOF = func(ctx context.Context, streamID string) {
				if streamID == "" {
					return
				}
				_ = store.UpdateStream(ctx, streamID, flow.StreamUpdate{
					AppendTags: map[string]string{
						"intercept_hold_outcome": "upstream_closed_after_intercept_release",
					},
				})
			}
		}
	}
	// USK-806: bridge the post-Upgrade ws.Layer / sse Channel wire caps
	// from BuildConfig (resolved at boot from ProxyConfig.WebSocket /
	// ProxyConfig.SSE) into SessionOptions, so runUpgradeWS,
	// runUpgradeWSOverH2, and runUpgradeSSE apply the operator setting
	// to the new Layer/Channel they construct. nil-guarded because
	// buildSessionOptions is also called from test stacks that may not
	// populate BuildConfig (BuildLiveStack rejects deps.BuildConfig==nil
	// in production).
	if deps.BuildConfig != nil {
		opts.WSMaxFrameSize = deps.BuildConfig.WSMaxFrameSize
		opts.SSEMaxEventSize = deps.BuildConfig.SSEMaxEventSize
		// USK-854: thread the WS hold-window keepalive config into
		// SessionOptions. The serialiser + per-Stream goroutine spawn at
		// the relay site (internal/session/session.go) is gated on these
		// fields; nil pluginv2 engine and nil hold tracker disable the
		// feature implicitly.
		opts.WSHoldKeepaliveEnabled = deps.BuildConfig.WSHoldKeepaliveEnabled
		opts.WSHoldKeepaliveInterval = deps.BuildConfig.WSHoldKeepaliveInterval
	}
	// USK-854: thread the InterceptHoldTracker (shared with InterceptStep)
	// so the keepalive goroutine can poll for in-flight holds. A nil
	// tracker disables the feature regardless of WSHoldKeepaliveEnabled.
	if deps.InterceptHoldTracker != nil {
		opts.InterceptHoldTracker = deps.InterceptHoldTracker
	}
	// USK-854: expose the pluginv2 Engine on SessionOptions.PluginEngine
	// so the keepalive goroutine's per-Stream opt-out lookup (the canonical
	// stream_state["ws_hold_keepalive"] key) finds the same Engine used by
	// PluginPre/Post. The LifecycleEngine field cannot be reused for this
	// purpose because it has a narrower contractual surface (StateReleaser
	// only). The pointers typically refer to the same *pluginv2.Engine.
	if deps.PluginV2Engine != nil {
		opts.PluginEngine = deps.PluginV2Engine
	}
	if deps.FlowStore != nil {
		store := deps.FlowStore
		// USK-782: shared state between OnPipelineDrop and OnComplete so
		// the session's terminal state-finaliser does not clobber the
		// audit Stream that OnPipelineDrop wrote. OnComplete fires with
		// err=nil on a clean client disconnect after a Drop, which would
		// otherwise rewrite State="error"+BlockedBy=* to State="complete".
		blocked := newBlockedStreamSet()
		opts.OnComplete = buildOnCompleteFunc(store, blocked)
		opts.OnPipelineDrop = buildPipelineDropRecorder(store, listenerName, deps.Logger, blocked)
	}
	return opts
}

// buildOnCompleteFunc returns the live data path's terminal session
// finaliser. Extracted from buildSessionOptions to keep both functions
// under the gocyclo threshold (15) — the closure body grew past the
// limit when USK-885 added the StreamReader-driven Duration projection.
//
// Behaviour:
//   - empty streamID → no-op (RunSession exited before any envelope
//     produced a StreamID; nothing to update).
//   - streamID present in `blocked` → audit recorder already finalised
//     the Stream; skip and evict the marker (CWE-400 leak guard).
//   - non-EOF non-nil err → State="error" + FailureReason from
//     session.ClassifyError + Tags["error"]=truncated err string.
//   - everything else → State="complete".
//   - USK-885: Duration = time.Since(Stream.Timestamp) when the Store
//     implements flow.StreamReader and the Stream row exists. Cross-
//     protocol fix; HTTP/1.x, WS, gRPC, SSE all benefit. A nil reader
//     or GetStream miss silently leaves Duration zero so the
//     "non-zero fields only" StreamUpdate semantics still hold.
func buildOnCompleteFunc(store flow.Writer, blocked *blockedStreamSet) func(context.Context, string, error) {
	// USK-885: optional StreamReader so OnComplete can read the Stream's
	// recorded Timestamp. The live production FlowStore is *flow.SQLiteStore
	// (satisfies flow.Store, which embeds StreamReader); test stacks that
	// only implement flow.Writer fall through the type assertion and
	// Duration stays zero. The assertion runs once at build time, not
	// per-Stream.
	streamReader, _ := store.(flow.StreamReader)
	return func(ctx context.Context, streamID string, err error) {
		if streamID == "" {
			return
		}
		if blocked.contains(streamID) {
			// The stream was already finalised by the audit recorder;
			// skip the normal completion update. Evict the marker now
			// that we've consumed it so the per-listener set does not
			// accumulate entries for the proxy's lifetime (USK-782
			// review fix; CWE-400). OnComplete fires after RunSession's
			// errgroup.Wait, so no further references to streamID exist
			// past this point.
			blocked.remove(streamID)
			return
		}
		// USK-903: ErrClientGoneAcked is a graceful terminal — the SSE
		// driver detected client TCP close mid-stream (curl --max-time
		// pattern). Project state=complete (matching the H/1.1 EPIPE
		// path symmetry) and stamp tags["terminated_by"]="client" so
		// the wire-observed cancellation is preserved as queryable
		// attribution without inflating the error count.
		clientClosed := err != nil && errors.Is(err, session.ErrClientGoneAcked)
		state := "complete"
		if err != nil && !errors.Is(err, io.EOF) && !clientClosed {
			state = "error"
		}
		update := flow.StreamUpdate{
			State:         state,
			FailureReason: session.ClassifyError(err),
			Duration:      computeStreamDuration(ctx, streamReader, streamID),
		}
		// USK-797: persist the raw err string under tags["error"] so
		// operators can distinguish e.g. "dial: stream error refused:
		// layer shutdown" from "client.Next: read tcp ...: use of
		// closed network connection" without re-deriving it from the
		// log stream. ClassifyError only returns the canonical
		// taxonomy label (refused / canceled / aborted / ...); the
		// full message is what makes the row actionable. AppendTags
		// preserves any tags previously written by RecordStep / TLS
		// metadata projections (CLAUDE.md MITM principle: do not
		// clobber what the wire / earlier steps already recorded).
		if state == "error" && err != nil {
			update.AppendTags = map[string]string{
				"error": flow.TruncateErrorTag(err.Error()),
			}
			for k, v := range refusedRequestTags(err) {
				update.AppendTags[k] = v
			}
		}
		// USK-903: stamp the client-cancel attribution tag. Mutually
		// exclusive with tags["error"] above (clientClosed forces
		// state="complete"), so the two cannot collide on the same Stream.
		if clientClosed {
			update.AppendTags = map[string]string{
				"terminated_by": "client",
			}
		}
		_ = store.UpdateStream(ctx, streamID, update)
	}
}

// refusedRequestTags returns the Stream tags of a buffered HTTP/2 request
// the client-side aggregator refused over max_body_size (USK-1485), with
// the keys and values HTTP/1.x records for the same refusal
// (requestHeadTags): closed_by=proxy, phase=body, and wrote_response —
// whether the 413 was written whole. nil for any other error.
func refusedRequestTags(err error) map[string]string {
	var tl *httpaggregator.RequestBodyTooLargeError
	if !errors.As(err, &tl) {
		return nil
	}
	return map[string]string{
		"closed_by":      "proxy",
		"phase":          http1.RequestHeadPhaseBody,
		"wrote_response": strconv.FormatBool(tl.ResponseWritten),
	}
}

// withStreamIDFallback returns opts with OnComplete wrapped so an empty
// streamID is replaced by id, the per-h2-stream StreamID the h2-frame
// overlay records under (USK-1425). A buffered h2 request that the client
// resets mid-body never yields an envelope to the session, so the session's
// captured StreamID stays empty, yet the overlay has already created the
// Stream row from the first DATA frame; without the fallback that row would
// stay active. When no row exists (reset before any DATA) the fallback
// UpdateStream touches nothing. A non-empty streamID from the session is
// passed through unchanged.
func withStreamIDFallback(opts session.SessionOptions, id string) session.SessionOptions {
	onComplete := opts.OnComplete
	if onComplete == nil || id == "" {
		return opts
	}
	opts.OnComplete = func(ctx context.Context, streamID string, err error) {
		if streamID == "" {
			streamID = id
		}
		onComplete(ctx, streamID, err)
	}
	return opts
}

// computeStreamDuration returns time.Since(Stream.Timestamp) for the
// stream identified by streamID, or zero on any lookup failure /
// nil reader / zero Timestamp. The zero return is the documented
// "only non-zero fields are applied" sentinel for StreamUpdate.Duration
// so a miss leaves the Stream's existing Duration untouched. Single
// purpose so the call site in OnComplete stays readable (USK-885).
// Delegates to flow.StreamElapsed, which the MCP resend / fuzz Stream
// finalizer shares so both paths measure Duration identically.
func computeStreamDuration(ctx context.Context, reader flow.StreamReader, streamID string) time.Duration {
	return flow.StreamElapsed(ctx, reader, streamID)
}

// blockedStreamSet is a tiny concurrent-safe set of streamIDs that have
// been finalised as blocked audit Streams. OnPipelineDrop writes; OnComplete
// reads. Both fire from the session goroutines so contention is bounded by
// the per-session envelope rate.
type blockedStreamSet struct {
	mu  sync.Mutex
	ids map[string]struct{}
}

func newBlockedStreamSet() *blockedStreamSet {
	return &blockedStreamSet{ids: make(map[string]struct{})}
}

func (b *blockedStreamSet) add(id string) {
	if id == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ids[id] = struct{}{}
}

func (b *blockedStreamSet) contains(id string) bool {
	if id == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.ids[id]
	return ok
}

// remove evicts the streamID from the set. OnComplete calls this once it
// has observed the contains() guard so the entry does not accumulate for
// the lifetime of the listener — the session is terminating and no further
// references to streamID survive past OnComplete. Without this eviction the
// per-listener blockedStreamSet grew unboundedly across an attacker-driven
// stream of Pipeline-Drops (USK-782 review fix; CWE-400).
func (b *blockedStreamSet) remove(id string) {
	if id == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.ids, id)
}

// blockAnnotationTags copies the pipeline.WithBlockAnnotations tags in ctx
// for the audit Stream, or returns nil when there are none (USK-1109).
func blockAnnotationTags(ctx context.Context) map[string]string {
	src := pipeline.BlockAnnotationsFromContext(ctx)
	if len(src) == 0 {
		return nil
	}
	tags := make(map[string]string, len(src))
	for k, v := range src {
		tags[k] = v
	}
	return tags
}

// withOriginalDstTag adds connector.TagOriginalDst to tags when ctx is a
// transparent connection (USK-1318), allocating the map if needed, and
// returns tags. On any other connection tags is returned unchanged.
func withOriginalDstTag(ctx context.Context, tags map[string]string) map[string]string {
	originalDst := connector.TransparentOriginalDst(ctx)
	if originalDst == "" {
		return tags
	}
	if tags == nil {
		tags = make(map[string]string, 1)
	}
	tags[connector.TagOriginalDst] = originalDst
	return tags
}

// dropStreamListenerName resolves Stream.ListenerName for a Pipeline-Drop
// audit Stream (USK-1116): the recorder's configured listener when set,
// else the parent listener name the TCP-forward handlers stamp on ctx
// (configuration, never wire data), else DefaultListenerName.
func dropStreamListenerName(ctx context.Context, configured string) string {
	if configured != "" {
		return configured
	}
	if name := connector.ListenerNameFromContext(ctx); name != "" {
		return name
	}
	return DefaultListenerName
}

// buildPipelineDropRecorder returns a callback that persists a Pipeline-Drop
// envelope as a flow.Stream with State="error" and BlockedBy=<reason>. The
// Stream is intentionally minimal (no Flow rows) for envelopes whose
// Drop happened before any L7 message could be projected — but when an
// HTTPMessage is available (the common case for HostScope/HTTPScope/Safety
// drops on Send), the Stream's Scheme is populated so MCP query tools can
// distinguish https vs http audit Streams. Flow rows are never written
// from this path: blocked envelopes are recorded for audit, not for replay.
// The exception is upstream of this recorder: a plugin DROP
// (blocked_by="plugin") is recorded with Flow rows by RecordStep inside
// Pipeline.RunDetailed before this callback runs (USK-1393), so its Stream
// normally already exists: the recorder then skips the INSERT and stamps
// the attribution with UpdateStream directly (and re-tags an h2-overlay
// "http" row to grpc / grpc-web).
//
// The recorder always overwrites an existing Stream identified by env.StreamID
// — Pipeline-Drop emits the audit Stream BEFORE the live path would have
// otherwise saved a "normal" one, so SaveStream's primary-key conflict on a
// concurrent reuse is impossible in practice (Drop short-circuits the
// Pipeline; no Continue path runs after).
func buildPipelineDropRecorder(store flow.Writer, listenerName string, logger *slog.Logger, blocked *blockedStreamSet) func(context.Context, *envelope.Envelope, string) {
	if store == nil {
		return nil
	}
	// configuredName is the caller's listener; the TCP-forward paths pass
	// "" and rely on the parent listener name the forward handler stamped
	// on ctx (connector.ContextWithListenerName — config, not wire).
	configuredName := listenerName
	return func(ctx context.Context, env *envelope.Envelope, blockedBy string) {
		if env == nil || blockedBy == "" {
			return
		}
		// Resolve once so the stored row and the error log agree.
		streamListenerName := dropStreamListenerName(ctx, configuredName)

		streamID := env.StreamID
		if streamID == "" {
			streamID = uuid.New().String()
		}
		// Mark this stream as finalised so the session OnComplete callback
		// does not overwrite our audit attribution. Add up-front so the
		// guard fires even if SaveStream/UpdateStream below errors.
		if blocked != nil {
			blocked.add(streamID)
		}
		connID := env.Context.ConnID
		if connID == "" {
			connID = connector.ConnIDFromContext(ctx)
		}
		clientAddr := connector.ClientAddrFromContext(ctx)

		st := &flow.Stream{
			ID:           streamID,
			ConnID:       connID,
			Protocol:     string(env.Protocol),
			State:        "error",
			BlockedBy:    blockedBy,
			Timestamp:    time.Now(),
			ListenerName: streamListenerName,
		}
		// Project HTTP-typed identity fields when available. Following the
		// "do not unify across protocols" principle (CLAUDE.md), the Stream
		// is left minimal for non-HTTP envelopes — RawMessage, WSMessage,
		// gRPC have no notion of a request URL/method that maps to Stream
		// fields. Scheme is the only HTTP-derived field on Stream.
		if msg, ok := env.Message.(*envelope.HTTPMessage); ok && msg != nil {
			if msg.Scheme != "" {
				st.Scheme = msg.Scheme
			}
		}
		if clientAddr != "" {
			st.ConnInfo = &flow.ConnectionInfo{ClientAddr: clientAddr}
		}
		// USK-1109: annotations of Steps that continued before the Drop
		// (e.g. safety_log_only:<rule_id> from a log_only SafetyStep)
		// stay on the audit Stream.
		// USK-1318: a drop on a transparent session records the original
		// destination like every other transparent Stream.
		st.Tags = withOriginalDstTag(ctx, blockAnnotationTags(ctx))

		// Use a background-derived context so a cancelled handler ctx does
		// not abort the audit record.
		recordCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if uerr := writeDropStream(recordCtx, store, st, dropRetagProtocol(env.Protocol), streamRecordedBeforeDrop(ctx)); uerr != nil {
			if logger != nil {
				logger.Error("proxybuild: pipeline-drop stream save failed",
					"listener", streamListenerName,
					"stream_id", streamID,
					"blocked_by", blockedBy,
					"protocol", string(env.Protocol),
					"error", uerr,
				)
			}
		}
	}
}

// streamRecordedKey marks a drop-recorder context whose envelope's Stream
// row RecordStep already wrote (withStreamRecordedBeforeDrop).
type streamRecordedKey struct{}

// withStreamRecordedBeforeDrop returns ctx marked so the drop recorder
// stamps the existing Stream row instead of attempting an INSERT first
// (see writeDropStream's recorded parameter).
func withStreamRecordedBeforeDrop(ctx context.Context) context.Context {
	return context.WithValue(ctx, streamRecordedKey{}, true)
}

// streamRecordedBeforeDrop reports whether ctx carries that mark.
func streamRecordedBeforeDrop(ctx context.Context) bool {
	v, _ := ctx.Value(streamRecordedKey{}).(bool)
	return v
}

// writeDropStream persists the drop recorder's audit Stream st (State,
// BlockedBy and Tags already set) and returns the error of the final
// write. retagProtocol is the Protocol written when an existing row is
// updated (dropRetagProtocol).
//
// recorded reports that the caller knows RecordStep already wrote the
// Stream row (a refused forward retarget, USK-1410: the request passed the
// whole Pipeline before the upstream switch was refused), so the row is
// stamped directly like a plugin DROP's.
func writeDropStream(ctx context.Context, store flow.Writer, st *flow.Stream, retagProtocol string, recorded bool) error {
	// A plugin DROP was recorded by RecordStep inside RunDetailed before
	// the recorder runs (USK-1393), so its Stream row normally exists
	// already: stamp it directly. Attempting the INSERT first would fail
	// on the primary key and the store would log a "flow write failed"
	// WARN for every plugin DROP. When the row is missing (no RecordStep
	// wrote one) the SaveStream path below still creates it — Stream rows
	// bypass capture_scope.
	skipSave := (recorded || st.BlockedBy == pipeline.BlockedByPlugin) && streamRowExists(ctx, store, st.ID)
	// Otherwise try SaveStream first. The common path (first Send dropped
	// by HostScope/HTTPScope/Safety) has no prior Stream row, so this
	// succeeds. For mid-stream Drops on streaming protocols (gRPC / WS
	// data frame blocked by SafetyStep) RecordStep already created a
	// Stream on the first Send; the INSERT then fails with a constraint
	// violation and we fall back to UpdateStream so the audit fields
	// (State, BlockedBy) overwrite the active state.
	if !skipSave {
		if err := store.SaveStream(ctx, st); err == nil {
			return nil
		}
	}
	// Fallback: update the existing Stream with the audit attribution.
	// For policy drops we never know upfront which path we're on, so
	// SaveStream is attempted first to keep the no-prior-row path
	// single-statement.
	return store.UpdateStream(ctx, st.ID, flow.StreamUpdate{
		State:      st.State,
		BlockedBy:  st.BlockedBy,
		AppendTags: st.Tags,
		Protocol:   retagProtocol,
	})
}

// streamRowExists reports whether store holds a Stream whose ID is exactly
// id. It returns false when store cannot be read (no flow.StreamReader) or
// the lookup fails, so the caller falls back to its SaveStream-first path.
// The ID is compared because SQLiteStore.GetStream also resolves 8-char
// prefixes.
func streamRowExists(ctx context.Context, store flow.Writer, id string) bool {
	r, ok := store.(flow.StreamReader)
	if !ok {
		return false
	}
	st, err := r.GetStream(ctx, id)
	return err == nil && st != nil && st.ID == id
}

// dropRetagProtocol returns the Stream.Protocol the drop recorder's
// UpdateStream fallback writes: the blocked envelope's protocol, under the
// same rule as RecordStep.maybeRetagProtocol — empty (keep the stored
// value) for "" and "http".
//
// The fallback runs when a row already exists. On HTTP/2 that row can be
// the one the h2-frame overlay recorder created with Protocol="http"
// before the first semantic envelope; RecordStep would re-tag it to the
// derived protocol, but a gRPC-Web Start blocked by a policy Step never
// reaches RecordStep, and since the block now ends the RPC (USK-1220) no
// later envelope does either. Without this the audit Stream stayed "http"
// and query(protocol="grpc-web", blocked_by=...) missed it.
func dropRetagProtocol(p envelope.Protocol) string {
	if p == "" || p == envelope.ProtocolHTTP {
		return ""
	}
	return string(p)
}

// buildTLSStackBuildErrorRecorder returns a connector.OnUpstreamTLSErrorFunc
// that persists a state="error" Stream when BuildConnectionStack fails
// inside the CONNECT/SOCKS5 TLS MITM path (USK-784, USK-858). Two
// classes of TLS handshake failures land here:
//
//   - upstream-side: proxy → upstream TLS handshake rejection (expired /
//     self-signed / untrusted CA / hostname mismatch). Classified with
//     FailureReason="upstream_tls_error".
//   - client-side: browser → proxy MITM handshake rejection (Chromium
//     pinning, bad CA install, unknown_certificate / bad_certificate /
//     unknown_ca TLS alert). The connector wraps these with
//     connector.ErrClientTLSMITMHandshake; the recorder branches via
//     errors.Is and classifies them with FailureReason="client_tls_error"
//     (USK-858).
//
// Nil store yields a nil callback so the connector's silent-drop path
// engages — preserving behaviour for stacks that opt out of recording.
//
// The recorded Stream is intentionally minimal: there is no L7 message
// for this path (the inner TLS handshake never completed, so no HTTP
// request reached the proxy), and the L4 raw bytes principle does not
// apply to bytes that never flowed. The Stream alone is enough for MCP
// query("flows", filter:{state:"error"}) to surface the event, which
// satisfies the USK-784 acceptance criterion.
//
// Protocol is set to envelope.ProtocolHTTP and Scheme to "https" because
// CONNECT/SOCKS5 + TLS MITM is the HTTPS data path; no inner-protocol
// negotiation finished, so HTTP/1.x vs HTTP/2 is undecidable here. This
// holds for both classification directions — the same data path produced
// both error classes.
//
// FailureReason values are recorder-specific taxonomy entries that
// complement the canonical layer.ErrorCode classes (refused, canceled,
// aborted, internal_error, protocol_error). Those describe wire-observed
// signals on a successfully established channel; a TLS handshake reject
// never produces one. The error string is preserved verbatim in
// Tags["error"] so MCP users can distinguish cert-expired from
// self-signed from CA-untrusted (or pinning-failure from
// unknown_certificate) without parsing FailureReason.
//
// USK-791: when scope is non-nil and non-empty, the recorder consults
// flow.RecordScope.ShouldRecord with a synthetic envelope carrying the
// CONNECT/SOCKS5 authority as the only identity field. Out-of-scope
// hosts (e.g. HSTS-pinned services the browser dials on its own when
// the operator only includes httpbin.org) are dropped at slog.Debug —
// the same fail-closed semantics applied by RecordStep on the live
// path. URL-prefix / method matchers are inert at this stage because
// the inner TLS handshake never completed; hostname matchers are the
// only meaningful axis for unrecorded-protocol error paths.
//
// USK-1189: a client-side handshake the proxy itself abandoned because the
// request_timeout_ms bound (USK-1162) expired keeps
// FailureReason="client_tls_error" and gains the proxy-closed timeout tags
// (see addTLSHandshakeTimeoutTags). buildCfg supplies request_timeout_ms;
// nil omits that one tag.
func buildTLSStackBuildErrorRecorder(store flow.Writer, scope *flow.RecordScope, listenerName string, buildCfg *connector.BuildConfig, logger *slog.Logger) connector.OnUpstreamTLSErrorFunc {
	if store == nil {
		return nil
	}
	if listenerName == "" {
		listenerName = DefaultListenerName
	}
	return func(ctx context.Context, target string, buildErr error) {
		if buildErr == nil {
			return
		}

		// USK-791: skip recording for out-of-scope hosts. The synthetic
		// envelope carries only Context.TargetHost (the CONNECT/SOCKS5
		// authority) so RecordScope.ShouldRecord can evaluate hostname
		// matchers; URL-prefix / method matchers in the rule set are
		// inert at this stage and are silently ignored by the
		// matchScopeRule AND-of-non-empty-fields semantics.
		if !scope.IsEmpty() {
			scopeEnv := &envelope.Envelope{
				Context: envelope.EnvelopeContext{TargetHost: target},
			}
			if !scope.ShouldRecord(scopeEnv) {
				if logger != nil {
					logger.Debug("proxybuild: TLS handshake error out of capture_scope; skipped recording",
						"listener", listenerName,
						"target", target,
						"error", buildErr.Error(),
					)
				}
				return
			}
		}

		// Resolve the connection identity. FullListener.handleConn / the
		// tcp_forward admission put it on ctx before dispatching to the
		// handler, so this is the logged conn_id in the production path.
		connID := connector.ConnIDOrGenerate(ctx)
		clientAddr := connector.ClientAddrFromContext(ctx)

		errMsg := buildErr.Error()

		// USK-858: classify client-side (browser → proxy) MITM
		// handshake failures separately from upstream-side TLS
		// failures. The connector wraps the former with
		// ErrClientTLSMITMHandshake; everything else is treated as an
		// upstream failure for backward compatibility with USK-784.
		failureReason := "upstream_tls_error"
		if errors.Is(buildErr, connector.ErrClientTLSMITMHandshake) {
			failureReason = "client_tls_error"
		}

		st := &flow.Stream{
			ID:            uuid.New().String(),
			ConnID:        connID,
			Protocol:      string(envelope.ProtocolHTTP),
			Scheme:        "https",
			State:         "error",
			FailureReason: failureReason,
			Timestamp:     time.Now(),
			Tags: map[string]string{
				"error":  errMsg,
				"target": target,
			},
			ConnInfo: &flow.ConnectionInfo{
				ClientAddr: clientAddr,
				// ServerAddr stays empty: it only ever holds an upstream
				// socket peer, and the stack build failed before one was
				// handed to a Layer. The requested destination is
				// Tags["target"], which query filter.host also matches.
			},
			ListenerName: listenerName,
		}
		if failureReason == "client_tls_error" && errors.Is(buildErr, context.DeadlineExceeded) {
			addTLSHandshakeTimeoutTags(st.Tags, buildCfg)
		}

		// Use a background-derived context so a cancelled handler ctx
		// does not abort the audit record.
		recordCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := store.SaveStream(recordCtx, st); err != nil {
			if logger != nil {
				logger.Error("proxybuild: tls-error stream save failed",
					"listener", listenerName,
					"conn_id", connID,
					"target", target,
					"error", err,
				)
			}
		}
	}
}

// addTLSHandshakeTimeoutTags marks a client_tls_error the proxy caused by
// abandoning the client-side MITM handshake at request_timeout_ms
// (USK-1189), using the tag keys the request-head records use.
//
// The caller gates on errors.Is(err, context.DeadlineExceeded) AND
// FailureReason="client_tls_error": the three client handshake sites
// (performClientMITM, the raw passthrough builder, tcp_forwards TLS) are
// bounded only by BuildConfig.ClientHandshakeContext (request_timeout_ms),
// and crypto/tls returns that ctx's error. The FailureReason gate keeps
// upstream dial / handshake timeouts out — a net timeout error also
// satisfies errors.Is(context.DeadlineExceeded). context.Canceled
// (shutdown, USK-1160 revocation) is not tagged. Re-open trigger: if a
// parent ctx of those handshakes ever carries its own deadline, its expiry
// would be tagged too and needs a dedicated connector sentinel.
//
// request_timeout_ms is read now, not at handshake time, so a runtime
// request_timeout_ms change racing the handshake can report the new value.
func addTLSHandshakeTimeoutTags(tags map[string]string, buildCfg *connector.BuildConfig) {
	tags["phase"] = "tls_handshake"
	tags["closed_by"] = "proxy"
	tags["timeout"] = "request_timeout"
	// USK-1185: nothing was armed while request_timeout_ms is disabled.
	if d, ok := buildCfg.ClientRequestHeadDeadline(); buildCfg != nil && ok {
		tags["request_timeout_ms"] = strconv.FormatInt(d.Milliseconds(), 10)
	}
}
