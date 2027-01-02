// Package mcp components.go defines the seven coherent dependency components
// that replace the former monolithic deps "bag" struct (USK-664, RFC-001 N8).
//
// Background.
// Prior to this refactor, every MCP tool handler accessed shared state via a
// 28-field deps bag attached to Server. That bag accreted across milestones
// and made it impossible to reason about which dependencies a given handler
// actually needed. The N8 milestone introduces per-protocol legacy/new tool
// pairs (resend_http, resend_ws, …) which would only have made the bag worse.
//
// Solution.
// Split deps into seven small, plain structs. Each struct groups dependencies
// that move together. Server holds one pointer to each component. Tool
// handlers reach in via s.<component>.<field>; the convention is that a
// well-factored handler touches at most three components. Two handlers are
// authorised exceptions and are documented inline.
//
// The seven components are:
//
//   - Pipeline      — intercept / transform / safety request pipeline
//   - Connector     — network listeners, scope, TLS, protocol handler setters
//   - JobRunner     — raw replay + macro HTTP machinery
//   - FlowStore     — sqlite-backed Stream/Flow storage
//   - MacroEngine   — placeholder for future macro engine state
//   - PluginEngine  — Starlark plugin engine
//   - Misc          — application context, CA/issuer, db path, rate-limiter,
//     budget manager (cross-cutting items that don't fit a
//     single domain)
//
// All components are plain structs (not interfaces); fields are unexported
// because every consumer lives in the mcp package.
package mcp

import (
	"context"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/cert"
	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/connector/transport"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
	"github.com/usk6666/yorishiro-proxy/internal/rules/common"
	grpcrules "github.com/usk6666/yorishiro-proxy/internal/rules/grpc"
	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
	sserules "github.com/usk6666/yorishiro-proxy/internal/rules/sse"
	wsrules "github.com/usk6666/yorishiro-proxy/internal/rules/ws"
	"github.com/usk6666/yorishiro-proxy/internal/safety"
)

// Pipeline groups the request-processing pipeline dependencies:
// per-protocol intercept rule engines, the HoldQueue that blocks matched
// envelopes for external action, the auto-transform pipeline, and the
// SafetyFilter engine (plus the protocol-handler setters that need to be
// notified when the safety engine is configured).
//
// httpInterceptEngine / wsInterceptEngine / grpcInterceptEngine are the
// per-protocol rule engines consumed by pipeline.InterceptStep. The
// configure_tool's intercept_rules surface dispatches to these via a
// per-rule protocol discriminator.
//
// holdQueue is the only queue: the legacy interceptQueue (pre-N8) was
// removed in USK-692 along with its dual-path fallback. Matched envelopes
// land here from InterceptStep; the intercept MCP tool dispatches
// release / drop / modify_and_forward against the held entry using the
// per-Message-type modify schemas defined in intercept_typed.go.
type Pipeline struct {
	httpInterceptEngine *httprules.InterceptEngine
	wsInterceptEngine   *wsrules.InterceptEngine
	grpcInterceptEngine *grpcrules.InterceptEngine
	sseInterceptEngine  *sserules.InterceptEngine
	holdQueue           *common.HoldQueue
	releaseTracker      *common.ReleaseTracker
	transformHTTPEngine *httprules.TransformEngine
	transformSSEEngine  *sserules.TransformEngine
	safetyEngine        *safety.Engine
	safetyEngineSetters []safetyEngineSetter
}

// NewPipeline constructs a Pipeline component. All fields are optional;
// nil fields are tolerated by handlers that guard with nil checks.
func NewPipeline(
	httpInterceptEngine *httprules.InterceptEngine,
	wsInterceptEngine *wsrules.InterceptEngine,
	grpcInterceptEngine *grpcrules.InterceptEngine,
	sseInterceptEngine *sserules.InterceptEngine,
	holdQueue *common.HoldQueue,
	transformHTTPEngine *httprules.TransformEngine,
	transformSSEEngine *sserules.TransformEngine,
	safetyEngine *safety.Engine,
	safetyEngineSetters []safetyEngineSetter,
) *Pipeline {
	return &Pipeline{
		httpInterceptEngine: httpInterceptEngine,
		wsInterceptEngine:   wsInterceptEngine,
		grpcInterceptEngine: grpcInterceptEngine,
		sseInterceptEngine:  sseInterceptEngine,
		holdQueue:           holdQueue,
		transformHTTPEngine: transformHTTPEngine,
		transformSSEEngine:  transformSSEEngine,
		safetyEngine:        safetyEngine,
		safetyEngineSetters: safetyEngineSetters,
	}
}

// WithReleaseTracker installs the USK-851 intercept-release timestamp
// tracker. The MCP intercept tool's Release path stamps this tracker after
// HoldQueue.Release succeeds; the live session relay loops query it on EOF
// (via session.SessionOptions.InterceptReleaseTracker) and append a Stream
// tag when the OPPOSITE direction observed a recent release. Optional —
// callers that do not wire the tracker leave the field nil and the MCP
// stamp is a no-op (the tracker exposes a nil-receiver MarkRelease).
func (p *Pipeline) WithReleaseTracker(tr *common.ReleaseTracker) *Pipeline {
	p.releaseTracker = tr
	return p
}

// proxyManager is the connector-manager interface satisfied by the
// RFC-001 *proxybuild.Manager. The interface covers exactly the methods
// MCP tools (proxy_start_tool, proxy_stop_tool, configure_tool,
// query_tool) reach through Connector.manager. The legacy *proxy.Manager
// branch was removed in USK-707; tests that still rely on it import the
// legacy tree directly and live in *_test.go files which USK-708 will
// migrate (USK-697 deletes the legacy tree).
//
// StartTCPForwardsNamedAny accepts `any` for the params argument so the
// manager type satisfies the same signature; proxybuild.Manager returns
// proxybuild.ErrTCPForwardsNotSupported (real TCP-forward orchestration
// is owned by USK-697 or a follow-up).
//
// ListenerStatuses is intentionally NOT on this interface — the
// concrete return type lives on the manager. Use the listenerStatuses
// free function to read uniformly via type-switch.
type proxyManager interface {
	Start(ctx context.Context, listenAddr string) error
	StartNamed(ctx context.Context, name, listenAddr string) error
	// StartNamedWithOptions starts a listener with per-listener options
	// (USK-1316: transparent_mode).
	StartNamedWithOptions(ctx context.Context, name, listenAddr string, opts proxybuild.ListenerOptions) error
	Stop(ctx context.Context) error
	StopNamed(ctx context.Context, name string) error
	StopAll(ctx context.Context) error
	Status() (running bool, listenAddr string)
	ListenerCount() int
	ActiveConnections() int
	Uptime() time.Duration
	SetMaxConnections(n int)
	MaxConnections() int
	SetPeekTimeout(d time.Duration)
	PeekTimeout() time.Duration
	SetUpstreamProxy(proxyURL string)
	UpstreamProxy() string
	// SetUpstreamProxyForListener installs the named listener's
	// per-listener upstream-proxy URL on the bound BuildConfig
	// (USK-826). Empty proxyURL clears the entry so the global /
	// boot-time fallback re-emerges for that listener. An empty name
	// is treated as DefaultListenerName.
	SetUpstreamProxyForListener(name, proxyURL string)
	// UpstreamProxyForListener returns the named listener's stored
	// upstream-proxy URL (USK-826), or empty string when none is set.
	// An empty name is treated as DefaultListenerName.
	UpstreamProxyForListener(name string) string
	// ClearUpstreamProxyForListener removes the named listener's
	// per-listener upstream-proxy entry (USK-826). Equivalent to
	// SetUpstreamProxyForListener(name, "").
	ClearUpstreamProxyForListener(name string)
	// SetUpstreamProxyRotationForListener installs (or clears) a
	// rotating upstream-proxy resolver for the named listener
	// (USK-959). Passing nil clears the resolver — the literal
	// per-listener URL re-emerges (USK-826). The MCP layer is
	// responsible for Stage 1 probe-expansion before calling.
	SetUpstreamProxyRotationForListener(name string, cfg *connector.RotationConfig) error
	// UpstreamProxyRotationForListener returns the operator-supplied
	// template + policy for the named listener (USK-959). Both empty
	// when no rotation is configured.
	UpstreamProxyRotationForListener(name string) (template, policy string)
	// SetUpstreamProxyRulesForListener installs the named listener's
	// upstream_proxy_rules (USK-1122); an empty list clears them. It
	// validates the rules and returns the first problem.
	SetUpstreamProxyRulesForListener(name string, rules []config.UpstreamProxyRule) error
	// SetTLSFingerprint installs a runtime uTLS browser fingerprint
	// profile override on the bound BuildConfig so the live MITM
	// data-path's next upstream dial picks up the new profile
	// (USK-809). The MCP layer (proxy_start_tool / configure_tool)
	// validates the profile name before calling this, so the manager
	// treats the input as already-validated. Empty clears the
	// override.
	SetTLSFingerprint(profile string)
	// TLSFingerprint returns the effective uTLS browser fingerprint
	// profile reflecting any runtime SetTLSFingerprint override on top
	// of the boot-time BuildConfig.TLSFingerprint (USK-809). Returns
	// the empty string when no BuildConfig is bound. Callers must NOT
	// substitute the "none" boot default — empty is the canonical "no
	// fingerprint configured" sentinel.
	TLSFingerprint() string
	// SetTLSFingerprintForListener installs the named listener's own
	// tls_fingerprint identity (USK-1124). The MCP layer validates and
	// lowercases the value first. Empty clears the listener's own value so
	// the global value applies to it again. An empty name is treated as
	// DefaultListenerName.
	SetTLSFingerprintForListener(name, identity string)
	// ClearTLSFingerprintForListener removes the named listener's own
	// tls_fingerprint value (USK-1124). Equivalent to
	// SetTLSFingerprintForListener(name, "").
	ClearTLSFingerprintForListener(name string)
	// TLSFingerprintForListener returns the named listener's own
	// tls_fingerprint value and whether one is set (USK-1124). It does not
	// fall back to the global value.
	TLSFingerprintForListener(name string) (string, bool)
	// SetMaxConcurrentStreams installs a runtime override for the
	// HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS advertised to clients on
	// the inbound (ServerRole) Layer (USK-862). Next-connection
	// semantics: already-accepted H2 connections retain the cap
	// captured at their stack-assembly time. Passing 0 clears the
	// override; the MCP layer (proxy_start_tool / configure_tool)
	// validates the range before calling this.
	SetMaxConcurrentStreams(v uint32)
	// MaxConcurrentStreams returns the effective HTTP/2
	// SETTINGS_MAX_CONCURRENT_STREAMS value reflecting any runtime
	// SetMaxConcurrentStreams override on top of the boot-time
	// BuildConfig.MaxConcurrentStreams (USK-862). Returns 0 ("use H2
	// default") when no BuildConfig is bound or no override is set
	// and the boot-time field is zero.
	MaxConcurrentStreams() uint32
	// MaxRawCaptureSize surfaces the per-message HTTP/1.x raw-bytes
	// capture cap (USK-800). On the production Live wiring path the
	// returned value is the resolved cap (config.ResolveMaxRawCaptureSize
	// substitutes config.DefaultMaxRawCaptureSize when the operator
	// leaves the knob zero), so MCP read sites do not need to apply
	// additional zero-fallback. Zero may still be observed if the
	// underlying Manager was constructed via a non-Live BuildConfig
	// path that did not run the resolver. Boot-time only; no setter.
	MaxRawCaptureSize() int64
	// MaxBodySize surfaces the absolute body-size cap (USK-807). On the
	// Live wiring path the returned value is resolver-normalised via
	// config.ResolveMaxBodySize (substitutes config.MaxBodySize, 254 MiB,
	// when the operator left the knob zero); zero may still be observed
	// from non-Live BuildConfig paths that did not run the resolver.
	// Boot-time only; no setter.
	MaxBodySize() int64
	// RecordMaxBodySize surfaces the record-only body cap
	// (max_record_body_size, USK-1408), resolver-normalised on the Live
	// wiring path. Boot-time only; no setter.
	RecordMaxBodySize() int64
	// BodySpillThreshold surfaces the body memory→disk spill threshold
	// (USK-807). On the Live wiring path the returned value is
	// resolver-normalised via config.ResolveBodySpillThreshold
	// (substitutes config.DefaultBodySpillThreshold, 10 MiB, when the
	// operator left the knob zero); zero may still be observed from
	// non-Live BuildConfig paths that did not run the resolver.
	// Boot-time only; no setter.
	BodySpillThreshold() int64
	// BodySpillDir surfaces the directory used for body-spill temp files
	// (USK-807). On the Live wiring path the returned value is
	// resolver-normalised via config.ResolveBodySpillDir; the empty-string
	// sentinel means the bodybuf package falls back to os.TempDir() — a
	// normal operating mode, not a missing value. Boot-time only; no
	// setter.
	BodySpillDir() string
	// WSMaxFrameSize surfaces the per-frame WebSocket payload cap
	// (USK-807), which bounds received and sent frames and the
	// permessage-deflate decompression (USK-1322). On the Live wiring path the returned value is
	// resolver-normalised via config.ResolveWSMaxFrameSize (substitutes
	// config.MaxWebSocketFrameSize, 16 MiB, when the operator left the
	// knob zero); zero may still be observed from non-Live BuildConfig
	// paths that did not run the resolver. Boot-time only; no setter.
	WSMaxFrameSize() int64
	// GRPCMaxMessageSize surfaces the per-LPM gRPC / gRPC-Web payload cap
	// (USK-807). On the Live wiring path the returned value is
	// resolver-normalised via config.ResolveGRPCMaxMessageSize
	// (substitutes config.MaxGRPCMessageSize, 254 MiB, when the operator
	// left the knob zero); zero may still be observed from non-Live
	// BuildConfig paths that did not run the resolver. Boot-time only;
	// no setter.
	GRPCMaxMessageSize() uint32
	// SSEMaxEventSize surfaces the per-event SSE raw-byte cap (USK-807).
	// On the Live wiring path the returned value is resolver-normalised
	// via config.ResolveSSEMaxEventSize; zero may still be observed from
	// non-Live BuildConfig paths that did not run the resolver.
	// Boot-time only; no setter.
	SSEMaxEventSize() int
	// GRPCMaxMessagesPerStream surfaces the per-stream RecordStep cap on
	// GRPCDataMessage envelopes (USK-807). On the Live wiring path the
	// returned value is resolver-normalised via
	// config.ResolveGRPCMaxMessagesPerStream (substitutes
	// config.MaxGRPCMessagesPerStream, 10000, when the operator left the
	// knob zero); zero may still be observed from non-Live BuildConfig
	// paths that did not run the resolver. Boot-time only; no setter.
	GRPCMaxMessagesPerStream() int
	// SSEMaxEventsPerStream surfaces the per-stream RecordStep cap on
	// SSEMessage envelopes (USK-807). On the Live wiring path the returned
	// value is resolver-normalised via config.ResolveSSEMaxEventsPerStream
	// (substitutes config.MaxSSEEventsPerStream, 100000, when the
	// operator left the knob zero); zero may still be observed from
	// non-Live BuildConfig paths that did not run the resolver.
	// Boot-time only; no setter.
	SSEMaxEventsPerStream() int
	StartTCPForwardsNamedAny(ctx context.Context, name string, params any) error
	// H1UpstreamMetrics surfaces the USK-998 / USK-999 / USK-1000
	// HTTP/1.x upstream redial / replay counter snapshot. Returns the
	// zero snapshot when no Manager is bound. The MCP
	// query(resource:"status") tool consumes this to populate the
	// `h1_upstream` field on the status result.
	H1UpstreamMetrics() proxybuild.H1UpstreamMetricsSnapshot

	// H2UpstreamMetrics surfaces the USK-991 / USK-992 / USK-993 /
	// USK-1001 HTTP/2 upstream redial / refused-retry counter snapshot
	// (h1 parity). Returns the zero snapshot when no Manager is bound.
	// The MCP query(resource:"status") tool consumes this to populate
	// the `h2_upstream` field on the status result.
	H2UpstreamMetrics() proxybuild.H2UpstreamMetricsSnapshot

	// ConnectionRejections surfaces the USK-1142 capacity-rejection
	// aggregate (connections refused because max_connections was
	// saturated). The MCP query(resource:"status") tool consumes this to
	// populate the `connection_rejections` field on the status result.
	ConnectionRejections() proxybuild.ConnectionRejectionsSnapshot
}

// ListenerStatus is the mcp-package shape of per-listener status used by
// query_tool / proxy_start_tool / proxy_stop_tool. Mirrors
// proxybuild.ListenerStatus; the listenerStatuses helper converts from
// the manager's concrete type.
//
// UpstreamProxy (USK-826) carries the per-listener upstream-proxy URL.
// query_tool redacts the URL before publishing it on the status resource;
// the raw form is preserved here for in-process inspection.
//
// UpstreamProxyTemplate / UpstreamProxyRotationPolicy (USK-959 / USK-976)
// carry the rotating-template form. Both fields are empty when the listener
// is not using rotation. query_tool redacts UpstreamProxyTemplate via
// connector.RedactProxyURL before publishing; the raw form is preserved
// here for in-process inspection (matches the UpstreamProxy convention).
type ListenerStatus struct {
	Name                        string `json:"name"`
	ListenAddr                  string `json:"listen_addr"`
	ActiveConnections           int    `json:"active_connections"`
	UptimeSeconds               int64  `json:"uptime_seconds"`
	UpstreamProxy               string `json:"upstream_proxy,omitempty"`
	UpstreamProxyTemplate       string `json:"upstream_proxy_template,omitempty"`
	UpstreamProxyRotationPolicy string `json:"upstream_proxy_rotation_policy,omitempty"`
	TransparentMode             string `json:"transparent_mode,omitempty"`
	// TLSFingerprint is the listener's effective tls_fingerprint identity
	// (USK-1124): its own value when set, else the global value, else "none".
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
	// UpstreamProxyRules is the listener's upstream_proxy_rules as given
	// (USK-1122), URLs unredacted; query_tool redacts before publishing.
	UpstreamProxyRules []config.UpstreamProxyRule `json:"upstream_proxy_rules,omitempty"`
}

// managerIsNil reports whether m is either a nil interface or wraps a
// typed-nil pointer. configure / proxy_start / proxy_stop / query
// handlers use this in place of direct `m == nil` because Go's
// interface-typed nil semantics make `m == nil` false when m wraps a
// (nil *proxybuild.Manager) — easy to hit from test helpers that pass a
// pre-construction nil sentinel.
func managerIsNil(m proxyManager) bool {
	if m == nil {
		return true
	}
	switch x := m.(type) {
	case *proxybuild.Manager:
		return x == nil
	default:
		return false
	}
}

// listenerStatuses returns the per-listener status snapshot from m as
// []ListenerStatus when m is the RFC-001 *proxybuild.Manager. Returns
// nil when no listeners are running or when m is nil.
func listenerStatuses(m proxyManager) []ListenerStatus {
	if managerIsNil(m) {
		return nil
	}
	switch x := m.(type) {
	case *proxybuild.Manager:
		in := x.ListenerStatuses()
		if len(in) == 0 {
			return nil
		}
		out := make([]ListenerStatus, len(in))
		for i, s := range in {
			out[i] = ListenerStatus{
				Name:                        s.Name,
				ListenAddr:                  s.ListenAddr,
				ActiveConnections:           s.ActiveConnections,
				UptimeSeconds:               s.UptimeSeconds,
				UpstreamProxy:               s.UpstreamProxy,
				UpstreamProxyTemplate:       s.UpstreamProxyTemplate,
				UpstreamProxyRotationPolicy: s.UpstreamProxyRotationPolicy,
				TransparentMode:             s.TransparentMode,
				TLSFingerprint:              s.TLSFingerprint,
				UpstreamProxyRules:          s.UpstreamProxyRules,
			}
		}
		return out
	default:
		return nil
	}
}

// Connector groups network/transport-level dependencies: the manager that
// owns listeners, the capture/target scopes, TLS plumbing, the SOCKS5
// authentication setter, the TCP-forward map, and the per-handler "setter"
// slices that propagate runtime configuration changes (upstream proxy,
// request timeout, target scope, rate limiter, TLS fingerprint) to every
// protocol handler that supports them.
//
// tcpHandler and detector are inert in the live data path post-USK-707
// (TCP forward orchestration is owned by USK-711; protocol detection
// runs inside proxybuild Stack). They remain on the struct only because
// legacy_options_test.go's newServer wrapper still passes positional
// arguments to NewConnector. detector is typed as `any` so this file
// does not depend on any soon-to-be-deleted detector interface.
type Connector struct {
	manager               proxyManager
	passthrough           *connector.PassthroughList
	targetScope           *connector.TargetScope
	targetScopeSetters    []targetScopeSetter
	hostTLSRegistry       *transport.HostTLSRegistry
	tlsTransport          transport.TLSTransport
	tlsFingerprintSetters []tlsFingerprintSetter
	socks5AuthSetter      socks5AuthSetter
	tcpForwards           map[string]*config.ForwardConfig
	tcpHandler            tcpForwardHandler
	detector              any
	proxyDefaults         *config.ProxyConfig
	upstreamProxySetters  []upstreamProxySetter
	requestTimeoutSetters []requestTimeoutSetter
	rateLimiterSetters    []rateLimiterSetter
	// liveConns is the live-connection registry the security tool
	// reconciles after an Agent Layer write (USK-1160). nil disables.
	liveConns *connector.LiveConns
}

// NewConnector constructs a Connector. Most fields are optional; the manager
// is required for proxy_start/proxy_stop tools to function. proxyDefaults
// may be nil when no config file is loaded.
//
// manager is the RFC-001 *proxybuild.Manager (cmd live data path).
//
// tcpHandler and detector are kept as parameters only because
// legacy_options_test.go's newServer wrapper passes them in. The live
// data path (cmd/yorishiro-proxy/main.go) supplies nil for both —
// USK-711 (TCP forwards) will retire tcpHandler; the detector
// parameter falls away once legacy_options_test.go is rewritten.
func NewConnector(
	manager proxyManager,
	passthrough *connector.PassthroughList,
	targetScope *connector.TargetScope,
	hostTLSRegistry *transport.HostTLSRegistry,
	tlsTransport transport.TLSTransport,
	socks5AuthSetter socks5AuthSetter,
	tcpHandler tcpForwardHandler,
	detector any,
	proxyDefaults *config.ProxyConfig,
	targetScopeSetters []targetScopeSetter,
	tlsFingerprintSetters []tlsFingerprintSetter,
	upstreamProxySetters []upstreamProxySetter,
	requestTimeoutSetters []requestTimeoutSetter,
	rateLimiterSetters []rateLimiterSetter,
) *Connector {
	return &Connector{
		manager:               manager,
		passthrough:           passthrough,
		targetScope:           targetScope,
		hostTLSRegistry:       hostTLSRegistry,
		tlsTransport:          tlsTransport,
		socks5AuthSetter:      socks5AuthSetter,
		tcpHandler:            tcpHandler,
		detector:              detector,
		proxyDefaults:         proxyDefaults,
		targetScopeSetters:    targetScopeSetters,
		tlsFingerprintSetters: tlsFingerprintSetters,
		upstreamProxySetters:  upstreamProxySetters,
		requestTimeoutSetters: requestTimeoutSetters,
		rateLimiterSetters:    rateLimiterSetters,
	}
}

// JobRunner groups outbound-traffic generation dependencies used by the
// raw replay tools and macro HTTP calls.
//
// replayDoer is a legacy net/http.Client-based HTTP doer used by macro HTTP
// calls. It will be removed once those paths migrate to UpstreamRouter
// (see USK-* roadmap).
type JobRunner struct {
	fuzzStore       flow.FuzzStore
	replayDoer      httpDoer
	rawReplayDialer rawDialer
}

// NewJobRunner constructs a JobRunner.
func NewJobRunner(
	fuzzStore flow.FuzzStore,
	replayDoer httpDoer,
	rawReplayDialer rawDialer,
) *JobRunner {
	return &JobRunner{
		fuzzStore:       fuzzStore,
		replayDoer:      replayDoer,
		rawReplayDialer: rawReplayDialer,
	}
}

// FlowStore wraps the persistent Stream/Flow store. Kept as a single-field
// component for symmetry with the other components and to give a name to
// the dependency that handlers like compare_tool / query_technologies /
// macro_handlers need for read access.
//
// recordScope is the recording-only observability filter (USK-776). The
// same pointer is shared with proxybuild.Deps.RecordScope so MCP tools
// (proxy_start_tool / configure_tool / query_tool) and the live
// data-path RecordStep mutate / read a single instance. nil = capture
// every flow (current default behaviour).
type FlowStore struct {
	store       flow.Store
	recordScope *flow.RecordScope
}

// NewFlowStore constructs a FlowStore wrapping the given store and
// recording filter. A nil store is permitted; tool handlers will return
// errors when invoked. A nil recordScope is permitted and means
// "capture every flow"; Server.finalizeDefaults installs an empty
// flow.RecordScope when nil so configure / proxy_start can mutate it.
func NewFlowStore(store flow.Store, recordScope *flow.RecordScope) *FlowStore {
	return &FlowStore{store: store, recordScope: recordScope}
}

// MacroEngine is a placeholder component for future macro-engine state
// (USK-671 and successors will populate it). The macro tool handler
// currently constructs a macro.Engine on demand from JobRunner.replayDoer
// + FlowStore.store + Connector.targetScope; once a persistent engine is
// added, its dependencies will live here.
//
// Intentionally empty for now — do NOT add a fake "engine" field. The empty
// struct exists so that Server has a stable component slot that later N8
// issues can extend without changing the constructor signature shape.
type MacroEngine struct{}

// NewMacroEngine constructs a MacroEngine. Currently returns an empty
// component; see the type doc for the rationale.
func NewMacroEngine() *MacroEngine {
	return &MacroEngine{}
}

// PluginEngine wraps the pluginv2 Starlark engine. Used by the
// plugin_introspect MCP tool to surface loaded hooks at runtime.
type PluginEngine struct {
	pluginv2 *pluginv2.Engine
}

// NewPluginEngine constructs a PluginEngine. The engine may be nil; in that
// case plugin_introspect returns an empty list.
func NewPluginEngine(pluginv2Engine *pluginv2.Engine) *PluginEngine {
	return &PluginEngine{pluginv2: pluginv2Engine}
}

// maxBodySize returns the engine's plugin body cap (plugin_max_body_size,
// USK-1408), or zero when no engine is bound.
func (p *PluginEngine) maxBodySize() int64 {
	if p == nil || p.pluginv2 == nil {
		return 0
	}
	return p.pluginv2.MaxBodySize()
}

// Misc holds cross-cutting dependencies that do not fit a single domain
// component: the application-level context that controls proxy lifecycle,
// the CA + Issuer used by certificate query/regenerate tools, the database
// file path used for status reporting, the rate limiter, and the budget
// manager. These do not move together but are too small individually to
// warrant their own components.
type Misc struct {
	appCtx        context.Context
	ca            *cert.CA
	issuer        *cert.Issuer
	dbPath        string
	rateLimiter   *connector.RateLimiter
	budgetManager *connector.BudgetManager
	// exportDir confines manage export_flows / import_flows file I/O
	// (USK-1127). Set via WithExportDir; empty disables file export/import.
	exportDir string
}

// NewMisc constructs a Misc component. ctx should be the application
// lifecycle context (used to cancel long-running proxy_start operations).
func NewMisc(
	ctx context.Context,
	ca *cert.CA,
	issuer *cert.Issuer,
	dbPath string,
	rateLimiter *connector.RateLimiter,
	budgetManager *connector.BudgetManager,
) *Misc {
	return &Misc{
		appCtx:        ctx,
		ca:            ca,
		issuer:        issuer,
		dbPath:        dbPath,
		rateLimiter:   rateLimiter,
		budgetManager: budgetManager,
	}
}

// Setter slice constructors.
//
// The setter interfaces (upstreamProxySetter, targetScopeSetter, ...) are
// unexported because they are internal wiring details. Callers outside the
// mcp package (notably cmd/yorishiro-proxy/main.go) need a way to assemble
// the slices that get stored on Connector / Pipeline. The functions below
// accept the concrete protocol handler types (which already implement these
// interfaces) and return slices typed at the unexported interface; this
// keeps the abstraction private while letting main.go wire components.

// UpstreamProxySetters builds an upstream-proxy setter slice from the given
// handlers. nil entries are skipped.
func UpstreamProxySetters(handlers ...upstreamProxySetter) []upstreamProxySetter {
	out := make([]upstreamProxySetter, 0, len(handlers))
	for _, h := range handlers {
		if h != nil {
			out = append(out, h)
		}
	}
	return out
}

// TargetScopeSetters builds a target-scope setter slice from the given
// handlers. nil entries are skipped.
func TargetScopeSetters(handlers ...targetScopeSetter) []targetScopeSetter {
	out := make([]targetScopeSetter, 0, len(handlers))
	for _, h := range handlers {
		if h != nil {
			out = append(out, h)
		}
	}
	return out
}

// TLSFingerprintSetters builds a TLS-fingerprint setter slice from the given
// handlers. nil entries are skipped.
func TLSFingerprintSetters(handlers ...tlsFingerprintSetter) []tlsFingerprintSetter {
	out := make([]tlsFingerprintSetter, 0, len(handlers))
	for _, h := range handlers {
		if h != nil {
			out = append(out, h)
		}
	}
	return out
}

// RateLimiterSetters builds a rate-limiter setter slice from the given
// handlers. nil entries are skipped.
func RateLimiterSetters(handlers ...rateLimiterSetter) []rateLimiterSetter {
	out := make([]rateLimiterSetter, 0, len(handlers))
	for _, h := range handlers {
		if h != nil {
			out = append(out, h)
		}
	}
	return out
}

// SafetyEngineSetters builds a safety-engine setter slice from the given
// handlers. nil entries are skipped.
func SafetyEngineSetters(handlers ...safetyEngineSetter) []safetyEngineSetter {
	out := make([]safetyEngineSetter, 0, len(handlers))
	for _, h := range handlers {
		if h != nil {
			out = append(out, h)
		}
	}
	return out
}

// RequestTimeoutSetters builds a request-timeout setter slice from the given
// handlers. nil entries are skipped.
func RequestTimeoutSetters(handlers ...requestTimeoutSetter) []requestTimeoutSetter {
	out := make([]requestTimeoutSetter, 0, len(handlers))
	for _, h := range handlers {
		if h != nil {
			out = append(out, h)
		}
	}
	return out
}
