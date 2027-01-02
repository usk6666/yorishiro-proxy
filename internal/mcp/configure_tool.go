package mcp

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
	"github.com/usk6666/yorishiro-proxy/internal/rules/common"
	grpcrules "github.com/usk6666/yorishiro-proxy/internal/rules/grpc"
	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
	sserules "github.com/usk6666/yorishiro-proxy/internal/rules/sse"
	wsrules "github.com/usk6666/yorishiro-proxy/internal/rules/ws"
)

// configureInput is the typed input for the configure tool.
type configureInput struct {
	// Operation specifies how the configuration should be applied.
	// "merge" (default) applies add/remove deltas to existing config.
	// "replace" replaces the specified fields entirely.
	Operation string `json:"operation,omitempty" jsonschema:"operation type: merge (default) or replace"`

	// Name scopes per-listener configuration sections to a specific
	// listener. It scopes upstream_proxy (USK-826; empty defaults to the
	// "default" listener) and tls_fingerprint (USK-1124; empty changes the
	// global value instead). All other sections (capture_scope,
	// tls_passthrough, intercept_rules, auto_transform, ...) remain
	// process-global regardless of this field.
	//
	// Returns an error when the named listener is not running, to
	// surface chained-MITM misconfiguration loudly rather than
	// silently dropping the per-listener directive.
	Name string `json:"name,omitempty" jsonschema:"listener name; scopes upstream_proxy (default: 'default') and tls_fingerprint (omitted: the global value); other sections remain process-global"`

	// UpstreamProxy configures the upstream proxy URL or rotating
	// template (USK-826 + USK-959). Accepts two shapes:
	//
	// Legacy string form: a literal proxy URL ("http://proxy:3128" or
	// "socks5://proxy:1080"). Empty string disables (direct connection).
	//
	// Structured object form (USK-959):
	//   {"url_template": "http://session-§__nonce§:pass@proxy:8080",
	//    "rotation": {"policy": "per_request"}}
	// Supported policies: per_request, per_connection,
	// per_target_host, sticky. §__nonce§ substitutes a fresh UUID per
	// resolution event.
	//
	// JSON typing: declared as `any` so the schema generator accepts
	// both string and object; the handler parses via
	// parseUpstreamProxyInput at the tool entry. If omitted, the
	// setting is not changed.
	//
	// USK-826: scoped to the listener identified by the top-level "name"
	// field (default: "default"). Multi-listener chained MITM (listener
	// B routes its traffic through listener A) requires per-listener
	// scoping.
	UpstreamProxy any `json:"upstream_proxy,omitempty" jsonschema:"upstream proxy: literal URL string (http://host:port or socks5://host:port) OR object {url|url_template, rotation:{policy: per_request|per_connection|per_target_host|sticky}} (USK-959)"`

	// TLSPassthrough configures TLS passthrough patterns.
	// For merge: use add/remove arrays.
	// For replace: use a string array to replace all patterns.
	TLSPassthrough *configureTLSPassthrough `json:"tls_passthrough,omitempty" jsonschema:"TLS passthrough configuration"`

	// InterceptRules configures intercept rules.
	// For merge: use add/remove/enable/disable to modify individual rules.
	// For replace: use rules to replace all rules entirely.
	InterceptRules *configureInterceptRules `json:"intercept_rules,omitempty" jsonschema:"intercept rules configuration"`

	// InterceptQueue configures the intercept queue behavior (timeout, timeout behavior).
	InterceptQueue *configureInterceptQueue `json:"intercept_queue,omitempty" jsonschema:"intercept queue configuration"`

	// AutoTransform configures auto-transform rules for automatic request/response modification.
	// For merge: use add/remove/enable/disable to modify individual rules.
	// For replace: use rules to replace all rules entirely.
	AutoTransform *configureAutoTransform `json:"auto_transform,omitempty" jsonschema:"auto-transform rules configuration"`

	// SOCKS5Auth configures the SOCKS5 authentication method at runtime.
	// If omitted, the current setting is not changed.
	SOCKS5Auth *configureSOCKS5Auth `json:"socks5_auth,omitempty" jsonschema:"SOCKS5 authentication configuration"`

	// TLSFingerprint sets the TLS ClientHello fingerprint profile for upstream connections.
	// Valid values: "chrome", "firefox", "safari", "edge", "random", "none" (standard crypto/tls).
	// If omitted, the current setting is not changed. Without name it
	// changes the global value (resend / fuzz included); with name only
	// that running listener's own value (USK-1124).
	TLSFingerprint *string `json:"tls_fingerprint,omitempty" jsonschema:"TLS fingerprint profile: chrome, firefox, safari, edge, random, none. Without name: the global value (resend and fuzz use it); with name: that listener only"`

	// MaxConnections dynamically changes the maximum number of concurrent proxy connections.
	// Existing connections exceeding the new limit are not interrupted.
	MaxConnections *int `json:"max_connections,omitempty" jsonschema:"maximum concurrent connections (1-100000)"`

	// MaxConcurrentStreams dynamically changes the HTTP/2
	// SETTINGS_MAX_CONCURRENT_STREAMS advertised to clients on the
	// inbound (ServerRole) Layer (USK-862). Next-connection semantics:
	// already-accepted H2 connections retain the cap captured at their
	// stack-assembly time; the new value takes effect at the next
	// listener-stack assembly. Range: 1-65535.
	MaxConcurrentStreams *int `json:"max_concurrent_streams,omitempty" jsonschema:"HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS advertised to clients (1-65535); affects only newly accepted connections"`

	// PeekTimeoutMs dynamically changes the protocol detection timeout in milliseconds.
	// Takes effect for the next incoming connection.
	PeekTimeoutMs *int `json:"peek_timeout_ms,omitempty" jsonschema:"protocol detection timeout in milliseconds (100-600000)"`

	// RequestTimeoutMs dynamically changes the request-head timeout in milliseconds (USK-1162).
	// Takes effect for the next incoming request.
	RequestTimeoutMs *int `json:"request_timeout_ms,omitempty" jsonschema:"Request-head timeout in milliseconds: HTTP/1.x request line + headers, CONNECT request, client TLS handshake, plain-HTTP and CONNECT/SOCKS5 inner peeks (0 = disabled, or 100-600000)"`

	// ClientIdleTimeoutMs dynamically changes how long an HTTP/1.x
	// keep-alive connection waits for the first byte of the client's next
	// request (USK-1185), and how long an HTTP/2 client connection may have
	// no open stream before GOAWAY (USK-1188). 0 disables the bound. Takes
	// effect for the next request / idle period.
	ClientIdleTimeoutMs *int `json:"client_idle_timeout_ms,omitempty" jsonschema:"Client idle bound in milliseconds: HTTP/1.x keep-alive wait for the next request's first byte, and HTTP/2 time with no open stream before GOAWAY (0 = disabled, or 100-600000; default 120000)"`

	// Budget dynamically configures diagnostic session budget limits.
	// Agent layer budget values must not exceed policy limits.
	Budget *configureBudget `json:"budget,omitempty" jsonschema:"diagnostic session budget configuration"`

	// ClientCert configures the global mTLS client certificate for upstream connections.
	// Set both cert and key paths to enable, or set both to empty strings to disable.
	ClientCert *configureClientCert `json:"client_cert,omitempty" jsonschema:"global mTLS client certificate configuration"`

	// CaptureScope updates the recording-only observability filter
	// (USK-776). Honours the top-level Operation discriminator: merge
	// applies add/remove deltas; replace overwrites the rule lists.
	CaptureScope *configureCaptureScope `json:"capture_scope,omitempty" jsonschema:"recording-only observability filter (USK-776)"`
}

// configureClientCert holds mTLS client certificate configuration.
type configureClientCert struct {
	// CertPath is the path to the PEM-encoded client certificate file.
	// Set to empty string to remove the global client certificate.
	CertPath string `json:"cert_path" jsonschema:"PEM client certificate path (empty to remove)"`

	// KeyPath is the path to the PEM-encoded client private key file.
	// Set to empty string to remove the global client certificate.
	KeyPath string `json:"key_path" jsonschema:"PEM client private key path (empty to remove)"`
}

// configureSOCKS5Auth holds SOCKS5 authentication configuration.
type configureSOCKS5Auth struct {
	// Method is the authentication method: "none" or "password".
	Method string `json:"method" jsonschema:"authentication method: none or password"`

	// Username is the username for password authentication.
	Username string `json:"username,omitempty" jsonschema:"username for password authentication"`

	// Password is the password for password authentication.
	Password string `json:"password,omitempty" jsonschema:"password for password authentication"`

	// ListenerName is the name of the listener to configure.
	// If empty, the default listener is configured.
	ListenerName string `json:"listener_name,omitempty" jsonschema:"listener name to configure (default: 'default')"`
}

// configureSOCKS5AuthResult summarizes SOCKS5 auth state in the configure response.
type configureSOCKS5AuthResult struct {
	Method string `json:"method"`
}

// configureInterceptQueue holds intercept queue configuration.
type configureInterceptQueue struct {
	// TimeoutMs is the timeout in milliseconds for blocked requests (default: 300000 = 5 minutes).
	TimeoutMs *int `json:"timeout_ms,omitempty" jsonschema:"timeout in milliseconds for blocked requests"`

	// TimeoutBehavior specifies what happens when a blocked request times out.
	// Valid values: "auto_release" (default) or "auto_drop".
	TimeoutBehavior string `json:"timeout_behavior,omitempty" jsonschema:"timeout behavior: auto_release (default) or auto_drop"`

	// ProtocolOverrides maps canonical envelope.Protocol keys to a
	// per-protocol hold-timeout / timeout-behavior override (USK-855).
	//
	// Merge semantics: each map entry overwrites the keyed override;
	//   a JSON null value removes that key from the override map.
	// Replace semantics: the entire map atomically replaces the
	//   existing per-protocol override set; missing keys clear any
	//   prior override for that protocol.
	//
	// Valid keys: "http", "ws", "grpc", "grpc-web", "sse", "raw",
	// "tls-handshake". The literal "http2" is NOT a valid key — both
	// HTTP/1 and HTTP/2 envelope as "http".
	ProtocolOverrides map[string]*configureInterceptQueueProtocolOverride `json:"protocol_overrides,omitempty" jsonschema:"per-protocol hold-timeout overrides (canonical envelope.Protocol keys; null value clears the entry on merge)"`
}

// configureInterceptQueueProtocolOverride holds a per-protocol
// hold-timeout / timeout-behavior override for the configure tool's
// intercept_queue.protocol_overrides field. Pointer fields are optional;
// a nil sub-field inherits the global per-field.
type configureInterceptQueueProtocolOverride struct {
	// TimeoutMs is the per-protocol hold timeout in milliseconds.
	// Nil leaves the existing per-protocol override (or global) in
	// place. Validation rejects positive values below 1000.
	TimeoutMs *int `json:"timeout_ms,omitempty" jsonschema:"per-protocol hold timeout in milliseconds (>= 1000)"`

	// TimeoutBehavior is the per-protocol timeout-expiry behavior.
	// Empty leaves the existing per-protocol override (or global) in
	// place. Valid values: "auto_release", "auto_drop".
	TimeoutBehavior string `json:"timeout_behavior,omitempty" jsonschema:"per-protocol timeout behavior: auto_release or auto_drop"`
}

// configureTLSPassthrough holds TLS passthrough configuration for both merge and replace operations.
type configureTLSPassthrough struct {
	// Merge operation fields: delta add/remove.
	Add    []string `json:"add,omitempty" jsonschema:"(merge) patterns to add"`
	Remove []string `json:"remove,omitempty" jsonschema:"(merge) patterns to remove"`

	// Replace operation fields: full replacement.
	// Patterns replaces the entire passthrough list when using replace operation.
	Patterns []string `json:"patterns,omitempty" jsonschema:"(replace) full list of passthrough patterns"`
}

// configureAutoTransform holds auto-transform rule configuration for both merge and replace operations.
type configureAutoTransform struct {
	// Merge operation fields.
	Add     []transformRuleInput `json:"add,omitempty" jsonschema:"(merge) rules to add"`
	Remove  []string             `json:"remove,omitempty" jsonschema:"(merge) rule IDs to remove"`
	Enable  []string             `json:"enable,omitempty" jsonschema:"(merge) rule IDs to enable"`
	Disable []string             `json:"disable,omitempty" jsonschema:"(merge) rule IDs to disable"`

	// Replace operation fields: full replacement.
	Rules []transformRuleInput `json:"rules,omitempty" jsonschema:"(replace) full list of auto-transform rules"`
}

// configureInterceptRules holds intercept rule configuration for both merge and replace operations.
type configureInterceptRules struct {
	// Merge operation fields.
	Add     []interceptRuleInput `json:"add,omitempty" jsonschema:"(merge) rules to add"`
	Remove  []string             `json:"remove,omitempty" jsonschema:"(merge) rule IDs to remove"`
	Enable  []string             `json:"enable,omitempty" jsonschema:"(merge) rule IDs to enable"`
	Disable []string             `json:"disable,omitempty" jsonschema:"(merge) rule IDs to disable"`

	// Replace operation fields: full replacement.
	Rules []interceptRuleInput `json:"rules,omitempty" jsonschema:"(replace) full list of intercept rules"`
}

// interceptRuleInput is the JSON shape for an intercept rule. The
// Protocol discriminator selects which per-protocol conditions struct is
// consumed (HTTP / WS / GRPC). Empty Protocol defaults to "http" for
// backwards-friendly rule expression.
type interceptRuleInput struct {
	// ID is the unique identifier for this rule.
	ID string `json:"id" jsonschema:"unique rule identifier"`

	// Enabled indicates whether this rule is active.
	Enabled bool `json:"enabled" jsonschema:"whether the rule is active"`

	// Protocol selects the rule engine: "http" (default), "ws", "grpc", or "sse".
	Protocol string `json:"protocol,omitempty" jsonschema:"rule engine: http (default), ws, grpc, or sse"`

	// Direction filters by envelope direction. Allowed values depend on
	// Protocol: HTTP accepts request|response|both; WS/gRPC accept
	// send|receive|both; SSE accepts receive|both (send is rejected at
	// compile time — SSE is Receive-only on the wire).
	Direction string `json:"direction" jsonschema:"direction filter; HTTP: request|response|both; WS/gRPC: send|receive|both; SSE: receive|both"`

	// HTTP carries the HTTP-only conditions when Protocol is "http".
	HTTP *interceptHTTPConditions `json:"http,omitempty" jsonschema:"conditions for HTTP rules"`

	// WS carries the WebSocket-only conditions when Protocol is "ws".
	WS *interceptWSConditions `json:"ws,omitempty" jsonschema:"conditions for WebSocket rules"`

	// GRPC carries the gRPC-only conditions when Protocol is "grpc".
	GRPC *interceptGRPCConditions `json:"grpc,omitempty" jsonschema:"conditions for gRPC rules"`

	// SSE carries the SSE-only conditions when Protocol is "sse".
	SSE *interceptSSEConditions `json:"sse,omitempty" jsonschema:"conditions for SSE rules"`
}

// interceptHTTPConditions holds HTTP rule conditions. All non-empty
// fields are AND-combined.
type interceptHTTPConditions struct {
	HostPattern string            `json:"host_pattern,omitempty" jsonschema:"regex matched against the request hostname"`
	PathPattern string            `json:"path_pattern,omitempty" jsonschema:"regex matched against the URL path"`
	Methods     []string          `json:"methods,omitempty" jsonschema:"HTTP method whitelist (case-insensitive)"`
	HeaderMatch map[string]string `json:"header_match,omitempty" jsonschema:"header name → regex pattern (case-insensitive name lookup)"`
}

// interceptWSConditions holds WebSocket rule conditions.
type interceptWSConditions struct {
	HostPattern    string   `json:"host_pattern,omitempty" jsonschema:"regex matched against the upgrade request hostname"`
	PathPattern    string   `json:"path_pattern,omitempty" jsonschema:"regex matched against the upgrade request path"`
	OpcodeFilter   []string `json:"opcode_filter,omitempty" jsonschema:"opcode names to match: text|binary|close|ping|pong|continuation"`
	PayloadPattern string   `json:"payload_pattern,omitempty" jsonschema:"regex matched against the decompressed frame payload"`
}

// interceptGRPCConditions holds gRPC rule conditions.
type interceptGRPCConditions struct {
	ServicePattern string            `json:"service_pattern,omitempty" jsonschema:"regex matched against the gRPC service name"`
	MethodPattern  string            `json:"method_pattern,omitempty" jsonschema:"regex matched against the gRPC method name"`
	HeaderMatch    map[string]string `json:"header_match,omitempty" jsonschema:"metadata name → regex pattern (case-insensitive)"`
	PayloadPattern string            `json:"payload_pattern,omitempty" jsonschema:"regex matched against the decompressed LPM payload"`
}

// interceptSSEConditions holds SSE rule conditions. All non-empty fields
// are AND-combined.
//
// EventPattern / IDPattern / DataPattern compile via common.CompilePattern
// (1 KiB regex cap = ReDoS guard). Operators wanting per-line matching
// on Data need to include `(?m)` in their regex (the engine joins
// multi-line data with `\n`).
//
// RetryMinMs / RetryMaxMs match SSEMessage.Retry as integer milliseconds.
// Events with Retry == 0 (unset on the wire) are skipped whenever either
// bound is set. Anomalies is OR / any-of against the envelope's
// Anomalies[].Type list.
type interceptSSEConditions struct {
	EventPattern string   `json:"event_pattern,omitempty" jsonschema:"regex matched against the SSE event name"`
	IDPattern    string   `json:"id_pattern,omitempty" jsonschema:"regex matched against the SSE last event id"`
	DataPattern  string   `json:"data_pattern,omitempty" jsonschema:"regex matched against the joined SSE data body (use (?m) for per-line)"`
	RetryMinMs   *int64   `json:"retry_min_ms,omitempty" jsonschema:"minimum SSE retry interval ms (inclusive); skips events with no retry"`
	RetryMaxMs   *int64   `json:"retry_max_ms,omitempty" jsonschema:"maximum SSE retry interval ms (inclusive); skips events with no retry"`
	Anomalies    []string `json:"anomalies,omitempty" jsonschema:"OR-list of SSE anomaly types to match (e.g. SSETruncated, SSEDuplicateID)"`
}

// configureBudget holds budget configuration for the configure tool.
type configureBudget struct {
	// MaxTotalRequests sets the maximum number of requests for the session.
	// 0 clears the limit. Nil leaves it unchanged.
	MaxTotalRequests *int64 `json:"max_total_requests,omitempty" jsonschema:"max total requests for the session (0 to clear)"`

	// MaxDuration sets the maximum session duration as a duration string (e.g. "30m").
	// "0s" clears the limit. Nil leaves it unchanged.
	MaxDuration *string `json:"max_duration,omitempty" jsonschema:"max session duration e.g. 30m (0s to clear)"`
}

// configureBudgetResult summarizes budget state in the configure response.
type configureBudgetResult struct {
	Effective    connector.BudgetConfig `json:"effective"`
	RequestCount int64                  `json:"request_count"`
}

// configureResult is the structured output of the configure tool.
type configureResult struct {
	// Status indicates the result of the operation.
	Status string `json:"status"`

	// UpstreamProxy shows the current upstream proxy URL (empty string
	// means direct). When the listener is using USK-959 rotation, this
	// field is empty and UpstreamProxyTemplate / UpstreamProxyRotationPolicy
	// carry the rotation state instead.
	UpstreamProxy *string `json:"upstream_proxy,omitempty"`

	// UpstreamProxyTemplate echoes the current rotation template (redacted
	// via connector.RedactProxyURL) when the listener is using USK-959
	// rotation. Empty otherwise.
	UpstreamProxyTemplate *string `json:"upstream_proxy_template,omitempty"`

	// UpstreamProxyRotationPolicy echoes the current rotation policy
	// when the listener is using USK-959 rotation. Empty otherwise.
	UpstreamProxyRotationPolicy *string `json:"upstream_proxy_rotation_policy,omitempty"`

	// TLSPassthrough summarizes the current TLS passthrough state.
	TLSPassthrough *configurePassthroughResult `json:"tls_passthrough,omitempty"`

	// InterceptRules summarizes the current intercept rules state.
	InterceptRules *configureInterceptResult `json:"intercept_rules,omitempty"`

	// InterceptQueue summarizes the current intercept queue configuration.
	InterceptQueue *configureInterceptQueueResult `json:"intercept_queue,omitempty"`

	// AutoTransform summarizes the current auto-transform rules state.
	AutoTransform *configureAutoTransformResult `json:"auto_transform,omitempty"`

	// SOCKS5Auth summarizes the current SOCKS5 authentication state.
	SOCKS5Auth *configureSOCKS5AuthResult `json:"socks5_auth,omitempty"`

	// MaxConnections is the current max connections value (set when changed).
	MaxConnections *int `json:"max_connections,omitempty"`

	// MaxConcurrentStreams is the current HTTP/2
	// SETTINGS_MAX_CONCURRENT_STREAMS value (set when changed).
	// Next-connection semantics — see input field doc (USK-862).
	MaxConcurrentStreams *int `json:"max_concurrent_streams,omitempty"`

	// PeekTimeoutMs is the current peek timeout in milliseconds (set when changed).
	PeekTimeoutMs *int64 `json:"peek_timeout_ms,omitempty"`

	// RequestTimeoutMs is the current request timeout in milliseconds (set when changed).
	RequestTimeoutMs *int64 `json:"request_timeout_ms,omitempty"`

	// ClientIdleTimeoutMs is the current client idle timeout (HTTP/1.x
	// keep-alive and HTTP/2 no-open-stream) in milliseconds (set when changed; 0 = disabled).
	ClientIdleTimeoutMs *int64 `json:"client_idle_timeout_ms,omitempty"`

	// TLSFingerprint is the current TLS fingerprint profile (set when changed).
	TLSFingerprint *string `json:"tls_fingerprint,omitempty"`

	// TLSFingerprintUnchangedListeners lists the running listeners whose
	// own tls_fingerprint value kept them on that value when a name-less
	// configure changed the global value (USK-1124).
	TLSFingerprintUnchangedListeners []string `json:"tls_fingerprint_unchanged_listeners,omitempty"`

	// Warnings carries one-line notices about the change (USK-1124), e.g.
	// that a tls_fingerprint set with name applies only to that listener.
	Warnings []string `json:"warnings,omitempty"`

	// Budget summarizes the current budget state (set when changed).
	Budget *configureBudgetResult `json:"budget,omitempty"`

	// ClientCert summarizes the current mTLS client certificate state (set when changed).
	ClientCert *configureClientCertResult `json:"client_cert,omitempty"`

	// CaptureScope summarizes the current capture scope state (set when changed).
	CaptureScope *configureCaptureScopeResult `json:"capture_scope,omitempty"`
}

// configureCaptureScopeResult summarises capture-scope state in the
// configure response. Counts mirror the runtime rule counts so the
// caller can confirm a merge / replace landed.
type configureCaptureScopeResult struct {
	Includes int `json:"includes"`
	Excludes int `json:"excludes"`
}

// configureClientCertResult summarizes client cert state in the configure response.
type configureClientCertResult struct {
	CertPath string `json:"cert_path,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`
	Status   string `json:"status"`
}

// configureInterceptQueueResult summarizes intercept queue state in the configure response.
type configureInterceptQueueResult struct {
	TimeoutMs         int64                                                 `json:"timeout_ms"`
	TimeoutBehavior   string                                                `json:"timeout_behavior"`
	QueuedItems       int                                                   `json:"queued_items"`
	ProtocolOverrides map[string]configureInterceptQueueProtocolOverrideRes `json:"protocol_overrides,omitempty"`
}

// configureInterceptQueueProtocolOverrideRes reflects the effective
// (timeout, behavior) for a per-protocol entry. Values are resolved
// (not raw input): the response always reports the wire-effective
// numbers so callers can confirm a merge / replace landed.
type configureInterceptQueueProtocolOverrideRes struct {
	TimeoutMs       int64  `json:"timeout_ms"`
	TimeoutBehavior string `json:"timeout_behavior"`
}

// configurePassthroughResult summarizes TLS passthrough state in the configure response.
type configurePassthroughResult struct {
	TotalPatterns int `json:"total_patterns"`
}

// configureAutoTransformResult summarizes auto-transform rules state in the configure response.
type configureAutoTransformResult struct {
	TotalRules   int `json:"total_rules"`
	EnabledRules int `json:"enabled_rules"`
}

// configureInterceptResult summarizes intercept rules state in the configure response.
type configureInterceptResult struct {
	TotalRules   int `json:"total_rules"`
	EnabledRules int `json:"enabled_rules"`
}

// registerConfigure registers the configure MCP tool.
func (s *Server) registerConfigure() {
	addTool(s, &gomcp.Tool{
		Name: "configure",
		Description: "Update runtime proxy settings on a running listener (upstream proxy, TLS passthrough, " +
			"intercept rules + queue, auto-transform, SOCKS5 auth, TLS fingerprint, connection/timeout limits). " +
			"operation='merge' (default) applies incremental add/remove changes; 'replace' replaces entire sections. " +
			"Only specified sections are modified — use this tool for in-session partial updates instead of " +
			"re-calling `proxy_start` (which fully resets all prior settings on every invocation). " +
			"Settings are session-only — to persist them use the config file. " +
			"The optional top-level 'name' field scopes upstream_proxy (default: 'default') and tls_fingerprint " +
			"(omitted: the global value, which resend and fuzz use) to a single listener; " +
			"other sections (capture_scope, tls_passthrough, intercept_rules, auto_transform, ...) currently remain " +
			"process-global regardless of 'name'. Multi-listener chained MITM requires per-listener upstream_proxy " +
			"scoping (USK-826). Full reference: call docs(topic=\"configure\").",
	}, s.handleConfigure)
}

// handleConfigure handles the configure tool invocation.
func (s *Server) handleConfigure(ctx context.Context, _ *gomcp.CallToolRequest, input configureInput) (*gomcp.CallToolResult, *configureResult, error) {
	start := time.Now()
	op := input.Operation
	if op == "" {
		op = "merge"
	}
	slog.DebugContext(ctx, "MCP tool invoked",
		"tool", "configure",
		"operation", op,
	)
	defer func() {
		slog.DebugContext(ctx, "MCP tool completed",
			"tool", "configure",
			"duration_ms", time.Since(start).Milliseconds(),
		)
	}()

	switch op {
	case "merge":
		if err := validateConfigureFieldsForOperation(input, "merge"); err != nil {
			return nil, nil, err
		}
		return s.handleConfigureMerge(input)
	case "replace":
		if err := validateConfigureFieldsForOperation(input, "replace"); err != nil {
			return nil, nil, err
		}
		return s.handleConfigureReplace(input)
	default:
		return nil, nil, fmt.Errorf("invalid operation %q: available operations are \"merge\" and \"replace\"", op)
	}
}

// validateConfigureFieldsForOperation rejects field/operation mismatches
// across the three sections that share the merge-vs-replace shape
// (tls_passthrough, intercept_rules, auto_transform). For each section,
// merge mode rejects replace-only fields (Patterns / Rules); replace
// mode rejects merge-only fields (Add / Remove / Enable / Disable).
//
// Validation runs before any state mutation so multi-section configure
// calls reject as a unit (no partial-mutation on error). Distinguishing
// "field omitted" from "field set to empty list" relies on Go
// encoding/json's nil-vs-empty-slice handling: a JSON `null`/omitted
// field unmarshals to a nil slice, while `[]` unmarshals to a non-nil
// empty slice. The `!= nil` check therefore catches the explicit
// `patterns: []` / `rules: []` payload that previously silently no-op'd
// in merge mode (USK-794).
func validateConfigureFieldsForOperation(input configureInput, op string) error {
	if input.TLSPassthrough != nil {
		if err := validateTLSPassthroughForOperation(input.TLSPassthrough, op); err != nil {
			return err
		}
	}
	if input.InterceptRules != nil {
		if err := validateInterceptRulesForOperation(input.InterceptRules, op); err != nil {
			return err
		}
	}
	if input.AutoTransform != nil {
		if err := validateAutoTransformForOperation(input.AutoTransform, op); err != nil {
			return err
		}
	}
	return nil
}

// validateTLSPassthroughForOperation enforces field/operation alignment
// for the tls_passthrough section.
func validateTLSPassthroughForOperation(cfg *configureTLSPassthrough, op string) error {
	switch op {
	case "merge":
		if cfg.Patterns != nil {
			return fmt.Errorf(`tls_passthrough: "patterns" is a replace-only field; pass {"operation":"replace", "tls_passthrough":{"patterns":[…]}} to replace the entire list, or use "add"/"remove" to apply deltas`)
		}
	case "replace":
		if cfg.Add != nil {
			return fmt.Errorf(`tls_passthrough: "add" is a merge-only field; pass {"operation":"merge", "tls_passthrough":{"add":[…]}} to apply deltas, or use "patterns" to replace the entire list`)
		}
		if cfg.Remove != nil {
			return fmt.Errorf(`tls_passthrough: "remove" is a merge-only field; pass {"operation":"merge", "tls_passthrough":{"remove":[…]}} to apply deltas, or use "patterns" to replace the entire list`)
		}
	}
	return nil
}

// validateInterceptRulesForOperation enforces field/operation alignment
// for the intercept_rules section.
func validateInterceptRulesForOperation(cfg *configureInterceptRules, op string) error {
	switch op {
	case "merge":
		if cfg.Rules != nil {
			return fmt.Errorf(`intercept_rules: "rules" is a replace-only field; pass {"operation":"replace", "intercept_rules":{"rules":[…]}} to replace the entire list, or use "add"/"remove"/"enable"/"disable" to apply deltas`)
		}
	case "replace":
		if cfg.Add != nil {
			return fmt.Errorf(`intercept_rules: "add" is a merge-only field; pass {"operation":"merge", "intercept_rules":{"add":[…]}} to apply deltas, or use "rules" to replace the entire list`)
		}
		if cfg.Remove != nil {
			return fmt.Errorf(`intercept_rules: "remove" is a merge-only field; pass {"operation":"merge", "intercept_rules":{"remove":[…]}} to apply deltas, or use "rules" to replace the entire list`)
		}
		if cfg.Enable != nil {
			return fmt.Errorf(`intercept_rules: "enable" is a merge-only field; pass {"operation":"merge", "intercept_rules":{"enable":[…]}} to apply deltas, or use "rules" to replace the entire list`)
		}
		if cfg.Disable != nil {
			return fmt.Errorf(`intercept_rules: "disable" is a merge-only field; pass {"operation":"merge", "intercept_rules":{"disable":[…]}} to apply deltas, or use "rules" to replace the entire list`)
		}
	}
	return nil
}

// validateAutoTransformForOperation enforces field/operation alignment
// for the auto_transform section.
func validateAutoTransformForOperation(cfg *configureAutoTransform, op string) error {
	switch op {
	case "merge":
		if cfg.Rules != nil {
			return fmt.Errorf(`auto_transform: "rules" is a replace-only field; pass {"operation":"replace", "auto_transform":{"rules":[…]}} to replace the entire list, or use "add"/"remove"/"enable"/"disable" to apply deltas`)
		}
	case "replace":
		if cfg.Add != nil {
			return fmt.Errorf(`auto_transform: "add" is a merge-only field; pass {"operation":"merge", "auto_transform":{"add":[…]}} to apply deltas, or use "rules" to replace the entire list`)
		}
		if cfg.Remove != nil {
			return fmt.Errorf(`auto_transform: "remove" is a merge-only field; pass {"operation":"merge", "auto_transform":{"remove":[…]}} to apply deltas, or use "rules" to replace the entire list`)
		}
		if cfg.Enable != nil {
			return fmt.Errorf(`auto_transform: "enable" is a merge-only field; pass {"operation":"merge", "auto_transform":{"enable":[…]}} to apply deltas, or use "rules" to replace the entire list`)
		}
		if cfg.Disable != nil {
			return fmt.Errorf(`auto_transform: "disable" is a merge-only field; pass {"operation":"merge", "auto_transform":{"disable":[…]}} to apply deltas, or use "rules" to replace the entire list`)
		}
	}
	return nil
}

// handleConfigureMerge applies delta changes (add/remove) to existing configuration.
func (s *Server) handleConfigureMerge(input configureInput) (*gomcp.CallToolResult, *configureResult, error) {
	result := &configureResult{Status: "configured"}

	if err := s.configureUpstreamProxy(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureMergePassthrough(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureMergeInterceptRules(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureInterceptQueue("merge", input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureMergeAutoTransform(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureSOCKS5(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureTLSFingerprint(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.applyConnectionLimits(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureBudgetLimits(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureClientCertSetting(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureCaptureScope("merge", input.CaptureScope, result); err != nil {
		return nil, nil, err
	}

	return nil, result, nil
}

// handleConfigureReplace replaces entire configuration sections.
func (s *Server) handleConfigureReplace(input configureInput) (*gomcp.CallToolResult, *configureResult, error) {
	result := &configureResult{Status: "configured"}

	if err := s.configureUpstreamProxy(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureReplacePassthrough(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureReplaceInterceptRules(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureInterceptQueue("replace", input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureReplaceAutoTransform(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureSOCKS5(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureTLSFingerprint(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.applyConnectionLimits(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureBudgetLimitsReplace(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureClientCertSetting(input, result); err != nil {
		return nil, nil, err
	}
	if err := s.configureCaptureScope("replace", input.CaptureScope, result); err != nil {
		return nil, nil, err
	}

	return nil, result, nil
}

// configureCaptureScope applies a capture_scope merge or replace
// payload (USK-776) and reports the resulting include/exclude counts.
// Returns nil when the input is nil so the section is opt-in.
func (s *Server) configureCaptureScope(operation string, in *configureCaptureScope, result *configureResult) error {
	if in == nil {
		return nil
	}
	if s.flowStore == nil || s.flowStore.recordScope == nil {
		return fmt.Errorf("capture_scope: record scope not initialised")
	}
	if err := s.applyConfigureCaptureScope(operation, in); err != nil {
		return fmt.Errorf("capture_scope: %w", err)
	}
	includes, excludes := s.flowStore.recordScope.Rules()
	result.CaptureScope = &configureCaptureScopeResult{
		Includes: len(includes),
		Excludes: len(excludes),
	}
	return nil
}

// configureUpstreamProxy applies upstream proxy configuration if provided.
//
// USK-826: the URL is scoped to the listener named by input.Name; empty
// defaults to the "default" listener. The named listener MUST be running
// — otherwise the call returns an error so chained-MITM misconfiguration
// surfaces loudly rather than silently dropping the directive (this is
// consistent with the proxy_stop / proxy_start error semantics).
//
// USK-959: the input is polymorphic — a JSON string is the legacy
// literal-URL form; a JSON object enables rotation via url_template +
// rotation policy. Stage 1 validation (URL ⊕ URLTemplate, policy
// whitelist, template probe-expansion) runs at the input boundary so
// malformed shapes fail the tool call rather than the first dial.
func (s *Server) configureUpstreamProxy(input configureInput, result *configureResult) error {
	if input.UpstreamProxy == nil {
		return nil
	}
	parsed, err := parseUpstreamProxyInput(input.UpstreamProxy)
	if err != nil {
		return err
	}
	if parsed == nil {
		return nil
	}
	listenerName := input.Name
	if listenerName == "" {
		listenerName = proxybuild.DefaultListenerName
	}

	// Verify the listener is running before mutating its slot. Use the
	// status surface (listenerStatuses) instead of a dedicated probe so
	// the check sees the live manager state, not a stale config.
	if !listenerRunning(s.connector.manager, listenerName) {
		if listenerName == proxybuild.DefaultListenerName {
			return fmt.Errorf("upstream_proxy: %w", proxybuild.ErrNotRunning)
		}
		return fmt.Errorf("upstream_proxy: listener %q: %w", listenerName, proxybuild.ErrListenerNotFound)
	}

	if err := parsed.Validate(); err != nil {
		return err
	}

	switch {
	case parsed.IsRotation():
		// USK-959: structured rotation form. The Manager wires the
		// resolver into the BuildConfig; the literal-URL slot is
		// cleared as part of the Manager method.
		cfg := parsed.RotationConfig()
		if err := s.applyUpstreamProxyRotation(cfg, listenerName); err != nil {
			return fmt.Errorf("upstream_proxy: %w", err)
		}
	case parsed.IsLiteralDisable():
		// Legacy: empty string disables.
		if err := s.applyUpstreamProxy("", listenerName); err != nil {
			return fmt.Errorf("upstream_proxy: %w", err)
		}
		// Also explicitly clear any rotation so a previous
		// configure call's rotation does not survive.
		_ = s.applyUpstreamProxyRotation(nil, listenerName)
	default:
		// Legacy literal URL form. URL may come from the string form
		// (suppliedAsString=true) or from the object form's "url"
		// key (no rotation).
		if err := s.applyUpstreamProxy(parsed.LiteralURL(), listenerName); err != nil {
			return fmt.Errorf("upstream_proxy: %w", err)
		}
	}

	current := ""
	if !managerIsNil(s.connector.manager) {
		current = connector.RedactProxyURL(s.connector.manager.UpstreamProxyForListener(listenerName))
		template, policy := s.connector.manager.UpstreamProxyRotationForListener(listenerName)
		if template != "" {
			redactedTpl := connector.RedactProxyURL(template)
			result.UpstreamProxyTemplate = &redactedTpl
			result.UpstreamProxyRotationPolicy = &policy
		}
	}
	result.UpstreamProxy = &current
	return nil
}

// listenerRunning reports whether the named listener appears in the
// manager's current listener set. Returns false when m is nil or wraps a
// typed-nil. Used by configure to error out when the caller targets a
// listener that is not running.
func listenerRunning(m proxyManager, name string) bool {
	if managerIsNil(m) {
		return false
	}
	for _, st := range listenerStatuses(m) {
		if st.Name == name {
			return true
		}
	}
	return false
}

// configureMergePassthrough applies merge (delta) TLS passthrough changes if provided.
func (s *Server) configureMergePassthrough(input configureInput, result *configureResult) error {
	if input.TLSPassthrough == nil {
		return nil
	}
	if s.connector.passthrough == nil {
		return fmt.Errorf("TLS passthrough list is not initialized: proxy may not be running")
	}
	s.mergePassthrough(input.TLSPassthrough)
	result.TLSPassthrough = &configurePassthroughResult{
		TotalPatterns: s.connector.passthrough.Len(),
	}
	return nil
}

// configureReplacePassthrough replaces the entire TLS passthrough list if provided.
func (s *Server) configureReplacePassthrough(input configureInput, result *configureResult) error {
	if input.TLSPassthrough == nil {
		return nil
	}
	if s.connector.passthrough == nil {
		return fmt.Errorf("TLS passthrough list is not initialized: proxy may not be running")
	}
	s.replacePassthrough(input.TLSPassthrough)
	result.TLSPassthrough = &configurePassthroughResult{
		TotalPatterns: s.connector.passthrough.Len(),
	}
	return nil
}

// configureMergeInterceptRules applies merge (delta) intercept rule changes if provided.
func (s *Server) configureMergeInterceptRules(input configureInput, result *configureResult) error {
	if input.InterceptRules == nil {
		return nil
	}
	if !anyInterceptEngineReady(s.pipeline) {
		return fmt.Errorf("intercept engines are not initialized: proxy may not be running")
	}
	if err := s.mergeInterceptRules(input.InterceptRules); err != nil {
		return fmt.Errorf("intercept_rules merge: %w", err)
	}
	result.InterceptRules = s.interceptRulesResult()
	return nil
}

// configureReplaceInterceptRules replaces all intercept rules if provided.
func (s *Server) configureReplaceInterceptRules(input configureInput, result *configureResult) error {
	if input.InterceptRules == nil {
		return nil
	}
	if !anyInterceptEngineReady(s.pipeline) {
		return fmt.Errorf("intercept engines are not initialized: proxy may not be running")
	}
	if err := s.replaceInterceptRules(input.InterceptRules); err != nil {
		return fmt.Errorf("intercept_rules replace: %w", err)
	}
	result.InterceptRules = s.interceptRulesResult()
	return nil
}

// configureInterceptQueue applies intercept queue configuration if
// provided. The operation argument selects merge vs replace semantics
// for the per-protocol overrides map (USK-855):
//   - "merge": each map entry overwrites the keyed override; a JSON
//     null value removes that key.
//   - "replace": the entire map atomically replaces existing per-
//     protocol overrides; missing keys clear any prior override.
//
// Scalar fields (TimeoutMs / TimeoutBehavior) always merge: nil leaves
// the current value, non-nil/non-empty overwrites it. This matches the
// pre-USK-855 behaviour and avoids a regression for callers who only
// touch the global timeout.
func (s *Server) configureInterceptQueue(operation string, input configureInput, result *configureResult) error {
	if input.InterceptQueue == nil {
		return nil
	}
	if s.pipeline.holdQueue == nil {
		return fmt.Errorf("intercept queue is not initialized: proxy may not be running")
	}
	if err := s.applyInterceptQueueConfig(operation, input.InterceptQueue); err != nil {
		return fmt.Errorf("intercept_queue: %w", err)
	}
	result.InterceptQueue = s.interceptQueueResult()
	return nil
}

// configureMergeAutoTransform applies merge (delta) auto-transform rule changes if provided.
func (s *Server) configureMergeAutoTransform(input configureInput, result *configureResult) error {
	if input.AutoTransform == nil {
		return nil
	}
	if s.pipeline.transformHTTPEngine == nil {
		return fmt.Errorf("transform engine is not initialized: proxy may not be running")
	}
	if err := s.mergeAutoTransform(input.AutoTransform); err != nil {
		return fmt.Errorf("auto_transform merge: %w", err)
	}
	result.AutoTransform = s.autoTransformResult()
	return nil
}

// configureReplaceAutoTransform replaces all auto-transform rules if provided.
func (s *Server) configureReplaceAutoTransform(input configureInput, result *configureResult) error {
	if input.AutoTransform == nil {
		return nil
	}
	if s.pipeline.transformHTTPEngine == nil {
		return fmt.Errorf("transform engine is not initialized: proxy may not be running")
	}
	if err := s.replaceAutoTransform(input.AutoTransform); err != nil {
		return fmt.Errorf("auto_transform replace: %w", err)
	}
	result.AutoTransform = s.autoTransformResult()
	return nil
}

// configureSOCKS5 applies SOCKS5 authentication configuration if provided.
func (s *Server) configureSOCKS5(input configureInput, result *configureResult) error {
	if input.SOCKS5Auth == nil {
		return nil
	}
	if err := s.applySOCKS5Auth(input.SOCKS5Auth.Method, input.SOCKS5Auth.Username, input.SOCKS5Auth.Password, input.SOCKS5Auth.ListenerName); err != nil {
		return fmt.Errorf("socks5_auth: %w", err)
	}
	result.SOCKS5Auth = &configureSOCKS5AuthResult{Method: input.SOCKS5Auth.Method}
	return nil
}

// configureTLSFingerprint applies TLS fingerprint profile configuration if provided.
//
// USK-1124: with name, only that listener's own value changes, and the
// listener must be running (the configureUpstreamProxy rule). Without
// name, the global value changes (resend / fuzz transport included); the
// default listener's own value, if it has one, is set to the same value,
// and the other running listeners that keep their own value are listed.
func (s *Server) configureTLSFingerprint(input configureInput, result *configureResult) error {
	if input.TLSFingerprint == nil {
		return nil
	}
	if input.Name != "" {
		return s.configureListenerTLSFingerprint(input.Name, *input.TLSFingerprint, result)
	}
	if err := s.applyTLSFingerprint(*input.TLSFingerprint); err != nil {
		return fmt.Errorf("tls_fingerprint: %w", err)
	}
	profile := s.currentTLSFingerprint()
	result.TLSFingerprint = &profile
	if managerIsNil(s.connector.manager) {
		return nil
	}
	if _, ok := s.connector.manager.TLSFingerprintForListener(proxybuild.DefaultListenerName); ok {
		s.connector.manager.SetTLSFingerprintForListener(proxybuild.DefaultListenerName, profile)
	}
	var unchanged []string
	for _, st := range listenerStatuses(s.connector.manager) {
		if st.Name == proxybuild.DefaultListenerName {
			continue
		}
		if _, ok := s.connector.manager.TLSFingerprintForListener(st.Name); ok {
			unchanged = append(unchanged, st.Name)
		}
	}
	sort.Strings(unchanged)
	result.TLSFingerprintUnchangedListeners = unchanged
	return nil
}

// configureListenerTLSFingerprint sets the named listener's own
// tls_fingerprint (USK-1124).
func (s *Server) configureListenerTLSFingerprint(name, value string, result *configureResult) error {
	if !listenerRunning(s.connector.manager, name) {
		if name == proxybuild.DefaultListenerName {
			return fmt.Errorf("tls_fingerprint: %w", proxybuild.ErrNotRunning)
		}
		return fmt.Errorf("tls_fingerprint: listener %q: %w", name, proxybuild.ErrListenerNotFound)
	}
	fp, err := normalizeTLSFingerprint(value)
	if err != nil {
		return fmt.Errorf("tls_fingerprint: %w", err)
	}
	s.connector.manager.SetTLSFingerprintForListener(name, fp)
	result.TLSFingerprint = &fp
	result.Warnings = append(result.Warnings, s.listenerTLSFingerprintWarning())
	return nil
}

// applyConnectionLimits validates and applies max_connections, peek_timeout_ms,
// request_timeout_ms and client_idle_timeout_ms from the configure input. It modifies the result to
// include the new values. This is shared between merge and replace handlers
// since these fields are scalar values, not collections.
func (s *Server) applyConnectionLimits(input configureInput, result *configureResult) error {
	if input.MaxConnections != nil {
		if managerIsNil(s.connector.manager) {
			return fmt.Errorf("proxy manager is not initialized: proxy may not be running")
		}
		n := *input.MaxConnections
		if n < minMaxConnections || n > maxMaxConnections {
			return fmt.Errorf("max_connections must be between %d and %d, got %d", minMaxConnections, maxMaxConnections, n)
		}
		s.connector.manager.SetMaxConnections(n)
		result.MaxConnections = &n
	}
	if input.PeekTimeoutMs != nil {
		if managerIsNil(s.connector.manager) {
			return fmt.Errorf("proxy manager is not initialized: proxy may not be running")
		}
		ms := *input.PeekTimeoutMs
		if ms < minTimeoutMs || ms > maxTimeoutMs {
			return fmt.Errorf("peek_timeout_ms must be between %d and %d, got %d", minTimeoutMs, maxTimeoutMs, ms)
		}
		s.connector.manager.SetPeekTimeout(time.Duration(ms) * time.Millisecond)
		msVal := int64(ms)
		result.PeekTimeoutMs = &msVal
	}
	if err := s.applyClientTimeouts(input.RequestTimeoutMs, input.ClientIdleTimeoutMs); err != nil {
		return err
	}
	if input.RequestTimeoutMs != nil {
		msVal := int64(*input.RequestTimeoutMs)
		result.RequestTimeoutMs = &msVal
	}
	if input.ClientIdleTimeoutMs != nil {
		msVal := int64(*input.ClientIdleTimeoutMs)
		result.ClientIdleTimeoutMs = &msVal
	}
	return s.applyConfigureMaxConcurrentStreams(input, result)
}

// applyConfigureMaxConcurrentStreams handles the max_concurrent_streams
// branch of applyConnectionLimits (USK-862). Extracted to keep
// applyConnectionLimits below the gocyclo budget. Validation mirrors the
// proxy_start surface (proxy_start_tool.go). Next-connection semantics —
// live H2 connections retain their captured cap; the new value takes
// effect at the next listener-stack assembly.
func (s *Server) applyConfigureMaxConcurrentStreams(input configureInput, result *configureResult) error {
	if input.MaxConcurrentStreams == nil {
		return nil
	}
	if managerIsNil(s.connector.manager) {
		return fmt.Errorf("proxy manager is not initialized: proxy may not be running")
	}
	n := *input.MaxConcurrentStreams
	if n < minMaxConcurrentStreams || n > maxMaxConcurrentStreams {
		return fmt.Errorf("max_concurrent_streams must be between %d and %d, got %d", minMaxConcurrentStreams, maxMaxConcurrentStreams, n)
	}
	s.connector.manager.SetMaxConcurrentStreams(uint32(n))
	result.MaxConcurrentStreams = &n
	return nil
}

// mergePassthrough applies delta add/remove operations to the passthrough list.
func (s *Server) mergePassthrough(cfg *configureTLSPassthrough) {
	for _, p := range cfg.Add {
		s.connector.passthrough.Add(p)
	}
	for _, p := range cfg.Remove {
		s.connector.passthrough.Remove(p)
	}
}

// replacePassthrough replaces the entire passthrough list with new patterns.
func (s *Server) replacePassthrough(cfg *configureTLSPassthrough) {
	// Remove all existing patterns.
	for _, p := range s.connector.passthrough.List() {
		s.connector.passthrough.Remove(p)
	}
	// Add new patterns.
	for _, p := range cfg.Patterns {
		s.connector.passthrough.Add(p)
	}
}

// mergeInterceptRules applies delta add/remove/enable/disable operations
// to the per-protocol intercept engines. Each rule's Protocol field
// (defaulting to "http") routes the operation to the corresponding
// engine; rule IDs are looked up across all three engines for the
// remove/enable/disable arms because the input does not carry the
// protocol on those.
func (s *Server) mergeInterceptRules(cfg *configureInterceptRules) error {
	for i, input := range cfg.Add {
		if err := addInterceptRule(s.pipeline, input); err != nil {
			return fmt.Errorf("add[%d]: %w", i, err)
		}
	}
	for i, id := range cfg.Remove {
		if err := removeInterceptRuleAcrossEngines(s.pipeline, id); err != nil {
			return fmt.Errorf("remove[%d]: %w", i, err)
		}
	}
	for i, id := range cfg.Enable {
		if err := enableInterceptRuleAcrossEngines(s.pipeline, id, true); err != nil {
			return fmt.Errorf("enable[%d]: %w", i, err)
		}
	}
	for i, id := range cfg.Disable {
		if err := enableInterceptRuleAcrossEngines(s.pipeline, id, false); err != nil {
			return fmt.Errorf("disable[%d]: %w", i, err)
		}
	}
	return nil
}

// replaceInterceptRules replaces all per-protocol rule sets atomically:
// rules are partitioned by Protocol then SetRules is called on each
// engine (rules absent from a protocol bucket clear that engine).
func (s *Server) replaceInterceptRules(cfg *configureInterceptRules) error {
	return s.applyInterceptRules(cfg.Rules)
}

// interceptRulesResult returns the union state across the three
// per-protocol engines (HTTP / WS / gRPC). TotalRules and EnabledRules
// are summed.
func (s *Server) interceptRulesResult() *configureInterceptResult {
	total, enabled := countInterceptRules(s.pipeline)
	return &configureInterceptResult{
		TotalRules:   total,
		EnabledRules: enabled,
	}
}

// applyInterceptQueueConfig applies HoldQueue timeout, timeout-behavior,
// and per-protocol overrides (USK-855). The operation argument selects
// merge vs replace semantics for the protocol_overrides map only;
// scalar fields always merge (nil leaves the current value).
func (s *Server) applyInterceptQueueConfig(operation string, cfg *configureInterceptQueue) error {
	if cfg.TimeoutMs != nil {
		ms := *cfg.TimeoutMs
		if ms < 1000 {
			return fmt.Errorf("timeout_ms must be >= 1000, got %d", ms)
		}
		s.pipeline.holdQueue.SetTimeout(time.Duration(ms) * time.Millisecond)
	}
	if cfg.TimeoutBehavior != "" {
		switch common.TimeoutBehavior(cfg.TimeoutBehavior) {
		case common.TimeoutAutoRelease, common.TimeoutAutoDrop:
			s.pipeline.holdQueue.SetTimeoutBehavior(common.TimeoutBehavior(cfg.TimeoutBehavior))
		default:
			return fmt.Errorf("invalid timeout_behavior %q: must be %q or %q",
				cfg.TimeoutBehavior, common.TimeoutAutoRelease, common.TimeoutAutoDrop)
		}
	}
	if cfg.ProtocolOverrides != nil {
		if err := s.applyInterceptQueueProtocolOverrides(operation, cfg.ProtocolOverrides); err != nil {
			return err
		}
	}
	return nil
}

// applyInterceptQueueProtocolOverrides applies a per-protocol override
// map. For "replace" mode it first clears every existing per-protocol
// override before applying the supplied map atomically; for "merge"
// mode each entry overwrites the keyed override, and a JSON null value
// removes that key. Validation rejects unknown protocol keys and
// sub-floor timeouts.
func (s *Server) applyInterceptQueueProtocolOverrides(operation string, overrides map[string]*configureInterceptQueueProtocolOverride) error {
	// Pre-validate every entry before mutating state so an invalid
	// payload rejects without leaving the queue half-applied.
	for key, ov := range overrides {
		proto := envelope.Protocol(key)
		if !isCanonicalInterceptQueueProtocol(proto) {
			return fmt.Errorf("protocol_overrides[%q]: unknown protocol key (valid keys: %s)",
				key, canonicalInterceptQueueProtocolList())
		}
		if ov == nil {
			continue
		}
		if ov.TimeoutMs != nil {
			if *ov.TimeoutMs < 1000 {
				return fmt.Errorf("protocol_overrides[%q].timeout_ms must be >= 1000, got %d",
					key, *ov.TimeoutMs)
			}
		}
		if ov.TimeoutBehavior != "" {
			switch common.TimeoutBehavior(ov.TimeoutBehavior) {
			case common.TimeoutAutoRelease, common.TimeoutAutoDrop:
			default:
				return fmt.Errorf("protocol_overrides[%q].timeout_behavior %q: must be %q or %q",
					key, ov.TimeoutBehavior, common.TimeoutAutoRelease, common.TimeoutAutoDrop)
			}
		}
	}

	if operation == "replace" {
		// Clear every existing per-protocol override so the supplied
		// map is the new authoritative set.
		for proto := range s.pipeline.holdQueue.ProtocolOverrides() {
			s.pipeline.holdQueue.ClearProtocolOverride(proto)
		}
	}

	for key, ov := range overrides {
		proto := envelope.Protocol(key)
		if ov == nil {
			// Merge semantics: null clears the keyed override.
			// Replace semantics: the entry is already cleared by the
			// pass above; an explicit null is a no-op here.
			s.pipeline.holdQueue.ClearProtocolOverride(proto)
			continue
		}
		if ov.TimeoutMs != nil {
			s.pipeline.holdQueue.SetProtocolTimeout(proto, time.Duration(*ov.TimeoutMs)*time.Millisecond)
		}
		if ov.TimeoutBehavior != "" {
			s.pipeline.holdQueue.SetProtocolBehavior(proto, common.TimeoutBehavior(ov.TimeoutBehavior))
		}
	}
	return nil
}

// isCanonicalInterceptQueueProtocol mirrors the config package's
// canonical-key check. Duplicated here so the MCP tool rejects the
// same key set as the file-config validator without a cross-package
// dependency on an unexported identifier.
func isCanonicalInterceptQueueProtocol(p envelope.Protocol) bool {
	switch p {
	case envelope.ProtocolHTTP,
		envelope.ProtocolWebSocket,
		envelope.ProtocolGRPC,
		envelope.ProtocolGRPCWeb,
		envelope.ProtocolSSE,
		envelope.ProtocolRaw,
		envelope.ProtocolTLSHandshake:
		return true
	}
	return false
}

// canonicalInterceptQueueProtocolList returns the canonical Protocol
// keys as a stable comma-separated string for error messages.
func canonicalInterceptQueueProtocolList() string {
	return "grpc, grpc-web, http, raw, sse, tls-handshake, ws"
}

// interceptQueueResult returns the current HoldQueue configuration state.
func (s *Server) interceptQueueResult() *configureInterceptQueueResult {
	out := &configureInterceptQueueResult{
		TimeoutMs:       s.pipeline.holdQueue.Timeout().Milliseconds(),
		TimeoutBehavior: string(s.pipeline.holdQueue.TimeoutBehavior()),
		QueuedItems:     s.pipeline.holdQueue.Len(),
	}
	overrides := s.pipeline.holdQueue.ProtocolOverrides()
	if len(overrides) > 0 {
		out.ProtocolOverrides = make(map[string]configureInterceptQueueProtocolOverrideRes, len(overrides))
		for proto := range overrides {
			t, b := s.pipeline.holdQueue.ProtocolOverrideResolved(proto)
			out.ProtocolOverrides[string(proto)] = configureInterceptQueueProtocolOverrideRes{
				TimeoutMs:       t.Milliseconds(),
				TimeoutBehavior: string(b),
			}
		}
	}
	return out
}

// applyInterceptRules partitions input rules by Protocol and SetRules
// onto the per-protocol engines. A protocol bucket with zero rules
// clears that engine; the helper validates that the corresponding
// engine pointer is non-nil before writing.
func (s *Server) applyInterceptRules(inputs []interceptRuleInput) error {
	httpRules, wsRules, grpcRules, sseRules, err := compileInterceptRules(inputs)
	if err != nil {
		return err
	}
	if s.pipeline.httpInterceptEngine != nil {
		s.pipeline.httpInterceptEngine.SetRules(httpRules)
	} else if len(httpRules) > 0 {
		return fmt.Errorf("http intercept engine is not initialized")
	}
	if s.pipeline.wsInterceptEngine != nil {
		s.pipeline.wsInterceptEngine.SetRules(wsRules)
	} else if len(wsRules) > 0 {
		return fmt.Errorf("ws intercept engine is not initialized")
	}
	if s.pipeline.grpcInterceptEngine != nil {
		s.pipeline.grpcInterceptEngine.SetRules(grpcRules)
	} else if len(grpcRules) > 0 {
		return fmt.Errorf("grpc intercept engine is not initialized")
	}
	if s.pipeline.sseInterceptEngine != nil {
		s.pipeline.sseInterceptEngine.SetRules(sseRules)
	} else if len(sseRules) > 0 {
		return fmt.Errorf("sse intercept engine is not initialized")
	}
	return nil
}

// compileInterceptRules partitions the input slice by Protocol and
// compiles each entry to its protocol-specific rule type.
func compileInterceptRules(inputs []interceptRuleInput) (
	[]httprules.InterceptRule,
	[]wsrules.InterceptRule,
	[]grpcrules.InterceptRule,
	[]sserules.InterceptRule,
	error,
) {
	var httpRules []httprules.InterceptRule
	var wsRules []wsrules.InterceptRule
	var grpcRules []grpcrules.InterceptRule
	var sseRules []sserules.InterceptRule
	for i, input := range inputs {
		proto := protocolOrDefault(input.Protocol)
		switch proto {
		case "http":
			r, err := compileHTTPInterceptRule(input)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("rules[%d]: %w", i, err)
			}
			httpRules = append(httpRules, *r)
		case "ws":
			r, err := compileWSInterceptRule(input)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("rules[%d]: %w", i, err)
			}
			wsRules = append(wsRules, *r)
		case "grpc":
			r, err := compileGRPCInterceptRule(input)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("rules[%d]: %w", i, err)
			}
			grpcRules = append(grpcRules, *r)
		case "sse":
			r, err := compileSSEInterceptRule(input)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("rules[%d]: %w", i, err)
			}
			sseRules = append(sseRules, *r)
		default:
			return nil, nil, nil, nil, fmt.Errorf("rules[%d]: unknown protocol %q (expected http|ws|grpc|sse)", i, input.Protocol)
		}
	}
	return httpRules, wsRules, grpcRules, sseRules, nil
}

// addInterceptRule compiles a single input and appends it to the
// per-protocol engine. Used by the merge path.
//
// Rejects duplicate IDs across all three engines, matching the legacy
// single-engine intercept.Engine.AddRule contract that the
// configure_tool used to surface. Without this check, callers could
// silently double-register a rule and removeInterceptRuleAcrossEngines
// (which deletes only the first match per engine) would leave
// duplicates in place.
func addInterceptRule(p *Pipeline, input interceptRuleInput) error {
	if input.ID != "" && interceptRuleIDExists(p, input.ID) {
		return fmt.Errorf("rule %q already exists", input.ID)
	}
	proto := protocolOrDefault(input.Protocol)
	switch proto {
	case "http":
		if p.httpInterceptEngine == nil {
			return fmt.Errorf("http intercept engine is not initialized")
		}
		r, err := compileHTTPInterceptRule(input)
		if err != nil {
			return err
		}
		p.httpInterceptEngine.AddRule(*r)
	case "ws":
		if p.wsInterceptEngine == nil {
			return fmt.Errorf("ws intercept engine is not initialized")
		}
		r, err := compileWSInterceptRule(input)
		if err != nil {
			return err
		}
		p.wsInterceptEngine.AddRule(*r)
	case "grpc":
		if p.grpcInterceptEngine == nil {
			return fmt.Errorf("grpc intercept engine is not initialized")
		}
		r, err := compileGRPCInterceptRule(input)
		if err != nil {
			return err
		}
		p.grpcInterceptEngine.AddRule(*r)
	case "sse":
		if p.sseInterceptEngine == nil {
			return fmt.Errorf("sse intercept engine is not initialized")
		}
		r, err := compileSSEInterceptRule(input)
		if err != nil {
			return err
		}
		p.sseInterceptEngine.AddRule(*r)
	default:
		return fmt.Errorf("unknown protocol %q (expected http|ws|grpc|sse)", input.Protocol)
	}
	return nil
}

// interceptRuleIDExists scans every per-protocol engine for a rule
// matching the supplied ID. Used to enforce the duplicate-ID
// rejection invariant on add and to distinguish missing-rule from
// silent-no-op on remove/enable/disable.
func interceptRuleIDExists(p *Pipeline, id string) bool {
	if p.httpInterceptEngine != nil {
		for _, r := range p.httpInterceptEngine.Rules() {
			if r.ID == id {
				return true
			}
		}
	}
	if p.wsInterceptEngine != nil {
		for _, r := range p.wsInterceptEngine.Rules() {
			if r.ID == id {
				return true
			}
		}
	}
	if p.grpcInterceptEngine != nil {
		for _, r := range p.grpcInterceptEngine.Rules() {
			if r.ID == id {
				return true
			}
		}
	}
	if p.sseInterceptEngine != nil {
		for _, r := range p.sseInterceptEngine.Rules() {
			if r.ID == id {
				return true
			}
		}
	}
	return false
}

// removeInterceptRuleAcrossEngines removes an ID from every per-protocol
// engine. Returns an error if no engine owns a rule with the supplied
// ID — matching the legacy single-engine intercept.Engine.RemoveRule
// contract that the configure_tool used to surface. Each engine's
// RemoveRule is silently idempotent at the engine level, so the
// pre-scan is the only place where the missing-ID case is observable.
func removeInterceptRuleAcrossEngines(p *Pipeline, id string) error {
	if !interceptRuleIDExists(p, id) {
		return fmt.Errorf("rule %q not found", id)
	}
	if p.httpInterceptEngine != nil {
		p.httpInterceptEngine.RemoveRule(id)
	}
	if p.wsInterceptEngine != nil {
		p.wsInterceptEngine.RemoveRule(id)
	}
	if p.grpcInterceptEngine != nil {
		p.grpcInterceptEngine.RemoveRule(id)
	}
	if p.sseInterceptEngine != nil {
		p.sseInterceptEngine.RemoveRule(id)
	}
	return nil
}

// enableInterceptRuleAcrossEngines toggles Enabled on every engine that
// owns a rule with the given ID. Returns an error if no engine
// reported a hit — matching the legacy contract surfaced by
// configure_tool.
func enableInterceptRuleAcrossEngines(p *Pipeline, id string, enabled bool) error {
	hit := false
	if p.httpInterceptEngine != nil {
		if p.httpInterceptEngine.EnableRule(id, enabled) {
			hit = true
		}
	}
	if p.wsInterceptEngine != nil {
		if p.wsInterceptEngine.EnableRule(id, enabled) {
			hit = true
		}
	}
	if p.grpcInterceptEngine != nil {
		if p.grpcInterceptEngine.EnableRule(id, enabled) {
			hit = true
		}
	}
	if p.sseInterceptEngine != nil {
		if p.sseInterceptEngine.EnableRule(id, enabled) {
			hit = true
		}
	}
	if !hit {
		return fmt.Errorf("rule %q not found", id)
	}
	return nil
}

// countInterceptRules sums the rule counts and enabled counts across
// the three per-protocol engines.
func countInterceptRules(p *Pipeline) (total, enabled int) {
	if p.httpInterceptEngine != nil {
		for _, r := range p.httpInterceptEngine.Rules() {
			total++
			if r.Enabled {
				enabled++
			}
		}
	}
	if p.wsInterceptEngine != nil {
		for _, r := range p.wsInterceptEngine.Rules() {
			total++
			if r.Enabled {
				enabled++
			}
		}
	}
	if p.grpcInterceptEngine != nil {
		for _, r := range p.grpcInterceptEngine.Rules() {
			total++
			if r.Enabled {
				enabled++
			}
		}
	}
	if p.sseInterceptEngine != nil {
		for _, r := range p.sseInterceptEngine.Rules() {
			total++
			if r.Enabled {
				enabled++
			}
		}
	}
	return total, enabled
}

// anyInterceptEngineReady returns true when at least one per-protocol
// intercept engine is non-nil. The configure_tool's intercept_rules
// path requires at least one ready engine to make progress.
func anyInterceptEngineReady(p *Pipeline) bool {
	return p.httpInterceptEngine != nil || p.wsInterceptEngine != nil || p.grpcInterceptEngine != nil || p.sseInterceptEngine != nil
}

// protocolOrDefault returns the canonical protocol discriminator value.
// An empty input is treated as "http" so existing config payloads that
// omit the field continue to drive HTTP rule matching.
func protocolOrDefault(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", "http":
		return "http"
	case "ws", "websocket":
		return "ws"
	case "grpc":
		return "grpc"
	case "sse":
		return "sse"
	default:
		return p
	}
}

// compileHTTPInterceptRule compiles an HTTP interceptRuleInput into a
// per-protocol rule. Direction and condition fields are validated.
func compileHTTPInterceptRule(input interceptRuleInput) (*httprules.InterceptRule, error) {
	if input.HTTP == nil {
		return nil, fmt.Errorf("http: conditions are required (set http.host_pattern, http.path_pattern, http.methods, or http.header_match)")
	}
	dir, err := normalizeHTTPDirection(input.Direction)
	if err != nil {
		return nil, err
	}
	rule, err := httprules.CompileInterceptRule(
		input.ID,
		dir,
		input.HTTP.HostPattern,
		input.HTTP.PathPattern,
		input.HTTP.Methods,
		input.HTTP.HeaderMatch,
	)
	if err != nil {
		return nil, err
	}
	rule.Enabled = input.Enabled
	return rule, nil
}

// compileWSInterceptRule compiles a WebSocket interceptRuleInput.
func compileWSInterceptRule(input interceptRuleInput) (*wsrules.InterceptRule, error) {
	if input.WS == nil {
		return nil, fmt.Errorf("ws: conditions are required")
	}
	dir, err := normalizeStreamDirection(input.Direction)
	if err != nil {
		return nil, err
	}
	opcodes, err := compileWSOpcodeFilter(input.WS.OpcodeFilter)
	if err != nil {
		return nil, err
	}
	rule, err := wsrules.CompileInterceptRule(
		input.ID,
		wsrules.RuleDirection(dir),
		input.WS.HostPattern,
		input.WS.PathPattern,
		opcodes,
		input.WS.PayloadPattern,
	)
	if err != nil {
		return nil, err
	}
	rule.Enabled = input.Enabled
	return rule, nil
}

// compileGRPCInterceptRule compiles a gRPC interceptRuleInput.
func compileGRPCInterceptRule(input interceptRuleInput) (*grpcrules.InterceptRule, error) {
	if input.GRPC == nil {
		return nil, fmt.Errorf("grpc: conditions are required")
	}
	dir, err := normalizeStreamDirection(input.Direction)
	if err != nil {
		return nil, err
	}
	rule, err := grpcrules.CompileInterceptRule(
		input.ID,
		grpcrules.RuleDirection(dir),
		input.GRPC.ServicePattern,
		input.GRPC.MethodPattern,
		input.GRPC.HeaderMatch,
		input.GRPC.PayloadPattern,
	)
	if err != nil {
		return nil, err
	}
	rule.Enabled = input.Enabled
	return rule, nil
}

// compileSSEInterceptRule compiles an SSE interceptRuleInput.
//
// Direction is validated against SSE's Receive-only wire reality: "send"
// is rejected at compile time so a misconfigured rule surfaces at
// configure-tool time. Empty / "receive" / "both" are accepted.
func compileSSEInterceptRule(input interceptRuleInput) (*sserules.InterceptRule, error) {
	if input.SSE == nil {
		return nil, fmt.Errorf("sse: conditions are required")
	}
	dir, err := normalizeSSEDirection(input.Direction)
	if err != nil {
		return nil, err
	}
	rule, err := sserules.CompileInterceptRule(
		input.ID,
		dir,
		input.SSE.EventPattern,
		input.SSE.IDPattern,
		input.SSE.DataPattern,
		input.SSE.RetryMinMs,
		input.SSE.RetryMaxMs,
		input.SSE.Anomalies,
	)
	if err != nil {
		return nil, err
	}
	rule.Enabled = input.Enabled
	return rule, nil
}

// normalizeSSEDirection canonicalises the direction string for SSE
// rules. SSE on the wire is Receive-only; "send" is rejected. Empty
// defaults to "both" for parity with the other protocols' helpers.
func normalizeSSEDirection(d string) (sserules.RuleDirection, error) {
	switch strings.ToLower(strings.TrimSpace(d)) {
	case "", "both":
		return sserules.DirectionBoth, nil
	case "receive":
		return sserules.DirectionReceive, nil
	case "send":
		return "", fmt.Errorf("direction: SSE rules do not support \"send\" (SSE is Receive-only on the wire)")
	default:
		return "", fmt.Errorf("direction: unknown value %q (expected receive|both)", d)
	}
}

// normalizeHTTPDirection canonicalises the direction string for HTTP
// rules. Empty defaults to "both".
func normalizeHTTPDirection(d string) (httprules.RuleDirection, error) {
	switch strings.ToLower(strings.TrimSpace(d)) {
	case "", "both":
		return httprules.DirectionBoth, nil
	case "request":
		return httprules.DirectionRequest, nil
	case "response":
		return httprules.DirectionResponse, nil
	default:
		return "", fmt.Errorf("direction: unknown value %q (expected request|response|both)", d)
	}
}

// normalizeStreamDirection canonicalises the direction string for
// streaming rule kinds (WS, gRPC) that operate on send/receive frames.
// Empty defaults to "both".
func normalizeStreamDirection(d string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(d)) {
	case "", "both":
		return "both", nil
	case "send":
		return "send", nil
	case "receive":
		return "receive", nil
	default:
		return "", fmt.Errorf("direction: unknown value %q (expected send|receive|both)", d)
	}
}

// compileWSOpcodeFilter converts a list of opcode names into the
// numeric opcode constants used by the WS engine. Empty input means
// "match all opcodes".
func compileWSOpcodeFilter(names []string) ([]envelope.WSOpcode, error) {
	if len(names) == 0 {
		return nil, nil
	}
	out := make([]envelope.WSOpcode, 0, len(names))
	for _, name := range names {
		op, err := wsOpcodeFromName(name)
		if err != nil {
			return nil, fmt.Errorf("opcode_filter: %w", err)
		}
		out = append(out, op)
	}
	return out, nil
}

// mergeAutoTransform applies delta add/remove/enable/disable operations to
// auto-transform rules on the per-protocol HTTP engine. Mirrors the
// per-rule dispatch pattern from intercept_rules (USK-692) collapsed to a
// single engine because the auto_transform schema is HTTP-only.
func (s *Server) mergeAutoTransform(cfg *configureAutoTransform) error {
	engine := s.pipeline.transformHTTPEngine
	for i, input := range cfg.Add {
		if input.ID != "" && transformRuleIDExists(engine, input.ID) {
			return fmt.Errorf("add[%d]: rule %q already exists", i, input.ID)
		}
		r, err := compileTransformRule(input)
		if err != nil {
			return fmt.Errorf("add[%d]: %w", i, err)
		}
		engine.AddRule(*r)
	}
	for i, id := range cfg.Remove {
		if !engine.RemoveRule(id) {
			return fmt.Errorf("remove[%d]: rule %q not found", i, id)
		}
	}
	for i, id := range cfg.Enable {
		if !engine.EnableRule(id, true) {
			return fmt.Errorf("enable[%d]: rule %q not found", i, id)
		}
	}
	for i, id := range cfg.Disable {
		if !engine.EnableRule(id, false) {
			return fmt.Errorf("disable[%d]: rule %q not found", i, id)
		}
	}
	return nil
}

// replaceAutoTransform replaces all auto-transform rules atomically.
func (s *Server) replaceAutoTransform(cfg *configureAutoTransform) error {
	return s.applyTransformRules(cfg.Rules)
}

// transformRuleIDExists returns true when the engine already holds a rule
// with the supplied ID. Used for duplicate-ID rejection on the merge add
// path.
func transformRuleIDExists(engine *httprules.TransformEngine, id string) bool {
	if engine == nil {
		return false
	}
	for _, r := range engine.Rules() {
		if r.ID == id {
			return true
		}
	}
	return false
}

// configureBudgetLimits applies budget configuration if provided.
// In merge mode: uses merge semantics — only explicitly provided fields are updated;
// omitted fields retain their current values.
// In replace mode: uses full-replace semantics — starts from a zero BudgetConfig;
// omitted fields reset to zero (no limit).
// For full-replace semantics via the security tool, use set_budget instead.
func (s *Server) configureBudgetLimits(input configureInput, result *configureResult) error {
	return s.configureBudgetLimitsWithOp(input, result, "merge")
}

// configureBudgetLimitsReplace applies budget configuration with replace semantics.
func (s *Server) configureBudgetLimitsReplace(input configureInput, result *configureResult) error {
	return s.configureBudgetLimitsWithOp(input, result, "replace")
}

// configureBudgetLimitsWithOp applies budget configuration with the specified operation mode.
func (s *Server) configureBudgetLimitsWithOp(input configureInput, result *configureResult, op string) error {
	if input.Budget == nil {
		return nil
	}
	if s.misc.budgetManager == nil {
		return fmt.Errorf("budget manager is not initialized")
	}

	// In merge mode, start from the current agent config (preserve omitted fields).
	// In replace mode, start from zero (omitted fields reset to no limit).
	var cfg connector.BudgetConfig
	if op == "merge" {
		cfg = s.misc.budgetManager.AgentBudget()
	}

	if input.Budget.MaxTotalRequests != nil {
		if *input.Budget.MaxTotalRequests < 0 {
			return fmt.Errorf("budget max_total_requests must be >= 0")
		}
		cfg.MaxTotalRequests = *input.Budget.MaxTotalRequests
	}
	if input.Budget.MaxDuration != nil {
		d, err := time.ParseDuration(*input.Budget.MaxDuration)
		if err != nil {
			return fmt.Errorf("budget invalid max_duration %q: %w", *input.Budget.MaxDuration, err)
		}
		if d < 0 {
			return fmt.Errorf("budget max_duration must be >= 0")
		}
		cfg.MaxDuration = d
	}

	if err := s.misc.budgetManager.SetAgentBudget(cfg); err != nil {
		return fmt.Errorf("budget: %w", err)
	}

	result.Budget = &configureBudgetResult{
		Effective:    s.misc.budgetManager.EffectiveBudget(),
		RequestCount: s.misc.budgetManager.RequestCount(),
	}
	return nil
}

// configureClientCertSetting applies global mTLS client certificate configuration if provided.
func (s *Server) configureClientCertSetting(input configureInput, result *configureResult) error {
	if input.ClientCert == nil {
		return nil
	}
	if s.connector.hostTLSRegistry == nil {
		return fmt.Errorf("host TLS registry is not initialized")
	}

	// Empty paths mean "remove the global client certificate".
	if input.ClientCert.CertPath == "" && input.ClientCert.KeyPath == "" {
		s.connector.hostTLSRegistry.SetGlobal(nil)
		result.ClientCert = &configureClientCertResult{Status: "removed"}
		return nil
	}

	if err := s.applyClientCert(input.ClientCert.CertPath, input.ClientCert.KeyPath); err != nil {
		return fmt.Errorf("client_cert: %w", err)
	}
	result.ClientCert = &configureClientCertResult{
		CertPath: input.ClientCert.CertPath,
		KeyPath:  input.ClientCert.KeyPath,
		Status:   "configured",
	}
	return nil
}

// autoTransformResult returns the current auto-transform rules state.
func (s *Server) autoTransformResult() *configureAutoTransformResult {
	rulesList := s.pipeline.transformHTTPEngine.Rules()
	enabled := 0
	for _, r := range rulesList {
		if r.Enabled {
			enabled++
		}
	}
	return &configureAutoTransformResult{
		TotalRules:   len(rulesList),
		EnabledRules: enabled,
	}
}
