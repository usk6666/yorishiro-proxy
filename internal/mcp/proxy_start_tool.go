package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/connector/transport"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

const (
	// minMaxConnections is the minimum allowed value for max_connections.
	minMaxConnections = 1
	// maxMaxConnections is the maximum allowed value for max_connections.
	maxMaxConnections = 100000
	// minTimeoutMs is the minimum allowed timeout in milliseconds.
	minTimeoutMs = 100
	// maxTimeoutMs is the maximum allowed timeout in milliseconds (10 minutes).
	maxTimeoutMs = 600000

	// minMaxConcurrentStreams / maxMaxConcurrentStreams bound the MCP-
	// surfaced HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS knob (USK-862). The
	// upper bound mirrors the SETTINGS wire field max sanity for an
	// operator-set value: u32 max is RFC-legal but unrealistic to
	// configure intentionally; 65535 is well above the highest concurrency
	// any production workload observed to date.
	minMaxConcurrentStreams = 1
	maxMaxConcurrentStreams = 65535

	// defaultPeekTimeout is the default protocol detection timeout.
	// Must match connector.DefaultPeekTimeout (30s).
	defaultPeekTimeout = 30 * time.Second
)

// proxyStartInput is the input for the proxy_start tool.
type proxyStartInput struct {
	// Name is an optional name for this listener instance.
	// Allows running multiple listeners simultaneously with different names.
	// Defaults to "default" if empty.
	Name string `json:"name,omitempty" jsonschema:"listener name for multi-listener support, defaults to 'default' if omitted"`

	// ListenAddr is the TCP address to listen on (e.g. "127.0.0.1:8080",
	// "0.0.0.0:8080", "[::]:8080", "10.0.0.5:8080"). Validated by
	// config.ValidateListenAddr: IP literal or "localhost", explicit host.
	// Defaults to "127.0.0.1:8080" if empty.
	ListenAddr string `json:"listen_addr,omitempty" jsonschema:"TCP host:port to listen on, defaults to 127.0.0.1:8080 if omitted. Host must be an IP literal or localhost; use 0.0.0.0 or [::] explicitly for all interfaces (an empty host is rejected). A non-loopback address exposes the proxy with no client authentication"`

	// UpstreamProxy is the URL of an upstream proxy to route all outgoing
	// traffic through.
	//
	// Legacy string form (USK-826): a literal proxy URL ("http://host:port"
	// HTTP CONNECT proxy or "socks5://host:port" SOCKS5 proxy). Auth via
	// "http://user:pass@host:port" (Basic) or socks5 equivalent.
	//
	// Structured object form (USK-959): enables per-listener rotation via
	// url_template + rotation policy. Supported policies: per_request,
	// per_connection, per_target_host, sticky. §__nonce§ substitutes a
	// fresh UUID per resolution event for residential-proxy IP rotation.
	// Example:
	//
	//   {"url_template": "http://session-§__nonce§:pass@proxy:8080",
	//    "rotation": {"policy": "per_request"}}
	//
	// JSON typing: declared as `any` so the schema generator accepts
	// both string and object; the handler parses via
	// parseUpstreamProxyInput at the tool entry. If omitted, traffic
	// flows direct (no upstream proxy). This setting takes precedence
	// over HTTP_PROXY/HTTPS_PROXY environment variables.
	UpstreamProxy any `json:"upstream_proxy,omitempty" jsonschema:"upstream proxy: literal URL string (http://host:port or socks5://host:port) OR object {url|url_template, rotation:{policy: per_request|per_connection|per_target_host|sticky}} for per-listener rotation (USK-959)"`

	// UpstreamProxyRules picks the upstream proxy per dial target host for
	// this listener (USK-1122). The first matching rule decides; a target
	// no rule matches follows upstream_proxy. Omitted inherits the
	// config-file upstream_proxy_rules (none when absent); an empty list
	// sets none.
	UpstreamProxyRules []config.UpstreamProxyRule `json:"upstream_proxy_rules,omitempty" jsonschema:"per-destination upstream proxy for this listener: ordered list of {hosts:[pattern...], upstream_proxy:{url}|{url_template, rotation:{policy}} | direct:true}; the first rule whose hosts match the dial target host decides, unmatched targets follow upstream_proxy. Pattern: hostname or IP (exact) or *.domain (any subdomain depth, not domain itself, never an IP). Not used by resend / fuzz. Full reference: call docs(topic=\"proxy_start\")"`

	// TLSPassthrough is a list of domain patterns that should bypass TLS interception.
	// Supported formats: exact match ("example.com") or wildcard ("*.example.com").
	// If omitted, no domains are passed through (all TLS is intercepted).
	TLSPassthrough []string `json:"tls_passthrough,omitempty" jsonschema:"domain patterns that bypass TLS interception (e.g. pinned-service.com, *.googleapis.com)"`

	// InterceptRules configures request/response intercept rules.
	// Rules define conditions for intercepting traffic based on host pattern, path pattern, method, and headers.
	// If omitted, no intercept rules are active.
	InterceptRules []interceptRuleInput `json:"intercept_rules,omitempty" jsonschema:"intercept rules for matching requests/responses to hold"`

	// AutoTransform configures auto-transform rules for automatic request/response modification.
	// Rules define conditions for matching and actions for transforming (add/set/remove headers, replace body).
	// If omitted, no auto-transform rules are active.
	AutoTransform []transformRuleInput `json:"auto_transform,omitempty" jsonschema:"auto-transform rules for automatic request/response modification"`

	// TCPForwards maps local listen ports to forwarding configurations.
	// Values can be strings (legacy: "host:port") or ForwardConfig objects
	// ({target, protocol, tls, upstream_tls}). Uses map[string]any to accept
	// both formats in the MCP JSON schema; parsed into *config.ForwardConfig
	// by parseTCPForwardsAny. Full reference: call docs(topic="proxy_start")
	// for the full TLS × upstream_tls matrix.
	TCPForwards map[string]any `json:"tcp_forwards,omitempty" jsonschema:"TCP forwarding map: local port -> upstream host:port string (legacy) or {target, protocol, tls, upstream_tls, upstream_insecure_skip_verify} object. protocol: auto|raw|http|http2|grpc|websocket|sse (empty=auto). tls=client-side TLS MITM termination on the forwarded port; upstream_tls=upstream-dial TLS encryption to target. Both default false and are independent (4 combinations: plaintext/plaintext, TLS-terminate/plaintext, plaintext/TLS, TLS-terminate/TLS). upstream_insecure_skip_verify (optional bool) is a per-entry override: skip upstream TLS certificate verification for this forward; default inherits global insecure_skip_verify. Full reference: call docs(topic=\"proxy_start\")."`

	// SOCKS5Auth specifies the SOCKS5 authentication method.
	// Valid values: "none" (default), "password".
	// If omitted or "none", SOCKS5 clients connect without authentication.
	SOCKS5Auth string `json:"socks5_auth,omitempty" jsonschema:"SOCKS5 authentication method: none (default) or password"`

	// SOCKS5Username is the username for SOCKS5 password authentication.
	// Required when socks5_auth is "password".
	SOCKS5Username string `json:"socks5_username,omitempty" jsonschema:"username for SOCKS5 password authentication"`

	// SOCKS5Password is the password for SOCKS5 password authentication.
	// Required when socks5_auth is "password".
	SOCKS5Password string `json:"socks5_password,omitempty" jsonschema:"password for SOCKS5 password authentication"`

	// TransparentMode selects the listener mode (USK-1316): omitted
	// inherits the config-file default (off when none), "none" is the
	// explicit proxy, "redirect" accepts connections an nftables REDIRECT
	// rule diverted to the listener and routes every TCP connection to
	// its original destination by its first bytes (Linux only).
	TransparentMode string `json:"transparent_mode,omitempty" jsonschema:"listener mode: none (explicit proxy, default) or redirect (transparent egress gateway: accept nftables-REDIRECTed TCP and relay each connection to its original destination; plain HTTP via the L7 pipeline; TLS offering ALPN h2 / http/1.1 or no ALPN is MITM'd under its SNI (HTTP on any port decrypted; needs the proxy CA on the client); TLS with other ALPN values and everything else as metadata-only passthrough; Linux only). Incompatible with tcp_forwards and socks5_auth=password. Full reference: call docs(topic=\"proxy_start\")"`

	// TransparentPeekTimeoutMs is how long a transparent listener waits
	// for the client's first bytes before treating the connection as
	// server-first (passthrough). Default 1000.
	TransparentPeekTimeoutMs *int `json:"transparent_peek_timeout_ms,omitempty" jsonschema:"transparent mode only: milliseconds to wait for the client's first bytes before relaying as server-first passthrough (100-600000; default: 1000)"`

	// ForwardAsReceived (USK-1117) turns off the plain-HTTP forward-proxy
	// egress form for this listener. Omitted inherits the config-file
	// default (false when none).
	ForwardAsReceived *bool `json:"forward_as_received,omitempty" jsonschema:"plain-HTTP forward proxy only: true relays each request to the upstream exactly as the client sent it (absolute-form request-target, Proxy-Connection / Proxy-Authorization included); false (default) sends origin-form (path + query, Host header as sent) without those two headers, as a client talking to the origin directly would. The recording is the received bytes either way. No effect on CONNECT / SOCKS5 tunnels or transparent mode. Full reference: call docs(topic=\"proxy_start\")"`

	// TLSFingerprint selects the TLS ClientHello fingerprint profile for
	// this listener's upstream connections (USK-1124): it is the listener's
	// own value and never changes the global value that resend / fuzz and
	// the other listeners use. Valid values: "none" (standard crypto/tls,
	// client's HTTP/2 pseudo-header order), "firefox", "chrome", "safari",
	// "edge", "random". If omitted, the listener follows the global value
	// (default "none", USK-1438).
	TLSFingerprint string `json:"tls_fingerprint,omitempty" jsonschema:"TLS fingerprint profile for this listener only: none (standard crypto/tls, HTTP/2 pseudo-headers in the client's order), firefox, chrome, safari, edge, random. Omitted: the global value (default none). resend and fuzz always use the global value; change it with configure"`

	// ClientCertPath is the path to a PEM-encoded client certificate for mTLS with upstream servers (global).
	// Must be used together with client_key. If omitted, no client certificate is presented.
	ClientCertPath string `json:"client_cert,omitempty" jsonschema:"PEM client certificate path for mTLS (global)"`

	// ClientKeyPath is the path to a PEM-encoded client private key for mTLS with upstream servers (global).
	// Must be used together with client_cert. If omitted, no client certificate is presented.
	ClientKeyPath string `json:"client_key,omitempty" jsonschema:"PEM client private key path for mTLS (global)"`

	// MaxConnections is the maximum number of concurrent proxy connections.
	// Defaults to connector.DefaultMaxConnections (512) if omitted. The
	// jsonschema tag must be a literal; TestProxyStartDocs_MaxConnectionsDefaultMatchesConstant
	// keeps it in step with the constant.
	MaxConnections *int `json:"max_connections,omitempty" jsonschema:"maximum concurrent connections (default: 512)"`

	// MaxConcurrentStreams caps the per-connection HTTP/2 stream
	// concurrency advertised to clients via SETTINGS_MAX_CONCURRENT_STREAMS
	// (USK-862). Omitted / nil falls back to the config-file value (or the
	// H2 layer default of 500 when the config file also omits it).
	MaxConcurrentStreams *int `json:"max_concurrent_streams,omitempty" jsonschema:"HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS advertised to clients (1-65535; default: 500)"`

	// PeekTimeoutMs is the timeout in milliseconds for protocol detection on new connections.
	// 100-600000; an omitted value resets it to 30000 (30s).
	PeekTimeoutMs *int `json:"peek_timeout_ms,omitempty" jsonschema:"protocol detection timeout in milliseconds (default: 30000)"`

	// RequestTimeoutMs bounds receiving a client's request head (USK-1162).
	// 0 disables the bound (USK-1185); omitted keeps the current value.
	RequestTimeoutMs *int `json:"request_timeout_ms,omitempty" jsonschema:"Request-head timeout in milliseconds: HTTP/1.x request line + headers, CONNECT request, client TLS handshake, plain-HTTP and CONNECT/SOCKS5 inner peeks (0 = disabled, or 100-600000; default: 60000; omitted keeps the current value)"`

	// ClientIdleTimeoutMs bounds the HTTP/1.x keep-alive wait for the first
	// byte of the client's next request (USK-1185) and how long an HTTP/2
	// client connection may have no open stream before GOAWAY (USK-1188).
	// 0 disables the bound; omitted keeps the current value.
	ClientIdleTimeoutMs *int `json:"client_idle_timeout_ms,omitempty" jsonschema:"Client idle bound in milliseconds: HTTP/1.x keep-alive wait for the next request's first byte, and HTTP/2 time with no open stream before GOAWAY (0 = disabled, or 100-600000; default: 120000; omitted keeps the current value)"`

	// CaptureScope filters which flows are persisted to the flow store
	// without altering wire transmission (USK-776). Use this to suppress
	// noise from third-party CDNs, analytics, fonts, etc. while keeping
	// browser-driven sessions functional. Full reference: call docs(topic="proxy_start").
	CaptureScope *captureScopeInput `json:"capture_scope,omitempty" jsonschema:"recording-only observability filter; out-of-scope flows are still proxied but not stored"`
}

// parseTCPForwardsAny parses TCP forward values from the MCP input into structured ForwardConfig.
// Each value can be a string (legacy: "host:port") or an object with
// {target, protocol, tls, upstream_tls}. Legacy string values are converted
// to ForwardConfig{Target: value, Protocol: "raw"}.
func parseTCPForwardsAny(raw map[string]any) (map[string]*config.ForwardConfig, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	result := make(map[string]*config.ForwardConfig, len(raw))
	for port, val := range raw {
		switch v := val.(type) {
		case string:
			result[port] = &config.ForwardConfig{
				Target:   v,
				Protocol: "raw",
			}
		case map[string]any:
			fc := &config.ForwardConfig{}
			if t, ok := v["target"].(string); ok {
				fc.Target = t
			}
			if p, ok := v["protocol"].(string); ok {
				fc.Protocol = p
			}
			if tls, ok := v["tls"].(bool); ok {
				fc.TLS = tls
			}
			if utls, ok := v["upstream_tls"].(bool); ok {
				fc.UpstreamTLS = utls
			}
			// USK-918: per-entry override for upstream TLS certificate
			// verification. Tri-state preserves "nil = inherit global"
			// distinct from "explicitly false = enforce".
			if uisv, ok := v["upstream_insecure_skip_verify"].(bool); ok {
				b := uisv
				fc.UpstreamInsecureSkipVerify = &b
			}
			result[port] = fc
		default:
			// Try JSON round-trip for other types (e.g. json.RawMessage from defaults).
			data, err := json.Marshal(val)
			if err != nil {
				return nil, fmt.Errorf("port %q: must be a string or ForwardConfig object", port)
			}
			var s string
			if json.Unmarshal(data, &s) == nil {
				result[port] = &config.ForwardConfig{
					Target:   s,
					Protocol: "raw",
				}
				continue
			}
			var fc config.ForwardConfig
			if err := json.Unmarshal(data, &fc); err != nil {
				return nil, fmt.Errorf("port %q: must be a string or ForwardConfig object: %w", port, err)
			}
			result[port] = &fc
		}
	}
	return result, nil
}

// proxyStartResult is the structured output of the proxy_start tool.
type proxyStartResult struct {
	// Name is the listener name.
	Name string `json:"name"`
	// ListenAddr is the actual address the proxy is listening on.
	ListenAddr string `json:"listen_addr"`
	// Status indicates the proxy state after the operation.
	Status string `json:"status"`
	// TCPForwards is the configured TCP forwarding map (if any).
	TCPForwards map[string]*config.ForwardConfig `json:"tcp_forwards,omitempty"`
	// TransparentMode is "redirect" for a transparent listener, omitted
	// for an explicit-proxy listener (USK-1316).
	TransparentMode string `json:"transparent_mode,omitempty"`
	// Warnings carries one-line notices about the start (USK-1124): a
	// tls_fingerprint given here applies to this listener's traffic only,
	// while resend and fuzz keep using the global value.
	Warnings []string `json:"warnings,omitempty"`
}

// registerProxyStart registers the proxy_start MCP tool.
func (s *Server) registerProxyStart() {
	addTool(s, &gomcp.Tool{
		Name: "proxy_start",
		Description: "Start (or initialize) a proxy listener with HTTP/HTTPS/SOCKS5 MITM (default 127.0.0.1:8080; non-loopback binds such as 0.0.0.0 are allowed but expose an unauthenticated proxy). " +
			"Intended for first-time startup / session initialization. " +
			"Multiple named listeners are supported via 'name' (default: 'default'). " +
			"IMPORTANT: each call fully resets all prior settings to the values in this request — " +
			"omitted fields revert to defaults (capture_scope, tls_passthrough, intercept_rules, " +
			"auto_transform, tcp_forwards, SOCKS5 auth, this listener's own TLS fingerprint, connection/timeout limits). " +
			"Do NOT call proxy_start repeatedly just to add one intercept_rule or transform rule — " +
			"that wipes other settings such as capture_scope / tls_passthrough / tcp_forwards. " +
			"For in-session partial updates (add/remove a single rule, change one timeout) use the " +
			"`configure` tool with operation='merge' or 'replace' instead. " +
			"Persistent settings belong in the config file. " +
			"Full reference: call docs(topic=\"proxy_start\").",
	}, s.handleProxyStart)
}

// handleProxyStart handles the proxy_start tool invocation.
func (s *Server) handleProxyStart(ctx context.Context, _ *gomcp.CallToolRequest, input proxyStartInput) (*gomcp.CallToolResult, *proxyStartResult, error) {
	start := time.Now()

	if managerIsNil(s.connector.manager) {
		return nil, nil, fmt.Errorf("proxy manager is not initialized")
	}

	// Merge config file defaults for fields not explicitly provided by the caller.
	s.applyProxyDefaults(&input)

	// Resolve listener name (default: "default").
	listenerName := input.Name
	if listenerName == "" {
		listenerName = proxybuild.DefaultListenerName
	}

	slog.DebugContext(ctx, "MCP tool invoked",
		"tool", "proxy_start",
		"listen_addr", input.ListenAddr,
		"name", listenerName,
	)
	defer func() {
		slog.DebugContext(ctx, "MCP tool completed",
			"tool", "proxy_start",
			"duration_ms", time.Since(start).Milliseconds(),
		)
	}()

	// Validate the listen address before attempting to start. Non-loopback
	// IP literals are accepted (USK-1125); see config.ValidateListenAddr.
	if input.ListenAddr != "" {
		if err := config.ValidateListenAddr(input.ListenAddr); err != nil {
			return nil, nil, err
		}
	}

	// USK-861: cross-field validation — reject the case where a
	// tcp_forwards port key collides with the primary listen_addr port.
	// Run BEFORE StartNamed so a self-collision is rejected without
	// registering a half-broken listener (the original footgun: the
	// parent bind succeeded, the forward bind failed, but the listener
	// remained registered, blocking re-creation under the same name).
	if err := validateTCPForwardsAgainstListenAddr(input.ListenAddr, input.TCPForwards); err != nil {
		return nil, nil, err
	}

	// USK-1316: transparent mode, validated after the config-file
	// defaults were merged so a config-file transparent_mode conflicts
	// with a call's tcp_forwards / socks5_auth too.
	listenerOpts, err := transparentListenerOptions(&input)
	if err != nil {
		return nil, nil, err
	}
	// USK-1117: per-listener forward_as_received (config default merged).
	listenerOpts.ForwardAsReceived = input.ForwardAsReceived != nil && *input.ForwardAsReceived

	if err := validateProxyStartBeforeStart(&input, listenerName); err != nil {
		return nil, nil, err
	}

	// Start the listener BEFORE resetting/applying settings.
	// This ensures a failed start (already running, bind error) does not
	// clear the active configuration (USK-407).
	if err := s.connector.manager.StartNamedWithOptions(s.misc.appCtx, listenerName, input.ListenAddr, listenerOpts); err != nil {
		return nil, nil, fmt.Errorf("proxy start: %w", err)
	}

	// Reset all settings to defaults, then apply the new configuration.
	// This is done after StartNamed succeeds to be atomic with listener start.
	// If settings application fails, stop the listener to avoid leaving a
	// running proxy with invalid/default-only configuration.
	//
	// USK-826: the reset is scoped to the (re)starting listener for the
	// fields that are per-listener (upstream_proxy). Restarting listener A
	// must not wipe listener B's upstream_proxy override.
	s.resetSettingsToDefaults(listenerName)

	// Parse raw TCP forwards into structured ForwardConfig.
	parsedForwards, err := parseTCPForwardsAny(input.TCPForwards)
	if err != nil {
		s.connector.manager.StopNamed(ctx, listenerName)
		return nil, nil, fmt.Errorf("tcp_forwards: %w", err)
	}

	if err := s.applyProxyStartSettings(&input, parsedForwards); err != nil {
		s.connector.manager.StopNamed(ctx, listenerName)
		return nil, nil, err
	}

	if err := s.startTCPForwards(ctx, listenerName, parsedForwards); err != nil {
		// USK-861: a tcp_forwards bind failure (e.g. another process
		// holds the port) leaves the parent listener registered but the
		// forward unbound — the user observes a half-broken listener
		// they cannot recreate under the same name. Roll back the
		// listener registration here, mirroring the sibling rollback
		// pattern at lines 265 and 270 above.
		s.connector.manager.StopNamed(ctx, listenerName)
		return nil, nil, err
	}

	addr := s.resolveListenerAddr(listenerName)

	result := &proxyStartResult{
		Name:            listenerName,
		ListenAddr:      addr,
		Status:          "running",
		TCPForwards:     parsedForwards,
		TransparentMode: listenerOpts.TransparentMode,
	}
	if input.TLSFingerprint != "" {
		result.Warnings = []string{s.listenerTLSFingerprintWarning()}
	}
	return nil, result, nil
}

// validateProxyStartBeforeStart rejects per-listener values that must
// fail the call before the listener starts, so a bad call neither binds
// nor runs the post-start reset.
func validateProxyStartBeforeStart(input *proxyStartInput, listenerName string) error {
	// USK-1124: tls_fingerprint is this listener's own value. Reject an
	// unknown value.
	if input.TLSFingerprint != "" {
		fp, err := normalizeTLSFingerprint(input.TLSFingerprint)
		if err != nil {
			return fmt.Errorf("tls_fingerprint: %w", err)
		}
		input.TLSFingerprint = fp
	}
	// USK-1122: reject an invalid upstream_proxy_rules list with the same
	// validate-and-compile step the install uses.
	if _, err := connector.CompileUpstreamProxyRules(input.UpstreamProxyRules, listenerName); err != nil {
		return err
	}
	return nil
}

// transparentListenerOptions validates the transparent-mode inputs
// (USK-1316) and returns the listener options they select.
func transparentListenerOptions(input *proxyStartInput) (proxybuild.ListenerOptions, error) {
	if err := config.ValidateTransparentMode(input.TransparentMode, len(input.TCPForwards), input.SOCKS5Auth); err != nil {
		return proxybuild.ListenerOptions{}, err
	}
	var opts proxybuild.ListenerOptions
	if input.TransparentPeekTimeoutMs != nil {
		ms := *input.TransparentPeekTimeoutMs
		if ms < config.MinTransparentPeekTimeoutMs || ms > config.MaxTransparentPeekTimeoutMs {
			return opts, fmt.Errorf("transparent_peek_timeout_ms must be between %d and %d, got %d",
				config.MinTransparentPeekTimeoutMs, config.MaxTransparentPeekTimeoutMs, ms)
		}
		opts.TransparentPeekTimeout = time.Duration(ms) * time.Millisecond
	}
	if input.TransparentMode != config.TransparentModeRedirect {
		return proxybuild.ListenerOptions{}, nil
	}
	opts.TransparentMode = config.TransparentModeRedirect
	return opts, nil
}

// resetSettingsToDefaults resets all proxy configuration to default values.
// This is called in handleProxyStart after StartNamed succeeds, ensuring a
// clean state without risk of clearing active configuration on start failure.
//
// listenerName scopes per-listener fields (USK-826: upstream_proxy;
// USK-1124: tls_fingerprint, whose global value is not reset at all) so a
// proxy_start of listener A does not clobber listener B's overrides. The
// remaining sections (TLS passthrough, intercept rules, transform rules,
// connection limits, peek timeout, client cert, capture
// scope) still reset globally pending follow-up per-listener scoping;
// they are documented as process-global in the configure tool description.
//
// An empty listenerName falls back to the default listener name so
// internal callers that do not yet propagate names hit the same slot
// as the implicit default.
// resetRuleEngines clears every per-protocol intercept and transform
// rule engine the server holds, drains the hold queue, and leaves nil
// engines untouched. Split out of resetSettingsToDefaults so the parent
// stays under the gocyclo budget as new per-protocol engines land.
func (s *Server) resetRuleEngines() {
	if s.pipeline.httpInterceptEngine != nil {
		s.pipeline.httpInterceptEngine.SetRules(nil)
	}
	if s.pipeline.wsInterceptEngine != nil {
		s.pipeline.wsInterceptEngine.SetRules(nil)
	}
	if s.pipeline.grpcInterceptEngine != nil {
		s.pipeline.grpcInterceptEngine.SetRules(nil)
	}
	if s.pipeline.sseInterceptEngine != nil {
		s.pipeline.sseInterceptEngine.SetRules(nil)
	}
	if s.pipeline.holdQueue != nil {
		s.pipeline.holdQueue.Clear()
	}
	if s.pipeline.transformHTTPEngine != nil {
		s.pipeline.transformHTTPEngine.SetRules(nil)
	}
	if s.pipeline.transformSSEEngine != nil {
		s.pipeline.transformSSEEngine.SetRules(nil)
	}
}

func (s *Server) resetSettingsToDefaults(listenerName string) {
	if listenerName == "" {
		listenerName = proxybuild.DefaultListenerName
	}
	// Reset TLS passthrough to empty (intercept all).
	if s.connector.passthrough != nil {
		s.connector.passthrough.Clear()
	}

	// Reset TCP forwards to nil (no forwards).
	s.connector.tcpForwards = nil

	// Reset per-protocol intercept/transform rule engines to a clean
	// slate so a fresh proxy_start observes no leftover state.
	s.resetRuleEngines()

	// Reset connection limits and timeouts to defaults.
	if !managerIsNil(s.connector.manager) {
		s.connector.manager.SetMaxConnections(connector.DefaultMaxConnections)
		s.connector.manager.SetPeekTimeout(defaultPeekTimeout)
		// USK-862: clear the runtime override so the next stack assembly
		// falls back to the boot-time BuildConfig.MaxConcurrentStreams
		// (and ultimately the H2 Layer default). proxy_start observes a
		// clean slate; applyProxyStartLimits below reinstalls the
		// caller-supplied value if any.
		s.connector.manager.SetMaxConcurrentStreams(0)
	}

	// request_timeout_ms / client_idle_timeout_ms are deliberately NOT
	// reset: an omitted value keeps what configure (or the config file)
	// set, including the disabled state (USK-1185).

	// Reset upstream proxy to direct (no upstream) — scoped to the
	// (re)starting listener (USK-826). Restarting listener A must not
	// clear listener B's override; the per-listener clear matches the
	// SOCKS5 per-listener reset pattern in applySOCKS5Auth.
	if !managerIsNil(s.connector.manager) {
		s.connector.manager.ClearUpstreamProxyForListener(listenerName)
	}
	for _, setter := range s.connector.upstreamProxySetters {
		setter.SetUpstreamProxy(nil)
	}

	// USK-1124: clear only this listener's own tls_fingerprint, so it
	// follows the global value again unless the call sets one. The global
	// value and the resend transport are changed only by configure.
	if !managerIsNil(s.connector.manager) {
		s.connector.manager.ClearTLSFingerprintForListener(listenerName)
		// USK-1122: clear this listener's upstream_proxy_rules; the call's
		// own list (or the config-file default) is installed afterwards.
		// Clearing cannot fail.
		_ = s.connector.manager.SetUpstreamProxyRulesForListener(listenerName, nil)
	}

	// Reset global client certificate.
	if s.connector.hostTLSRegistry != nil {
		s.connector.hostTLSRegistry.SetGlobal(nil)
	}

	// USK-776: reset capture_scope back to "capture all" so each
	// proxy_start observes a clean recording filter; subsequent
	// applyCaptureScope reinstalls user-provided rules.
	if s.flowStore != nil && s.flowStore.recordScope != nil {
		s.flowStore.recordScope.Clear()
	}
}

// applyProxyStartSettings validates and applies all proxy configuration sections
// from the proxy_start input. It handles listen address, upstream proxy,
// TLS passthrough, intercept rules, auto-transform, TCP forwards,
// SOCKS5 auth, and connection limits/timeouts.
//
// NOTE: resetSettingsToDefaults() is intentionally NOT called here. The caller
// (handleProxyStart) is responsible for calling it after StartNamed() succeeds,
// so that a failed start (e.g. already running, bind error) does not clear the
// active configuration.
func (s *Server) applyProxyStartSettings(input *proxyStartInput, parsedForwards map[string]*config.ForwardConfig) error {
	if err := s.applyProxyStartPipeline(input); err != nil {
		return err
	}
	if err := s.applyTCPForwardsConfig(parsedForwards); err != nil {
		return err
	}
	if err := s.applySOCKS5AuthFromInput(input); err != nil {
		return err
	}
	return s.applyProxyStartLimits(input)
}

// applyProxyStartPipeline validates and applies the proxy pipeline settings:
// upstream proxy, TLS passthrough, intercept rules, and auto-transform
// rules. listen_addr is validated by handleProxyStart before the listener
// starts.
func (s *Server) applyProxyStartPipeline(input *proxyStartInput) error {
	if err := s.applyProxyStartUpstreamProxy(input); err != nil {
		return err
	}
	if err := s.applyProxyStartUpstreamProxyRules(input); err != nil {
		return err
	}
	if len(input.TLSPassthrough) > 0 {
		if err := s.applyTLSPassthrough(input.TLSPassthrough); err != nil {
			return fmt.Errorf("tls_passthrough: %w", err)
		}
	}
	if len(input.InterceptRules) > 0 {
		if err := s.applyInterceptRules(input.InterceptRules); err != nil {
			return fmt.Errorf("intercept_rules: %w", err)
		}
	}
	if len(input.AutoTransform) > 0 {
		if err := s.applyTransformRules(input.AutoTransform); err != nil {
			return fmt.Errorf("auto_transform: %w", err)
		}
	}
	if input.CaptureScope != nil {
		if err := s.applyCaptureScope(input.CaptureScope); err != nil {
			return fmt.Errorf("capture_scope: %w", err)
		}
	}
	return s.applyProxyStartTLS(input)
}

// applyProxyStartUpstreamProxy parses the polymorphic upstream_proxy
// input and routes to the literal-URL / rotation / disable branch.
// Extracted from applyProxyStartPipeline to keep that function under
// the gocyclo budget after USK-959 added the rotation surface.
func (s *Server) applyProxyStartUpstreamProxy(input *proxyStartInput) error {
	if input.UpstreamProxy == nil {
		return nil
	}
	parsed, perr := parseUpstreamProxyInput(input.UpstreamProxy)
	if perr != nil {
		return perr
	}
	if parsed == nil {
		return nil
	}
	listenerName := input.Name
	if listenerName == "" {
		listenerName = proxybuild.DefaultListenerName
	}
	if err := parsed.Validate(); err != nil {
		return err
	}
	switch {
	case parsed.IsRotation():
		cfg := parsed.RotationConfig()
		if err := s.applyUpstreamProxyRotation(cfg, listenerName); err != nil {
			return fmt.Errorf("upstream_proxy: %w", err)
		}
	case parsed.IsLiteralDisable():
		if err := s.applyUpstreamProxy("", listenerName); err != nil {
			return fmt.Errorf("upstream_proxy: %w", err)
		}
	default:
		u := parsed.LiteralURL()
		if u != "" {
			if err := s.applyUpstreamProxy(u, listenerName); err != nil {
				return fmt.Errorf("upstream_proxy: %w", err)
			}
		}
	}
	return nil
}

// applyProxyStartUpstreamProxyRules installs the starting listener's
// upstream_proxy_rules (USK-1122). resetSettingsToDefaults has already
// cleared the listener's previous rules, so an omitted or empty list
// leaves it with none. handleProxyStart has already rejected an invalid
// list before the listener started; an error here still stops it.
func (s *Server) applyProxyStartUpstreamProxyRules(input *proxyStartInput) error {
	if len(input.UpstreamProxyRules) == 0 {
		return nil
	}
	if managerIsNil(s.connector.manager) {
		return fmt.Errorf("upstream_proxy_rules: proxy manager is not initialized")
	}
	listenerName := input.Name
	if listenerName == "" {
		listenerName = proxybuild.DefaultListenerName
	}
	// The error already names upstream_proxy_rules[i].
	return s.connector.manager.SetUpstreamProxyRulesForListener(listenerName, input.UpstreamProxyRules)
}

// applyProxyStartTLS validates and applies TLS-related settings (fingerprint, client cert).
//
// USK-1124: tls_fingerprint becomes the starting listener's own value;
// handleProxyStart already validated and lowercased it. The global value
// (which resend and fuzz use) is left alone.
func (s *Server) applyProxyStartTLS(input *proxyStartInput) error {
	if input.TLSFingerprint != "" && !managerIsNil(s.connector.manager) {
		listenerName := input.Name
		if listenerName == "" {
			listenerName = proxybuild.DefaultListenerName
		}
		s.connector.manager.SetTLSFingerprintForListener(listenerName, input.TLSFingerprint)
	}
	if input.ClientCertPath != "" || input.ClientKeyPath != "" {
		if err := s.applyClientCert(input.ClientCertPath, input.ClientKeyPath); err != nil {
			return fmt.Errorf("client_cert: %w", err)
		}
	}
	return nil
}

// applyClientCert validates and sets the global mTLS client certificate
// on the host TLS registry.
func (s *Server) applyClientCert(certPath, keyPath string) error {
	if certPath == "" {
		return fmt.Errorf("client_cert is required when client_key is set")
	}
	if keyPath == "" {
		return fmt.Errorf("client_key is required when client_cert is set")
	}
	if s.connector.hostTLSRegistry == nil {
		return fmt.Errorf("host TLS registry is not initialized")
	}
	cfg := &transport.HostTLSConfig{
		ClientCertPath: certPath,
		ClientKeyPath:  keyPath,
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	// Verify the certificate can actually be loaded.
	if _, err := cfg.LoadClientCert(); err != nil {
		return err
	}
	s.connector.hostTLSRegistry.SetGlobal(cfg)
	return nil
}

// currentClientCert returns the current global client cert/key paths, or empty strings.
func (s *Server) currentClientCert() (string, string) {
	if s.connector.hostTLSRegistry == nil {
		return "", ""
	}
	global := s.connector.hostTLSRegistry.Global()
	if global == nil {
		return "", ""
	}
	return global.ClientCertPath, global.ClientKeyPath
}

// applyTCPForwardsConfig validates and stores TCP forward mappings.
func (s *Server) applyTCPForwardsConfig(forwards map[string]*config.ForwardConfig) error {
	if len(forwards) == 0 {
		return nil
	}
	if err := validateTCPForwardsConfig(forwards); err != nil {
		return fmt.Errorf("tcp_forwards: %w", err)
	}
	s.connector.tcpForwards = forwards
	return nil
}

// applySOCKS5AuthFromInput applies SOCKS5 authentication configuration from proxy_start input.
// When SOCKS5Auth is empty (omitted), it defaults to "none" to reset any previous auth
// configuration. This ensures that proxy_start always initializes auth to a known state,
// unlike configure which uses delta semantics and skips omitted fields.
func (s *Server) applySOCKS5AuthFromInput(input *proxyStartInput) error {
	authMethod := input.SOCKS5Auth
	if authMethod == "" {
		authMethod = "none"
	}
	listenerName := input.Name
	if listenerName == "" {
		listenerName = proxybuild.DefaultListenerName
	}
	if err := s.applySOCKS5Auth(authMethod, input.SOCKS5Username, input.SOCKS5Password, listenerName); err != nil {
		return fmt.Errorf("socks5_auth: %w", err)
	}
	return nil
}

// applyProxyStartLimits validates and applies connection limits and timeouts
// from the proxy_start input.
func (s *Server) applyProxyStartLimits(input *proxyStartInput) error {
	if input.MaxConnections != nil {
		n := *input.MaxConnections
		if n < minMaxConnections || n > maxMaxConnections {
			return fmt.Errorf("max_connections must be between %d and %d, got %d", minMaxConnections, maxMaxConnections, n)
		}
		s.connector.manager.SetMaxConnections(n)
	}
	if input.PeekTimeoutMs != nil {
		ms := *input.PeekTimeoutMs
		if ms < minTimeoutMs || ms > maxTimeoutMs {
			return fmt.Errorf("peek_timeout_ms must be between %d and %d, got %d", minTimeoutMs, maxTimeoutMs, ms)
		}
		s.connector.manager.SetPeekTimeout(time.Duration(ms) * time.Millisecond)
	}
	if err := s.applyClientTimeouts(input.RequestTimeoutMs, input.ClientIdleTimeoutMs); err != nil {
		return err
	}
	// USK-862: thread max_concurrent_streams into the process-singleton
	// BuildConfig. Next-connection semantics — already-accepted H2
	// connections retain the value captured at their stack-assembly time,
	// the new value takes effect at the next listener-stack assembly.
	if input.MaxConcurrentStreams != nil {
		n := *input.MaxConcurrentStreams
		if n < minMaxConcurrentStreams || n > maxMaxConcurrentStreams {
			return fmt.Errorf("max_concurrent_streams must be between %d and %d, got %d", minMaxConcurrentStreams, maxMaxConcurrentStreams, n)
		}
		s.applyMaxConcurrentStreams(uint32(n))
	}
	return nil
}

// startTCPForwards starts TCP forward listeners for the given listener name
// by delegating to the proxybuild Manager. If no forwards are configured,
// it is a no-op. Errors are wrapped with the "tcp_forwards" prefix so MCP
// callers see a consistent failure message.
func (s *Server) startTCPForwards(ctx context.Context, listenerName string, forwards map[string]*config.ForwardConfig) error {
	if len(forwards) == 0 {
		return nil
	}
	if managerIsNil(s.connector.manager) {
		return fmt.Errorf("tcp_forwards: proxy manager is not initialized")
	}
	params := proxybuild.TCPForwardParams{Forwards: forwards}
	if err := s.connector.manager.StartTCPForwardsNamedAny(ctx, listenerName, params); err != nil {
		return fmt.Errorf("tcp_forwards: %w", err)
	}
	return nil
}

// resolveListenerAddr returns the listen address for the given listener name.
func (s *Server) resolveListenerAddr(listenerName string) string {
	_, addr := s.connector.manager.Status()
	if listenerName != proxybuild.DefaultListenerName {
		statuses := listenerStatuses(s.connector.manager)
		for _, st := range statuses {
			if st.Name == listenerName {
				return st.ListenAddr
			}
		}
	}
	return addr
}

// validateLoopbackAddr validates that the given address is a loopback
// address. It guards the MCP HTTP server (RunHTTP), which must never be
// exposed beyond loopback in cleartext. Proxy listeners use the broader
// config.ValidateListenAddr instead (USK-1125).
func validateLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen_addr %q: %w", addr, err)
	}
	// Reject empty host to prevent binding to all interfaces (0.0.0.0).
	if host == "" {
		return fmt.Errorf("invalid listen_addr %q: host must be specified (e.g. 127.0.0.1:8080)", addr)
	}
	// Restrict to loopback addresses for security.
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("invalid listen_addr %q: only loopback addresses are allowed", addr)
		}
	}
	return nil
}

// validateTCPForwardsAgainstListenAddr rejects tcp_forwards entries whose
// port key collides with the primary listen_addr port (USK-861).
//
// Forward listeners bind on the parent listener's bound host (USK-1125:
// proxybuild.startTCPForwardListener inherits it), so the two sockets
// always share a host; if their ports match, only one bind can succeed.
// Without this
// check, the parent bind wins, the forward bind fails with "address
// already in use", and the user is left with a registered-but-broken
// listener they cannot recreate under the same name. The check runs
// BEFORE StartNamed so a self-collision is rejected fail-fast with no
// side effects on the proxybuild registry.
//
// Because the forward inherits the parent's host, a port match is
// sufficient for collision; host comparison is unnecessary. Conflicts
// against OTHER running listeners are detected by proxybuild's pre-bind
// check (proxybuild.ErrBindConflict).
//
// Port 0 on EITHER side is treated as a non-collision: it means
// "kernel-assigned ephemeral", and the kernel never hands out the same
// ephemeral port to two concurrent listeners. Skipping the 0 case
// preserves the established e2e idiom of binding both the parent and
// forward listeners to ephemeral ports for test isolation.
//
// Comparison is performed on parsed integer values so that
// non-canonical literals (e.g. "08080" with leading zero, "+8080" with
// explicit sign) cannot bypass the check by failing string equality
// against the canonical form. validateTCPForwardsConfig (run later
// from applyTCPForwardsConfig) is responsible for rejecting malformed
// or out-of-range port keys via validatePortNumber; this helper only
// addresses cross-field collision and silently defers to that check
// for any port literal it cannot parse, to avoid duplicating the
// format-validation error message.
//
// listenAddr "" (default 127.0.0.1:8080 applied later by proxybuild) and
// empty forwards short-circuit to nil to keep the happy path zero-cost.
func validateTCPForwardsAgainstListenAddr(listenAddr string, forwards map[string]any) error {
	if listenAddr == "" || len(forwards) == 0 {
		return nil
	}
	_, listenPortStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		// listen_addr is malformed; defer to config.ValidateListenAddr's
		// dedicated error message rather than producing a confusing
		// "tcp_forwards: ..." error here. config.ValidateListenAddr runs
		// immediately before this helper, so a bad listenAddr will
		// already have been rejected.
		return nil
	}
	listenPort, err := strconv.Atoi(listenPortStr)
	if err != nil {
		// listen_addr port is non-numeric; defer to config.ValidateListenAddr.
		return nil
	}
	// Two ephemeral ports never collide: the kernel assigns distinct
	// values to each ephemeral (port 0) bind. Skip the check
	// when listen_addr asks for an ephemeral assignment.
	if listenPort == 0 {
		return nil
	}
	for portKey := range forwards {
		fwdPort, err := strconv.Atoi(portKey)
		if err != nil {
			// Non-integer port key; validateTCPForwardsConfig will
			// surface a precise error later via validatePortNumber.
			continue
		}
		if fwdPort == 0 {
			continue
		}
		if fwdPort == listenPort {
			return fmt.Errorf("tcp_forwards: port %d conflicts with listen_addr %q — pick a different port", listenPort, listenAddr)
		}
	}
	return nil
}

// validateTCPForwardsConfig validates tcp_forwards entries with ForwardConfig values.
func validateTCPForwardsConfig(forwards map[string]*config.ForwardConfig) error {
	for port, fc := range forwards {
		if port == "" {
			return fmt.Errorf("port key cannot be empty")
		}
		if err := validatePortNumber(port, true); err != nil {
			return fmt.Errorf("invalid port key %q: %w", port, err)
		}
		if err := config.ValidateForwardConfig(port, fc); err != nil {
			return err
		}
		// Emit warn/info diagnostics for surprising but valid field
		// combinations. Pure logging — does not gate the validation.
		logTCPForwardEntryDiagnostics(port, fc)
		// Validate target is host:port format.
		host, p, err := net.SplitHostPort(fc.Target)
		if err != nil {
			return fmt.Errorf("invalid target %q for port %q: must be host:port format", fc.Target, port)
		}
		if host == "" {
			return fmt.Errorf("invalid target %q for port %q: host cannot be empty", fc.Target, port)
		}
		if p == "" {
			return fmt.Errorf("invalid target %q for port %q: port cannot be empty", fc.Target, port)
		}
		if err := validatePortNumber(p, false); err != nil {
			return fmt.Errorf("invalid target %q for port %q: %w", fc.Target, port, err)
		}
	}
	return nil
}

// logTCPForwardEntryDiagnostics emits the operator-facing warn/info logs
// for a single tcp_forwards entry. Pure logging path — every code path
// here is informational and never rejects the config. Extracted from
// validateTCPForwardsConfig to keep its cyclomatic complexity below the
// project lint threshold.
func logTCPForwardEntryDiagnostics(port string, fc *config.ForwardConfig) {
	// Warn about unusual but valid combination: TLS termination without L7 parsing.
	if fc.TLS && fc.Protocol == "raw" {
		slog.Warn("TCP forward: tls=true with protocol=raw means TLS termination without L7 parsing",
			"port", port, "target", fc.Target)
	}
	// Warn about unusual but valid combination: upstream TLS encryption
	// wrapping an opaque byte stream (USK-911). Permitted, but typically
	// the operator wants L7 parsing in front of upstream TLS too.
	if fc.UpstreamTLS && fc.Protocol == "raw" {
		slog.Warn("TCP forward: upstream_tls=true with protocol=raw means upstream TLS encryption without L7 parsing",
			"port", port, "target", fc.Target)
	}
	// Inform operators that the TLS field's semantics are now strictly
	// scoped to client-side termination (USK-911). Users who previously
	// set tls=true expecting upstream encryption must now also set
	// upstream_tls=true. Emitted per-entry whenever TLS=true so the
	// notice reliably reaches operators of any matching config.
	if fc.TLS {
		slog.Info("TCP forward: tls now means client-side termination only; for upstream TLS use upstream_tls=true",
			"port", port, "target", fc.Target, "upstream_tls", fc.UpstreamTLS)
	}
	// USK-918: warn when the per-entry verify-skip override is set true
	// without upstream_tls — the override only takes effect on the
	// upstream-TLS dial path, so this combination is meaningless and
	// likely a misconfiguration. Accept (do not reject) per the
	// existing warn-only sibling pattern above.
	if fc.UpstreamInsecureSkipVerify != nil && *fc.UpstreamInsecureSkipVerify && !fc.UpstreamTLS {
		slog.Warn("TCP forward: upstream_insecure_skip_verify=true with upstream_tls=false has no effect; the override only applies when dialling upstream over TLS",
			"port", port, "target", fc.Target)
	}
	// USK-918: surface the security event when the per-entry override
	// resolves to "skip" (insecure) and upstream TLS is in play.
	// Logged at Info per CLAUDE.md Log Level Guidelines (security
	// event the operator should see by default).
	if fc.UpstreamInsecureSkipVerify != nil && *fc.UpstreamInsecureSkipVerify && fc.UpstreamTLS {
		slog.Info("TCP forward: upstream TLS certificate verification BYPASSED for this entry (insecure)",
			"port", port, "target", fc.Target)
	}
}

// validatePortNumber checks that s is a valid TCP port number.
// If allowZero is true, the range is 0-65535 (for listen ports where 0 means
// OS-assigned ephemeral port). Otherwise the range is 1-65535.
func validatePortNumber(s string, allowZero bool) error {
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("port must be a number, got %q", s)
	}
	minPort := 1
	if allowZero {
		minPort = 0
	}
	if n < minPort || n > 65535 {
		return fmt.Errorf("port must be between %d and 65535, got %d", minPort, n)
	}
	return nil
}

// applyProxyDefaults merges config file defaults into the proxy_start input.
// Fields explicitly provided by the caller (non-zero values) take precedence
// over config file defaults.
func (s *Server) applyProxyDefaults(input *proxyStartInput) {
	if s.connector.proxyDefaults == nil {
		return
	}
	d := s.connector.proxyDefaults

	s.applyProxyDefaultStrings(input, d)
	s.applyProxyDefaultJSON(input, d)
	s.applyProxyDefaultSlicesAndMaps(input, d)
	applyProxyDefaultUpstreamProxyRules(input, d)
}

// applyProxyDefaultUpstreamProxyRules merges the config file's
// upstream_proxy_rules (USK-1122) into an input that omits them. An
// explicit empty list is kept: it installs no rules.
func applyProxyDefaultUpstreamProxyRules(input *proxyStartInput, d *config.ProxyConfig) {
	if input.UpstreamProxyRules == nil && len(d.UpstreamProxyRules) > 0 {
		input.UpstreamProxyRules = append([]config.UpstreamProxyRule(nil), d.UpstreamProxyRules...)
	}
}

// applyProxyDefaultStrings merges simple string defaults from config into the input.
func (s *Server) applyProxyDefaultStrings(input *proxyStartInput, d *config.ProxyConfig) {
	if input.ListenAddr == "" && d.ListenAddr != "" {
		input.ListenAddr = d.ListenAddr
	}
	if input.UpstreamProxy == nil {
		if d.UpstreamProxyStruct != nil && d.UpstreamProxyStruct.URLTemplate != "" {
			// USK-959: file config carries a structured rotation. Mirror
			// into the proxy_start input as a map (the schema is `any`
			// so the handler accepts both shapes).
			rotMap := map[string]any{}
			if d.UpstreamProxyStruct.Rotation != nil {
				rotMap["policy"] = d.UpstreamProxyStruct.Rotation.Policy
			}
			input.UpstreamProxy = map[string]any{
				"url_template": d.UpstreamProxyStruct.URLTemplate,
				"rotation":     rotMap,
			}
		} else if d.UpstreamProxy != "" {
			// Legacy USK-826 string form.
			input.UpstreamProxy = d.UpstreamProxy
		}
	}
	if input.SOCKS5Auth == "" && d.SOCKS5Auth != "" {
		input.SOCKS5Auth = d.SOCKS5Auth
	}
	if input.SOCKS5Username == "" && d.SOCKS5Username != "" {
		input.SOCKS5Username = d.SOCKS5Username
	}
	if input.SOCKS5Password == "" && d.SOCKS5Password != "" {
		input.SOCKS5Password = d.SOCKS5Password
	}
	s.applyProxyDefaultTLSStrings(input, d)
	applyProxyDefaultTransparent(input, d)
}

// applyProxyDefaultTransparent merges the transparent-mode defaults
// (USK-1316) from config into the input.
func applyProxyDefaultTransparent(input *proxyStartInput, d *config.ProxyConfig) {
	if input.TransparentMode == "" && d.TransparentMode != "" {
		input.TransparentMode = d.TransparentMode
	}
	if input.TransparentPeekTimeoutMs == nil && d.TransparentPeekTimeoutMs != 0 {
		ms := d.TransparentPeekTimeoutMs
		input.TransparentPeekTimeoutMs = &ms
	}
	// USK-1117: an omitted forward_as_received inherits the config-file
	// value; an explicit false overrides a config-file true.
	if input.ForwardAsReceived == nil && d.ForwardAsReceived {
		v := true
		input.ForwardAsReceived = &v
	}
}

// applyProxyDefaultTLSStrings merges TLS-related string defaults from config into the input.
//
// tls_fingerprint is deliberately not merged (USK-1124): the config-file
// value is the global value, installed at boot, and copying it here would
// turn it into every listener's own value.
func (s *Server) applyProxyDefaultTLSStrings(input *proxyStartInput, d *config.ProxyConfig) {
	if input.ClientCertPath == "" && d.ClientCertPath != "" {
		input.ClientCertPath = d.ClientCertPath
	}
	if input.ClientKeyPath == "" && d.ClientKeyPath != "" {
		input.ClientKeyPath = d.ClientKeyPath
	}
}

// applyProxyDefaultJSON merges JSON-encoded defaults (intercept rules,
// auto-transform) from config into the input.
func (s *Server) applyProxyDefaultJSON(input *proxyStartInput, d *config.ProxyConfig) {
	if len(input.InterceptRules) == 0 && len(d.InterceptRules) > 0 {
		var rules []interceptRuleInput
		if json.Unmarshal(d.InterceptRules, &rules) == nil {
			input.InterceptRules = rules
		}
	}
	if len(input.AutoTransform) == 0 && len(d.AutoTransform) > 0 {
		var transforms []transformRuleInput
		if json.Unmarshal(d.AutoTransform, &transforms) == nil {
			input.AutoTransform = transforms
		}
	}
}

// applyProxyDefaultSlicesAndMaps merges slice and map defaults from config into the input.
func (s *Server) applyProxyDefaultSlicesAndMaps(input *proxyStartInput, d *config.ProxyConfig) {
	if len(input.TLSPassthrough) == 0 && len(d.TLSPassthrough) > 0 {
		input.TLSPassthrough = d.TLSPassthrough
	}
	if len(input.TCPForwards) == 0 && len(d.TCPForwards) > 0 {
		// Serialize config ForwardConfig values to map[string]any for the input.
		input.TCPForwards = make(map[string]any, len(d.TCPForwards))
		for k, v := range d.TCPForwards {
			// Use JSON round-trip to convert *ForwardConfig to map[string]any.
			data, err := json.Marshal(v)
			if err != nil {
				slog.Warn("failed to marshal default ForwardConfig", "port", k, "error", err)
				continue
			}
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				slog.Warn("failed to unmarshal default ForwardConfig", "port", k, "error", err)
				continue
			}
			input.TCPForwards[k] = m
		}
	}
}

// applySOCKS5Auth validates and applies SOCKS5 authentication configuration
// for a specific listener. If listenerName is empty, the default (global) auth is set.
func (s *Server) applySOCKS5Auth(authMethod, username, password, listenerName string) error {
	switch authMethod {
	case "none":
		if s.connector.socks5AuthSetter != nil {
			if listenerName != "" {
				s.connector.socks5AuthSetter.ClearAuthForListener(listenerName)
			} else {
				s.connector.socks5AuthSetter.ClearAuth()
			}
		}
		return nil
	case "password":
		if username == "" {
			return fmt.Errorf("socks5_username is required when socks5_auth is \"password\"")
		}
		if password == "" {
			return fmt.Errorf("socks5_password is required when socks5_auth is \"password\"")
		}
		if s.connector.socks5AuthSetter == nil {
			return fmt.Errorf("SOCKS5 handler is not initialized")
		}
		if listenerName != "" {
			s.connector.socks5AuthSetter.SetPasswordAuthForListener(listenerName, username, password)
		} else {
			s.connector.socks5AuthSetter.SetPasswordAuth(username, password)
		}
		return nil
	default:
		return fmt.Errorf("invalid socks5_auth %q: must be \"none\" or \"password\"", authMethod)
	}
}

// applyUpstreamProxy validates the upstream proxy URL and configures it on
// the manager for the named listener and all registered protocol handlers.
//
// USK-826: the URL is scoped to the named listener so a multi-listener
// chained MITM (listener B sending its traffic through listener A) does
// not propagate the override to every listener and cause listener A to
// recurse through itself. An empty listenerName falls back to the
// default listener ("default").
//
// The legacy upstreamProxySetters list (HTTP/1.x and HTTP/2 handler
// surfaces from the pre-RFC-001 era) is kept for legacy_options_test.go
// scaffolding; live mcpserver wiring passes a nil slice (USK-826) so the
// per-listener semantics is the only path mutated.
func (s *Server) applyUpstreamProxy(rawURL, listenerName string) error {
	proxyURL, err := connector.ParseUpstreamProxy(rawURL)
	if err != nil {
		return err
	}

	if listenerName == "" {
		listenerName = proxybuild.DefaultListenerName
	}

	// Store in manager (per-listener) for status reporting + dial-path
	// propagation to the bound BuildConfig.
	if !managerIsNil(s.connector.manager) {
		s.connector.manager.SetUpstreamProxyForListener(listenerName, rawURL)
	}

	// Apply to all registered protocol handlers. Legacy/test-only path;
	// the live data path's per-listener scoping flows through the
	// manager → BuildConfig wiring above.
	for _, setter := range s.connector.upstreamProxySetters {
		setter.SetUpstreamProxy(proxyURL)
	}

	return nil
}

// applyUpstreamProxyRotation installs (or clears) a rotating upstream-
// proxy resolver scoped to the named listener (USK-959).
//
// cfg must carry a non-empty Template + supported Policy. Stage 1
// probe-expansion runs at this level (via the structured config
// validator) so a malformed template fails the MCP tool call rather
// than the first live dial. Passing nil clears any active rotation.
//
// The Manager wires the resolver into the bound BuildConfig so the
// next live data-path dial under the listener consults the resolver.
// configure_tool dynamic tuning: re-calling this method replaces the
// resolver entirely, dropping per-conn / per-host / sticky caches.
func (s *Server) applyUpstreamProxyRotation(cfg *connector.RotationConfig, listenerName string) error {
	if listenerName == "" {
		listenerName = proxybuild.DefaultListenerName
	}
	if managerIsNil(s.connector.manager) {
		return fmt.Errorf("proxy manager is not initialized")
	}
	if cfg == nil {
		return s.connector.manager.SetUpstreamProxyRotationForListener(listenerName, nil)
	}
	// Stage 1 fail-closed: probe-expand the template once so any
	// macro / CRLF / scheme failure surfaces here rather than at the
	// first dial. The probe does NOT commit any resolver state.
	if _, err := probeRotationTemplate(cfg.Template); err != nil {
		return fmt.Errorf("upstream_proxy.url_template: %w", err)
	}
	return s.connector.manager.SetUpstreamProxyRotationForListener(listenerName, cfg)
}

// probeRotationTemplate runs the connector-side resolver against a
// synthetic nonce / iteration to confirm the template expands into a
// well-formed upstream proxy URL. Used by the MCP layer to enforce
// Stage 1 fail-closed at config-apply time. Returns the parsed URL on
// success (caller may discard) plus any expansion / CRLF / parse
// error.
func probeRotationTemplate(template string) (*url.URL, error) {
	cfg := &connector.UpstreamProxyConfig{URLTemplate: template}
	ctx, err := cfg.ResolveForIteration(context.Background(), 0)
	if err != nil {
		return nil, err
	}
	u, _ := connector.UpstreamProxyOverrideFromContext(ctx)
	return u, nil
}

// applyTLSPassthrough validates and adds the TLS passthrough patterns.
func (s *Server) applyTLSPassthrough(patterns []string) error {
	if s.connector.passthrough == nil {
		return fmt.Errorf("TLS passthrough list is not initialized")
	}

	// Validate all patterns before applying any.
	for i, p := range patterns {
		if p == "" {
			return fmt.Errorf("pattern at index %d is empty", i)
		}
	}

	for _, p := range patterns {
		if !s.connector.passthrough.Add(p) {
			return fmt.Errorf("invalid pattern: %q", p)
		}
	}
	return nil
}

// applyTLSFingerprint validates the profile name, builds the corresponding
// TLSTransport, and applies both the profile name and transport to all
// registered handlers and connector.tlsTransport (used by resend).
// The profile name is trimmed and lowercased before validation against the
// shared vocabulary (config.ValidTLSFingerprint), which is the same set the
// config file and the `-tls-fingerprint` CLI flag accept (USK-1032). The
// empty string is not a valid override here — proxy_start and configure only
// call this for an explicitly supplied tls_fingerprint.
//
// The validated profile is also installed as a runtime override on the
// proxybuild.Manager's bound BuildConfig (USK-809), so the next live
// MITM data-path upstream dial uses the new uTLS profile. Without this
// step, the live wire path would silently keep dialing with the
// boot-time fingerprint regardless of runtime proxy_start / configure
// changes (the prior behaviour observed only by resend transport).
func (s *Server) applyTLSFingerprint(profile string) error {
	profile, err := normalizeTLSFingerprint(profile)
	if err != nil {
		return err
	}

	transport := s.buildTLSTransport(profile)

	for _, setter := range s.connector.tlsFingerprintSetters {
		setter.SetTLSFingerprint(profile)
		setter.SetTLSTransport(transport)
	}

	// Update resend transport so that resend/resend_raw also use the new profile.
	s.connector.tlsTransport = transport

	// Install the runtime override on the live data-path BuildConfig so
	// the MITM dial picks up the new fingerprint (USK-809). The setter
	// loop above only fans out to resend handlers; the live wire path
	// reads through the manager's bound BuildConfig.
	if !managerIsNil(s.connector.manager) {
		s.connector.manager.SetTLSFingerprint(profile)
	}

	return nil
}

// normalizeTLSFingerprint validates a tls_fingerprint value and returns it
// lowercased and trimmed, the form every tier stores.
func normalizeTLSFingerprint(profile string) (string, error) {
	if !config.ValidTLSFingerprint(profile) {
		return "", fmt.Errorf("invalid tls_fingerprint %q: valid values are %s", profile, config.TLSFingerprintNamesList())
	}
	return strings.ToLower(strings.TrimSpace(profile)), nil
}

// globalTLSFingerprintForReport is the global tls_fingerprint value as the
// notices name it: currentTLSFingerprint, or the "none" default when
// nothing is configured.
func (s *Server) globalTLSFingerprintForReport() string {
	if v := s.currentTLSFingerprint(); v != "" {
		return v
	}
	return config.DefaultTLSFingerprint
}

// listenerTLSFingerprintWarning is the one-line notice returned when a call
// sets a listener's own tls_fingerprint (USK-1124).
func (s *Server) listenerTLSFingerprintWarning() string {
	return fmt.Sprintf("tls_fingerprint applies only to this listener's traffic; resend and fuzz use the global value (currently %s); change it with configure",
		s.globalTLSFingerprintForReport())
}

// buildTLSTransport creates a TLSTransport for the given profile name.
// "none" produces a StandardTransport (Go crypto/tls); all others produce
// a UTLSTransport with the matching browser fingerprint.
func (s *Server) buildTLSTransport(profile string) transport.TLSTransport {
	insecure := s.currentInsecureSkipVerify()

	if profile == "none" {
		return &transport.StandardTransport{
			InsecureSkipVerify: insecure,
			HostTLS:            s.connector.hostTLSRegistry,
		}
	}

	bp, err := transport.ParseBrowserProfile(profile)
	if err != nil {
		// Fallback — should not happen since profile was validated above.
		return &transport.StandardTransport{
			InsecureSkipVerify: insecure,
			HostTLS:            s.connector.hostTLSRegistry,
		}
	}

	return &transport.UTLSTransport{
		Profile:            bp,
		InsecureSkipVerify: insecure,
		HostTLS:            s.connector.hostTLSRegistry,
	}
}

// currentInsecureSkipVerify reads the InsecureSkipVerify setting from the
// current connector.tlsTransport. Returns false when no transport is set.
func (s *Server) currentInsecureSkipVerify() bool {
	switch t := s.connector.tlsTransport.(type) {
	case *transport.UTLSTransport:
		return t.InsecureSkipVerify
	case *transport.StandardTransport:
		return t.InsecureSkipVerify
	default:
		return false
	}
}

// currentTLSFingerprint returns the current TLS fingerprint profile that
// the live MITM data path will use for its next upstream dial.
//
// Resolution order (USK-809):
//
//  1. proxybuild.Manager.TLSFingerprint() — reflects the runtime
//     override installed by applyTLSFingerprint plus the boot-time
//     BuildConfig.TLSFingerprint. This is the canonical source for the
//     live data path; production deployments always populate it.
//  2. tlsFingerprintSetters[0].TLSFingerprint() — fallback for tests
//     that exercise applyTLSFingerprint via the legacy
//     WithTLSFingerprintSetter helper without binding a BuildConfig to
//     the manager.
//  3. empty string — neither source has a value; the live path uses
//     the standard TLS transport (no uTLS spoofing).
//
// This function intentionally does NOT substitute a "chrome" literal
// for an empty value. The previous "chrome" fallback was the live bug
// fixed by USK-809 (it masked all runtime fingerprint changes by
// always reporting "chrome" in production).
func (s *Server) currentTLSFingerprint() string {
	if !managerIsNil(s.connector.manager) {
		if p := s.connector.manager.TLSFingerprint(); p != "" {
			return p
		}
	}
	if len(s.connector.tlsFingerprintSetters) > 0 {
		if p := s.connector.tlsFingerprintSetters[0].TLSFingerprint(); p != "" {
			return p
		}
	}
	return ""
}

// validateClientTimeoutMs checks a client-side timeout from proxy_start /
// configure (USK-1185): 0 (disabled) or
// config.MinClientTimeoutMs-config.MaxClientTimeoutMs. The bounds are shared
// with the config-file keys of the same name (USK-1186).
func validateClientTimeoutMs(name string, ms int) error {
	return config.ValidateClientTimeoutMs(name, ms)
}

// applyClientTimeouts validates and applies request_timeout_ms and
// client_idle_timeout_ms on every registered setter. A nil pointer leaves
// that value as it is (USK-1185: proxy_start no longer resets it); 0
// disables the bound. Both values are validated before either is applied.
func (s *Server) applyClientTimeouts(requestMs, idleMs *int) error {
	if requestMs != nil {
		if err := validateClientTimeoutMs("request_timeout_ms", *requestMs); err != nil {
			return err
		}
	}
	if idleMs != nil {
		if err := validateClientTimeoutMs("client_idle_timeout_ms", *idleMs); err != nil {
			return err
		}
	}
	for _, setter := range s.connector.requestTimeoutSetters {
		if requestMs != nil {
			if *requestMs == 0 {
				setter.DisableRequestTimeout()
			} else {
				setter.SetRequestTimeout(time.Duration(*requestMs) * time.Millisecond)
			}
		}
		if idleMs != nil {
			if *idleMs == 0 {
				setter.DisableClientIdleTimeout()
			} else {
				setter.SetClientIdleTimeout(time.Duration(*idleMs) * time.Millisecond)
			}
		}
	}
	return nil
}

// applyMaxConcurrentStreams threads the HTTP/2
// SETTINGS_MAX_CONCURRENT_STREAMS override down to the live
// proxybuild.Manager's bound BuildConfig (USK-862). Next-connection
// semantics: in-flight H2 connections retain the cap captured at their
// stack-assembly time. Passing 0 clears the override so the next stack
// assembly falls back to the boot-time BuildConfig.MaxConcurrentStreams
// (and ultimately the H2 Layer default of 500). No-op when the manager
// is not initialized (test-only paths).
func (s *Server) applyMaxConcurrentStreams(v uint32) {
	if managerIsNil(s.connector.manager) {
		return
	}
	s.connector.manager.SetMaxConcurrentStreams(v)
}

// currentRequestTimeoutMs reports request_timeout_ms from the first
// registered setter: 0 when disabled (USK-1185), the default 60000 when no
// setter is registered or the value is unset.
func (s *Server) currentRequestTimeoutMs() int64 {
	if len(s.connector.requestTimeoutSetters) == 0 {
		return defaultRequestTimeoutMs
	}
	setter := s.connector.requestTimeoutSetters[0]
	if setter.RequestTimeoutDisabled() {
		return 0
	}
	if rt := setter.RequestTimeout(); rt > 0 {
		return rt.Milliseconds()
	}
	return defaultRequestTimeoutMs
}

// currentClientIdleTimeoutMs reports client_idle_timeout_ms from the first
// registered setter: 0 when disabled, the default 120000 when no setter is
// registered or the value is unset (USK-1185).
func (s *Server) currentClientIdleTimeoutMs() int64 {
	if len(s.connector.requestTimeoutSetters) == 0 {
		return defaultClientIdleTimeoutMs
	}
	setter := s.connector.requestTimeoutSetters[0]
	if setter.ClientIdleTimeoutDisabled() {
		return 0
	}
	if d := setter.ClientIdleTimeout(); d > 0 {
		return d.Milliseconds()
	}
	return defaultClientIdleTimeoutMs
}
