// Package mcp resend_http.go implements the protocol-typed resend_http
// MCP tool. Schema fields mirror envelope.HTTPMessage
// (method/scheme/authority/path/raw_query/headers/body) so AI agents address
// HTTP fields by name instead of round-tripping a single opaque URL string.
// The tool restricts itself to plain HTTP/1.x and HTTP/2 flows; non-HTTP
// flow_ids are rejected with an explicit error pointing at the matching
// protocol-typed tool (resend_ws / resend_grpc / resend_raw).
//
// Wire protocol (USK-1198): the resend goes out over the protocol the
// original flow used. resolveResendHTTPVersion picks it — explicit
// http_version, else the recorded flow's http_version (h2 / h2c → HTTP/2,
// h2 over TLS with ALPN, h2c over cleartext with prior knowledge), else
// http/1.1 — and stamps it on HTTPMessage.HTTPVersion, from which the dial
// (buildResendHTTPDialFunc), the wire encoder registry and the recorded
// Flow.HTTPVersion all follow. HTTP/2 sends drive a client-role
// internal/layer/http2 Layer through httpaggregator; HTTP/1.1 sends drive
// internal/layer/http1 with ALPN pinned to http/1.1 (USK-717). There is no
// silent fallback: an upstream that does not select h2 fails the call with
// an error naming the negotiated ALPN. WebSocket over HTTP/2 (RFC 8441) is
// out of scope — resend_ws.
//
// Pipeline placement (RFC §9.3 D1): resend traverses
//
//	PluginStepPost → RecordStep
//
// — PluginStepPre and InterceptStep are excluded so signing and last-mile
// post-mutation hooks fire exactly once on the resent envelope while
// pre_pipeline annotation hooks (which observe pristine wire-fresh data)
// stay quiet on resends. This is the "Send 直前の最終形を 1 回見る"
// semantics from the OQ#3 resolution.
package mcp

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// resendHTTPInput is the typed input for the resend_http tool.
//
// flow_id is optional. When set, a Stream lookup populates fields the user
// omits (method/scheme/authority/path/raw_query/headers/body). When empty,
// method/scheme/authority/path are all required up-front. body_set
// distinguishes "omit body — keep original" from "override to empty body";
// without it, a missing body field on a flow_id-less call yields an error.
type resendHTTPInput struct {
	FlowID          string      `json:"flow_id,omitempty" jsonschema:"recorded stream id; when set, omitted fields are inherited from the original send"`
	Method          string      `json:"method,omitempty" jsonschema:"HTTP method (GET, POST, ...); required when flow_id is empty"`
	Scheme          string      `json:"scheme,omitempty" jsonschema:"http or https; required when flow_id is empty"`
	Authority       string      `json:"authority,omitempty" jsonschema:"Host header / :authority value; required when flow_id is empty"`
	Path            string      `json:"path,omitempty" jsonschema:"request path including leading slash; required when flow_id is empty. A literal '?' splits this into path + raw_query automatically (the suffix routes to raw_query); supplying both raw_query AND a '?' in path returns an error"`
	RawQuery        string      `json:"raw_query,omitempty" jsonschema:"raw query string without the leading '?'. Mutually exclusive with embedding a query in path"`
	Headers         []headerKV  `json:"headers,omitempty" jsonschema:"ordered header list; preserves wire case, order and duplicates"`
	Body            string      `json:"body,omitempty" jsonschema:"request body interpreted per body_encoding"`
	BodyEncoding    string      `json:"body_encoding,omitempty" jsonschema:"text|base64; default text"`
	BodySet         bool        `json:"body_set,omitempty" jsonschema:"set true to override body to empty; otherwise omitting body inherits the original"`
	BodyPatches     []BodyPatch `json:"body_patches,omitempty" jsonschema:"applied on top of any body replacement"`
	OverrideHost    string      `json:"override_host,omitempty" jsonschema:"redirect the dial target while preserving the request's Host/:authority (host:port)"`
	FollowRedirects *bool       `json:"follow_redirects,omitempty" jsonschema:"unsupported; setting true returns an error"`
	TimeoutMs       *int        `json:"timeout_ms,omitempty" jsonschema:"per-request timeout in milliseconds; default 30000"`
	TLSFingerprint  string      `json:"tls_fingerprint,omitempty" jsonschema:"informational v1; per-call selection deferred — server uses its configured fingerprint"`
	HTTPVersion     string      `json:"http_version,omitempty" jsonschema:"wire protocol for the upstream send: http/1.1 | h2 (https only, ALPN h2) | h2c (http only, prior knowledge). Default: the recorded flow's http_version (h2/h2c flows go out over HTTP/2), else http/1.1. No silent fallback: an upstream that does not negotiate h2 fails the call"`
	Tag             string      `json:"tag,omitempty" jsonschema:"tag stored on the new flow's Tags map"`

	UpstreamProxy *UpstreamProxyConfig `json:"upstream_proxy,omitempty" jsonschema:"optional upstream proxy override applied to this resend invocation. url_template is expanded once per call with §__iteration§=0 and a fresh §__nonce§; the parsed URL tunnels the dial via HTTP CONNECT or SOCKS5. Used for residential proxy IP switching when chained with fuzz / repeated resends"`
}

// resendHTTPResult is the structured response of the resend_http tool.
//
// stream_id is the new Stream record holding the resend-time send + receive
// flows (and any modified-variant rows produced by the pipeline). headers is
// preserved as an ordered list — the same wire-fidelity contract the input
// schema enforces — so callers can round-trip case-sensitive duplicates.
type resendHTTPResult struct {
	StreamID     string     `json:"stream_id"`
	StatusCode   int        `json:"status_code"`
	Headers      []headerKV `json:"headers"`
	Body         string     `json:"body"`
	BodyEncoding string     `json:"body_encoding"`
	DurationMs   int64      `json:"duration_ms"`
	Tag          string     `json:"tag,omitempty"`
	// Warnings lists non-fatal notes about the resend, e.g. that the
	// recorded request body was truncated at record time (USK-1400).
	Warnings []string `json:"warnings,omitempty"`
}

// registerResendHTTP wires the resend_http tool into the MCP server.
func (s *Server) registerResendHTTP() {
	addTool(s, &gomcp.Tool{
		Name: "resend_http",
		Description: "Resend or construct an HTTP request through the proxy stack. " +
			"With flow_id, omitted fields inherit from the recorded send; otherwise " +
			"method/scheme/authority/path are required. headers is an ordered [{name, value}] list " +
			"preserving wire case/order/duplicates; body is text or base64 per body_encoding. " +
			"path may carry a literal '?' (auto-split into path + raw_query); supplying " +
			"both raw_query AND a '?' in path is rejected. " +
			"override_host redirects the dial target while preserving the request's :authority. " +
			"An h2/h2c-recorded flow is resent over HTTP/2 (no silent downgrade); http_version " +
			"(http/1.1|h2|h2c) overrides. " +
			"For non-HTTP flows use resend_ws / resend_grpc / resend_raw. Full reference: call docs(topic=\"resend_http\").",
	}, s.handleResendHTTP)
}

// handleResendHTTP is the top-level handler. It coordinates: input validation
// → envelope construction → dial-target resolution → defense-in-depth checks
// → resend pipeline construction → request/response exchange → result
// formatting. The pipeline itself is what fires PluginStepPost and
// RecordStep; this handler only assembles the inputs.
func (s *Server) handleResendHTTP(ctx context.Context, _ *gomcp.CallToolRequest, input resendHTTPInput) (*gomcp.CallToolResult, *resendHTTPResult, error) {
	start := time.Now()
	slog.DebugContext(ctx, "MCP tool invoked",
		"tool", "resend_http",
		"flow_id", input.FlowID,
		"override_host", input.OverrideHost,
	)
	defer func() {
		slog.DebugContext(ctx, "MCP tool completed",
			"tool", "resend_http",
			"duration_ms", time.Since(start).Milliseconds(),
		)
	}()

	if err := validateResendHTTPInput(&input); err != nil {
		return nil, nil, err
	}

	env, meta, err := s.buildResendHTTPEnvelopeCore(ctx, &input, true)
	if err != nil {
		return nil, nil, err
	}
	msg := env.Message.(*envelope.HTTPMessage)

	addr, useTLS, sni, err := resolveResendHTTPDial(msg, input.OverrideHost, meta.TLSUpgraded)
	if err != nil {
		return nil, nil, err
	}
	if err := s.checkResendHTTPScope(env, addr, input.OverrideHost, useTLS); err != nil {
		return nil, nil, err
	}
	if v := s.checkSafetyInput(msg.Body, resendHTTPRequestURL(msg), msg.Headers); v != nil {
		return nil, nil, fmt.Errorf("%s", safetyViolationError(v))
	}

	if input.TLSFingerprint != "" {
		// U2 deferral: per-call fingerprint isn't wired in v1. Surface
		// the field so users notice it had no effect rather than
		// silently ignoring it.
		slog.WarnContext(ctx, "resend_http: tls_fingerprint is informational v1; using server-configured fingerprint",
			"supplied", input.TLSFingerprint)
	}

	timeout := defaultReplayTimeout
	if input.TimeoutMs != nil && *input.TimeoutMs > 0 {
		timeout = time.Duration(*input.TimeoutMs) * time.Millisecond
	}
	rtCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Per-flow upstream proxy override (residential proxy IP rotation):
	// expand input.UpstreamProxy.url_template against the runtime-reserved
	// §__iteration§ / §__nonce§ variables and attach the parsed URL to the
	// dial ctx. resend is a single iteration per MCP call, so iteration=0.
	// When input.UpstreamProxy is nil / empty, rtCtx is returned unchanged
	// and the dial falls through to the historical direct-dial path.
	rtCtx, err = input.UpstreamProxy.ResolveForIteration(rtCtx, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("resend_http: %w", err)
	}

	pipe := s.buildResendHTTPPipeline(msg.HTTPVersion)
	dial := buildResendHTTPDialFunc(resendHTTPDialConfig{
		transport:     s.connector.tlsTransport,
		addr:          addr,
		useTLS:        useTLS,
		sni:           sni,
		httpVersion:   msg.HTTPVersion,
		h2Fingerprint: s.currentTLSFingerprint(),
	})

	// Strip the port to align rate-limit bucket keys with the live data
	// path (connector/connect_handler.go, http1_forward_handler.go,
	// socks5.go) and target_scope matching, both of which key on host only.
	rateLimitHost, _, splitErr := net.SplitHostPort(msg.Authority)
	if splitErr != nil {
		rateLimitHost = msg.Authority
	}
	if err := s.waitRateLimit(rtCtx, rateLimitHost); err != nil {
		return nil, nil, fmt.Errorf("resend_http: %w", err)
	}

	respEnv, release, err := s.runResendHTTP(rtCtx, env, dial, pipe)
	// USK-1428: free the response's spilled buffers once the result is
	// formatted (the deferred call runs after formatResendHTTPResult).
	defer release()
	// USK-1393: a plugin Drop / Respond on the Send side is recorded by
	// the pipeline, so env.StreamID names a Stream on every path.
	streamID := env.StreamID
	// USK-789: resend bypasses session.RunSession so the proxy path's
	// OnComplete-driven Stream finalisation never fires. Mirror the
	// contract here so the new Stream transitions out of State="active"
	// before the MCP result returns.
	finalizeResendStream(ctx, s.flowStore.store, streamID, input.Tag, err)
	if err != nil {
		return nil, nil, wrapResendHTTPRunError(meta, err)
	}

	duration := time.Since(start)
	result := s.formatResendHTTPResult(streamID, respEnv, input.Tag, duration)
	var warnings []string
	warnings = append(warnings, meta.DialWarnings...)
	warnings = append(warnings, meta.Warnings...)
	result.Warnings = append(warnings, resendHTTPResponseTruncatedWarnings(respEnv)...)
	return nil, result, nil
}
