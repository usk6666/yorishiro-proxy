package mcp

import (
	"context"
	"fmt"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/usk6666/yorishiro-proxy/docs/help"
)

// resourcesFS is the help corpus, docs/help/*.md, embedded by the docs/help
// package (go:embed cannot reach outside this package's directory). Files sit
// at the FS root, named <topic>.md.
var resourcesFS = help.FS

// resourceDef defines a single MCP resource to register.
type resourceDef struct {
	uri         string
	name        string
	description string
	mimeType    string
	filename    string // path within the embedded FS (e.g. "query.md")

	// topic is the docs-tool topic name for this resource — the value an
	// agent passes as docs(topic=...).
	//
	// Explicit rather than derived from name, so the topic namespace is
	// never a side effect of a file naming rule.
	topic string

	// compactIndex lists the topic in the docs() index by name and
	// description only, without its sections line.
	compactIndex bool
}

// helpResources lists all help resources. Every entry is both an MCP
// resource (yorishiro://help/<topic>) and a docs-tool topic; the slice order
// is the order topics appear in the docs() index, so getting-started leads
// and the cross-cutting concept topics trail the per-tool references.
var helpResources = []resourceDef{
	{
		uri:         "yorishiro://help/getting-started",
		name:        "help_getting-started",
		topic:       "getting-started",
		description: "First-session walkthrough from MCP setup to replay and fuzz. Use when connecting to yorishiro-proxy for the first time, nothing is captured because the client is not pointed at the proxy yet, or HTTPS requests fail certificate validation because the CA is not trusted.",
		mimeType:    "text/markdown",
		filename:    "getting-started.md",
	},
	{
		uri:         "yorishiro://help/proxy_start",
		name:        "help_proxy_start",
		topic:       "proxy_start",
		description: "Reference for the proxy_start tool: start a listener with its initial configuration. Use when starting the proxy or choosing listen_addr, setting up tcp_forwards, SOCKS5, an upstream proxy or transparent mode, a listen_addr is rejected, or settings such as capture_scope vanished after proxy_start was called a second time.",
		mimeType:    "text/markdown",
		filename:    "proxy_start.md",
	},
	{
		uri:         "yorishiro://help/proxy_stop",
		name:        "help_proxy_stop",
		topic:       "proxy_stop",
		description: "Reference for the proxy_stop tool. Use when a capture session is finished, the proxy must be shut down before proxy_start is called again, or proxy_stop returns an error.",
		mimeType:    "text/markdown",
		filename:    "proxy_stop.md",
	},
	{
		uri:         "yorishiro://help/query",
		name:        "help_query",
		topic:       "query",
		description: "Reference for the query tool: read flows, messages, status, config, the CA certificate, the intercept queue, macros and fuzz results. Use when looking for captured traffic by host, method, protocol or blocked_by, a flow is too large for the token limit, a filter value such as HTTP/2 is rejected, or checking proxy status or fuzz outliers.",
		mimeType:    "text/markdown",
		filename:    "query.md",
	},
	{
		uri:         "yorishiro://help/manage",
		name:        "help_manage",
		topic:       "manage",
		description: "Reference for the manage tool: delete, export and import flows, and regenerate the CA. Use when the flow store needs cleaning up, flows must be exported to HAR or JSONL or imported, an export or import path is rejected as outside the export directory, or the CA certificate must be rotated.",
		mimeType:    "text/markdown",
		filename:    "manage.md",
	},
	{
		uri:         "yorishiro://help/macro",
		name:        "help_macro",
		topic:       "macro",
		description: "Reference for the macro tool: multi-step request sequences with value extraction and §var§ substitution. Use when a login or CSRF token must be fetched before the request under test, a value from one response must go into the next request, a {{var}} or ${var} placeholder was sent literally, or a macro step returns a warning about an unknown variable.",
		mimeType:    "text/markdown",
		filename:    "macro.md",
	},
	{
		uri:         "yorishiro://help/intercept",
		name:        "help_intercept",
		topic:       "intercept",
		description: "Reference for the intercept tool: release, modify or drop traffic held by an intercept rule. Use when a request or frame is held and the client is waiting, a held HTTP message, WebSocket frame, gRPC event, SSE event or raw chunk must be edited before it is forwarded, or a held item must be dropped.",
		mimeType:    "text/markdown",
		filename:    "intercept.md",
	},
	{
		uri:         "yorishiro://help/configure",
		name:        "help_configure",
		topic:       "configure",
		description: "Reference for the configure tool: change settings of a running proxy without restarting it. Use when only part of the config must change (one intercept rule, a TLS passthrough pattern, a capture-scope exclude), the upstream proxy, timeouts or connection limits must change mid-session, CDN noise must be kept out of the recording, or held intercept items are released or dropped by timeout too early.",
		mimeType:    "text/markdown",
		filename:    "configure.md",
	},
	{
		uri:         "yorishiro://help/examples",
		name:        "help_examples",
		topic:       "examples",
		description: "Copy-paste workflows for common assessment tasks. Use when looking for a ready-made sequence for auth testing, parameter tampering, request smuggling, SOCKS5 or proxychains routing, SafetyFilter setup or flow cleanup, or it is unclear which tools to combine for a task.",
		mimeType:    "text/markdown",
		filename:    "examples.md",
	},
	{
		uri:         "yorishiro://help/security",
		name:        "help_security",
		topic:       "security",
		description: "Reference for the security tool: target scope, rate limits, diagnostic budget and SafetyFilter. Use when a request got 403 blocked by target scope or resend, fuzz or macro fails with a scope violation, traffic gets 429 or the proxy stopped because the budget ran out, or a request was blocked by safety_filter or values appear masked in tool output.",
		mimeType:    "text/markdown",
		filename:    "security.md",
	},
	{
		uri:         "yorishiro://help/resend_http",
		name:        "help_resend_http",
		topic:       "resend_http",
		description: "Reference for the resend_http tool: replay a recorded HTTP/1.x or HTTP/2 request, or send a new one. Use when re-sending a captured request with a changed header, body or path, building an HTTP request from scratch, the request must reach a different server than its Host or :authority, or an HTTP/2 flow must be replayed over HTTP/1.1.",
		mimeType:    "text/markdown",
		filename:    "resend_http.md",
	},
	{
		uri:         "yorishiro://help/resend_ws",
		name:        "help_resend_ws",
		topic:       "resend_ws",
		description: "Reference for the resend_ws tool: send one WebSocket frame on a freshly upgraded connection. Use when replaying a captured text or binary frame with a new payload, sending a ping or a close frame with a chosen code and reason, or resend_http rejected a WebSocket flow.",
		mimeType:    "text/markdown",
		filename:    "resend_ws.md",
	},
	{
		uri:         "yorishiro://help/resend_grpc",
		name:        "help_resend_grpc",
		topic:       "resend_grpc",
		description: "Reference for the resend_grpc tool: replay or construct a gRPC RPC on a fresh HTTP/2 connection. Use when replaying a captured RPC with a changed message or metadata, calling a unary RPC from scratch, the replay dials the wrong address or transport, or a protobuf message must be edited as JSON.",
		mimeType:    "text/markdown",
		filename:    "resend_grpc.md",
	},
	{
		uri:         "yorishiro://help/resend_raw",
		name:        "help_resend_raw",
		topic:       "resend_raw",
		description: "Reference for the resend_raw tool: replay recorded raw TCP or TLS bytes, verbatim or patched. Use when testing request smuggling or other byte-level anomalies where header formatting must not be normalized, a byte at a given offset must change, or a raw or TLS-passthrough flow must be re-sent over plain TCP or TLS.",
		mimeType:    "text/markdown",
		filename:    "resend_raw.md",
	},
	{
		uri:         "yorishiro://help/fuzz_http",
		name:        "help_fuzz_http",
		topic:       "fuzz_http",
		description: "Reference for the fuzz_http tool: up to 1000 HTTP request variants built from payload lists. Use when trying a payload list against a header, path, query or body value, combining several positions in a cartesian product, a login must run before or after the fuzz run, or picking the anomalous responses out of many variants.",
		mimeType:    "text/markdown",
		filename:    "fuzz_http.md",
	},
	{
		uri:         "yorishiro://help/fuzz_ws",
		name:        "help_fuzz_ws",
		topic:       "fuzz_ws",
		description: "Reference for the fuzz_ws tool: WebSocket frame variants from payload lists, each on a fresh connection. Use when fuzzing a text or binary frame payload or a close-frame reason, a login or token step must wrap the fuzz run, or finding the variants whose reply deviates from the rest.",
		mimeType:    "text/markdown",
		filename:    "fuzz_ws.md",
	},
	{
		uri:         "yorishiro://help/fuzz_grpc",
		name:        "help_fuzz_grpc",
		topic:       "fuzz_grpc",
		description: "Reference for the fuzz_grpc tool: gRPC unary RPC variants from payload lists. Use when fuzzing gRPC metadata, the method or a field inside a protobuf message, a post_macro must react to a gRPC status such as UNAVAILABLE, or finding outlier RPC results.",
		mimeType:    "text/markdown",
		filename:    "fuzz_grpc.md",
	},
	{
		uri:         "yorishiro://help/fuzz_raw",
		name:        "help_fuzz_raw",
		topic:       "fuzz_raw",
		description: "Reference for the fuzz_raw tool: byte-level fuzzing of raw TCP or TLS payloads. Use when fuzzing HTTP request smuggling (CL/TE) templates, varying the bytes at an offset of a recorded payload, fuzzing with no recorded flow at all, or the bytes under test must not be re-encoded by an L7 tool.",
		mimeType:    "text/markdown",
		filename:    "fuzz_raw.md",
	},
	{
		uri:         "yorishiro://help/plugin_introspect",
		name:        "help_plugin_introspect",
		topic:       "plugin_introspect",
		description: "Reference for the plugin_introspect tool: loaded plugins, their hooks and fail-open counters. Use when checking that a plugin loaded and registered the expected (protocol, event, phase) hooks, a blocking plugin let a request through anyway, or fail_open_count is non-zero and the cause must be found.",
		mimeType:    "text/markdown",
		filename:    "plugin_introspect.md",
	},
	{
		uri:         "yorishiro://help/grpc_schema",
		name:        "help_grpc_schema",
		topic:       "grpc_schema",
		description: "Reference for the grpc_schema tool: register .proto schemas for gRPC decode and encode. Use when query shows gRPC message fields as field-number keys instead of .proto names, resend_grpc should accept messages as proto-json, a schema must be fetched by server reflection, or resend_grpc warns that a proto-json round-trip will drop fields.",
		mimeType:    "text/markdown",
		filename:    "grpc_schema.md",
	},
	{
		uri:         "yorishiro://help/template-syntax",
		name:        "help_template-syntax",
		topic:       "template-syntax",
		description: "The §name§ variable syntax and where it is expanded. Use when a {{name}}, ${name} or %name% placeholder was sent literally on the wire, it is unclear which tool parameters accept variables, or a reserved __ key such as __response_status is missing for a protocol.",
		mimeType:    "text/markdown",
		filename:    "template-syntax.md",
	},
	{
		uri:         "yorishiro://help/cli",
		name:        "help_cli",
		topic:       "cli",
		description: "Every command-line flag of every yorishiro-proxy subcommand (server, client, docs, install, upgrade), generated from the flag definitions. Use when starting the server with non-default settings such as -db, -mcp-https-addr or -mcp-tools, a flag is rejected as undefined, or a client connection flag or its environment variable is needed.",
		mimeType:    "text/markdown",
		filename:    "cli.md",
	},
	{
		uri:         "yorishiro://help/docs",
		name:        "help_docs",
		topic:       "docs",
		description: "Reference for the docs tool itself: the topic index, section fetch and body search. Use when a section name returns an unknown-section error, the word needed is not in the index and the document bodies must be searched, or documentation is needed from the CLI without a running server.",
		mimeType:    "text/markdown",
		filename:    "docs.md",
	},
}

// There are deliberately no hand-written JSON Schema resources: the only
// tool input schema an agent can obtain is the InputSchema tools/list
// returns, which is what the go-sdk validates calls against. The former
// yorishiro://schema/* copies drifted from it (USK-1153).

// registerResources registers all help MCP resources on the server.
func (s *Server) registerResources() {
	for _, rd := range helpResources {
		s.server.AddResource(
			&gomcp.Resource{
				URI:         rd.uri,
				Name:        rd.name,
				Description: rd.description,
				MIMEType:    rd.mimeType,
			},
			makeResourceHandler(rd.uri, rd.mimeType, rd.filename),
		)
	}

}

// makeResourceHandler returns a ResourceHandler that reads the given file from the
// embedded filesystem and returns it as the resource content.
func makeResourceHandler(uri, mimeType, filename string) gomcp.ResourceHandler {
	return func(_ context.Context, _ *gomcp.ReadResourceRequest) (*gomcp.ReadResourceResult, error) {
		data, err := resourcesFS.ReadFile(filename)
		if err != nil {
			return nil, fmt.Errorf("read embedded resource %s: %w", filename, err)
		}
		return &gomcp.ReadResourceResult{
			Contents: []*gomcp.ResourceContents{
				{
					URI:      uri,
					MIMEType: mimeType,
					Text:     string(data),
				},
			},
		}, nil
	}
}
