package pluginv2

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.starlark.net/starlark"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// These tests load every ```python block of the plugin help topics that
// present runnable code, invoke each hook the block registers once with a
// realistic message, and require that no invocation fails open. A doc
// example that does not load, or that the engine silently turns into
// CONTINUE (a runtime error, a refused mutation, a disallowed action),
// teaches users code that does not do what the page says.
//
// Marker convention. A block that is only the body of a hook — statements
// such as `msg["method"] = "POST"` or `return action.RESPOND(...)` — is
// marked by an HTML comment on the last non-blank line before its fence:
//
//	<!-- plugin-example: hook-body <protocol> <event> [<phase>] -->
//
// The test wraps the block in `def _doc_fragment(msg, ctx):` and registers
// it for that (protocol, event[, phase]). Every other block must load as a
// complete script and register at least one hook. An unrecognized
// `plugin-example:` marker fails the test, so a marker cannot silently
// exclude a block.

// exampleTopics are the help topics whose code blocks are checked.
var exampleTopics = []string{"plugin-writing.md", "plugin-examples.md"}

// exampleVars are the plugin vars the examples read through `config`.
var exampleVars = map[string]any{
	"api_key": "example-api-key",
	"token":   "Bearer example-token",
	"secret":  "example-signing-secret",
}

type docCodeBlock struct {
	topic string
	line  int // 1-based line of the opening fence
	code  string
	// hookBody is non-nil when the block is marked as a hook body.
	hookBody *hookBodyMarker
}

type hookBodyMarker struct {
	protocol, event, phase string
}

var exampleMarkerRe = regexp.MustCompile(`^<!--\s*plugin-example:\s*(.*?)\s*-->$`)

func extractPythonBlocks(t *testing.T, topic, doc string) []docCodeBlock {
	t.Helper()
	lines := strings.Split(doc, "\n")
	var out []docCodeBlock
	lastNonBlank := ""
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.TrimSpace(l) != "```python" {
			if strings.TrimSpace(l) != "" {
				lastNonBlank = strings.TrimSpace(l)
			}
			continue
		}
		block := docCodeBlock{topic: topic, line: i + 1}
		if m := exampleMarkerRe.FindStringSubmatch(lastNonBlank); m != nil {
			f := strings.Fields(m[1])
			if len(f) < 3 || len(f) > 4 || f[0] != "hook-body" {
				t.Fatalf("%s:%d: unrecognized marker %q; want <!-- plugin-example: hook-body <protocol> <event> [<phase>] -->", topic, i, lastNonBlank)
			}
			block.hookBody = &hookBodyMarker{protocol: f[1], event: f[2]}
			if len(f) == 4 {
				block.hookBody.phase = f[3]
			}
		}
		var body []string
		closed := false
		for i++; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "```" {
				closed = true
				break
			}
			body = append(body, lines[i])
		}
		if !closed {
			t.Fatalf("%s:%d: unterminated ```python block", topic, block.line)
		}
		block.code = strings.Join(body, "\n") + "\n"
		out = append(out, block)
		lastNonBlank = "```"
	}
	return out
}

// script returns the Starlark source the test loads for b.
func (b docCodeBlock) script() string {
	if b.hookBody == nil {
		return b.code
	}
	var s strings.Builder
	s.WriteString("def _doc_fragment(msg, ctx):\n")
	for _, l := range strings.Split(strings.TrimRight(b.code, "\n"), "\n") {
		if strings.TrimSpace(l) == "" {
			s.WriteString("\n")
			continue
		}
		s.WriteString("    " + l + "\n")
	}
	s.WriteString("    return None\n\n")
	if b.hookBody.phase != "" {
		fmt.Fprintf(&s, "register_hook(%q, %q, _doc_fragment, phase=%q)\n", b.hookBody.protocol, b.hookBody.event, b.hookBody.phase)
	} else {
		fmt.Fprintf(&s, "register_hook(%q, %q, _doc_fragment)\n", b.hookBody.protocol, b.hookBody.event)
	}
	return s.String()
}

// exampleEventOrder is the order in which the test fires the events a
// block registers: request before response, stream start before data
// before end, so state an example stashes on an earlier event is visible
// to a later one.
var exampleEventOrder = []string{
	"connection.on_connect",
	"socks5.on_connect",
	"tls.on_handshake",
	"http.on_request",
	"http.on_response",
	"ws.on_upgrade",
	"ws.on_message",
	"ws.on_close",
	"grpc.on_start",
	"grpc.on_data",
	"grpc.on_end",
	"grpc-web.on_start",
	"grpc-web.on_data",
	"grpc-web.on_end",
	"sse.on_event",
	"raw.on_chunk",
	"connection.on_disconnect",
}

func TestPluginExamplesDoc_EventOrderCoversSurface(t *testing.T) {
	listed := map[string]bool{}
	for _, k := range exampleEventOrder {
		listed[k] = true
	}
	for _, r := range SurfaceEntries() {
		if !listed[r.Protocol+"."+r.Event] {
			t.Errorf("exampleEventOrder is missing surface entry %s.%s", r.Protocol, r.Event)
		}
	}
	if len(listed) != len(SurfaceEntries()) {
		t.Errorf("exampleEventOrder has %d entries, surface has %d", len(listed), len(SurfaceEntries()))
	}
}

const (
	exampleConnID   = "conn-doc-1"
	exampleStreamID = "stream-doc-1"
)

func exampleCtx() envelope.EnvelopeContext {
	return envelope.EnvelopeContext{
		ConnID:     exampleConnID,
		TargetHost: "api.example.com:443",
		TLS:        &envelope.TLSSnapshot{SNI: "api.example.com", ALPN: "http/1.1"},
	}
}

// exampleEnvelope returns a realistic envelope for a pipeline event.
func exampleEnvelope(t *testing.T, protocol, event string) *envelope.Envelope {
	t.Helper()
	env := &envelope.Envelope{
		StreamID: exampleStreamID,
		Context:  exampleCtx(),
	}
	reqBody := []byte(`{"user":"alice","action":"login"}`)
	reqHeaders := []envelope.KeyValue{
		{Name: "Host", Value: "api.example.com"},
		{Name: "User-Agent", Value: "example-client/1.0"},
		{Name: "Authorization", Value: "Bearer abc123"},
		{Name: "Cookie", Value: "session=xyz"},
		{Name: "X-Correlation-ID", Value: "corr-42"},
		{Name: "Content-Type", Value: "application/json"},
		{Name: "Content-Length", Value: fmt.Sprint(len(reqBody))},
	}
	switch protocol + "." + event {
	case "http.on_request":
		env.FlowID, env.Direction, env.Protocol = "flow-doc-req", envelope.Send, envelope.ProtocolHTTP
		m := &envelope.HTTPMessage{Method: "POST", Scheme: "https", Authority: "api.example.com", Path: "/api/login", Headers: reqHeaders, Body: reqBody}
		env.Message = m
		env.Raw = []byte("POST /api/login HTTP/1.1\r\n" + headerLines(reqHeaders) + "\r\n" + string(reqBody))
	case "http.on_response":
		body := []byte(`{"ok":true}`)
		h := []envelope.KeyValue{
			{Name: "Content-Type", Value: "application/json"},
			{Name: "Content-Length", Value: fmt.Sprint(len(body))},
		}
		env.FlowID, env.Direction, env.Protocol = "flow-doc-resp", envelope.Receive, envelope.ProtocolHTTP
		env.Message = &envelope.HTTPMessage{Status: 200, StatusReason: "OK", Headers: h, Body: body}
		env.Raw = []byte("HTTP/1.1 200 OK\r\n" + headerLines(h) + "\r\n" + string(body))
	case "ws.on_upgrade":
		h := []envelope.KeyValue{
			{Name: "Host", Value: "api.example.com"},
			{Name: "Upgrade", Value: "websocket"},
			{Name: "Connection", Value: "Upgrade"},
			{Name: "Sec-WebSocket-Key", Value: "dGhlIHNhbXBsZSBub25jZQ=="},
			{Name: "Sec-WebSocket-Version", Value: "13"},
			{Name: "Authorization", Value: "Bearer abc123"},
		}
		env.FlowID, env.Direction, env.Protocol = "flow-doc-upgrade", envelope.Send, envelope.ProtocolHTTP
		env.Message = &envelope.HTTPMessage{Method: "GET", Scheme: "https", Authority: "api.example.com", Path: "/ws", Headers: h}
		env.Raw = []byte("GET /ws HTTP/1.1\r\n" + headerLines(h) + "\r\n")
	case "ws.on_message":
		payload := []byte(`{"cmd":"FORBIDDEN_COMMAND"}`)
		env.FlowID, env.Direction, env.Protocol = "flow-doc-ws", envelope.Send, envelope.ProtocolWebSocket
		env.Message = &envelope.WSMessage{Opcode: envelope.WSText, Fin: true, Masked: true, Mask: [4]byte{1, 2, 3, 4}, Payload: payload}
		env.Raw = append([]byte{0x81, 0x80 | byte(len(payload)), 1, 2, 3, 4}, payload...)
	case "grpc.on_start", "grpc-web.on_start":
		md := []envelope.KeyValue{
			{Name: "authorization", Value: "Bearer abc123"},
			{Name: "x-correlation-id", Value: "corr-42"},
		}
		env.FlowID, env.Direction = "flow-doc-grpc-start", envelope.Send
		env.Protocol = envelope.Protocol(protocol)
		env.Message = &envelope.GRPCStartMessage{Service: "example.v1.Users", Method: "Get", Authority: "api.example.com", Scheme: "https", Path: "/example.v1.Users/Get", Metadata: md, ContentType: "application/grpc"}
	case "grpc.on_data", "grpc-web.on_data":
		payload := []byte{0x0a, 0x05, 'a', 'l', 'i', 'c', 'e'}
		env.FlowID, env.Direction = "flow-doc-grpc-data", envelope.Send
		env.Protocol = envelope.Protocol(protocol)
		env.Message = &envelope.GRPCDataMessage{Service: "example.v1.Users", Method: "Get", WireLength: uint32(len(payload)), Payload: payload}
		env.Raw = append([]byte{0, 0, 0, 0, byte(len(payload))}, payload...)
	case "sse.on_event":
		env.FlowID, env.Direction, env.Protocol = "flow-doc-sse", envelope.Receive, envelope.ProtocolSSE
		env.Message = &envelope.SSEMessage{Event: "update", Data: `{"n":1}`, ID: "1"}
		env.Raw = []byte("event: update\nid: 1\ndata: {\"n\":1}\n\n")
	case "raw.on_chunk":
		chunk := []byte("PING example\r\n")
		env.FlowID, env.Direction, env.Protocol = "flow-doc-raw", envelope.Send, envelope.ProtocolRaw
		env.Message = &envelope.RawMessage{Bytes: chunk}
		env.Raw = chunk
	default:
		t.Fatalf("no example envelope for pipeline event %s.%s", protocol, event)
	}
	return env
}

func headerLines(h []envelope.KeyValue) string {
	var s strings.Builder
	for _, kv := range h {
		s.WriteString(kv.Name + ": " + kv.Value + "\r\n")
	}
	return s.String()
}

// exampleLifecycle returns the envelope and frozen dict the producing
// Layer would pass for a lifecycle event.
func exampleLifecycle(t *testing.T, protocol, event string) (*envelope.Envelope, starlark.Value) {
	t.Helper()
	ctxOnly := &envelope.Envelope{Context: exampleCtx()}
	switch protocol + "." + event {
	case "connection.on_connect":
		return nil, BuildConnectionConnectDict(exampleConnID, "192.0.2.10:51234", "default")
	case "connection.on_disconnect":
		return nil, BuildConnectionDisconnectDict(exampleConnID, "192.0.2.10:51234", 1234)
	case "socks5.on_connect":
		return nil, BuildSOCKS5ConnectDict(exampleConnID, "192.0.2.10:51234", "api.example.com:443")
	case "tls.on_handshake":
		return ctxOnly, BuildTLSHandshakeDict("server", ctxOnly.Context.TLS)
	case "ws.on_close":
		m := &envelope.WSMessage{Opcode: envelope.WSClose, Fin: true, CloseCode: 1000, CloseReason: "bye"}
		env := exampleEnvelope(t, "ws", "on_message")
		env.Message = m
		return env, BuildWSCloseDict(m)
	case "grpc.on_end", "grpc-web.on_end":
		m := &envelope.GRPCEndMessage{Status: 0, Trailers: []envelope.KeyValue{{Name: "grpc-status", Value: "0"}}}
		env := &envelope.Envelope{StreamID: exampleStreamID, FlowID: "flow-doc-grpc-end", Direction: envelope.Receive, Protocol: envelope.Protocol(protocol), Context: exampleCtx(), Message: m}
		return env, BuildGRPCEndDict(m)
	}
	t.Fatalf("no example payload for lifecycle event %s.%s", protocol, event)
	return nil, nil
}

func TestPluginExamplesDoc_ExamplesLoadAndDoNotFailOpen(t *testing.T) {
	total := 0
	for _, topic := range exampleTopics {
		blocks := extractPythonBlocks(t, topic, readPluginHelpTopic(t, topic))
		if len(blocks) == 0 {
			t.Errorf("%s: no ```python blocks found", topic)
		}
		total += len(blocks)
		for _, b := range blocks {
			t.Run(fmt.Sprintf("%s:%d", strings.TrimSuffix(topic, ".md"), b.line), func(t *testing.T) {
				runDocExample(t, b)
			})
		}
	}
	if total == 0 {
		t.Fatal("no plugin examples checked")
	}
}

func runDocExample(t *testing.T, b docCodeBlock) {
	path := filepath.Join(t.TempDir(), "example.star")
	if err := os.WriteFile(path, []byte(b.script()), 0o600); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	e := NewEngine(logger)
	t.Cleanup(func() { _ = e.Close() })

	ctx := context.Background()
	err := e.LoadPlugins(ctx, []PluginConfig{{
		Name:    "doc_example",
		Path:    path,
		Vars:    exampleVars,
		OnError: string(OnErrorAbort),
	}})
	if err != nil {
		t.Fatalf("%s:%d: example does not load: %v\n--- script ---\n%s", b.topic, b.line, err, b.script())
	}
	info := e.Introspect()
	if len(info) != 1 {
		t.Fatalf("%s:%d: %d plugins loaded, want 1", b.topic, b.line, len(info))
	}
	if len(info[0].Registrations) == 0 {
		t.Fatalf("%s:%d: example registers no hook; a complete example must call register_hook, a hook body needs a <!-- plugin-example: hook-body ... --> marker", b.topic, b.line)
	}

	registered := map[string]bool{}
	for _, r := range info[0].Registrations {
		registered[r.Protocol+"."+r.Event] = true
	}
	for _, key := range exampleEventOrder {
		if !registered[key] {
			continue
		}
		protocol, event, _ := strings.Cut(key, ".")
		entry, ok := LookupEntry(protocol, event)
		if !ok {
			t.Fatalf("%s is not in the hook surface", key)
		}
		if entry.Phases == PhaseSupportNone {
			env, msg := exampleLifecycle(t, protocol, event)
			_, _ = e.FireLifecycle(ctx, protocol, event, env, msg)
			continue
		}
		env := exampleEnvelope(t, protocol, event)
	phases:
		for _, phase := range []Phase{PhasePrePipeline, PhasePostPipeline} {
			for _, hook := range e.Registry().Lookup(protocol, event, phase) {
				out, err := e.Dispatch(ctx, hook, env)
				if err != nil || out == nil || out.Action != ActionContinue {
					// DROP / RESPOND ends this message's chain, as in
					// the pipeline; this harness also stops at a refused
					// outcome or an error.
					break phases
				}
				if out.NewMessage != nil {
					env.Message = out.NewMessage
				}
				if out.NewRaw != nil {
					env.Raw = out.NewRaw
				}
			}
		}
	}

	stats := e.Introspect()[0].FailOpen
	if stats.Total != 0 {
		last := ""
		if stats.Last != nil {
			last = fmt.Sprintf("%s on %s.%s (%s): %s", stats.Last.Kind, stats.Last.Protocol, stats.Last.Event, stats.Last.Phase, stats.Last.Reason)
		}
		t.Errorf("%s:%d: example failed open %d time(s) %v; last: %s\n--- warnings ---\n%s--- script ---\n%s",
			b.topic, b.line, stats.Total, stats.ByKind, last, logs.String(), b.script())
	}
}
