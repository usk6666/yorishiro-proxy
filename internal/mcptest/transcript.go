package mcptest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

// MCP session transcripts (USK-1026, M49 P2).
//
// A transcript is a scripted MCP session: an ordered list of steps that
// call tools over JSON-RPC and drive traffic through the proxy. One file
// is both the input and the golden snapshot. The request side of each
// step is hand-written (placeholders such as <upstream> or <uuid:1>
// stand for live values); the response side is the normalized
// CallToolResult the server returned, written by an update run
// (MCPTEST_UPDATE_GOLDEN=1) and compared on every other run.
//
// The tool steps mirror a JSON-RPC tools/call exchange
// ({"method":"tools/call","params":{"name","arguments"}} and
// {"result":<CallToolResult>}) so a capture of a real, hand-driven
// session can later be converted into the same format.

// TranscriptFormatVersion is the format_version every transcript file
// carries.
const TranscriptFormatVersion = 1

// Transcript step kinds.
const (
	// TranscriptStepTool calls one MCP tool (tools/call). Its normalized
	// result is recorded.
	TranscriptStepTool = "tool"
	// TranscriptStepProxyHTTP sends raw HTTP/1.1 bytes to the proxy. With
	// Async set it runs in the background until the matching
	// await_proxy_http step; otherwise its response is recorded here.
	TranscriptStepProxyHTTP = "proxy_http"
	// TranscriptStepAwaitProxyHTTP waits for the async proxy_http step
	// named by Async and records its response.
	TranscriptStepAwaitProxyHTTP = "await_proxy_http"
	// TranscriptStepAwaitFlows polls until Count flows (optionally only
	// those of Origin) are complete with both raw dumps stored. Not
	// recorded.
	TranscriptStepAwaitFlows = "await_flows"
	// TranscriptStepAwaitHeld polls until Count entries (default 1) sit
	// in the intercept queue. Not recorded.
	TranscriptStepAwaitHeld = "await_held"
)

// Transcript is one session file.
type Transcript struct {
	FormatVersion int    `json:"format_version"`
	Session       string `json:"session"`
	Description   string `json:"description,omitempty"`
	// UpstreamCase names the DifferentialHTTP1Corpus response the plain
	// HTTP upstream answers every request with. Its address is pre-bound
	// to the placeholder <upstream>.
	UpstreamCase string           `json:"upstream_case"`
	Steps        []TranscriptStep `json:"steps"`
}

// TranscriptStep is one step of a session. Which fields apply depends on
// Kind.
type TranscriptStep struct {
	Kind string `json:"kind"`

	// Request is the tools/call request of a tool step.
	Request *TranscriptRequest `json:"request,omitempty"`
	// ExpectError marks a tool step whose error response ({"error": ...}
	// or a result with isError) is intended. An update run refuses to
	// write a golden with an error response on any other tool step: a
	// shifted <uuid:N> would otherwise bind a later request to the wrong
	// live id and bake the resulting error into the golden.
	ExpectError bool `json:"expect_error,omitempty"`

	// Proxy is the proxy address (a placeholder) of a proxy_http step.
	Proxy string `json:"proxy,omitempty"`
	// HTTP is the raw request of a proxy_http step.
	HTTP string `json:"http,omitempty"`
	// Async names a background proxy_http step and the await_proxy_http
	// step that collects it.
	Async string `json:"async,omitempty"`

	// Count is the number of flows / held entries an await step waits for.
	Count int `json:"count,omitempty"`
	// Origin restricts await_flows to one stream origin (proxy, resend,
	// fuzz).
	Origin string `json:"origin,omitempty"`

	// Response is the normalized response: {"result": <CallToolResult>}
	// or {"error": "<message>"} for a tool step, {"http": "<bytes>"} or
	// {"error": ...} for a proxy_http / await_proxy_http step. Empty in a
	// golden that has not been generated yet.
	Response json.RawMessage `json:"response,omitempty"`
}

// TranscriptRequest is a JSON-RPC tools/call request.
type TranscriptRequest struct {
	Method string                `json:"method"`
	Params TranscriptToolRequest `json:"params"`
}

// TranscriptToolRequest is the params object of tools/call.
type TranscriptToolRequest struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// recorded reports whether a step of this kind carries a response.
func (s TranscriptStep) recorded() bool {
	switch s.Kind {
	case TranscriptStepTool, TranscriptStepAwaitProxyHTTP:
		return true
	case TranscriptStepProxyHTTP:
		return s.Async == ""
	}
	return false
}

// LoadTranscript reads and validates a transcript file.
func LoadTranscript(path string) (*Transcript, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read transcript: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var tr Transcript
	if err := dec.Decode(&tr); err != nil {
		return nil, fmt.Errorf("decode transcript %s: %w", path, err)
	}
	if tr.FormatVersion != TranscriptFormatVersion {
		return nil, fmt.Errorf("transcript %s: format_version %d, want %d", path, tr.FormatVersion, TranscriptFormatVersion)
	}
	for i, s := range tr.Steps {
		if err := s.validate(); err != nil {
			return nil, fmt.Errorf("transcript %s: step %d: %w", path, i, err)
		}
	}
	return &tr, nil
}

func (s TranscriptStep) validate() error {
	if s.ExpectError && s.Kind != TranscriptStepTool {
		return fmt.Errorf("expect_error applies only to tool steps, not %q", s.Kind)
	}
	switch s.Kind {
	case TranscriptStepTool:
		if s.Request == nil || s.Request.Method != "tools/call" || s.Request.Params.Name == "" {
			return fmt.Errorf("tool step needs request {method: tools/call, params.name}")
		}
	case TranscriptStepProxyHTTP:
		if s.Proxy == "" || s.HTTP == "" {
			return fmt.Errorf("proxy_http step needs proxy and http")
		}
	case TranscriptStepAwaitProxyHTTP:
		if s.Async == "" {
			return fmt.Errorf("await_proxy_http step needs async")
		}
	case TranscriptStepAwaitFlows:
		if s.Count <= 0 {
			return fmt.Errorf("await_flows step needs count > 0")
		}
	case TranscriptStepAwaitHeld:
	default:
		return fmt.Errorf("unknown step kind %q", s.Kind)
	}
	return nil
}

// MarshalTranscript renders tr as the golden file format: 2-space
// indented JSON with placeholders left unescaped, ending in a newline.
func MarshalTranscript(tr *Transcript) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(tr); err != nil {
		return nil, fmt.Errorf("encode transcript: %w", err)
	}
	return buf.Bytes(), nil
}
