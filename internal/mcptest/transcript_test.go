package mcptest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Unit tests for the transcript normalizer, binder, comparison and golden
// writer (USK-1026). Fixtures follow the shapes of the real tool output:
// query(flows) rows (internal/mcp/query_tool.go: id, conn_id, timestamp,
// duration_ms, url, conn_info.client_addr) wrapped in the CallToolResult
// the go-sdk marshals ({"content":[{"type":"text","text":...}],
// "structuredContent":...}).

// transcriptTestToolResult marshals a CallToolResult carrying text as its
// only text content and structured as its structured content.
func transcriptTestToolResult(t *testing.T, text string, structured any) json.RawMessage {
	t.Helper()
	res := map[string]any{
		"content": []any{map[string]any{"type": "text", "text": text}},
	}
	if structured != nil {
		res["structuredContent"] = structured
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	return b
}

type transcriptTestLive struct {
	upstream   string
	client     string
	flowID     string
	connID     string
	timestamp  string
	durationMs int
}

// transcriptTestFlows is a query(flows) result for two flows sharing a
// connection.
func transcriptTestFlows(t *testing.T, l transcriptTestLive) json.RawMessage {
	t.Helper()
	flows := map[string]any{
		"count": 2,
		"flows": []any{
			map[string]any{
				"id":          l.flowID,
				"conn_id":     l.connID,
				"protocol":    "http",
				"state":       "complete",
				"timestamp":   l.timestamp,
				"duration_ms": l.durationMs,
				"url":         "http://" + l.upstream + "/transcript/capture",
				"conn_info":   map[string]any{"client_addr": l.client},
			},
			map[string]any{
				"id":        "0f0e0d0c-0b0a-4908-8706-050403020100",
				"conn_id":   l.connID,
				"protocol":  "http",
				"timestamp": l.timestamp,
			},
		},
	}
	text, err := json.Marshal(flows)
	if err != nil {
		t.Fatalf("marshal flows: %v", err)
	}
	return transcriptTestToolResult(t, string(text), nil)
}

func transcriptTestNormalize(t *testing.T, upstream string, raw json.RawMessage) map[string]any {
	t.Helper()
	b := newTranscriptBinder()
	b.prebind("<upstream>", upstream)
	out, err := b.normalizeToolResult(raw)
	if err != nil {
		t.Fatalf("normalizeToolResult: %v", err)
	}
	return transcriptTestDecode(t, out)
}

func transcriptTestDecode(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return m
}

// transcriptTestTextJSON returns content[0].text_json of a normalized
// result.
func transcriptTestTextJSON(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	content, _ := m["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("normalized result has no content: %v", m)
	}
	c0, _ := content[0].(map[string]any)
	tj, ok := c0["text_json"].(map[string]any)
	if !ok {
		t.Fatalf("content[0] has no text_json object: %v", c0)
	}
	return tj
}

// T1
func TestNormalizeToolResult_VolatileValuesNormalizeIdentically(t *testing.T) {
	a := transcriptTestLive{
		upstream: "127.0.0.1:41001", client: "127.0.0.1:52001",
		flowID: "6ba7b810-9dad-41d1-80b4-00c04fd430c8", connID: "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
		timestamp: "2026-12-01T10:00:00.123456789+09:00", durationMs: 3,
	}
	b := transcriptTestLive{
		upstream: "127.0.0.1:39999", client: "[::1]:60123",
		flowID: "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", connID: "f47ac10b-58cc-4372-a567-0e02b2c3d479",
		timestamp: "2026-12-02T01:02:03Z", durationMs: 1234,
	}
	gotA := transcriptTestNormalize(t, a.upstream, transcriptTestFlows(t, a))
	gotB := transcriptTestNormalize(t, b.upstream, transcriptTestFlows(t, b))

	ja, _ := json.Marshal(gotA)
	jb, _ := json.Marshal(gotB)
	if !bytes.Equal(ja, jb) {
		t.Fatalf("normalized results differ:\n a=%s\n b=%s", ja, jb)
	}

	flows, _ := transcriptTestTextJSON(t, gotA)["flows"].([]any)
	if len(flows) != 2 {
		t.Fatalf("flows = %v, want 2 rows", flows)
	}
	f0, _ := flows[0].(map[string]any)
	f1, _ := flows[1].(map[string]any)
	// Sorted-key walk: conn_id is seen before id, conn_info.client_addr is
	// the first unbound address, and the second row reuses conn_id.
	want := map[string]any{
		"conn_id": "<uuid:1>",
		"id":      "<uuid:2>",
		"url":     "http://<upstream>/transcript/capture",
	}
	for k, v := range want {
		if f0[k] != v {
			t.Errorf("flows[0].%s = %v, want %v", k, f0[k], v)
		}
	}
	if ci, _ := f0["conn_info"].(map[string]any); ci["client_addr"] != "<addr:1>" {
		t.Errorf("flows[0].conn_info.client_addr = %v, want <addr:1>", ci["client_addr"])
	}
	if f1["conn_id"] != "<uuid:1>" || f1["id"] != "<uuid:3>" {
		t.Errorf("flows[1] conn_id/id = %v/%v, want <uuid:1>/<uuid:3>", f1["conn_id"], f1["id"])
	}
}

// T2
func TestNormalizeToolResult_KeyRules(t *testing.T) {
	structured := map[string]any{
		"timeout_ms":         30000,
		"request_timeout_ms": 5000,
		"peek_timeout_ms":    0,
		"duration_ms":        17,
		"send_ms":            3,
		"held_at":            "2026-12-01T00:00:00Z",
		"timing_ms":          map[string]any{"min": 1.5, "max": 9},
		"status_code":        200,
	}
	m := transcriptTestNormalize(t, "127.0.0.1:41001", transcriptTestToolResult(t, "ok", structured))
	sc, _ := m["structuredContent"].(map[string]any)
	if sc == nil {
		t.Fatalf("no structuredContent in %v", m)
	}
	want := map[string]any{
		"timeout_ms":         json.Number("30000"),
		"request_timeout_ms": json.Number("5000"),
		"peek_timeout_ms":    json.Number("0"),
		"status_code":        json.Number("200"),
		"duration_ms":        "<number>",
		"send_ms":            "<number>",
		"held_at":            "<string>",
		"timing_ms":          "<object>",
	}
	for k, v := range want {
		if sc[k] != v {
			t.Errorf("structuredContent.%s = %#v, want %#v", k, sc[k], v)
		}
	}
}

// T3: the request bytes are differential Case 1's shape (a bodyless
// absolute-form GET with Host).
func TestNormalizeToolResult_Base64RawFields(t *testing.T) {
	const up = "127.0.0.1:41001"
	req := "GET http://" + up + "/differential/gzip HTTP/1.1\r\nHost: " + up + "\r\n\r\n"
	binary := []byte{0x1f, 0x8b, 0x08, 0x00, 0xff, 0xfe}
	structured := map[string]any{
		"raw_request": base64.StdEncoding.EncodeToString([]byte(req)),
		"raw_bytes":   base64.StdEncoding.EncodeToString(binary),
	}
	m := transcriptTestNormalize(t, up, transcriptTestToolResult(t, "x", structured))
	sc, _ := m["structuredContent"].(map[string]any)

	rr, ok := sc["raw_request"].(map[string]any)
	if !ok {
		t.Fatalf("raw_request = %#v, want {base64_text: ...}", sc["raw_request"])
	}
	wantText := "GET http://<upstream>/differential/gzip HTTP/1.1\r\nHost: <upstream>\r\n\r\n"
	if rr["base64_text"] != wantText {
		t.Errorf("raw_request.base64_text = %q, want %q", rr["base64_text"], wantText)
	}
	if got := sc["raw_bytes"]; got != base64.StdEncoding.EncodeToString(binary) {
		t.Errorf("non-UTF-8 raw_bytes = %#v, want the base64 left as is", got)
	}
}

// The intercept queue sends UTF-8 raw bytes as text with
// raw_bytes_encoding "text" (internal/mcp/query_tool.go encodeBody); the
// live port inside must still be normalized.
func TestNormalizeToolResult_TextEncodedRawBytes(t *testing.T) {
	const up = "127.0.0.1:41001"
	// "abcd" is valid base64 too; the encoding field decides.
	structured := map[string]any{
		"items": []any{
			map[string]any{
				"raw_bytes":          "GET http://" + up + "/transcript/held HTTP/1.1\r\nHost: " + up + "\r\n\r\n",
				"raw_bytes_encoding": "text",
			},
			map[string]any{"raw_bytes": "abcd", "raw_bytes_encoding": "text"},
		},
	}
	m := transcriptTestNormalize(t, up, transcriptTestToolResult(t, "x", structured))
	items := m["structuredContent"].(map[string]any)["items"].([]any)
	want := "GET http://<upstream>/transcript/held HTTP/1.1\r\nHost: <upstream>\r\n\r\n"
	if got := items[0].(map[string]any)["raw_bytes"]; got != want {
		t.Errorf("text raw_bytes = %#v, want %q", got, want)
	}
	if got := items[1].(map[string]any)["raw_bytes"]; got != "abcd" {
		t.Errorf("text raw_bytes that is also valid base64 = %#v, want %q kept as text", got, "abcd")
	}
}

// T4
func TestNormalizeToolResult_TextContent(t *testing.T) {
	jsonText := transcriptTestNormalize(t, "127.0.0.1:41001",
		transcriptTestToolResult(t, `{"b":1,"a":[3,1,2]}`, nil))
	tj := transcriptTestTextJSON(t, jsonText)
	if tj["b"] != json.Number("1") {
		t.Errorf("text_json.b = %#v, want json.Number 1", tj["b"])
	}
	if arr, _ := tj["a"].([]any); len(arr) != 3 || arr[0] != json.Number("3") {
		t.Errorf("text_json.a = %#v, want [3 1 2] in order", tj["a"])
	}
	c0 := jsonText["content"].([]any)[0].(map[string]any)
	if _, has := c0["text"]; has {
		t.Errorf("content[0] keeps text next to text_json: %v", c0)
	}

	plain := transcriptTestNormalize(t, "127.0.0.1:41001",
		transcriptTestToolResult(t, "proxy started on 127.0.0.1:41001", nil))
	p0 := plain["content"].([]any)[0].(map[string]any)
	if p0["text"] != "proxy started on <upstream>" {
		t.Errorf("plain content[0].text = %#v, want normalized plain text", p0["text"])
	}
	if _, has := p0["text_json"]; has {
		t.Errorf("plain text got text_json: %v", p0)
	}
}

// T5
func TestTranscriptBinder_Denormalize(t *testing.T) {
	const (
		up   = "127.0.0.1:41001"
		uuid = "6ba7b810-9dad-41d1-80b4-00c04fd430c8"
	)
	b := newTranscriptBinder()
	b.prebind("<upstream>", up)
	if got := b.normalizeString("id " + uuid); got != "id <uuid:1>" {
		t.Fatalf("normalizeString = %q, want %q", got, "id <uuid:1>")
	}

	got, err := b.denormalize("GET http://<upstream>/x?id=<uuid:1>")
	if err != nil {
		t.Fatalf("denormalize: %v", err)
	}
	if want := "GET http://" + up + "/x?id=" + uuid; got != want {
		t.Errorf("denormalize = %q, want %q", got, want)
	}

	raw, err := b.denormalizeJSON(json.RawMessage(`{"id":"<uuid:1>","n":1,"list":["<upstream>"]}`))
	if err != nil {
		t.Fatalf("denormalizeJSON: %v", err)
	}
	m := transcriptTestDecode(t, raw)
	if m["id"] != uuid || m["n"] != json.Number("1") {
		t.Errorf("denormalizeJSON = %s, want id=%s n=1", raw, uuid)
	}
	if l, _ := m["list"].([]any); len(l) != 1 || l[0] != up {
		t.Errorf("denormalizeJSON list = %v, want [%s]", m["list"], up)
	}

	if _, err := b.denormalize("id=<uuid:2>"); err == nil {
		t.Errorf("denormalize of an unbound <uuid:2> returned no error")
	}
	if _, err := b.denormalizeJSON(json.RawMessage(`{"a":"<addr:1>"}`)); err == nil {
		t.Errorf("denormalizeJSON of an unbound <addr:1> returned no error")
	}
}

func transcriptTestOneStep(response string) *Transcript {
	return &Transcript{
		FormatVersion: TranscriptFormatVersion,
		Session:       "t",
		Steps: []TranscriptStep{
			{Kind: TranscriptStepAwaitHeld},
			{
				Kind: TranscriptStepTool,
				Request: &TranscriptRequest{Method: "tools/call", Params: TranscriptToolRequest{
					Name: "query", Arguments: json.RawMessage(`{"resource":"flows"}`),
				}},
				Response: json.RawMessage(response),
			},
		},
	}
}

// T6
func TestCompareTranscripts(t *testing.T) {
	want := transcriptTestOneStep(`{"result":{"content":[{"type":"text","text_json":{"a":1,"b":"x"}}]}}`)

	if ms := CompareTranscripts(want, transcriptTestOneStep(string(want.Steps[1].Response))); len(ms) != 0 {
		t.Errorf("identical transcripts: mismatches %+v, want none", ms)
	}

	got := transcriptTestOneStep(`{"result":{"content":[{"type":"text","text_json":{"a":1,"b":"y"}}]}}`)
	ms := CompareTranscripts(want, got)
	if len(ms) != 1 {
		t.Fatalf("mismatches = %+v, want exactly 1", ms)
	}
	m := ms[0]
	if m.Step != 1 || m.Path != "response.result.content[0].text_json.b" || m.Want != `"x"` || m.Got != `"y"` {
		t.Errorf("mismatch = %+v, want step 1 path response.result.content[0].text_json.b want \"x\" got \"y\"", m)
	}

	missing := transcriptTestOneStep("")
	ms = CompareTranscripts(missing, got)
	if len(ms) != 1 || ms[0].Step != 1 || !strings.Contains(ms[0].Want, transcriptUpdateEnv) {
		t.Errorf("golden without a response: mismatches %+v, want one naming %s", ms, transcriptUpdateEnv)
	}
}

func TestTranscriptLineDiff(t *testing.T) {
	got := transcriptLineDiff("a\nb\nc", "a\nB\nc\nd")
	want := "- b\n+ B\n+ d\n"
	if got != want {
		t.Errorf("transcriptLineDiff = %q, want %q", got, want)
	}
	if got := transcriptLineDiff("same\n", "same\n"); got != "" {
		t.Errorf("transcriptLineDiff(equal) = %q, want empty", got)
	}
}

// T10
func TestMaybeWriteTranscriptGolden(t *testing.T) {
	first := []byte("{\"format_version\": 1}\n")
	other := []byte("{\"format_version\": 2}\n")

	t.Run("no_env_no_write", func(t *testing.T) {
		t.Setenv(transcriptUpdateEnv, "")
		path := filepath.Join(t.TempDir(), "g.json")
		written, err := maybeWriteTranscriptGolden(path, first, first)
		if err != nil || written {
			t.Errorf("written=%v err=%v, want false <nil>", written, err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("golden exists without %s (stat err %v)", transcriptUpdateEnv, err)
		}
	})
	t.Run("env_agreeing_runs_write", func(t *testing.T) {
		t.Setenv(transcriptUpdateEnv, "1")
		path := filepath.Join(t.TempDir(), "g.json")
		written, err := maybeWriteTranscriptGolden(path, first, first)
		if err != nil || !written {
			t.Fatalf("written=%v err=%v, want true <nil>", written, err)
		}
		b, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(b, first) {
			t.Errorf("golden = %q (err %v), want %q", b, err, first)
		}
	})
	t.Run("env_disagreeing_runs_refuse", func(t *testing.T) {
		t.Setenv(transcriptUpdateEnv, "1")
		path := filepath.Join(t.TempDir(), "g.json")
		written, err := maybeWriteTranscriptGolden(path, first, other)
		if err == nil || written {
			t.Errorf("written=%v err=%v, want false and an error", written, err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("golden written although the runs disagree (stat err %v)", err)
		}
	})
}

// transcriptTestErrorGolden renders a one-tool-step golden whose
// response is resp, with expect_error set when expectError is true.
func transcriptTestErrorGolden(resp string, expectError bool) []byte {
	expect := ""
	if expectError {
		expect = `"expect_error": true, `
	}
	return []byte(`{"format_version": 1, "session": "s", "upstream_case": "c", "steps": [` +
		`{"kind": "tool", ` + expect + `"request": {"method": "tools/call", "params": {"name": "query"}}, "response": ` + resp + `}]}` + "\n")
}

// F-1 (PR review): an update run must not bake an unexpected error
// response into a golden. A positional <uuid:N> that shifted binds a
// later request to the wrong live id; both runs agree on the resulting
// error, so agreement alone does not catch it.
func TestMaybeWriteTranscriptGolden_ErrorResponses(t *testing.T) {
	cases := []struct {
		name      string
		golden    []byte
		wantWrite bool
	}{
		{"tool_is_error_refused", transcriptTestErrorGolden(`{"result": {"content": [], "isError": true}}`, false), false},
		{"jsonrpc_error_refused", transcriptTestErrorGolden(`{"error": "invalid params"}`, false), false},
		{"tool_is_error_expected_writes", transcriptTestErrorGolden(`{"result": {"content": [], "isError": true}}`, true), true},
		{"jsonrpc_error_expected_writes", transcriptTestErrorGolden(`{"error": "invalid params"}`, true), true},
		{"tool_success_writes", transcriptTestErrorGolden(`{"result": {"content": [], "isError": false}}`, false), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(transcriptUpdateEnv, "1")
			path := filepath.Join(t.TempDir(), "g.json")
			written, err := maybeWriteTranscriptGolden(path, tc.golden, tc.golden)
			_, statErr := os.Stat(path)
			if tc.wantWrite {
				if err != nil || !written || statErr != nil {
					t.Errorf("written=%v err=%v stat=%v, want the golden written", written, err, statErr)
				}
				return
			}
			if err == nil || written {
				t.Errorf("written=%v err=%v, want false and an error", written, err)
			}
			if err != nil && !strings.Contains(err.Error(), "expect_error") {
				t.Errorf("err = %v, want it to name expect_error", err)
			}
			if !os.IsNotExist(statErr) {
				t.Errorf("golden written although a tool step returned an unexpected error (stat err %v)", statErr)
			}
		})
	}
}

func TestLoadTranscript_ExpectError(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(ok, transcriptTestErrorGolden(`{"error": "x"}`, true), 0o644); err != nil {
		t.Fatal(err)
	}
	tr, err := LoadTranscript(ok)
	if err != nil {
		t.Fatalf("LoadTranscript(tool step with expect_error): %v", err)
	}
	// The flag survives a load / marshal round trip, so an update run
	// keeps it in the rewritten golden.
	out, err := MarshalTranscript(tr)
	if err != nil || !bytes.Contains(out, []byte(`"expect_error": true`)) {
		t.Errorf("MarshalTranscript = %s (err %v), want expect_error kept", out, err)
	}

	bad := filepath.Join(dir, "bad.json")
	src := `{"format_version": 1, "session": "s", "upstream_case": "c", "steps": [{"kind": "await_held", "expect_error": true}]}`
	if err := os.WriteFile(bad, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTranscript(bad); err == nil || !strings.Contains(err.Error(), "expect_error") {
		t.Errorf("LoadTranscript(await_held with expect_error) err = %v, want one naming expect_error", err)
	}
}
