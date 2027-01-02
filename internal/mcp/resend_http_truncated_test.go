package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

// USK-1400: a send Flow whose request body was cut at record time
// (Flow.BodyTruncated, max_record_body_size) is resent / fuzzed with the
// recorded body, a Content-Length that matches it, and a warning in the
// MCP result. A whole-body override suppresses the warning.
//
// Fixtures are produced by the real recorder: pipeline.NewRecordStep with
// WithMaxBodySize(truncCap) records a Send envelope whose body is longer
// than the cap (internal/pipeline/record_step.go projectHTTPBody /
// projectRawBytes). truncCap is larger than the request head so the
// recorded RawBytes still hold the complete header section.

const (
	truncCap     = 100
	truncFullLen = 200
)

func truncFullBody() []byte {
	return bytes.Repeat([]byte("b"), truncFullLen)
}

// recordTruncatedH1Send records an HTTP/1.x POST to up with
// Content-Length 200 through a RecordStep capped at truncCap and returns
// the stream id. The recorded Flow.Body is the first truncCap bytes.
func recordTruncatedH1Send(t *testing.T, store flow.Store, up string) string {
	t.Helper()
	body := truncFullBody()
	head := "POST /t HTTP/1.1\r\n" +
		"Host: " + up + "\r\n" +
		"X-F: f\r\n" +
		"Content-Length: " + strconv.Itoa(truncFullLen) + "\r\n" +
		"\r\n"
	if len(head) >= truncCap {
		t.Fatalf("fixture head is %d bytes; must be under the %d-byte cap", len(head), truncCap)
	}
	id := "usk1400-" + uuid.NewString()
	env := &envelope.Envelope{
		StreamID: id, FlowID: id + "-send", Sequence: 0,
		Direction: envelope.Send, Protocol: envelope.ProtocolHTTP,
		Raw: append([]byte(head), body...),
		Message: &envelope.HTTPMessage{
			Method: "POST", Scheme: "http", Authority: up, Path: "/t",
			HTTPVersion: "http/1.1",
			Headers: []envelope.KeyValue{
				{Name: "Host", Value: up},
				{Name: "X-F", Value: "f"},
				{Name: "Content-Length", Value: strconv.Itoa(truncFullLen)},
			},
			Body: body,
		},
	}
	recordTruncated(t, store, env)
	return id
}

// recordTruncatedH2Send records an h2 POST with content-length 200
// through a RecordStep capped at truncCap and returns the stream id.
func recordTruncatedH2Send(t *testing.T, store flow.Store) string {
	t.Helper()
	id := "usk1400-h2-" + uuid.NewString()
	env := &envelope.Envelope{
		StreamID: id, FlowID: id + "-send", Sequence: 0,
		Direction: envelope.Send, Protocol: envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "POST", Scheme: "https", Authority: "example.com", Path: "/h2",
			HTTPVersion: "h2",
			Headers: []envelope.KeyValue{
				{Name: "content-type", Value: "text/plain"},
				{Name: "content-length", Value: strconv.Itoa(truncFullLen)},
				{Name: "x-z", Value: "z"},
			},
			Body: truncFullBody(),
		},
	}
	recordTruncated(t, store, env)
	return id
}

func recordTruncated(t *testing.T, store flow.Store, env *envelope.Envelope) {
	t.Helper()
	p := pipeline.New(pipeline.NewRecordStep(store, testutil.DiscardLogger(), pipeline.WithMaxBodySize(truncCap)))
	if _, action, _ := p.Run(context.Background(), env); action == pipeline.Drop {
		t.Fatalf("record pipeline dropped envelope %s", env.FlowID)
	}
	flows, err := store.GetFlows(context.Background(), env.StreamID, flow.FlowListOptions{Direction: "send"})
	if err != nil || len(flows) == 0 {
		t.Fatalf("GetFlows(%s): %v (n=%d)", env.StreamID, err, len(flows))
	}
	if !flows[0].BodyTruncated || len(flows[0].Body) != truncCap {
		t.Fatalf("fixture: BodyTruncated=%v len(Body)=%d, want true / %d", flows[0].BodyTruncated, len(flows[0].Body), truncCap)
	}
}

// parsedTruncHit parses a captured request and returns its
// Content-Length values and body.
func parsedTruncHit(t *testing.T, b []byte) ([]string, []byte) {
	t.Helper()
	head, body, ok := bytes.Cut(b, []byte("\r\n\r\n"))
	if !ok {
		t.Fatalf("captured request has no header terminator: %q", b)
	}
	req, err := parser.ParseRequest(bufio.NewReader(bytes.NewReader(append(append([]byte(nil), head...), "\r\n\r\n"...))))
	if err != nil {
		t.Fatalf("parse captured request: %v (%q)", err, b)
	}
	var cls []string
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "Content-Length") {
			cls = append(cls, h.Value)
		}
	}
	return cls, body
}

// truncWarnings returns the USK-1400 truncation warnings in warnings. A
// flow_id resend also carries the USK-1064 dial-provenance note, which is
// not what these tests are about.
func truncWarnings(warnings []string) []string {
	var out []string
	for _, w := range warnings {
		if strings.Contains(w, resendHTTPTruncatedWarningPrefix) {
			out = append(out, w)
		}
	}
	return out
}

func assertOneTruncWarning(t *testing.T, warnings []string, mustContain ...string) {
	t.Helper()
	trunc := truncWarnings(warnings)
	if len(trunc) != 1 {
		t.Fatalf("warnings = %q, want exactly one truncation warning", warnings)
	}
	for _, s := range mustContain {
		if !strings.Contains(trunc[0], s) {
			t.Errorf("warning %q does not contain %q", trunc[0], s)
		}
	}
}

// Test Plan row 1: flow_id resend of a truncated HTTP/1.x flow (replay
// path) sends the 100 recorded bytes with Content-Length 100 and warns.
func TestResendHTTP_TruncatedFlowWarnsAndAlignsCL(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	id := recordTruncatedH1Send(t, store, up)

	out := mustResendOK(t, cs, map[string]any{"flow_id": id})
	cls, body := parsedTruncHit(t, waitReplayHit(t, hits))
	if len(cls) != 1 || cls[0] != strconv.Itoa(truncCap) {
		t.Errorf("Content-Length = %q, want [%d]", cls, truncCap)
	}
	if !bytes.Equal(body, truncFullBody()[:truncCap]) {
		t.Errorf("body = %d bytes %q, want the %d recorded bytes", len(body), body, truncCap)
	}
	assertOneTruncWarning(t, out.Warnings, id)
}

// Test Plan row 2: explicit headers carrying the original Content-Length
// are the operator's wire plan — not rewritten — but the warning still
// appears and says the length was not adjusted.
func TestBuildResendHTTPEnvelope_TruncatedExplicitHeadersNotAdjusted(t *testing.T) {
	store := newTestStore(t)
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	id := recordTruncatedH1Send(t, store, "127.0.0.1:9")

	env, meta, err := s.buildResendHTTPEnvelopeCore(context.Background(), &resendHTTPInput{
		FlowID: id,
		Headers: []headerKV{
			{Name: "Host", Value: "127.0.0.1:9"},
			{Name: "Content-Length", Value: strconv.Itoa(truncFullLen)},
		},
	}, true)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	msg := env.Message.(*envelope.HTTPMessage)
	if got := msg.Headers[1]; got.Name != "Content-Length" || got.Value != strconv.Itoa(truncFullLen) {
		t.Errorf("explicit Content-Length = %+v, want it sent as given (%d)", got, truncFullLen)
	}
	if len(msg.Body) != truncCap {
		t.Errorf("body = %d bytes, want the %d recorded bytes", len(msg.Body), truncCap)
	}
	assertOneTruncWarning(t, meta.Warnings, "not adjusted")
}

// Test Plan row 3: an h2 truncated flow's synthetic envelope carries
// content-length == len(body), in place with its lowercase name, and the
// meta reports the truncation.
func TestBuildResendHTTPEnvelope_TruncatedH2AlignsContentLength(t *testing.T) {
	store := newTestStore(t)
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	id := recordTruncatedH2Send(t, store)

	env, meta, err := s.buildResendHTTPEnvelopeWithMeta(context.Background(), &resendHTTPInput{FlowID: id})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	msg := env.Message.(*envelope.HTTPMessage)
	var cl []envelope.KeyValue
	for _, kv := range msg.Headers {
		if strings.EqualFold(kv.Name, "content-length") {
			cl = append(cl, kv)
		}
	}
	if len(cl) != 1 || cl[0].Name != "content-length" || cl[0].Value != strconv.Itoa(truncCap) {
		t.Errorf("content-length headers = %+v, want one lowercase content-length: %d", cl, truncCap)
	}
	if len(msg.Body) != truncCap {
		t.Errorf("body = %d bytes, want %d", len(msg.Body), truncCap)
	}
	assertOneTruncWarning(t, meta.Warnings, id)
}

// callTruncFuzz issues fuzz_http and decodes its result plus the raw
// JSON text.
func callTruncFuzz(t *testing.T, cs *gomcp.ClientSession, args map[string]any) (fuzzHTTPResult, string) {
	t.Helper()
	if _, ok := args["timeout_ms"]; !ok {
		args["timeout_ms"] = 5000
	}
	res, err := cs.CallTool(context.Background(), &gomcp.CallToolParams{Name: "fuzz_http", Arguments: args})
	if err != nil {
		t.Fatalf("CallTool fuzz_http: %v", err)
	}
	text := extractTextContent(res)
	if res.IsError {
		t.Fatalf("fuzz_http failed: %s", text)
	}
	var out fuzzHTTPResult
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode fuzz_http result: %v (%s)", err, text)
	}
	return out, text
}

// Test Plan row 4: fuzz_http on a truncated HTTP/1.x flow sends every
// variant with the recorded bytes and a matching Content-Length; the
// result carries one warning.
func TestFuzzHTTP_TruncatedFlowWarnsAndAlignsCL(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	id := recordTruncatedH1Send(t, store, up)

	out, _ := callTruncFuzz(t, cs, map[string]any{
		"flow_id":   id,
		"positions": []map[string]any{{"path": "headers[1].value", "payloads": []string{"p1", "p2"}}},
	})
	for i := 0; i < 2; i++ {
		cls, body := parsedTruncHit(t, waitReplayHit(t, hits))
		if len(cls) != 1 || cls[0] != strconv.Itoa(truncCap) {
			t.Errorf("variant %d Content-Length = %q, want [%d]", i, cls, truncCap)
		}
		if len(body) != truncCap {
			t.Errorf("variant %d body = %d bytes, want %d", i, len(body), truncCap)
		}
	}
	assertOneTruncWarning(t, out.Warnings, id)
}

// Test Plan row 5: a whole-body override is not the truncated recording,
// so no warning — resend sends the override with its own length, and a
// fuzz `body` position replaces the body in every variant.
func TestResendHTTP_TruncatedBodyOverrideNoWarning(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	id := recordTruncatedH1Send(t, store, up)

	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{name: "body", args: map[string]any{"flow_id": id, "body": "x"}, want: "x"},
		{name: "body_set empty", args: map[string]any{"flow_id": id, "body": "", "body_set": true}, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := mustResendOK(t, cs, tc.args)
			cls, body := parsedTruncHit(t, waitReplayHit(t, hits))
			if string(body) != tc.want {
				t.Errorf("body = %q, want %q", body, tc.want)
			}
			if len(cls) != 1 || cls[0] != strconv.Itoa(len(tc.want)) {
				t.Errorf("Content-Length = %q, want [%d]", cls, len(tc.want))
			}
			if trunc := truncWarnings(out.Warnings); len(trunc) != 0 {
				t.Errorf("warnings = %q, want no truncation warning for a whole-body override", out.Warnings)
			}
		})
	}

	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	plan, err := s.buildFuzzHTTPPlan(context.Background(), &fuzzHTTPInput{
		FlowID:    id,
		Positions: []fuzzHTTPPosition{{Path: "body", Payloads: []string{"x"}}},
	})
	if err != nil {
		t.Fatalf("buildFuzzHTTPPlan: %v", err)
	}
	if trunc := truncWarnings(plan.warnings); len(trunc) != 0 {
		t.Errorf("fuzz plan warnings = %q, want no truncation warning with a body position", plan.warnings)
	}
}

// Test Plan row 6: body_patches edit the truncated recording, so the
// warning stays and Content-Length follows the patched length.
func TestResendHTTP_TruncatedBodyPatchesStillWarn(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	id := recordTruncatedH1Send(t, store, up)

	out := mustResendOK(t, cs, map[string]any{
		"flow_id":      id,
		"body_patches": []map[string]any{{"regex": "^bbbb", "replace": "PATCHED-"}},
	})
	cls, body := parsedTruncHit(t, waitReplayHit(t, hits))
	wantBody := "PATCHED-" + strings.Repeat("b", truncCap-4)
	if string(body) != wantBody {
		t.Errorf("body = %q, want %q", body, wantBody)
	}
	if len(cls) != 1 || cls[0] != strconv.Itoa(len(wantBody)) {
		t.Errorf("Content-Length = %q, want [%d]", cls, len(wantBody))
	}
	assertOneTruncWarning(t, out.Warnings, id)
}

// Test Plan row 7: a flow that was not truncated gets no `warnings` key
// from resend_http or fuzz_http. override_host pins the dial so that the
// USK-1064 dial-provenance note (flow_id without override_host) is not
// what is being measured.
func TestResendHTTP_NotTruncatedNoWarnings(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	id := seedReplayFlow(t, store, replaySeed{raw: replayCase2(up), version: "http/1.1", body: []byte(`{"k":"v","n":1}`)})

	res, _ := callReplayResend(t, cs, map[string]any{"flow_id": id, "override_host": up})
	if res.IsError {
		t.Fatalf("resend_http failed: %s", extractTextContent(res))
	}
	waitReplayHit(t, hits)
	if text := extractTextContent(res); strings.Contains(text, `"warnings"`) {
		t.Errorf("resend_http result has a warnings key for a complete recording: %s", text)
	}

	_, text := callTruncFuzz(t, cs, map[string]any{
		"flow_id":       id,
		"override_host": up,
		"positions":     []map[string]any{{"path": "headers[0].value", "payloads": []string{"z"}}},
	})
	waitReplayHit(t, hits)
	if strings.Contains(text, `"warnings"`) {
		t.Errorf("fuzz_http result has a warnings key for a complete recording: %s", text)
	}
}

// TestAlignResendHTTPContentLength covers the header rewrite helper
// directly: every Content-Length (any casing) is rewritten in place with
// count, casing and position kept; none is added when absent; the input
// slice is never mutated.
func TestAlignResendHTTPContentLength(t *testing.T) {
	tests := []struct {
		name         string
		in           []envelope.KeyValue
		want         []envelope.KeyValue
		wantAdjusted bool
	}{
		{
			name: "several Content-Length headers with mixed casing",
			in: []envelope.KeyValue{
				{Name: "Host", Value: "h"},
				{Name: "content-length", Value: "200"},
				{Name: "X-F", Value: "f"},
				{Name: "CONTENT-Length", Value: "999"},
			},
			want: []envelope.KeyValue{
				{Name: "Host", Value: "h"},
				{Name: "content-length", Value: "100"},
				{Name: "X-F", Value: "f"},
				{Name: "CONTENT-Length", Value: "100"},
			},
			wantAdjusted: true,
		},
		{
			name: "no Content-Length present, none added",
			in: []envelope.KeyValue{
				{Name: "Host", Value: "h"},
				{Name: "Transfer-Encoding", Value: "chunked"},
			},
			want: []envelope.KeyValue{
				{Name: "Host", Value: "h"},
				{Name: "Transfer-Encoding", Value: "chunked"},
			},
			wantAdjusted: false,
		},
		{
			name:         "nil headers",
			in:           nil,
			want:         nil,
			wantAdjusted: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orig := append([]envelope.KeyValue(nil), tt.in...)
			got, adjusted := alignResendHTTPContentLength(tt.in, 100)
			if adjusted != tt.wantAdjusted {
				t.Errorf("adjusted = %v, want %v", adjusted, tt.wantAdjusted)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d headers %v, want %d %v", len(got), got, len(tt.want), tt.want)
			}
			for i := range tt.want {
				if got[i] != tt.want[i] {
					t.Errorf("header[%d] = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
			for i := range orig {
				if tt.in[i] != orig[i] {
					t.Errorf("input header[%d] mutated: %+v, was %+v", i, tt.in[i], orig[i])
				}
			}
		})
	}
}

// TestAlignResendHTTPTruncatedSynthetic_NoContentLengthWarning covers
// the warning variant with an empty note: a synthetic send whose
// inherited headers carry no Content-Length warns without claiming any
// Content-Length change.
func TestAlignResendHTTPTruncatedSynthetic_NoContentLengthWarning(t *testing.T) {
	in := []envelope.KeyValue{{Name: "Host", Value: "h"}}
	got, warnings := alignResendHTTPTruncatedSynthetic(&resendHTTPInput{FlowID: "fid"}, in, 100)
	if len(got) != 1 || got[0] != in[0] {
		t.Errorf("headers = %+v, want %+v", got, in)
	}
	want := "flow fid: " + resendHTTPTruncatedWarningPrefix + "; sent the recorded 100 bytes"
	if len(warnings) != 1 || warnings[0] != want {
		t.Errorf("warnings = %q, want [%q]", warnings, want)
	}
}
