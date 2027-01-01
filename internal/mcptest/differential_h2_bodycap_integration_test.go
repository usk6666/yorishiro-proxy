//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1435: the HTTP/2 differential oracle on large bodies — the record
// cap (max_record_body_size) in streamed and buffered body mode, DATA
// frame boundaries surviving buffering — and on uppercase header names.
// Shared helpers for differential_h2_trailers_rst_integration_test.go
// live here too.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// diffH2BufferRule forces buffered body mode on every /differential/h2/
// exchange: a replace_body rule needs the body whole
// (proxybuild/body_mode.go needsWholeBody), and its pattern never matches,
// so nothing is rewritten and no variant is recorded.
var diffH2BufferRule = map[string]any{
	"id": "diff-h2-buffer", "enabled": true, "priority": 1, "direction": "both",
	"path_pattern": "^/differential/h2/", "action_type": "replace_body",
	"body_pattern": "NEVER-IN-BODY-c0ffee", "body_replace": "x",
}

// diffH2StartBufferedProxy starts a listener with diffH2BufferRule.
func diffH2StartBufferedProxy(t *testing.T, h *mcptest.Harness) string {
	t.Helper()
	return startProxyWithRules(t, h, nil, []map[string]any{diffH2BufferRule})
}

// diffH2GET is a bodyless GET in the Firefox pseudo-header order, which
// the default "none" fingerprint relays as sent (USK-1438).
func diffH2GET(path string, extra ...mcptest.H2Field) func(string) mcptest.H2Message {
	return func(up string) mcptest.H2Message {
		hs := []mcptest.H2Field{
			{Name: ":method", Value: "GET"}, {Name: ":path", Value: "/differential/h2/" + path},
			{Name: ":authority", Value: up}, {Name: ":scheme", Value: "https"},
			{Name: "user-agent", Value: "mcptest-differential/1"},
		}
		return mcptest.H2Message{Headers: append(hs, extra...), End: mcptest.H2StreamEnd{Kind: mcptest.H2EndStream}}
	}
}

// diffH2CounterFrames returns DATA frames of the given sizes cut from one
// "00000000,00000001,..." body, so any prefix of it is unique.
func diffH2CounterFrames(sizes ...int) [][]byte {
	total := 0
	for _, n := range sizes {
		total += n
	}
	var b bytes.Buffer
	for i := 0; b.Len() < total; i++ {
		fmt.Fprintf(&b, "%08d,", i)
	}
	body := b.Bytes()
	out := make([][]byte, 0, len(sizes))
	for _, n := range sizes {
		out = append(out, body[:n:n])
		body = body[n:]
	}
	return out
}

// diffH2ReceiveMetadata returns the metadata of the flow's semantic
// receive row.
func diffH2ReceiveMetadata(t *testing.T, h *mcptest.Harness, flowID string) map[string]string {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{"resource": "messages", "id": flowID, "include_bodies": false})
	var parsed struct {
		Messages []struct {
			Direction string            `json:"direction"`
			Metadata  map[string]string `json:"metadata"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatalf("decode query(messages): %v", err)
	}
	for _, m := range parsed.Messages {
		if m.Direction == "receive" {
			return m.Metadata
		}
	}
	t.Fatalf("flow %s has no semantic receive row: %s", flowID, res.Text)
	return nil
}

// TestE2E_DifferentialH2_RecordCap: a 33768-byte response (16384+16384+
// 1000) under max_record_body_size 4096 reaches the client whole in both
// body modes; the raw dump is cut (flagged, a strict prefix — checked by
// the oracle's rebuild), and so are the h2-frame overlay rows, whose
// payload bytes the same limit bounds (USK-1427): the first DATA frame's
// row keeps its leading 4096 bytes, flagged, and the later frames get no
// row (checked by the oracle's allowH2OverlayByteCut).
func TestE2E_DifferentialH2_RecordCap(t *testing.T) {
	for _, mode := range []string{"streamed", "buffered"} {
		t.Run(mode, func(t *testing.T) {
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: `{"max_record_body_size":4096}`})
			start := diffStartForwardProxy
			if mode == "buffered" {
				start = diffH2StartBufferedProxy
			}
			proxyAddr := start(t, h)
			resp := diffH2Response("")
			resp.Data = diffH2CounterFrames(16384, 16384, 1000)
			res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
				Request: diffH2GET("cap-" + mode), Response: resp,
			})
			assertDiffH2ResultPopulated(t, res)
			if _, ok := diffH2ReceiveMetadata(t, h, res.FlowID)["http_anomaly_raw_body_truncated"]; !ok {
				t.Errorf("receive row lacks http_anomaly_raw_body_truncated: the record cap did not cut")
			}
			if d := res.RecordedResponse.Data; len(d) != 1 || len(d[0]) != 4096 {
				t.Errorf("RecordedResponse has %d DATA frames, want 1 overlay row cut at the 4096-byte record cap", len(d))
			}
		})
	}
}

// TestE2E_DifferentialH2_BufferedKeepsFullFrames: in buffered mode the
// proxy re-splits the body at the peer's 16384-byte MAX_FRAME_SIZE, so
// full-size frames survive — the oracle passes — while smaller frames
// coalesce (the witness that the rule really buffered).
func TestE2E_DifferentialH2_BufferedKeepsFullFrames(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffH2StartBufferedProxy(t, h)

	resp := diffH2Response("")
	resp.Data = diffH2CounterFrames(16384, 16384, 1000)
	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{Request: diffH2GET("buffered"), Response: resp})
	assertDiffH2ResultPopulated(t, res)

	small := diffH2Response("")
	small.Data = [][]byte{[]byte("aa"), []byte("bb"), []byte("cc")}
	direct, viaProxy := h.DifferentialH2Legs(t, proxyAddr, mcptest.DifferentialH2Spec{Request: diffH2GET("witness"), Response: small})
	if len(direct.Data) != 3 {
		t.Errorf("direct leg DATA = %q, want the 3 frames the upstream sent", direct.Data)
	}
	if len(viaProxy.Data) != 1 || string(viaProxy.Data[0]) != "aabbcc" {
		t.Errorf("proxy leg DATA = %q, want one coalesced frame \"aabbcc\" (buffered mode)", viaProxy.Data)
	}
}

// TestE2E_DifferentialH2_UppercaseHeaderNames: names that violate RFC
// 9113 §8.2.1 must pass through and be recorded as the wire sent them.
// The proxy lowercases them on send today (red on (i) and (ii)).
func TestE2E_DifferentialH2_UppercaseHeaderNames(t *testing.T) {
	t.Skip("not yet implemented: USK-1443")
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	resp := diffH2Response("upper")
	resp.Headers = append(resp.Headers, mcptest.H2Field{Name: "X-Up", Value: "Upper"})
	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		Request:  diffH2GET("upper", mcptest.H2Field{Name: "X-Upper", Value: "1"}),
		Response: resp,
	})
	assertDiffH2ResultPopulated(t, res)
}
