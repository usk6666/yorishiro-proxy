//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1431: the HTTP/2 differential oracle over CONNECT + TLS (ALPN h2).
// Each case sends one request directly to a fresh h2 upstream and through
// the proxy, and AssertDifferentialH2 checks invariants (i)–(iii) on the
// decoded streams.

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// assertDiffH2ResultPopulated guards against a vacuous oracle: every leg
// must have decoded a header block and the recording must be identified.
func assertDiffH2ResultPopulated(t *testing.T, res mcptest.DifferentialH2Result) {
	t.Helper()
	if res.FlowID == "" {
		t.Errorf("Result.FlowID is empty: no recorded flow was compared")
	}
	for name, m := range map[string]mcptest.H2Message{
		"UpstreamViaDirect": res.UpstreamViaDirect,
		"UpstreamViaProxy":  res.UpstreamViaProxy,
		"ClientViaDirect":   res.ClientViaDirect,
		"ClientViaProxy":    res.ClientViaProxy,
		"RecordedRequest":   res.RecordedRequest,
		"RecordedResponse":  res.RecordedResponse,
	} {
		if len(m.Headers) == 0 {
			t.Errorf("Result.%s has no headers", name)
		}
	}
	if res.UpstreamHits != 2 {
		t.Errorf("Result.UpstreamHits = %d, want 2 (one per leg)", res.UpstreamHits)
	}
}

func diffH2Response(body string) mcptest.H2Message {
	return mcptest.H2Message{
		Headers: []mcptest.H2Field{
			{Name: ":status", Value: "200"},
			{Name: "content-type", Value: "text/plain"},
			{Name: "x-up", Value: "Alpha"},
			{Name: "x-up", Value: "beta"},
		},
		Data: [][]byte{[]byte(body)},
		End:  mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
	}
}

// TestE2E_DifferentialH2_BodylessGET: HEADERS(END_STREAM) with a few
// regular headers, request pseudo-headers in the default (Firefox)
// fingerprint order.
func TestE2E_DifferentialH2_BodylessGET(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		Request: func(up string) mcptest.H2Message {
			return mcptest.H2Message{
				Headers: []mcptest.H2Field{
					{Name: ":method", Value: "GET"},
					{Name: ":path", Value: "/differential/h2/get?q=1"},
					{Name: ":authority", Value: up},
					{Name: ":scheme", Value: "https"},
					{Name: "user-agent", Value: "mcptest-differential/1"},
					{Name: "accept", Value: "*/*"},
					{Name: "x-a", Value: "One"},
				},
				End: mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
			}
		},
		Response: diffH2Response("ok"),
	})
	assertDiffH2ResultPopulated(t, res)
	if n := len(res.RecordedRequest.Data); n != 0 {
		t.Errorf("RecordedRequest has %d DATA frames, want 0", n)
	}
}

// TestE2E_DifferentialH2_POSTWithBody: HEADERS without END_STREAM, then
// one DATA frame carrying the body and END_STREAM.
func TestE2E_DifferentialH2_POSTWithBody(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	const body = `{"k":"v","n":1}`
	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		Request: func(up string) mcptest.H2Message {
			return mcptest.H2Message{
				Headers: []mcptest.H2Field{
					{Name: ":method", Value: "POST"},
					{Name: ":path", Value: "/differential/h2/post"},
					{Name: ":authority", Value: up},
					{Name: ":scheme", Value: "https"},
					{Name: "content-type", Value: "application/json"},
					{Name: "content-length", Value: "15"},
					{Name: "x-a", Value: "One"},
				},
				Data: [][]byte{[]byte(body)},
				End:  mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
			}
		},
		Response: diffH2Response("hello, h2"),
	})
	assertDiffH2ResultPopulated(t, res)
	// One h2-frame overlay row per direction, payload == the DATA sent.
	if got := res.RecordedRequest.Data; len(got) != 1 || string(got[0]) != body {
		t.Errorf("RecordedRequest.Data = %q, want one frame %q", got, body)
	}
	if got := res.RecordedResponse.Data; len(got) != 1 || string(got[0]) != "hello, h2" {
		t.Errorf("RecordedResponse.Data = %q, want one frame %q", got, "hello, h2")
	}
}
