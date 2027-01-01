//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1446: the HTTP/2 differential oracle on several streams of one
// connection, whose later header blocks reference HPACK dynamic-table
// entries earlier streams added — on the client→proxy and upstream→proxy
// connections alike.

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// diffH2MultiRequest is a request in the Firefox pseudo-header order (the
// default "none" fingerprint relays it as sent, USK-1438) with
// the regular headers every stream repeats, then extra.
func diffH2MultiRequest(method, path string, body []byte, extra ...mcptest.H2Field) func(string) mcptest.H2Message {
	return func(up string) mcptest.H2Message {
		hs := []mcptest.H2Field{
			{Name: ":method", Value: method}, {Name: ":path", Value: "/differential/h2/multi/" + path},
			{Name: ":authority", Value: up}, {Name: ":scheme", Value: "https"},
			{Name: "user-agent", Value: "mcptest-differential/1"},
			{Name: "accept", Value: "*/*"},
			{Name: "x-session", Value: "s-1f2e3d"},
		}
		m := mcptest.H2Message{Headers: append(hs, extra...), End: mcptest.H2StreamEnd{Kind: mcptest.H2EndStream}}
		if body != nil {
			m.Data = [][]byte{body}
		}
		return m
	}
}

// diffH2MultiResponse repeats content-type and x-up on every stream, so
// the upstream's encoder indexes them from the second response on.
func diffH2MultiResponse(status, trace, body string) mcptest.H2Message {
	return mcptest.H2Message{
		Headers: []mcptest.H2Field{
			{Name: ":status", Value: status},
			{Name: "content-type", Value: "text/plain"},
			{Name: "x-up", Value: "Alpha"},
			{Name: "x-trace", Value: trace},
		},
		Data: [][]byte{[]byte(body)},
		End:  mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
	}
}

// TestE2E_DifferentialH2_MultiStreamDynamicTable: three sequential
// streams (ids 1, 3, 5) on one CONNECT + TLS connection — a GET; a GET
// repeating stream 1's headers plus x-a with a new value; a POST with a
// unique body — each answered with its own response that repeats header
// fields of the earlier ones. Every stream must satisfy (i)–(iii), the
// recorded header blocks of streams 2 and 3 must reference the dynamic
// table (else the input does not exercise carry-over), and each recorded
// flow must carry the response the upstream wrote for its :path.
func TestE2E_DifferentialH2_MultiStreamDynamicTable(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	const postBody = `{"stream":5,"k":"v"}`
	spec := mcptest.DifferentialH2MultiSpec{Streams: []mcptest.DifferentialH2Spec{
		{
			Request:  diffH2MultiRequest("GET", "one", nil, mcptest.H2Field{Name: "x-a", Value: "One"}),
			Response: diffH2MultiResponse("200", "t-one", "body of stream one"),
		},
		{
			Request:  diffH2MultiRequest("GET", "two", nil, mcptest.H2Field{Name: "x-a", Value: "Two"}),
			Response: diffH2MultiResponse("200", "t-two", "body of stream three"),
		},
		{
			Request: diffH2MultiRequest("POST", "three", []byte(postBody),
				mcptest.H2Field{Name: "content-type", Value: "application/json"},
				mcptest.H2Field{Name: "content-length", Value: "20"}),
			Response: diffH2MultiResponse("201", "t-two", "body of stream five"),
		},
	}}
	res := h.AssertDifferentialH2Multi(t, proxyAddr, spec)

	if len(res.Streams) != len(spec.Streams) {
		t.Fatalf("Result has %d streams, want %d", len(res.Streams), len(spec.Streams))
	}
	if want := 2 * len(spec.Streams); res.UpstreamHits != want {
		t.Errorf("Result.UpstreamHits = %d, want %d (each stream once per leg)", res.UpstreamHits, want)
	}
	flows := map[string]bool{}
	for i, s := range res.Streams {
		if s.FlowID == "" || flows[s.FlowID] {
			t.Errorf("stream %d: FlowID %q is empty or shared with an earlier stream", i+1, s.FlowID)
		}
		flows[s.FlowID] = true
		for name, m := range map[string]mcptest.H2Message{
			"UpstreamViaDirect": s.UpstreamViaDirect, "UpstreamViaProxy": s.UpstreamViaProxy,
			"ClientViaDirect": s.ClientViaDirect, "ClientViaProxy": s.ClientViaProxy,
			"RecordedRequest": s.RecordedRequest, "RecordedResponse": s.RecordedResponse,
		} {
			if len(m.Headers) == 0 {
				t.Errorf("stream %d: Result.%s has no headers", i+1, name)
			}
		}
		// No cross-wiring: the recorded response is the one written for
		// this flow's request, by its unique body.
		want := string(spec.Streams[i].Response.Data[0])
		if got := s.RecordedResponse.Data; len(got) != 1 || string(got[0]) != want {
			t.Errorf("stream %d: RecordedResponse.Data = %q, want one frame %q", i+1, got, want)
		}
		if i > 0 && !res.RecordedUsesDynamicTable[i] {
			t.Errorf("stream %d: a recorded header block decodes with a fresh HPACK decoder: the input does not exercise dynamic-table carry-over", i+1)
		}
	}
	if got := res.Streams[2].RecordedRequest.Data; len(got) != 1 || string(got[0]) != postBody {
		t.Errorf("stream 3: RecordedRequest.Data = %q, want one frame %q", got, postBody)
	}
}
