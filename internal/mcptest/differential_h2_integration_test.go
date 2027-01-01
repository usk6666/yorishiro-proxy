//go:build e2e

package mcptest_test

// USK-1431: the HTTP/2 differential oracle over CONNECT + TLS (ALPN h2).
// Each case sends one request directly to a fresh h2 upstream and through
// the proxy, and AssertDifferentialH2 checks invariants (i)–(iii) on the
// decoded streams.
//
// This file is in the smoke tier (merge gate). Only its representative
// case is here; the other cases are in
// differential_h2_exhaustive_integration_test.go (full tier only).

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

// diffPathFirst returns req with its pseudo-headers reordered to
// :path :method :authority :scheme — an order neither the Chrome-shaped nor
// the Firefox-shaped send path produces, so a relay that re-orders the
// pseudo-headers is caught by the header-order comparison (USK-1438).
func diffPathFirst(req func(string) mcptest.H2Message) func(string) mcptest.H2Message {
	return func(up string) mcptest.H2Message {
		m := req(up)
		pseudo := map[string]mcptest.H2Field{}
		var regular []mcptest.H2Field
		for _, f := range m.Headers {
			if len(f.Name) > 0 && f.Name[0] == ':' {
				pseudo[f.Name] = f
				continue
			}
			regular = append(regular, f)
		}
		headers := make([]mcptest.H2Field, 0, len(m.Headers))
		for _, name := range []string{":path", ":method", ":authority", ":scheme"} {
			if f, ok := pseudo[name]; ok {
				headers = append(headers, f)
			}
		}
		m.Headers = append(headers, regular...)
		return m
	}
}

// TestE2E_DifferentialH2_ClientPseudoOrderKept: under the default
// tls_fingerprint (unset, "none") the upstream receives the request
// pseudo-headers in the client's order, and the recording keeps it
// (USK-1438).
func TestE2E_DifferentialH2_ClientPseudoOrderKept(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		Request: diffPathFirst(func(up string) mcptest.H2Message {
			return mcptest.H2Message{
				Headers: []mcptest.H2Field{
					{Name: ":method", Value: "GET"},
					{Name: ":path", Value: "/differential/h2/path-first?q=1"},
					{Name: ":authority", Value: up},
					{Name: ":scheme", Value: "https"},
					{Name: "accept", Value: "*/*"},
				},
				End: mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
			}
		}),
		Response: diffH2Response("path first"),
	})
	assertDiffH2ResultPopulated(t, res)
	want := []string{":path", ":method", ":authority", ":scheme"}
	for name, m := range map[string]mcptest.H2Message{
		"UpstreamViaProxy": res.UpstreamViaProxy,
		"RecordedRequest":  res.RecordedRequest,
	} {
		var got []string
		for _, f := range m.Headers {
			if len(f.Name) > 0 && f.Name[0] == ':' {
				got = append(got, f.Name)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s pseudo order = %v, want %v", name, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s pseudo order = %v, want %v", name, got, want)
				break
			}
		}
	}
}
