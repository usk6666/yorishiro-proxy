//go:build e2e

package mcptest_test

// USK-1536: the HTTP/2 differential oracle over the listener's direct h2c
// path. The client sends the h2c preface with prior knowledge straight to
// the proxy listener (curl --http2-prior-knowledge); the proxy relays the
// stream to a cleartext h2c upstream and records it with scheme "http".
// Requests use the Firefox pseudo-header order, as the other HTTP/2
// differential fixtures do; the harness's default "none" fingerprint
// relays the client's order (USK-1438).
//
// This file is in the smoke tier (merge gate).

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// TestE2E_DifferentialH2C_GET: a bodyless GET with END_STREAM on HEADERS.
func TestE2E_DifferentialH2C_GET(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		H2CPriorKnowledge: true,
		Request: func(up string) mcptest.H2Message {
			return mcptest.H2Message{
				Headers: []mcptest.H2Field{
					{Name: ":method", Value: "GET"},
					{Name: ":path", Value: "/differential/h2c/get?q=1"},
					{Name: ":authority", Value: up},
					{Name: ":scheme", Value: "http"},
					{Name: "user-agent", Value: "curl/8.5.0"},
					{Name: "accept", Value: "*/*"},
					{Name: "x-a", Value: "One"},
				},
				End: mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
			}
		},
		Response: diffH2Response("hello, h2c"),
	})
	assertDiffH2ResultPopulated(t, res)
	if got := res.RecordedResponse.Data; len(got) != 1 || string(got[0]) != "hello, h2c" {
		t.Errorf("RecordedResponse.Data = %q, want one frame %q", got, "hello, h2c")
	}
}

// TestE2E_DifferentialH2C_POSTWithBody: HEADERS without END_STREAM, then
// one DATA frame carrying the body and END_STREAM.
func TestE2E_DifferentialH2C_POSTWithBody(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	const body = `{"k":"v","n":2}`
	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		H2CPriorKnowledge: true,
		Request: func(up string) mcptest.H2Message {
			return mcptest.H2Message{
				Headers: []mcptest.H2Field{
					{Name: ":method", Value: "POST"},
					{Name: ":path", Value: "/differential/h2c/post"},
					{Name: ":authority", Value: up},
					{Name: ":scheme", Value: "http"},
					{Name: "content-type", Value: "application/json"},
					{Name: "content-length", Value: "15"},
				},
				Data: [][]byte{[]byte(body)},
				End:  mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
			}
		},
		Response: diffH2Response("posted"),
	})
	assertDiffH2ResultPopulated(t, res)
	if got := res.RecordedRequest.Data; len(got) != 1 || string(got[0]) != body {
		t.Errorf("RecordedRequest.Data = %q, want one frame %q", got, body)
	}
}
