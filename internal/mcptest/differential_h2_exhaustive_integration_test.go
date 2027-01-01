//go:build e2e && !e2e_smoke

package mcptest_test

// The HTTP/2 differential cases other than the smoke-tier
// representative, which stays in differential_h2_integration_test.go
// with the helpers these cases share. Everything here runs only in the
// full e2e tier (make test-e2e).

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// TestE2E_DifferentialH2_BodylessGET: HEADERS(END_STREAM) with a few
// regular headers, request pseudo-headers in the Firefox order (the
// default "none" fingerprint relays the client's order, USK-1438).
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
