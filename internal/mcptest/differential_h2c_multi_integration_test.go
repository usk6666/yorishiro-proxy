//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1536: several streams on one direct h2c listener connection. The
// first stream's :authority pins the upstream; a later stream naming
// another authority still goes to that upstream, with its :authority
// relayed verbatim.

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

func diffH2CRequest(path, authority string) func(string) mcptest.H2Message {
	return func(up string) mcptest.H2Message {
		if authority == "" {
			authority = up
		}
		return mcptest.H2Message{
			Headers: []mcptest.H2Field{
				{Name: ":method", Value: "GET"},
				{Name: ":path", Value: "/differential/h2c/multi/" + path},
				{Name: ":authority", Value: authority},
				{Name: ":scheme", Value: "http"},
				{Name: "user-agent", Value: "curl/8.5.0"},
			},
			End: mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
		}
	}
}

// TestE2E_DifferentialH2C_SecondAuthorityPinnedToFirstUpstream: stream 1
// names the upstream, stream 3 names an unrelated host. Both reach the
// one upstream connection the first stream opened, and the upstream sees
// stream 3's :authority unchanged.
func TestE2E_DifferentialH2C_SecondAuthorityPinnedToFirstUpstream(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	const other = "other.invalid:8080"
	res := h.AssertDifferentialH2Multi(t, proxyAddr, mcptest.DifferentialH2MultiSpec{
		H2CPriorKnowledge: true,
		Streams: []mcptest.DifferentialH2Spec{
			{Request: diffH2CRequest("one", ""), Response: diffH2MultiResponse("200", "t-one", "first")},
			{Request: diffH2CRequest("two", other), Response: diffH2MultiResponse("200", "t-two", "second")},
		},
	})
	if len(res.Streams) != 2 {
		t.Fatalf("Result has %d streams, want 2", len(res.Streams))
	}
	if got := authorityOf(res.Streams[1].UpstreamViaProxy); got != other {
		t.Errorf("upstream saw stream 2 :authority %q via the proxy, want %q verbatim", got, other)
	}
	// One connection for the direct leg, exactly one for the proxy leg.
	if res.UpstreamConns != 2 {
		t.Errorf("upstream accepted %d connections, want 2 (direct leg + one pinned proxy connection)", res.UpstreamConns)
	}
	if res.Streams[0].FlowID == "" || res.Streams[0].FlowID == res.Streams[1].FlowID {
		t.Errorf("FlowIDs %q / %q: want two distinct recorded streams", res.Streams[0].FlowID, res.Streams[1].FlowID)
	}
}

func authorityOf(m mcptest.H2Message) string {
	for _, f := range m.Headers {
		if f.Name == ":authority" {
			return f.Value
		}
	}
	return ""
}
