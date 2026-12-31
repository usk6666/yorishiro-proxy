//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1539: the HTTP/2 differential oracle over a transparent listener's
// h2c route. The client sends the h2c preface with prior knowledge to a
// transparent (REDIRECT) listener whose fake original-destination
// resolver names the oracle's upstream — what the kernel would have done
// after rewriting the destination. The proxy relays the stream L7 to that
// original destination and records it as HTTP/2 with scheme "http".
// Request fixtures are the ones of differential_h2c_integration_test.go.

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// startTransparentH2CHarness starts a harness whose config makes
// proxy_start open a transparent listener, and returns it with the
// listener address and the slot the original-destination resolver reads.
// The oracle's Request callback stores its upstream address in the slot
// before either leg runs.
func startTransparentH2CHarness(t *testing.T) (*mcptest.Harness, string, *atomic.Value) {
	t.Helper()
	var dst atomic.Value // netip.AddrPort
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{
		ConfigJSON: `{"listen_addr":"127.0.0.1:0","transparent_mode":"redirect","transparent_peek_timeout_ms":100}`,
		OriginalDstResolver: connector.OriginalDstFunc(func(net.Conn) (netip.AddrPort, error) {
			ap, _ := dst.Load().(netip.AddrPort)
			return ap, nil
		}),
	})
	res := h.MustOK(t, "proxy_start", map[string]any{})
	if got, _ := res.Decoded["transparent_mode"].(string); got != "redirect" {
		t.Fatalf("proxy_start transparent_mode = %q, want redirect; result %s", got, res.Text)
	}
	addr, _ := res.Decoded["listen_addr"].(string)
	if addr == "" {
		t.Fatalf("proxy_start: missing listen_addr: %s", res.Text)
	}
	return h, addr, &dst
}

// pinOriginalDst stores up as the original destination.
func pinOriginalDst(t *testing.T, dst *atomic.Value, up string) {
	t.Helper()
	ap, err := netip.ParseAddrPort(up)
	if err != nil {
		t.Fatalf("upstream address %q: %v", up, err)
	}
	dst.Store(ap)
}

// TestE2E_DifferentialH2CTransparent_GET: a bodyless GET on a transparent
// h2c connection reaches the original destination and is recorded as an
// HTTP/2 Stream faithful to both wires.
func TestE2E_DifferentialH2CTransparent_GET(t *testing.T) {
	h, proxyAddr, dst := startTransparentH2CHarness(t)

	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		H2CPriorKnowledge: true,
		Request: func(up string) mcptest.H2Message {
			pinOriginalDst(t, dst, up)
			return mcptest.H2Message{
				Headers: []mcptest.H2Field{
					{Name: ":method", Value: "GET"},
					{Name: ":path", Value: "/differential/h2c/transparent/get?q=1"},
					{Name: ":authority", Value: up},
					{Name: ":scheme", Value: "http"},
					{Name: "user-agent", Value: "curl/8.5.0"},
					{Name: "accept", Value: "*/*"},
					{Name: "x-a", Value: "One"},
				},
				End: mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
			}
		},
		Response: diffH2Response("hello, transparent h2c"),
	})
	assertDiffH2ResultPopulated(t, res)
	if got := res.RecordedResponse.Data; len(got) != 1 || string(got[0]) != "hello, transparent h2c" {
		t.Errorf("RecordedResponse.Data = %q, want one frame %q", got, "hello, transparent h2c")
	}
}

// TestE2E_DifferentialH2CTransparent_POSTWithBody: HEADERS without
// END_STREAM, then one DATA frame carrying the body and END_STREAM.
func TestE2E_DifferentialH2CTransparent_POSTWithBody(t *testing.T) {
	h, proxyAddr, dst := startTransparentH2CHarness(t)

	const body = `{"k":"v","n":2}`
	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		H2CPriorKnowledge: true,
		Request: func(up string) mcptest.H2Message {
			pinOriginalDst(t, dst, up)
			return mcptest.H2Message{
				Headers: []mcptest.H2Field{
					{Name: ":method", Value: "POST"},
					{Name: ":path", Value: "/differential/h2c/transparent/post"},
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
