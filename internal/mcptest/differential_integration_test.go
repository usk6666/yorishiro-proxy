//go:build e2e

package mcptest_test

// USK-1022: the differential oracle over the plain-HTTP forward proxy.
// Each case sends one request directly to a capture upstream, through the
// proxy, and (Case 1) via resend_http, and AssertDifferentialHTTP1 checks
// invariants (i)–(iv) byte-for-byte.

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

func diffStartForwardProxy(t *testing.T, h *mcptest.Harness) string {
	t.Helper()
	res := h.MustOK(t, "proxy_start", map[string]any{"listen_addr": "127.0.0.1:0"})
	addr, _ := res.Decoded["listen_addr"].(string)
	if addr == "" {
		t.Fatalf("proxy_start: missing listen_addr: %s", res.Text)
	}
	return addr
}

// assertDiffResultPopulated guards against a vacuous oracle: every leg
// must have produced bytes and the recording must be identified.
func assertDiffResultPopulated(t *testing.T, res mcptest.DifferentialHTTP1Result, wantResend bool) {
	t.Helper()
	if res.FlowID == "" {
		t.Errorf("Result.FlowID is empty: no recorded flow was compared")
	}
	for name, b := range map[string][]byte{
		"DirectRequest":     res.DirectRequest,
		"UpstreamViaDirect": res.UpstreamViaDirect,
		"UpstreamViaProxy":  res.UpstreamViaProxy,
		"ClientViaDirect":   res.ClientViaDirect,
		"ClientViaProxy":    res.ClientViaProxy,
		"RecordedRequest":   res.RecordedRequest,
		"RecordedResponse":  res.RecordedResponse,
	} {
		if len(b) == 0 {
			t.Errorf("Result.%s is empty", name)
		}
	}
	if wantResend {
		if res.ResendStreamID == "" || len(res.UpstreamViaResend) == 0 {
			t.Errorf("resend leg empty: ResendStreamID=%q, UpstreamViaResend=%d bytes",
				res.ResendStreamID, len(res.UpstreamViaResend))
		}
	} else if res.ResendStreamID != "" || len(res.UpstreamViaResend) != 0 {
		t.Errorf("resend leg ran although SkipResend was set")
	}
}

// TestE2E_DifferentialHTTP1_ForwardBodylessGET is Case 1: a bodyless GET
// with only Host. (i)–(iv) hold strictly.
func TestE2E_DifferentialHTTP1_ForwardBodylessGET(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	res := h.AssertDifferentialHTTP1(t, proxyAddr, mcptest.DifferentialHTTP1Spec{
		Request: func(up string) []byte {
			return []byte("GET http://" + up + "/differential/get?q=1 HTTP/1.1\r\n" +
				"Host: " + up + "\r\n" +
				"\r\n")
		},
		Response: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
	})
	assertDiffResultPopulated(t, res, true)
}

// TestE2E_DifferentialHTTP1_ForwardMultiHeaderPOST is Case 2: mixed
// casing, OWS, duplicate names in different casing, both Proxy-* headers
// and a Content-Length body. (i)–(iii) hold strictly; resend does not yet
// preserve header order, OWS or drop Proxy-* (USK-1430).
func TestE2E_DifferentialHTTP1_ForwardMultiHeaderPOST(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	const body = `{"k":"v","n":1}`
	res := h.AssertDifferentialHTTP1(t, proxyAddr, mcptest.DifferentialHTTP1Spec{
		Request: func(up string) []byte {
			return []byte("POST http://" + up + "/differential/post HTTP/1.1\r\n" +
				"X-A:  1 \r\n" +
				"host: " + up + "\r\n" +
				"Proxy-Connection: Keep-Alive\r\n" +
				"X-Dup: one\r\n" +
				"x-dup: two\r\n" +
				"proxy-authorization: Basic dXNlcjpwYXNz\r\n" +
				"Content-Type: application/json\r\n" +
				"content-length: 15\r\n" +
				"\r\n" + body)
		},
		Response: []byte("HTTP/1.1 201 Created\r\n" +
			"X-Up: a\r\n" +
			"x-up:  b \r\n" +
			"Content-Type: text/plain\r\n" +
			"Content-Length: 5\r\n" +
			"\r\n" +
			"hello"),
		SkipResend: "not yet implemented: USK-1430",
	})
	assertDiffResultPopulated(t, res, false)
}
