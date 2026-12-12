//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1435: the HTTP/2 differential oracle on response trailers and on
// streams the upstream ends with RST_STREAM. Helpers are in
// differential_h2_bodycap_integration_test.go.

import (
	"fmt"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// diffH2ResetResponse is HEADERS + one DATA frame + RST_STREAM(code).
func diffH2ResetResponse(code uint32) mcptest.H2Message {
	resp := diffH2Response("partial body before the reset")
	resp.End = mcptest.H2StreamEnd{Kind: mcptest.H2EndReset, Code: code}
	return resp
}

// TestE2E_DifferentialH2_ResponseTrailers: HEADERS + 2 DATA + trailers.
// The trailer block repeats a head field, so the upstream's encoder
// references its dynamic table (index >= 62) and the recorded trailer
// block decodes only with the head block's decoder state.
func TestE2E_DifferentialH2_ResponseTrailers(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	resp := diffH2Response("")
	resp.Data = [][]byte{[]byte("first frame,"), []byte("second frame")}
	resp.Trailers = []mcptest.H2Field{{Name: "x-up", Value: "Alpha"}, {Name: "x-checksum", Value: "c0ffee"}}
	resp.End = mcptest.H2StreamEnd{Kind: mcptest.H2EndStream}
	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{Request: diffH2GET("trailers"), Response: resp})
	assertDiffH2ResultPopulated(t, res)
	if len(res.RecordedResponse.Trailers) == 0 {
		t.Errorf("RecordedResponse.Trailers is empty: the recorded trailer block was not rebuilt")
	}
	if len(res.ClientViaProxy.Trailers) == 0 {
		t.Errorf("ClientViaProxy.Trailers is empty: the proxy did not relay the trailers")
	}
}

// TestE2E_DifferentialH2_StreamedReset: the upstream resets after HEADERS
// and one DATA frame. In streamed mode the client gets the DATA and then
// RST_STREAM with the upstream's code verbatim, and the flow is recorded
// in state "error" with http_anomaly_truncated_body. The recording keeps
// no code, which the oracle allows (compareDifferentialH2).
func TestE2E_DifferentialH2_StreamedReset(t *testing.T) {
	for _, code := range []uint32{0x2, 0xb} {
		t.Run(fmt.Sprintf("code_0x%x", code), func(t *testing.T) {
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
			proxyAddr := diffStartForwardProxy(t, h)

			res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
				Request:  diffH2GET(fmt.Sprintf("rst-%d", code)),
				Response: diffH2ResetResponse(code),
			})
			assertDiffH2ResultPopulated(t, res)
			want := mcptest.H2StreamEnd{Kind: mcptest.H2EndReset, Code: code}
			if res.ClientViaProxy.End != want {
				t.Errorf("ClientViaProxy.End = %s, want %s", res.ClientViaProxy.End, want)
			}
			if _, ok := diffH2ReceiveMetadata(t, h, res.FlowID)["http_anomaly_truncated_body"]; !ok {
				t.Errorf("receive row lacks http_anomaly_truncated_body")
			}
		})
	}
}

// TestE2E_DifferentialH2_ResetNoErrorMidResponse: RST_STREAM(NO_ERROR)
// after part of the body must also reach the client verbatim. Today the
// proxy reads it as a graceful end of the upstream body and the client
// gets CANCEL: red on (ii), RST_STREAM(8) want RST_STREAM(0).
func TestE2E_DifferentialH2_ResetNoErrorMidResponse(t *testing.T) {
	t.Skip("not yet implemented: USK-1445")
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		Request: diffH2GET("rst-no-error"), Response: diffH2ResetResponse(0x0),
	})
	assertDiffH2ResultPopulated(t, res)
}

// TestE2E_DifferentialH2_RefusedAfterHeaders: REFUSED_STREAM after the
// response HEADERS reaches the client as CANCEL — the oracle's one
// allowed reset-code difference (RFC 9113 §8.7; the proxy's
// internal/layer/http2/channel.go closeStream).
func TestE2E_DifferentialH2_RefusedAfterHeaders(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	res := h.AssertDifferentialH2(t, proxyAddr, mcptest.DifferentialH2Spec{
		Request: diffH2GET("rst-refused"), Response: diffH2ResetResponse(0x7),
	})
	assertDiffH2ResultPopulated(t, res)
	if want := (mcptest.H2StreamEnd{Kind: mcptest.H2EndReset, Code: 0x7}); res.ClientViaDirect.End != want {
		t.Errorf("ClientViaDirect.End = %s, want %s", res.ClientViaDirect.End, want)
	}
	if want := (mcptest.H2StreamEnd{Kind: mcptest.H2EndReset, Code: 0x8}); res.ClientViaProxy.End != want {
		t.Errorf("ClientViaProxy.End = %s, want %s", res.ClientViaProxy.End, want)
	}
}

// TestE2E_DifferentialH2_BufferedReset: in buffered mode the oracle cannot
// read the flow back — the reset stream records no response row
// (USK-1444) — so this checks only the client legs: the client gets
// RST_STREAM with the upstream's code, via the proxy as directly.
func TestE2E_DifferentialH2_BufferedReset(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffH2StartBufferedProxy(t, h)

	direct, viaProxy := h.DifferentialH2Legs(t, proxyAddr, mcptest.DifferentialH2Spec{
		Request: diffH2GET("rst-buffered"), Response: diffH2ResetResponse(0x2),
	})
	want := mcptest.H2StreamEnd{Kind: mcptest.H2EndReset, Code: 0x2}
	if direct.End != want {
		t.Errorf("direct leg end = %s, want %s", direct.End, want)
	}
	if viaProxy.End != direct.End {
		t.Errorf("proxy leg end = %s, want %s (as directly)", viaProxy.End, direct.End)
	}
}
