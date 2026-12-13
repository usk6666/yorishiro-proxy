//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1024: metamorphic invariants for resend_http / fuzz_http. Each test
// records a baseline flow through the differential oracle (USK-1022 Case
// 1 shape: a bodyless GET with only Host, where resend is already
// byte-exact), then checks a relation between that recording and the
// re-sent request instead of a fixed expected value.
//
// Resends are pointed at a second capture upstream with override_host
// (the Host header is kept), so the bytes each resend put on the wire
// can be compared with the bytes its send row records (USK-1454).

import (
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

const (
	metamorphicHTTPPath     = "/metamorphic/get"
	metamorphicHTTPResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
)

type metamorphicHTTPFixture struct {
	h    *mcptest.Harness
	base mcptest.DifferentialHTTP1Result
	// original is the recorded send row of the baseline flow.
	original mcptest.RecordedMessage
	// want is what the forward proxy sent upstream for the baseline.
	want []byte
	// resendUp receives every resend / fuzz request of the test.
	resendUp *mcptest.HTTP1CaptureUpstream
}

// metamorphicHTTPBaseline records one forward-proxy GET. The
// request-target has no query so fuzz_http's "path" position fully
// reproduces it.
func metamorphicHTTPBaseline(t *testing.T) metamorphicHTTPFixture {
	t.Helper()
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)
	base := h.AssertDifferentialHTTP1(t, proxyAddr, mcptest.DifferentialHTTP1Spec{
		Request: func(up string) []byte {
			return []byte("GET http://" + up + metamorphicHTTPPath + " HTTP/1.1\r\n" +
				"Host: " + up + "\r\n" +
				"\r\n")
		},
		Response: []byte(metamorphicHTTPResponse),
	})
	assertDiffResultPopulated(t, base, true)
	if base.FlowID == "" || len(base.RecordedRequest) == 0 {
		t.FailNow()
	}
	f := metamorphicHTTPFixture{
		h:        h,
		base:     base,
		original: mcptest.FirstMessage(t, h.RecordedExchange(t, base.FlowID).Messages, "send"),
		want:     mcptest.ForwardTransformedRequest(base.RecordedRequest),
		resendUp: mcptest.StartHTTP1CaptureUpstream(t, []byte(metamorphicHTTPResponse)),
	}
	mcptest.AssertBytesEqual(t, "transformed original (got) vs upstream via direct (want)", f.want, base.UpstreamViaDirect)
	return f
}

// resend calls resend_http on flowID, redirected to resendUp, and returns
// the new stream id, its recording and the n-th request resendUp read.
func (f metamorphicHTTPFixture) resend(t *testing.T, flowID string, n int, overrides map[string]any) (string, mcptest.RecordedExchange, []byte) {
	t.Helper()
	args := map[string]any{"flow_id": flowID, "override_host": f.resendUp.Addr()}
	for k, v := range overrides {
		args[k] = v
	}
	out := f.h.MustOK(t, "resend_http", args)
	id, _ := out.Decoded["stream_id"].(string)
	if id == "" || id == flowID {
		t.Fatalf("resend_http stream_id = %q (flow %q): %s", id, flowID, out.Text)
	}
	return id, f.h.RecordedExchange(t, id), f.resendUp.WaitRequest(t, n)
}

// TestE2E_Metamorphic_ResendHTTPIdempotent is Test Plan #1: resending the
// recorded flow unchanged puts the original request (after the
// forward-proxy allowed-transform table) on the wire, query rebuilds the
// same request from the new recording, and resending the resend is a
// fixed point.
func TestE2E_Metamorphic_ResendHTTPIdempotent(t *testing.T) {
	f := metamorphicHTTPBaseline(t)

	id, ex, wire := f.resend(t, f.base.FlowID, 1, nil)
	mcptest.AssertBytesEqual(t, "resend wire request (got) vs transformed original (want)", wire, f.want)
	mcptest.AssertHTTPRequestL7Equal(t, mcptest.FirstMessage(t, ex.Messages, "send"), f.original)
	t.Run("recorded_raw_request", func(t *testing.T) {
		mcptest.AssertBytesEqual(t, "resend raw_request (got) vs transformed original (want)", ex.RawRequest, f.want)
		mcptest.AssertBytesEqual(t, "resend raw_request (got) vs resend wire request (want)", ex.RawRequest, wire)
	})

	_, again, wire2 := f.resend(t, id, 2, nil)
	mcptest.AssertBytesEqual(t, "resend of the resend wire request (got) vs first resend (want)", wire2, wire)
	mcptest.AssertHTTPRequestL7Equal(t, mcptest.FirstMessage(t, again.Messages, "send"), f.original)

	if got := f.resendUp.RequestCount(); got != 2 {
		t.Errorf("resend upstream read %d requests, want 2", got)
	}
}

// TestE2E_Metamorphic_FuzzHTTPIdentityVariant is Test Plan #2: a fuzz_http
// variant whose only payload is the original value puts the same bytes
// on the wire as a plain resend and as the direct client.
func TestE2E_Metamorphic_FuzzHTTPIdentityVariant(t *testing.T) {
	f := metamorphicHTTPBaseline(t)
	_, _, resendWire := f.resend(t, f.base.FlowID, 1, nil)

	out := f.h.MustOK(t, "fuzz_http", map[string]any{
		"flow_id":       f.base.FlowID,
		"override_host": f.resendUp.Addr(),
		"positions":     []map[string]any{{"path": "path", "payloads": []string{metamorphicHTTPPath}}},
		"timeout_ms":    10000,
	})
	variants, _ := out.Decoded["variants"].([]any)
	if len(variants) != 1 {
		t.Fatalf("fuzz_http returned %d variants, want 1: %s", len(variants), out.Text)
	}
	row, _ := variants[0].(map[string]any)
	id, _ := row["stream_id"].(string)
	if id == "" || row["error"] != nil {
		t.Fatalf("fuzz_http identity variant: stream_id=%q error=%v", id, row["error"])
	}
	wire := f.resendUp.WaitRequest(t, 2)
	mcptest.AssertBytesEqual(t, "identity variant wire request (got) vs plain resend (want)", wire, resendWire)
	mcptest.AssertBytesEqual(t, "identity variant wire request (got) vs upstream via direct (want)", wire, f.base.UpstreamViaDirect)

	ex := f.h.RecordedExchange(t, id)
	mcptest.AssertHTTPRequestL7Equal(t, mcptest.FirstMessage(t, ex.Messages, "send"), f.original)
	t.Run("recorded_raw_request", func(t *testing.T) {
		mcptest.AssertBytesEqual(t, "identity variant raw_request (got) vs transformed original (want)", ex.RawRequest, f.want)
		mcptest.AssertBytesEqual(t, "identity variant raw_request (got) vs its wire request (want)", ex.RawRequest, wire)
	})
}

// TestE2E_Metamorphic_ResendHTTPOverrideLocality is Test Plan #3:
// overriding only the path changes only the request-target; every byte
// after the request line is the baseline's.
func TestE2E_Metamorphic_ResendHTTPOverrideLocality(t *testing.T) {
	f := metamorphicHTTPBaseline(t)

	const other = "/other"
	_, ex, wire := f.resend(t, f.base.FlowID, 1, map[string]any{"path": other})
	mcptest.AssertRequestTargetLocality(t, f.want, wire, other)

	// The recorded view moves the same way: only the URL path differs.
	got := mcptest.FirstMessage(t, ex.Messages, "send")
	want := f.original
	if !strings.HasSuffix(want.URL, metamorphicHTTPPath) {
		t.Fatalf("original url %q does not end in %q", want.URL, metamorphicHTTPPath)
	}
	want.URL = strings.TrimSuffix(want.URL, metamorphicHTTPPath) + other
	mcptest.AssertHTTPRequestL7Equal(t, got, want)
	t.Run("recorded_raw_request", func(t *testing.T) {
		mcptest.AssertBytesEqual(t, "path override raw_request (got) vs its wire request (want)", ex.RawRequest, wire)
	})

	// USK-1454: a headers override takes the synthetic path (no recorded
	// header section to replay); its send row must record what was sent.
	t.Run("headers_override_recorded_raw_request", func(t *testing.T) {
		_, hdrEx, hdrWire := f.resend(t, f.base.FlowID, 2, map[string]any{
			"headers": []map[string]any{
				{"name": "Host", "value": f.resendUp.Addr()},
				{"name": "X-Override", "value": "1"},
			},
		})
		if !strings.Contains(string(hdrWire), "X-Override: 1\r\n") {
			t.Fatalf("headers override did not reach the wire: %q", hdrWire)
		}
		mcptest.AssertBytesEqual(t, "headers override raw_request (got) vs its wire request (want)", hdrEx.RawRequest, hdrWire)
	})
}
