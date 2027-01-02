//go:build e2e && !e2e_smoke

package mcp

import (
	"context"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/connector/transport"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
)

// USK-1064 Test Plan row 2: an h2 flow recorded with `:scheme: http` over a
// TLS upstream leg (HTTPVersion h2c, ConnInfo.TLSVersion set) is resent
// over TLS with ALPN h2 — observed server-side by an h2-only TLS upstream
// that drops anything else — while the request still carries `:scheme:
// http` and the new Send Flow records scheme http with http_version h2.
func TestResendHTTP_USK1064_DeclaredHTTPOverObservedTLSDialsTLS(t *testing.T) {
	up := startRawH2Upstream(t)
	cs, store := setupResendHTTPVersionSession(t, &transport.StandardTransport{InsecureSkipVerify: true}, "")
	flowID := saveUSK1064HTTPFlow(t, store, "http://"+up.addr()+"/secret?x=1", "h2c", "TLS 1.3")

	res := callResendHTTP(t, cs, map[string]any{"flow_id": flowID, "timeout_ms": 5000})
	if res.IsError {
		t.Fatalf("resend_http failed: %s", extractTextContent(res))
	}
	var out resendHTTPResult
	decodeStructuredResult(t, res, &out)
	if out.StatusCode != 200 || out.Body != "h2-only-ok" {
		t.Errorf("result = %d %q, want 200 %q", out.StatusCode, out.Body, "h2-only-ok")
	}
	for _, marker := range []string{usk1064UpgradeMarker, `observed "TLS 1.3"`, usk1064HostMarker} {
		if !containsSubstr(out.Warnings, marker) {
			t.Errorf("warnings = %q, want one containing %q", out.Warnings, marker)
		}
	}

	req := up.waitRequest(t, 1, 5*time.Second)
	if req.alpn != "h2" {
		t.Errorf("negotiated ALPN = %q, want h2", req.alpn)
	}
	for name, want := range map[string]string{
		":scheme":       "http",
		":authority":    up.addr(),
		":path":         "/secret?x=1",
		"authorization": "Bearer recorded-secret",
	} {
		if got, ok := req.field(name); !ok || got != want {
			t.Errorf("upstream field %s = %q (present=%v), want %q", name, got, ok, want)
		}
	}

	flows, err := store.GetFlows(context.Background(), out.StreamID, flow.FlowListOptions{WireLevel: flow.WireLevelSemantic})
	if err != nil {
		t.Fatalf("GetFlows: %v", err)
	}
	var sawSend bool
	for _, f := range flows {
		if f.Direction != "send" {
			continue
		}
		sawSend = true
		if f.HTTPVersion != "h2" {
			t.Errorf("new Send Flow http_version = %q, want h2", f.HTTPVersion)
		}
		if f.URL == nil || f.URL.Scheme != "http" {
			t.Errorf("new Send Flow URL = %v, want scheme http (the declared scheme, not the transport)", f.URL)
		}
		break
	}
	if !sawSend {
		t.Errorf("no Send Flow recorded for the resend (%d flows)", len(flows))
	}
}

// USK-1064 Test Plan row 10: fuzz_http shares the builder, so every variant
// dials TLS, and the transport notes survive a body position.
func TestFuzzHTTP_USK1064_DeclaredHTTPOverObservedTLSDialsTLS(t *testing.T) {
	up := startRawH2Upstream(t)
	cs, store := setupResendHTTPVersionSession(t, &transport.StandardTransport{InsecureSkipVerify: true}, "")
	flowID := saveUSK1064HTTPFlow(t, store, "http://"+up.addr()+"/fuzz", "h2c", "TLS 1.3")

	out := callFuzzHTTP(t, cs, map[string]any{
		"flow_id":    flowID,
		"timeout_ms": 5000,
		"positions":  []map[string]any{{"path": "body", "payloads": []string{"a", "b"}}},
	})
	if out.CompletedVariants != 2 {
		t.Fatalf("completed variants = %d, want 2 (rows %+v)", out.CompletedVariants, out.Variants)
	}
	for _, v := range out.Variants {
		if v.Error != "" || v.StatusCode != 200 {
			t.Errorf("variant %d = status %d error %q, want 200", v.Index, v.StatusCode, v.Error)
		}
	}
	for _, marker := range []string{usk1064UpgradeMarker, usk1064HostMarker} {
		if !containsSubstr(out.Warnings, marker) {
			t.Errorf("warnings = %q, want one containing %q", out.Warnings, marker)
		}
	}
	for n := 1; n <= 2; n++ {
		req := up.waitRequest(t, n, 5*time.Second)
		if req.alpn != "h2" {
			t.Errorf("variant %d ALPN = %q, want h2", n, req.alpn)
		}
		if got, _ := req.field(":scheme"); got != "http" {
			t.Errorf("variant %d :scheme = %q, want http", n, got)
		}
	}
}
