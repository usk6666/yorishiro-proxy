//go:build e2e && !e2e_smoke

// The HTTPS MCP listener: the -mcp-tools allowlist applies to it exactly as
// to the plain listener, and it can be the only MCP transport.
package mcptest_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// TestE2E_MCPHTTPS_ToolAllowlist binds the HTTPS listener to 0.0.0.0 and
// serves it alone (-no-http-mcp), so every call below crosses TLS.
func TestE2E_MCPHTTPS_ToolAllowlist(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{
		MCPHTTPS:  &mcptest.HTTPSHarnessOptions{BindHost: "0.0.0.0", HTTPSOnly: true},
		ExtraArgs: []string{"-mcp-tools", "resend_http,fuzz_http,query"},
	})
	if h.HTTPSBaseURL == "" || h.BaseURL != "" {
		t.Fatalf("BaseURL = %q, HTTPSBaseURL = %q; want an HTTPS-only harness", h.BaseURL, h.HTTPSBaseURL)
	}

	got := h.Client.ListTools(t)
	slices.Sort(got)
	if want := []string{"fuzz_http", "query", "resend_http"}; !slices.Equal(got, want) {
		t.Errorf("tools/list over HTTPS = %v, want %v", got, want)
	}

	before := h.MustOK(t, "query", map[string]any{"resource": "status"})
	beforeTimeout, ok := before.Decoded["request_timeout_ms"].(float64)
	if !ok {
		t.Fatalf("query status: request_timeout_ms missing: %s", before.Text)
	}

	res := h.CallTool(t, "configure", map[string]any{"request_timeout_ms": beforeTimeout + 4321})
	if res.Err == nil || !strings.Contains(res.Err.Error(), `unknown tool "configure"`) {
		t.Errorf("tools/call configure over HTTPS: err = %v isError = %v text = %q, want unknown tool \"configure\"", res.Err, res.IsError, res.Text)
	}

	after := h.MustOK(t, "query", map[string]any{"resource": "status"})
	if got := after.Decoded["request_timeout_ms"]; got != beforeTimeout {
		t.Errorf("request_timeout_ms after the refused configure = %v, want %v unchanged", got, beforeTimeout)
	}
}
