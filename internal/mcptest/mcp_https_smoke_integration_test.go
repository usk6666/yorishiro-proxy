//go:build e2e

// The HTTPS MCP listener (-mcp-https-addr / -mcp-https-cert /
// -mcp-https-key) of the production mcpserver.Run wiring: JSON-RPC
// tools/list + tools/call over TLS 1.3, Bearer auth, and the WebUI headers.
package mcptest_test

import (
	"crypto/tls"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

func TestE2E_MCPHTTPS_ToolsOverTLS13(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{MCPHTTPS: &mcptest.HTTPSHarnessOptions{}})
	if !strings.HasPrefix(h.HTTPSBaseURL, "https://127.0.0.1:") || h.HTTPSRootCAs == nil {
		t.Fatalf("HTTPSBaseURL = %q, HTTPSRootCAs set = %v; want the HTTPS listener to be up", h.HTTPSBaseURL, h.HTTPSRootCAs != nil)
	}

	// h.Client is connected to the HTTPS listener.
	tools := h.Client.ListTools(t)
	if !slices.Contains(tools, "query") || !slices.Contains(tools, "configure") {
		t.Errorf("tools/list over HTTPS = %v, want the full tool set", tools)
	}
	status := h.MustOK(t, "query", map[string]any{"resource": "status"})
	if _, ok := status.Decoded["request_timeout_ms"]; !ok {
		t.Errorf("query status over HTTPS: request_timeout_ms missing: %s", status.Text)
	}

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: h.HTTPSRootCAs}, ForceAttemptHTTP2: true},
	}

	// WebUI over HTTPS: TLS 1.3, hardening headers, no HSTS.
	resp, err := client.Get(h.HTTPSBaseURL)
	if err != nil {
		t.Fatalf("GET %s: %v", h.HTTPSBaseURL, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / status = %d, want 200", resp.StatusCode)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Errorf("GET / TLS state = %+v, want TLS 1.3", resp.TLS)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("Content-Security-Policy = %q, want default-src 'self'", csp)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := resp.Header.Values("Strict-Transport-Security"); len(got) != 0 {
		t.Errorf("GET / sent Strict-Transport-Security %q, want none", got)
	}

	// /mcp over HTTPS: missing or wrong token -> 401.
	for name, auth := range map[string]string{"no token": "", "wrong token": "Bearer wrong-" + h.Token} {
		req, err := http.NewRequest(http.MethodPost, h.HTTPSBaseURL+"mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: POST /mcp: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: POST /mcp status = %d, want 401", name, resp.StatusCode)
		}
		if got := resp.Header.Values("Strict-Transport-Security"); len(got) != 0 {
			t.Errorf("%s: POST /mcp sent Strict-Transport-Security %q, want none", name, got)
		}
	}
}
