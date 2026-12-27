package mcpserver

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/config"
)

// TestWarnWeakHTTPSToken: with the HTTPS MCP listener on, an operator token
// shorter than 32 characters logs one Warn at boot (boot still proceeds);
// a long enough token, a generated token (empty), or no HTTPS listener logs
// nothing.
func TestWarnWeakHTTPSToken(t *testing.T) {
	long := strings.Repeat("a", 32)
	cases := []struct {
		name     string
		cfg      config.Config
		wantWarn bool
	}{
		{"https with short token", config.Config{MCPHTTPSAddr: "0.0.0.0:8443", MCPHTTPToken: "secret"}, true},
		{"https with 31-char token", config.Config{MCPHTTPSAddr: "0.0.0.0:8443", MCPHTTPToken: long[:31]}, true},
		{"https with 32-char token", config.Config{MCPHTTPSAddr: "0.0.0.0:8443", MCPHTTPToken: long}, false},
		{"https with generated token", config.Config{MCPHTTPSAddr: "0.0.0.0:8443"}, false},
		{"plain only with short token", config.Config{MCPHTTPAddr: "127.0.0.1:3000", MCPHTTPToken: "secret"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			cfg := tc.cfg
			warnWeakHTTPSToken(&cfg, logger)
			out := buf.String()
			gotWarn := strings.Contains(out, "level=WARN")
			if gotWarn != tc.wantWarn {
				t.Fatalf("warn logged = %v, want %v; log:\n%s", gotWarn, tc.wantWarn, out)
			}
			if tc.wantWarn && strings.Contains(out, tc.cfg.MCPHTTPToken) {
				t.Fatalf("warning leaks the token value; log:\n%s", out)
			}
		})
	}
}
