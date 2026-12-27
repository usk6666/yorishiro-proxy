package config

import (
	"strings"
	"testing"
)

// TestConfigValidate_MCPHTTPS covers the shape rules of the HTTPS MCP
// listener settings: cert and key come as a pair, the address needs both,
// both need the address, and the address must name a host to bind. No
// file is read here — loading the pair happens at boot.
func TestConfigValidate_MCPHTTPS(t *testing.T) {
	tests := []struct {
		name       string
		addr       string
		cert       string
		key        string
		wantErrSub string // "" = valid
	}{
		{name: "all unset"},
		{name: "all interfaces", addr: "0.0.0.0:8443", cert: "c.pem", key: "k.pem"},
		{name: "specific IP", addr: "192.0.2.10:8443", cert: "c.pem", key: "k.pem"},
		{name: "IPv6 any", addr: "[::]:8443", cert: "c.pem", key: "k.pem"},
		{name: "hostname", addr: "mcp.internal:8443", cert: "c.pem", key: "k.pem"},
		{name: "loopback", addr: "127.0.0.1:0", cert: "c.pem", key: "k.pem"},
		{name: "cert without key", addr: "0.0.0.0:8443", cert: "c.pem", wantErrSub: "must be specified together"},
		{name: "key without cert", addr: "0.0.0.0:8443", key: "k.pem", wantErrSub: "must be specified together"},
		{name: "cert without key or addr", cert: "c.pem", wantErrSub: "must be specified together"},
		{name: "addr without cert and key", addr: "0.0.0.0:8443", wantErrSub: "-mcp-https-addr requires -mcp-https-cert and -mcp-https-key"},
		{name: "cert and key without addr", cert: "c.pem", key: "k.pem", wantErrSub: "set without -mcp-https-addr"},
		{name: "empty host", addr: ":8443", cert: "c.pem", key: "k.pem", wantErrSub: "must name a host"},
		{name: "no port", addr: "0.0.0.0", cert: "c.pem", key: "k.pem", wantErrSub: "-mcp-https-addr"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			c.MCPHTTPSAddr, c.MCPHTTPSCertPath, c.MCPHTTPSKeyPath = tt.addr, tt.cert, tt.key
			err := c.Validate()
			if tt.wantErrSub == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErrSub) {
				t.Fatalf("Validate() = %v, want an error containing %q", err, tt.wantErrSub)
			}
			// Pairing errors name both flags so the operator sees which one is missing.
			if tt.wantErrSub == "must be specified together" &&
				(!strings.Contains(err.Error(), "-mcp-https-cert") || !strings.Contains(err.Error(), "-mcp-https-key")) {
				t.Errorf("Validate() = %q, want both -mcp-https-cert and -mcp-https-key named", err)
			}
		})
	}
}
