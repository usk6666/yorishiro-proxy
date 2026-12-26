package config

import (
	"fmt"
	"net"
)

// validateMCPHTTPS checks the shape of the HTTPS MCP listener settings
// (-mcp-https-addr / -mcp-https-cert / -mcp-https-key). It reads no file:
// the server loads the certificate pair at boot. The address may be
// non-loopback — that is the point of this listener — but it must name the
// host to bind, so a bare ":8443" (every interface, implicitly) is refused
// in favour of an explicit "0.0.0.0:8443".
func (c *Config) validateMCPHTTPS() error {
	hasCert, hasKey := c.MCPHTTPSCertPath != "", c.MCPHTTPSKeyPath != ""
	if hasCert != hasKey {
		return fmt.Errorf("both -mcp-https-cert and -mcp-https-key must be specified together (env: YP_MCP_HTTPS_CERT / YP_MCP_HTTPS_KEY)")
	}
	if c.MCPHTTPSAddr == "" {
		if hasCert {
			return fmt.Errorf("-mcp-https-cert / -mcp-https-key are set without -mcp-https-addr: set the HTTPS MCP listen address (env: YP_MCP_HTTPS_ADDR), or drop the certificate flags")
		}
		return nil
	}
	if !hasCert {
		return fmt.Errorf("-mcp-https-addr requires -mcp-https-cert and -mcp-https-key (env: YP_MCP_HTTPS_CERT / YP_MCP_HTTPS_KEY)")
	}
	host, _, err := net.SplitHostPort(c.MCPHTTPSAddr)
	if err != nil {
		return fmt.Errorf("-mcp-https-addr %q: %w", c.MCPHTTPSAddr, err)
	}
	if host == "" {
		return fmt.Errorf("-mcp-https-addr %q must name a host to bind (e.g. 0.0.0.0:8443 for every IPv4 interface, or a specific IP)", c.MCPHTTPSAddr)
	}
	return nil
}
