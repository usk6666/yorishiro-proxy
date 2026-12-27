package mcp

import (
	"context"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
)

// TestBuildResendHTTPDialFunc_UpstreamProxy407ErrorText is USK-1483
// test-plan T4: typing the upstream-proxy hop failure does not change the
// error text a resend through a 407 proxy returns to the agent.
func TestBuildResendHTTPDialFunc_UpstreamProxy407ErrorText(t *testing.T) {
	const resp = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"usk1483\"\r\n\r\n"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		var head []byte
		b := make([]byte, 1)
		for !strings.HasSuffix(string(head), "\r\n\r\n") {
			if _, err := c.Read(b); err != nil {
				return
			}
			head = append(head, b[0])
		}
		_, _ = io.WriteString(c, resp)
	}()

	proxyAddr := ln.Addr().String()
	u, _ := url.Parse("http://usk1483user:s3cret@" + proxyAddr)
	const target = "198.51.100.50:80"
	ctx := connector.ContextWithUpstreamProxyOverride(context.Background(), u)
	_, err = buildResendHTTPDialFunc(resendHTTPDialConfig{addr: target})(ctx, nil)
	want := "dial " + target + ": CONNECT to " + target + " via proxy " + proxyAddr + " failed: " + resp[:64]
	if err == nil || err.Error() != want {
		t.Errorf("dial error = %v, want %q", err, want)
	}
}
