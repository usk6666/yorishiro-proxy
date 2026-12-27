//go:build e2e && !e2e_smoke

package proxybuild_test

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

// USK-1504 exhaustive tier. Fixtures are in
// connect_tunnel_smoke_integration_test.go.

const innerWant = "tls host=inner.example path=/inner proto=HTTP/1.1"

// T2: an HTTPS proxy reached through yorishiro's CONNECT + TLS MITM
// listener (the inner HTTP/1 leg is MITM'd, the nested CONNECT is
// relayed to the HTTPS proxy) tunnels on its 200.
func TestForward_ConnectTunnel_ThroughHTTPSProxy(t *testing.T) {
	ctx := transparentCtx(t)
	fp := newFakeTunnelProxy(t, tunnelProxyOpts{outerTLS: true})
	p := startTransparentProxy(t, ctx, netip.AddrPort{}, func(d *proxybuild.Deps) {
		d.TransparentMode = ""
		d.OriginalDstResolver = nil
	})

	c := p.dial(t)
	br := bufio.NewReader(c)
	proxyTarget := fp.addr().String()
	if resp := sendConnect(t, c, br, proxyTarget, "Host: "+proxyTarget+"\r\n"); resp.StatusCode != 200 {
		t.Fatalf("outer CONNECT status = %d", resp.StatusCode)
	}
	// TLS to the HTTPS proxy, MITM'd by yorishiro.
	tc := tls.Client(&bufConn{Conn: c, r: br}, &tls.Config{
		ServerName:         "proxy.test",
		InsecureSkipVerify: true, //nolint:gosec // yorishiro's MITM cert
		NextProtos:         []string{"http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS to the MITM'd HTTPS proxy: %v", err)
	}
	tbr := bufio.NewReader(tc)
	if resp := sendConnect(t, tc, tbr, "inner.example:443", "Host: inner.example:443\r\n"); resp.StatusCode != 200 {
		t.Fatalf("inner CONNECT status = %d", resp.StatusCode)
	}
	got, tap := innerTLSGetTap(t, tc, tbr, fp, "inner.example")
	if got != innerWant {
		t.Fatalf("inner body = %q, want %q", got, innerWant)
	}
	_ = c.Close()
	st, _ := connectStream(t, p.store, "inner.example:443", 2)
	assertTunnelRecordedAsRaw(t, p.store, st, []byte{0x16, 0x03})
	clientRead, clientSent := tap.bytes()
	assertTunnelBytes(t, p.store, st, fp, clientSent, clientRead)
}

// T3: tcp_forwards with protocol "http" pointed at an upstream proxy.
func TestTCPForwardHTTP_ConnectTunnel(t *testing.T) {
	ctx := transparentCtx(t)
	fp := newFakeTunnelProxy(t, tunnelProxyOpts{})
	store := &usk1181Store{}
	mgr := newForwardTestManager(t, store)
	if err := mgr.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("manager.Start: %v", err)
	}
	if err := mgr.StartTCPForwards(ctx, proxybuild.TCPForwardParams{
		Forwards: map[string]*config.ForwardConfig{"0": {Target: fp.addr().String(), Protocol: "http"}},
	}); err != nil {
		t.Fatalf("StartTCPForwards: %v", err)
	}
	c, err := net.Dial("tcp", mgr.TCPForwardAddrs()["0"])
	if err != nil {
		t.Fatalf("dial forward: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	if resp := sendConnect(t, c, br, "inner.example:443", "Host: inner.example:443\r\n"); resp.StatusCode != 200 {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	got, tap := innerTLSGetTap(t, c, br, fp, "inner.example")
	if got != innerWant {
		t.Fatalf("inner body = %q, want %q", got, innerWant)
	}
	_ = c.Close()
	st, _ := connectStream(t, store, "inner.example:443", 2)
	assertTunnelRecordedAsRaw(t, store, st, []byte{0x16, 0x03})
	clientRead, clientSent := tap.bytes()
	assertTunnelBytes(t, store, st, fp, clientSent, clientRead)
}

// T4: a server-first protocol's first bytes reach a client that sends
// nothing, whether they share the 200's write or follow it.
func TestTransparent_ConnectTunnel_ServerFirst(t *testing.T) {
	const banner = "220 smtp.test ESMTP\r\n"
	for _, sep := range []bool{false, true} {
		t.Run(fmt.Sprintf("separate=%v", sep), func(t *testing.T) {
			ctx := transparentCtx(t)
			fp := newFakeTunnelProxy(t, tunnelProxyOpts{banner: banner, bannerSeparate: sep, lineEcho: true})
			p := startTransparentProxy(t, ctx, fp.addr(), nil)
			c := p.dial(t)
			br := bufio.NewReader(c)
			if resp := sendConnect(t, c, br, "smtp.example:25", "Host: smtp.example:25\r\n"); resp.StatusCode != 200 {
				t.Fatalf("CONNECT status = %d", resp.StatusCode)
			}
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			if line, err := br.ReadString('\n'); err != nil || line != banner {
				t.Fatalf("banner read %q, %v; want %q without sending a byte", line, err, banner)
			}
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, "QUIT\r\n"); err != nil {
				t.Fatalf("write: %v", err)
			}
			if line, err := br.ReadString('\n'); err != nil || line != "ok QUIT\r\n" {
				t.Fatalf("reply %q, %v", line, err)
			}
			_ = c.Close()
			st, _ := connectStream(t, p.store, "smtp.example:25", 2)
			assertTunnelRecordedAsRaw(t, p.store, st, []byte("QUIT\r\n"))
			assertTunnelBytes(t, p.store, st, fp, []byte("QUIT\r\n"), []byte(banner+"ok QUIT\r\n"))
		})
	}
}

// T12: an HTTP/1.0 200 and a 200 carrying Connection: close still tunnel.
func TestTransparent_ConnectTunnel_ReplyVariants(t *testing.T) {
	for _, tt := range []struct{ name, status, hdrs string }{
		{"HTTP/1.0 style reason", "200 OK", ""},
		{"Connection: close", "200 Connection Established", "Connection: close\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := transparentCtx(t)
			fp := newFakeTunnelProxy(t, tunnelProxyOpts{status: tt.status, replyHeaders: tt.hdrs})
			p := startTransparentProxy(t, ctx, fp.addr(), nil)
			c := p.dial(t)
			br := bufio.NewReader(c)
			if resp := sendConnect(t, c, br, "inner.example:443", "Host: inner.example:443\r\n"); resp.StatusCode != 200 {
				t.Fatalf("CONNECT status = %d", resp.StatusCode)
			}
			if got := innerTLSGet(t, c, br, fp, "inner.example"); got != innerWant {
				t.Fatalf("inner body = %q, want %q", got, innerWant)
			}
		})
	}
}

// T6: a 407 keeps the connection on HTTP/1, and the authenticated retry
// on the same connection tunnels.
func TestTransparent_ConnectTunnel_407ThenAuthenticatedRetry(t *testing.T) {
	ctx := transparentCtx(t)
	fp := newFakeTunnelProxy(t, tunnelProxyOpts{requireAuth: true})
	p := startTransparentProxy(t, ctx, fp.addr(), nil)
	c := p.dial(t)
	br := bufio.NewReader(c)
	if resp := sendConnect(t, c, br, "inner.example:443", "Host: inner.example:443\r\n"); resp.StatusCode != 407 {
		t.Fatalf("first CONNECT status = %d, want 407", resp.StatusCode)
	}
	if resp := sendConnect(t, c, br, "inner.example:443", "Host: inner.example:443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n"); resp.StatusCode != 200 {
		t.Fatalf("retry CONNECT status = %d, want 200", resp.StatusCode)
	}
	if got := innerTLSGet(t, c, br, fp, "inner.example"); got != innerWant {
		t.Fatalf("inner body = %q, want %q", got, innerWant)
	}
	if heads := fp.seenHeads(); len(heads) != 2 {
		t.Fatalf("upstream proxy saw %d heads, want 2 (407 + retry)", len(heads))
	}
	if n := fp.accepts.Load(); n != 1 {
		t.Errorf("upstream proxy accepted %d connections, want 1 (retry on the same connection)", n)
	}
}

// T7: the CONNECT target is a scope leg of its own. Under an IP-literal
// allow for the upstream proxy, a CONNECT to a denied or unlisted target
// is answered 403 and never reaches the proxy; an allowed one tunnels.
func TestTransparent_ConnectTunnel_TargetScope(t *testing.T) {
	allows := []connector.TargetRule{{Hostname: "127.0.0.1"}, {Hostname: "allowed.example"}}
	denies := []connector.TargetRule{{Hostname: "denied.example"}}
	blocked := []struct{ name, target, hdrs string }{
		{"(a) denied target behind an allowed Host", "denied.example:443", "Host: allowed.example\r\n"},
		{"(b) unlisted target under the IP allow", "unlisted.example:443", "Host: 127.0.0.1\r\n"},
		{"(c) denied target without Host", "denied.example:443", ""},
	}
	for _, tt := range blocked {
		t.Run(tt.name, func(t *testing.T) {
			ctx := transparentCtx(t)
			fp := newFakeTunnelProxy(t, tunnelProxyOpts{})
			p := startTransparentProxy(t, ctx, fp.addr(), withScope(policyScope(allows, denies)))
			c := p.dial(t)
			br := bufio.NewReader(c)
			resp := sendConnect(t, c, br, tt.target, tt.hdrs)
			if resp.StatusCode != 403 {
				t.Fatalf("CONNECT %s status = %d, want 403", tt.target, resp.StatusCode)
			}
			time.Sleep(100 * time.Millisecond)
			if heads := fp.seenHeads(); len(heads) != 0 {
				t.Fatalf("denied CONNECT reached the upstream proxy: %q", heads)
			}
			waitStream(t, p.store, 0, func(st *flow.Stream) bool { return st.BlockedBy == "target_scope" })
		})
	}
	t.Run("allowed target tunnels", func(t *testing.T) {
		ctx := transparentCtx(t)
		fp := newFakeTunnelProxy(t, tunnelProxyOpts{})
		p := startTransparentProxy(t, ctx, fp.addr(), withScope(policyScope(allows, denies)))
		c := p.dial(t)
		br := bufio.NewReader(c)
		if resp := sendConnect(t, c, br, "allowed.example:443", "Host: allowed.example:443\r\n"); resp.StatusCode != 200 {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}
		if got := innerTLSGet(t, c, br, fp, "allowed.example"); !strings.HasPrefix(got, "tls host=allowed.example") {
			t.Fatalf("inner body = %q", got)
		}
	})
}

// T8: a transparent connection admitted only because the Host name binds
// to the original destination may not open a tunnel: the upstream proxy
// must be allow-listed by its own (IP) rule.
func TestTransparent_ConnectTunnel_ProxyAdmittedByNameOnly(t *testing.T) {
	ctx := transparentCtx(t)
	fp := newFakeTunnelProxy(t, tunnelProxyOpts{})
	allows := []connector.TargetRule{{Hostname: "proxy.example"}, {Hostname: "allowed.example"}}
	p := startTransparentProxy(t, ctx, fp.addr(), func(d *proxybuild.Deps) {
		d.Scope = policyScope(allows, nil)
		d.NameResolver = newFakeNameResolver(map[string][]netip.Addr{"proxy.example": {fp.addr().Addr()}})
	})
	c := p.dial(t)
	br := bufio.NewReader(c)
	if resp := sendConnect(t, c, br, "allowed.example:443", "Host: proxy.example\r\n"); resp.StatusCode != 403 {
		t.Fatalf("CONNECT status = %d, want 403", resp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if heads := fp.seenHeads(); len(heads) != 0 {
		t.Fatalf("CONNECT reached the upstream proxy: %q", heads)
	}
}

// T13: the tunnel runs the raw pipeline, so a (raw, on_chunk) plugin
// hook sees and can rewrite tunnel chunks.
func TestTransparent_ConnectTunnel_RawPluginHook(t *testing.T) {
	ctx := transparentCtx(t)
	fp := newFakeTunnelProxy(t, tunnelProxyOpts{lineEcho: true})
	engine := loadRawWinsPlugin(t, ctx, `
def on_chunk(msg, ctx):
    if msg["bytes"] == b"ping\r\n":
        msg["bytes"] = b"PING\r\n"
    return None
register_hook("raw", "on_chunk", on_chunk)
`)
	p := startTransparentProxy(t, ctx, fp.addr(), func(d *proxybuild.Deps) { d.PluginV2Engine = engine })
	c := p.dial(t)
	br := bufio.NewReader(c)
	if resp := sendConnect(t, c, br, "echo.example:7", "Host: echo.example:7\r\n"); resp.StatusCode != 200 {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	if _, err := io.WriteString(c, "ping\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	if line, err := br.ReadString('\n'); err != nil || line != "ok PING\r\n" {
		t.Fatalf("reply %q, %v; want the plugin-rewritten %q", line, err, "ok PING\r\n")
	}
}

// T13 (revocation): if the scope revokes the upstream proxy between the
// CONNECT and its 200, the swapped tunnel does not carry a byte: the
// client's connection closes and no tunnel byte reaches the proxy. The
// policy change re-evaluates the live connection (LiveConns), which cuts
// it whether or not the raw-relay admission gate runs, so this test does
// not isolate the gate; TestRunStackSession_ConnectTunnel_AdmissionGate-
// RefusesPathScopedProxy (internal/session) is the one that fails without
// it.
func TestTransparent_ConnectTunnel_RevokedProxyClosesTunnel(t *testing.T) {
	ctx := transparentCtx(t)
	scope := policyScope([]connector.TargetRule{{Hostname: "127.0.0.1"}, {Hostname: "allowed.example"}}, nil)
	fp := newFakeTunnelProxy(t, tunnelProxyOpts{lineEcho: true, beforeReply: func() {
		scope.SetPolicyRules([]connector.TargetRule{{Hostname: "allowed.example"}}, nil)
	}})
	p := startTransparentProxy(t, ctx, fp.addr(), withScope(scope))
	c := p.dial(t)
	br := bufio.NewReader(c)
	if resp := sendConnect(t, c, br, "allowed.example:443", "Host: allowed.example:443\r\n"); resp.StatusCode != 200 {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	_, _ = io.WriteString(c, "ping\r\n")
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(br)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("tunnel to a revoked target not closed within 5s")
	}
	if len(b) != 0 {
		t.Fatalf("read %q through a refused tunnel, want none", b)
	}
	if lines := fp.seenLines(); len(lines) != 0 {
		t.Fatalf("tunnel bytes reached the revoked target: %q", lines)
	}
}
