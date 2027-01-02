//go:build e2e && !e2e_smoke

// USK-1122: upstream_proxy_rules pick the upstream proxy by dial-target
// host. Every dial path — a CONNECT / SOCKS5 tunnel (TLS and plaintext
// inside), a plain HTTP forward request, and the HTTP/1 and HTTP/2
// redials — must route x.a.example through P1, b.example through P2,
// localhost directly, and an unmatched d.example through the listener's
// own upstream proxy (P3). Each upstream proxy records the CONNECT
// authority it served; the names other than localhost do not resolve, so
// a dial that skipped its proxy fails instead of passing silently.
package proxybuild_test

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	gohttp "net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

// authorityRecorder is an upstream HTTP CONNECT proxy that records every
// CONNECT authority and bridges the tunnel to 127.0.0.1 on that
// authority's port (the test names do not resolve).
type authorityRecorder struct {
	*tcpTestServer
	mu   sync.Mutex
	seen []string
}

func newAuthorityRecorder(t *testing.T) *authorityRecorder {
	t.Helper()
	r := &authorityRecorder{}
	r.tcpTestServer = newTCPTestServer(t, "tcp4", "127.0.0.1:0", func(c net.Conn) {
		br := bufio.NewReader(c)
		req, err := gohttp.ReadRequest(br)
		if err != nil || req.Method != gohttp.MethodConnect {
			return
		}
		r.mu.Lock()
		r.seen = append(r.seen, req.Host)
		r.mu.Unlock()
		_, port, err := net.SplitHostPort(req.Host)
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		up, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer up.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
		<-done
		_ = up.Close()
		_ = c.Close()
		<-done
	})
	return r
}

func (r *authorityRecorder) authorities() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

func (r *authorityRecorder) url() string { return "http://" + r.addr().String() }

// ruleProxies are the three upstream proxies of the rule set.
type ruleProxies struct{ p1, p2, p3 *authorityRecorder }

func newRuleProxies(t *testing.T) *ruleProxies {
	t.Helper()
	return &ruleProxies{p1: newAuthorityRecorder(t), p2: newAuthorityRecorder(t), p3: newAuthorityRecorder(t)}
}

// install returns the Deps mutation that makes the harness an explicit
// proxy with the rules and the listener's own upstream proxy P3. The
// rules go through config validation exactly as proxy_start does.
func (rp *ruleProxies) install(t *testing.T) func(*proxybuild.Deps) {
	t.Helper()
	rules := []config.UpstreamProxyRule{
		{Hosts: []string{"*.a.example"}, UpstreamProxy: &config.UpstreamProxyConfig{URL: rp.p1.url()}},
		{Hosts: []string{"b.example"}, UpstreamProxy: &config.UpstreamProxyConfig{URL: rp.p2.url()}},
		{Hosts: []string{"localhost"}, Direct: true},
	}
	compiled, err := connector.CompileUpstreamProxyRules(rules, transparentListenerName)
	if err != nil || compiled == nil {
		t.Fatalf("CompileUpstreamProxyRules: (%v, %v)", compiled, err)
	}
	static, err := url.Parse(rp.p3.url())
	if err != nil {
		t.Fatal(err)
	}
	return func(d *proxybuild.Deps) {
		explicitProxy(d)
		d.BuildConfig.SetUpstreamProxyForListener(transparentListenerName, static)
		d.BuildConfig.SetUpstreamProxyRulesForListener(transparentListenerName, compiled)
	}
}

// ruleDest is one destination host and the proxy it must go through
// (nil: a direct dial).
type ruleDest struct {
	host string
	via  func(*ruleProxies) *authorityRecorder
}

var ruleDests = []ruleDest{
	{"x.a.example", func(rp *ruleProxies) *authorityRecorder { return rp.p1 }},
	{"y.x.a.example", func(rp *ruleProxies) *authorityRecorder { return rp.p1 }},
	{"b.example", func(rp *ruleProxies) *authorityRecorder { return rp.p2 }},
	{"localhost", func(*ruleProxies) *authorityRecorder { return nil }},
	{"d.example", func(rp *ruleProxies) *authorityRecorder { return rp.p3 }},
}

// requireRouted fails unless every proxy served exactly the authorities
// of the destinations routed to it (times per dial), and no proxy served
// a direct destination.
func requireRouted(t *testing.T, rp *ruleProxies, port uint16, perDest int, dests []ruleDest) {
	t.Helper()
	want := map[*authorityRecorder][]string{rp.p1: nil, rp.p2: nil, rp.p3: nil}
	for _, d := range dests {
		if via := d.via(rp); via != nil {
			for i := 0; i < perDest; i++ {
				want[via] = append(want[via], net.JoinHostPort(d.host, strconv.Itoa(int(port))))
			}
		}
	}
	for rec, name := range map[*authorityRecorder]string{rp.p1: "P1", rp.p2: "P2", rp.p3: "P3"} {
		got := rec.authorities()
		if strings.Join(got, " ") != strings.Join(want[rec], " ") {
			t.Errorf("%s served CONNECTs %q, want %q", name, got, want[rec])
		}
	}
}

// hostTunnel opens a tunnel to host:port on c through the explicit proxy.
type hostTunnel struct {
	name string
	open func(t *testing.T, c net.Conn, host string, port uint16)
}

var hostTunnels = []hostTunnel{
	{"CONNECT", func(t *testing.T, c net.Conn, host string, port uint16) {
		authority := net.JoinHostPort(host, strconv.Itoa(int(port)))
		_, _ = io.WriteString(c, "CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n\r\n")
		resp, err := gohttp.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("CONNECT %s: %v %v", authority, resp, err)
		}
	}},
	{"SOCKS5", func(t *testing.T, c net.Conn, host string, port uint16) {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		reply := make([]byte, 2)
		if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0x00 {
			t.Fatalf("SOCKS5 method: %x %v", reply, err)
		}
		req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...)
		req = binary.BigEndian.AppendUint16(req, port)
		_, _ = c.Write(req)
		rep := make([]byte, 10)
		if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0x00 {
			t.Fatalf("SOCKS5 connect %s: %x %v", host, rep, err)
		}
	}},
}

// CONNECT / SOCKS5 with TLS inside (MITM, HTTP/1.1): each destination's
// upstream dial goes through the proxy its rule names.
func TestUpstreamProxyRules_ExplicitTLSTunnels_RouteByHost(t *testing.T) {
	for _, tn := range hostTunnels {
		t.Run(tn.name, func(t *testing.T) {
			ctx := transparentCtx(t)
			rp := newRuleProxies(t)
			up := newCapturingTLSUpstream(t, []string{"http/1.1"}, serveHTTPS)
			p := startTransparentProxy(t, ctx, up.addr(), rp.install(t))
			for _, d := range ruleDests {
				c := p.dial(t)
				tn.open(t, c, d.host, up.addr().Port())
				tlc := tls.Client(c, &tls.Config{ServerName: d.host, NextProtos: []string{"http/1.1"}, InsecureSkipVerify: true}) //nolint:gosec // test
				if err := tlc.Handshake(); err != nil {
					t.Fatalf("%s: inner handshake: %v", d.host, err)
				}
				resp, body := httpsGet(t, tlc, bufio.NewReader(tlc), "/tls", d.host, true)
				if resp.StatusCode != 200 || !strings.Contains(body, "path=/tls") {
					t.Fatalf("%s: response %d %q", d.host, resp.StatusCode, body)
				}
				_ = c.Close()
			}
			requireRouted(t, rp, up.addr().Port(), 1, ruleDests)
		})
	}
}

// CONNECT / SOCKS5 with plaintext HTTP/1 inside.
func TestUpstreamProxyRules_ExplicitPlaintextTunnels_RouteByHost(t *testing.T) {
	for _, tn := range hostTunnels {
		t.Run(tn.name, func(t *testing.T) {
			ctx := transparentCtx(t)
			rp := newRuleProxies(t)
			up := newRawHTTPUpstream(t)
			p := startTransparentProxy(t, ctx, up.addr(), rp.install(t))
			for _, d := range ruleDests {
				c := p.dial(t)
				tn.open(t, c, d.host, up.addr().Port())
				resp, body := httpsGet(t, c, bufio.NewReader(c), "/plain", d.host, true)
				if resp.StatusCode != 200 || !strings.Contains(body, "/plain") {
					t.Fatalf("%s: response %d %q", d.host, resp.StatusCode, body)
				}
				_ = c.Close()
			}
			requireRouted(t, rp, up.addr().Port(), 1, ruleDests)
		})
	}
}

// Plain HTTP forward proxy requests (absolute-form request-target).
func TestUpstreamProxyRules_PlainHTTPForward_RouteByHost(t *testing.T) {
	ctx := transparentCtx(t)
	rp := newRuleProxies(t)
	up := newRawHTTPUpstream(t)
	p := startTransparentProxy(t, ctx, up.addr(), rp.install(t))
	port := strconv.Itoa(int(up.addr().Port()))
	for _, d := range ruleDests {
		c := p.dial(t)
		authority := net.JoinHostPort(d.host, port)
		req := fmt.Sprintf("GET http://%s/fwd HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", authority, authority)
		if _, err := io.WriteString(c, req); err != nil {
			t.Fatalf("write: %v", err)
		}
		resp, err := gohttp.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("%s: read response: %v", d.host, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), "/fwd") {
			t.Fatalf("%s: response %d %q", d.host, resp.StatusCode, body)
		}
		_ = c.Close()
	}
	requireRouted(t, rp, up.addr().Port(), 1, ruleDests)
}

// The HTTP/1 redial after the upstream closed its keep-alive connection
// goes through the same rule's proxy as the first dial.
func TestUpstreamProxyRules_H1Redial_RouteByHost(t *testing.T) {
	for _, tn := range hostTunnels {
		t.Run(tn.name, func(t *testing.T) {
			ctx := transparentCtx(t)
			rp := newRuleProxies(t)
			closed := make(chan struct{}, 2)
			up := newCapturingTLSUpstream(t, []string{"http/1.1"}, serveOnceThenClose(closed))
			p := startTransparentProxy(t, ctx, up.addr(), rp.install(t))
			c := p.dial(t)
			tn.open(t, c, "x.a.example", up.addr().Port())
			tlc := tls.Client(c, &tls.Config{ServerName: "x.a.example", NextProtos: []string{"http/1.1"}, InsecureSkipVerify: true}) //nolint:gosec // test
			if err := tlc.Handshake(); err != nil {
				t.Fatalf("inner handshake: %v", err)
			}
			keepAliveAcrossUpstreamClose(t, tlc, "x.a.example", closed)
			if n := len(up.seenHellos()); n != 2 {
				t.Fatalf("origin saw %d ClientHellos, want 2 (first dial + redial)", n)
			}
			requireRouted(t, rp, up.addr().Port(), 2, ruleDests[:1])
		})
	}
}

// The HTTP/2 redial after upstream GOAWAY (and any pre-warm redial) goes
// through the same rule's proxy — the h2 pool key and the dial agree.
func TestUpstreamProxyRules_H2GoAwayRedial_RouteByHost(t *testing.T) {
	for _, tn := range hostTunnels {
		t.Run(tn.name, func(t *testing.T) {
			ctx := transparentCtx(t)
			rp := newRuleProxies(t)
			origin := startRefusingH2Origin(t, originGoAwayAfterEachFirst, 0)
			_, portStr, _ := net.SplitHostPort(origin.addr)
			port, _ := strconv.Atoi(portStr)
			p := startTransparentProxy(t, ctx, netip.MustParseAddrPort(origin.addr), rp.install(t))
			c := p.dial(t)
			tn.open(t, c, "b.example", uint16(port))
			tlc := tls.Client(c, &tls.Config{ServerName: "b.example", NextProtos: []string{"h2"}, InsecureSkipVerify: true}) //nolint:gosec // test
			if err := tlc.Handshake(); err != nil {
				t.Fatalf("inner handshake: %v", err)
			}
			h2AcrossUpstreamGoAway(t, newRawH2Client(t, tlc), origin)

			got := rp.p2.authorities()
			if len(got) < 2 {
				t.Fatalf("P2 served %q, want >= 2 CONNECTs (first dial + redial)", got)
			}
			for i, a := range got {
				if a != net.JoinHostPort("b.example", portStr) {
					t.Errorf("P2 CONNECT %d = %q, want b.example:%s", i, a, portStr)
				}
			}
			if o := append(rp.p1.authorities(), rp.p3.authorities()...); len(o) != 0 {
				t.Errorf("P1 / P3 served %q, want nothing", o)
			}
		})
	}
}
