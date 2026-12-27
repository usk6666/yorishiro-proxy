//go:build e2e && !e2e_smoke

// USK-1483 exhaustive tier: an upstream-proxy hop failure — an
// unreachable SOCKS5 proxy, or an HTTP proxy answering CONNECT with 407 —
// is logged at Warn from every entry point (plain-HTTP forward, CONNECT and
// SOCKS5 inner plaintext, tcp_forwards) with the listener, target,
// credential-free upstream proxy and cause; an origin dial failure without
// an upstream proxy stays Debug; and a CONNECT TLS MITM through a 407
// proxy yields the hop-failure Warn instead of the "stack build failed"
// Warn. Driven through a real Manager + BuildLiveStack. Client helpers
// come from gate_ratelimit_record_integration_test.go (sendAndReadAll),
// scope_host_alias_integration_test.go (connectStatus, socks5Connect,
// portOf), tcp_forward_scope_integration_test.go (dialScopeForward,
// readClosedNoBytes), upstream_dial_failure_record_integration_test.go
// (deadTCPAddr, readUntilClosed) and upstream_tls_error_integration_test.go
// (connectAndAttemptHandshake).
package proxybuild_test

import (
	"context"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/cert"
	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

const (
	usk1483User   = "usk1483user"
	usk1483Secret = "s3cret"
	hopWarnMsg    = `msg="upstream proxy hop failed"`
)

// upstreamProxyWarnFixture is a live proxy (main listener + one
// tcp_forwards entry) with its captured logs.
type upstreamProxyWarnFixture struct {
	logs      *testutil.CaptureLogger
	buildCfg  *connector.BuildConfig
	proxyAddr string
	fwdAddr   string
}

// startUpstreamProxyWarnProxy starts the fixture; the tcp_forwards entry
// targets fwdTarget with protocol http.
func startUpstreamProxyWarnProxy(t *testing.T, fwdTarget string) *upstreamProxyWarnFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	logs, logger := testutil.NewCaptureLogger()
	ca := &cert.CA{}
	if err := ca.Generate(); err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	buildCfg := &connector.BuildConfig{
		ProxyConfig:        &config.ProxyConfig{},
		Issuer:             cert.NewIssuer(ca),
		InsecureSkipVerify: true,
	}
	store := &flowStoreCapture{}
	mgr, err := proxybuild.NewManager(proxybuild.ManagerConfig{
		Logger:      logger,
		BuildConfig: buildCfg,
		StackFactory: func(ctx context.Context, name, addr string) (*proxybuild.Stack, error) {
			return proxybuild.BuildLiveStack(ctx, proxybuild.Deps{
				Logger:       logger,
				ListenerName: name,
				ListenAddr:   addr,
				FlowStore:    store,
				BuildConfig:  buildCfg,
				Scope:        connector.NewTargetScope(),
				LiveConns:    connector.NewLiveConns(logger),
			})
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.StopAll(context.Background()) })
	if err := mgr.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("manager.Start: %v", err)
	}
	if err := mgr.StartTCPForwards(ctx, proxybuild.TCPForwardParams{
		Forwards: map[string]*config.ForwardConfig{"0": {Target: fwdTarget, Protocol: "http"}},
	}); err != nil {
		t.Fatalf("StartTCPForwards: %v", err)
	}
	_, addr := mgr.Status()
	fwdAddr := mgr.TCPForwardAddrs()["0"]
	if addr == "" || fwdAddr == "" {
		t.Fatalf("listeners not bound: main=%q forward=%q", addr, fwdAddr)
	}
	return &upstreamProxyWarnFixture{logs: logs, buildCfg: buildCfg, proxyAddr: addr, fwdAddr: fwdAddr}
}

// startCONNECT407Proxy is an HTTP proxy answering every CONNECT with 407.
func startCONNECT407Proxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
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
				_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"usk1483\"\r\nContent-Length: 0\r\n\r\n")
			}(c)
		}
	}()
	return ln.Addr().String()
}

// hopWarns returns the hop-failure Warn lines.
func hopWarns(out string) []string {
	var got []string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, hopWarnMsg) {
			got = append(got, line)
		}
	}
	return got
}

// waitHopWarns polls until a hop-failure Warn for target appears or 5s
// pass, then lets 200ms settle so a duplicate would show.
func waitHopWarns(logs *testutil.CaptureLogger, target string) []string {
	match := func() []string {
		var got []string
		for _, l := range hopWarns(logs.Output()) {
			if strings.Contains(l, "target="+target+" ") {
				got = append(got, l)
			}
		}
		return got
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(match()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	return match()
}

// entryPoint drives one entry point to target and waits for the proxy to
// give up on it. fwd is the forward entry's fixed target.
type entryPoint struct {
	name string
	via  string
	run  func(t *testing.T, f *upstreamProxyWarnFixture, target string)
}

const usk1483Inner = "GET /usk1483 HTTP/1.1\r\nHost: origin.example\r\n\r\n"

var usk1483EntryPoints = []entryPoint{
	{name: "plain-http", via: "http1-forward", run: func(t *testing.T, f *upstreamProxyWarnFixture, target string) {
		_, got := sendAndReadAll(t, f.proxyAddr, "GET http://"+target+"/usk1483 HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
		if !strings.HasPrefix(string(got), "HTTP/1.1 502 ") {
			t.Errorf("forward answered %q, want 502", got)
		}
	}},
	{name: "connect-inner", via: "connect", run: func(t *testing.T, f *upstreamProxyWarnFixture, target string) {
		c, br, line := connectStatus(t, f.proxyAddr, target)
		if !strings.Contains(line, " 200") {
			t.Fatalf("CONNECT status line = %q, want 200", line)
		}
		_, _ = io.WriteString(c, usk1483Inner)
		readUntilClosed(t, c, br, 5*time.Second)
	}},
	{name: "socks5-inner", via: "socks5", run: func(t *testing.T, f *upstreamProxyWarnFixture, target string) {
		host, _, _ := net.SplitHostPort(target)
		c, rep := socks5Connect(t, f.proxyAddr, host, portOf(t, target))
		if rep != 0x00 {
			t.Fatalf("SOCKS5 REP = %#x, want 0x00", rep)
		}
		_, _ = io.WriteString(c, usk1483Inner)
		readUntilClosed(t, c, c, 5*time.Second)
	}},
	{name: "tcp-forward", via: "tcp-forward", run: func(t *testing.T, f *upstreamProxyWarnFixture, _ string) {
		c := dialScopeForward(t, f.fwdAddr)
		_, _ = io.WriteString(c, usk1483Inner)
		readClosedNoBytes(t, c, 5*time.Second)
	}},
}

// TestProxybuild_UpstreamProxyWarn_EntryPoints is test-plan T7 (AC1).
func TestProxybuild_UpstreamProxyWarn_EntryPoints(t *testing.T) {
	proxies := []struct {
		name   string
		scheme string
		start  func(t *testing.T) string
		status string
	}{
		{name: "socks5-unreachable", scheme: "socks5", start: deadTCPAddr},
		{name: "http-407", scheme: "http", start: startCONNECT407Proxy, status: "status=407"},
	}
	for pi, px := range proxies {
		for ei, ep := range usk1483EntryPoints {
			t.Run(px.name+"/"+ep.name, func(t *testing.T) {
				// A distinct TEST-NET-2 target per case: with an upstream
				// proxy configured it is never dialed directly.
				target := "198.51.100." + strconv.Itoa(100+pi*10+ei) + ":8080"
				f := startUpstreamProxyWarnProxy(t, target)
				proxyAddr := px.start(t)
				u, err := url.Parse(px.scheme + "://" + usk1483User + ":" + usk1483Secret + "@" + proxyAddr)
				if err != nil {
					t.Fatalf("parse proxy URL: %v", err)
				}
				f.buildCfg.SetUpstreamProxy(u)

				ep.run(t, f, target)

				lines := waitHopWarns(f.logs, target)
				if len(lines) != 1 {
					t.Fatalf("%d hop-failure Warns for %s, want 1; logs:\n%s", len(lines), target, f.logs.Output())
				}
				wants := []string{
					"listener=" + proxybuild.DefaultListenerName,
					"via=" + ep.via,
					"target=" + target,
					"upstream_proxy=" + px.scheme + "://" + proxyAddr + " ",
					"error=",
				}
				if px.status != "" {
					wants = append(wants, px.status)
				}
				for _, w := range wants {
					if !strings.Contains(lines[0], w) {
						t.Errorf("Warn %q lacks %q", lines[0], w)
					}
				}
				if out := f.logs.Output(); strings.Contains(out, usk1483Secret) {
					t.Errorf("logs leak the proxy credential:\n%s", out)
				}
			})
		}
	}
}

// TestProxybuild_UpstreamProxyWarn_NoProxyStaysDebug is test-plan T8
// (AC2): without an upstream proxy, an origin dial failure from every
// entry point logs no hop-failure Warn and keeps its Debug line.
func TestProxybuild_UpstreamProxyWarn_NoProxyStaysDebug(t *testing.T) {
	debugMsg := map[string]string{
		"plain-http":    `msg="plain HTTP upstream dial failed"`,
		"connect-inner": `msg="inner plain upstream dial failed"`,
		"socks5-inner":  `msg="inner plain upstream dial failed"`,
		"tcp-forward":   `msg="tcp forward upstream dial failed"`,
	}
	for _, ep := range usk1483EntryPoints {
		t.Run(ep.name, func(t *testing.T) {
			// The forward target must be fixed before the listeners bind,
			// so re-draw if the dead port was handed to one of them.
			var f *upstreamProxyWarnFixture
			var dead string
			for range 5 {
				dead = deadTCPAddr(t)
				f = startUpstreamProxyWarnProxy(t, dead)
				if f.proxyAddr != dead && f.fwdAddr != dead {
					break
				}
			}
			ep.run(t, f, dead)
			deadline := time.Now().Add(5 * time.Second)
			for !strings.Contains(f.logs.Output(), debugMsg[ep.name]) && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(200 * time.Millisecond)
			out := f.logs.Output()
			if !strings.Contains(out, debugMsg[ep.name]) {
				t.Errorf("no %s Debug line; logs:\n%s", debugMsg[ep.name], out)
			}
			if w := hopWarns(out); len(w) != 0 {
				t.Errorf("direct dial failure logged hop-failure Warns %q", w)
			}
		})
	}
}

// TestProxybuild_UpstreamProxyWarn_TLSMITM is test-plan T9: a CONNECT TLS
// MITM through a 407 proxy logs the hop-failure Warn once and no "stack
// build failed" Warn; without a proxy the origin failure keeps the
// existing "stack build failed" Warn.
func TestProxybuild_UpstreamProxyWarn_TLSMITM(t *testing.T) {
	const stackWarn = `level=WARN msg="stack build failed"`
	t.Run("407 proxy", func(t *testing.T) {
		const target = "198.51.100.200:443"
		f := startUpstreamProxyWarnProxy(t, "198.51.100.201:80")
		u, _ := url.Parse("http://" + usk1483User + ":" + usk1483Secret + "@" + startCONNECT407Proxy(t))
		f.buildCfg.SetUpstreamProxy(u)
		if err := connectAndAttemptHandshake(t, f.proxyAddr, target); err == nil {
			t.Fatal("client TLS handshake through a 407 upstream proxy succeeded")
		}
		lines := waitHopWarns(f.logs, target)
		if len(lines) != 1 || !strings.Contains(lines[0], "via=connect") || !strings.Contains(lines[0], "status=407") {
			t.Errorf("hop-failure Warns = %q, want one with via=connect status=407; logs:\n%s", lines, f.logs.Output())
		}
		if out := f.logs.Output(); strings.Contains(out, stackWarn) {
			t.Errorf("hop failure also logged %s:\n%s", stackWarn, out)
		}
	})
	t.Run("no proxy keeps the stack build Warn", func(t *testing.T) {
		f := startUpstreamProxyWarnProxy(t, "198.51.100.202:80")
		dead := deadTCPAddr(t)
		if err := connectAndAttemptHandshake(t, f.proxyAddr, dead); err == nil {
			t.Fatal("client TLS handshake through a dead upstream succeeded")
		}
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(f.logs.Output(), stackWarn) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		out := f.logs.Output()
		if !strings.Contains(out, stackWarn) {
			t.Errorf("no %s for a direct origin failure; logs:\n%s", stackWarn, out)
		}
		if w := hopWarns(out); len(w) != 0 {
			t.Errorf("direct origin failure logged hop-failure Warns %q", w)
		}
	})
}
