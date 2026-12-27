package connector

// USK-1483: upstream-proxy hop failures are typed (*UpstreamProxyError)
// and logged at Warn, throttled per (listener, target), by every entry
// point. The proxy stubs below reply with the wire shapes a real proxy
// sends: an HTTP/1.1 status line + headers for CONNECT (RFC 9110 §9.3.6)
// and the RFC 1928 §6 reply for SOCKS5.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

// proxy407Response is a CONNECT refusal as a proxy requiring Basic auth
// sends it.
const proxy407Response = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"usk1483\"\r\nContent-Length: 0\r\n\r\n"

// proxyCredential is the userinfo secret the stubs are configured with; it
// must never appear in an error field or a log line.
const proxyCredential = "s3cret"

// startCONNECTStatusStub accepts CONNECT requests, answers each with
// response and closes the connection.
func startCONNECTStatusStub(t *testing.T, response string) string {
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
				_, _ = io.WriteString(c, response)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startSOCKS5ReplyStub accepts SOCKS5 clients, selects no-auth, reads the
// CONNECT request and answers it with reply code rep.
func startSOCKS5ReplyStub(t *testing.T, rep byte) string {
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
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, hdr[1])); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var addrLen int
				switch req[3] {
				case 0x01:
					addrLen = 4
				case 0x04:
					addrLen = 16
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(c, l); err != nil {
						return
					}
					addrLen = int(l[0])
				}
				if _, err := io.ReadFull(c, make([]byte, addrLen+2)); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}(c)
		}
	}()
	return ln.Addr().String()
}

// deadLoopbackAddr returns a loopback address nothing listens on.
func deadLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func mustProxyURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

// assertUpstreamProxyError checks err carries an *UpstreamProxyError for
// proxyEP / target with the given status and no credential.
func assertUpstreamProxyError(t *testing.T, err error, proxyEP, target string, status int) *UpstreamProxyError {
	t.Helper()
	if err == nil {
		t.Fatal("dial succeeded, want an upstream proxy failure")
	}
	var pe *UpstreamProxyError
	if !errors.As(err, &pe) {
		t.Fatalf("errors.As(*UpstreamProxyError) = false for %T %q", err, err)
	}
	if pe.Proxy != proxyEP || pe.Target != target || pe.StatusCode != status {
		t.Errorf("UpstreamProxyError Proxy=%q Target=%q StatusCode=%d, want %q / %q / %d", pe.Proxy, pe.Target, pe.StatusCode, proxyEP, target, status)
	}
	if s := fmt.Sprintf("%+v %s", *pe, err); strings.Contains(s, proxyCredential) || strings.Contains(s, "usk1483user") {
		t.Errorf("UpstreamProxyError leaks userinfo: %s", s)
	}
	return pe
}

// TestDialViaUpstreamProxy_HTTPProxyNon200IsTyped is test-plan T1: a
// CONNECT answered with 407 or 502 is an *UpstreamProxyError carrying the
// status, and the error text is the pre-USK-1483 text byte-for-byte.
func TestDialViaUpstreamProxy_HTTPProxyNon200IsTyped(t *testing.T) {
	cases := []struct {
		name     string
		response string
		status   int
	}{
		{name: "407", response: proxy407Response, status: 407},
		{name: "502", response: "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n", status: 502},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := startCONNECTStatusStub(t, tc.response)
			u := mustProxyURL(t, "http://usk1483user:"+proxyCredential+"@"+addr)
			const target = "198.51.100.10:443"
			truncated := tc.response
			if len(truncated) > 64 {
				truncated = truncated[:64]
			}
			wantMsg := "CONNECT to " + target + " via proxy " + addr + " failed: " + truncated

			_, err := DialViaUpstreamProxy(context.Background(), u, target, 2*time.Second)
			assertUpstreamProxyError(t, err, "http://"+addr, target, tc.status)
			if err != nil && err.Error() != wantMsg {
				t.Errorf("Error() = %q, want %q", err.Error(), wantMsg)
			}

			ctx := ContextWithUpstreamProxyOverride(context.Background(), u)
			_, err = MaybeDialViaUpstreamProxy(ctx, target, 2*time.Second)
			assertUpstreamProxyError(t, err, "http://"+addr, target, tc.status)
			if err != nil && err.Error() != wantMsg {
				t.Errorf("MaybeDialViaUpstreamProxy Error() = %q, want %q", err.Error(), wantMsg)
			}
		})
	}
}

// TestDialViaUpstreamProxy_ProxyUnreachableIsTyped is test-plan T1/T2: an
// HTTP or SOCKS5 proxy nothing listens on is an *UpstreamProxyError with
// status 0 whose cause stays reachable through errors.As.
func TestDialViaUpstreamProxy_ProxyUnreachableIsTyped(t *testing.T) {
	for _, scheme := range []string{"http", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			dead := deadLoopbackAddr(t)
			u := mustProxyURL(t, scheme+"://usk1483user:"+proxyCredential+"@"+dead)
			const target = "198.51.100.11:80"
			_, err := DialViaUpstreamProxy(context.Background(), u, target, 2*time.Second)
			assertUpstreamProxyError(t, err, scheme+"://"+dead, target, 0)
			var oe *net.OpError
			if !errors.As(err, &oe) {
				t.Errorf("errors.As(*net.OpError) = false for %q", err)
			}
			wantPrefix := map[string]string{
				"http":   "dial HTTP proxy " + dead + ": ",
				"socks5": "SOCKS5 dial " + target + " via " + dead + ": ",
			}[scheme]
			if err != nil && !strings.HasPrefix(err.Error(), wantPrefix) {
				t.Errorf("Error() = %q, want prefix %q", err.Error(), wantPrefix)
			}
		})
	}
}

// TestDialViaUpstreamProxy_SOCKS5ReplyCodeIsTyped is test-plan T2: a
// SOCKS5 proxy answering REP=0x04 (host unreachable) is typed and the
// reply text stays in the error.
func TestDialViaUpstreamProxy_SOCKS5ReplyCodeIsTyped(t *testing.T) {
	addr := startSOCKS5ReplyStub(t, 0x04)
	u := mustProxyURL(t, "socks5://usk1483user:"+proxyCredential+"@"+addr)
	const target = "198.51.100.12:80"
	_, err := DialViaUpstreamProxy(context.Background(), u, target, 2*time.Second)
	assertUpstreamProxyError(t, err, "socks5://"+addr, target, 0)
	if err != nil && !strings.Contains(err.Error(), "host unreachable") {
		t.Errorf("Error() = %q, want the reply text", err.Error())
	}
}

// TestDialUpstreamRaw_UpstreamProxyErrorClassification is test-plan T3:
// a proxy hop failure is still found through DialUpstreamRaw's wrapping;
// a direct dial failure and an origin TLS failure behind a working proxy
// are not hop failures.
func TestDialUpstreamRaw_UpstreamProxyErrorClassification(t *testing.T) {
	t.Run("proxy 407 through DialUpstreamRaw", func(t *testing.T) {
		addr := startCONNECTStatusStub(t, proxy407Response)
		const target = "198.51.100.13:443"
		_, _, err := DialUpstreamRaw(context.Background(), target, DialRawOpts{
			UpstreamProxy: mustProxyURL(t, "http://"+addr), DialTimeout: 2 * time.Second,
		})
		assertUpstreamProxyError(t, err, "http://"+addr, target, 407)
		if !isUpstreamTCPDialError(err) {
			t.Errorf("isUpstreamTCPDialError = false for %q", err)
		}
	})
	t.Run("direct dial failure", func(t *testing.T) {
		dead := deadLoopbackAddr(t)
		_, _, err := DialUpstreamRaw(context.Background(), dead, DialRawOpts{DialTimeout: 2 * time.Second})
		if err == nil {
			t.Fatal("direct dial to a dead port succeeded")
		}
		var pe *UpstreamProxyError
		if errors.As(err, &pe) {
			t.Errorf("direct dial failure carries *UpstreamProxyError: %q", err)
		}
		if !isUpstreamTCPDialError(err) {
			t.Errorf("isUpstreamTCPDialError = false for %q", err)
		}
	})
	t.Run("origin TLS failure behind a working proxy", func(t *testing.T) {
		addr := startCONNECTStatusStub(t, "HTTP/1.1 200 Connection established\r\n\r\n")
		_, _, err := DialUpstreamRaw(context.Background(), "198.51.100.14:443", DialRawOpts{
			UpstreamProxy: mustProxyURL(t, "http://"+addr), DialTimeout: 2 * time.Second,
			TLSConfig: &tls.Config{ServerName: "origin.example"},
		})
		if err == nil {
			t.Fatal("TLS handshake over a closed tunnel succeeded")
		}
		var pe *UpstreamProxyError
		if errors.As(err, &pe) {
			t.Errorf("origin TLS failure carries *UpstreamProxyError: %q", err)
		}
	})
}

// fakeClock is an injectable time source.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// TestUpstreamProxyWarnLimiter_Window is test-plan T5: one Warn per key
// per window, the suppressed count carried by the next Warn, keys
// independent.
func TestUpstreamProxyWarnLimiter_Window(t *testing.T) {
	clk := newFakeClock()
	l := newUpstreamProxyWarnLimiter()
	l.now = clk.Now
	type obs struct {
		warn       bool
		suppressed int64
	}
	type key struct{ listener, target string }
	step := func(k key, want obs) {
		t.Helper()
		w, s, o := l.observe(k.listener, k.target)
		if w != want.warn || s != want.suppressed || o {
			t.Errorf("observe(%q, %q) = (%v, %d, overflow %v), want (%v, %d, false)", k.listener, k.target, w, s, o, want.warn, want.suppressed)
		}
	}
	a, b, c := key{"L1", "a:80"}, key{"L1", "b:80"}, key{"L2", "a:80"}
	step(a, obs{warn: true})
	step(a, obs{})
	clk.Advance(9 * time.Second)
	step(a, obs{})
	step(b, obs{warn: true})
	step(c, obs{warn: true})
	clk.Advance(time.Second)
	step(a, obs{warn: true, suppressed: 2})
	step(a, obs{})
	step(b, obs{})
}

// TestUpstreamProxyWarnLimiter_Bounded is test-plan T5: past the key cap
// the map stays bounded, the overflow bucket warns at most once per
// window, and expired keys are swept to make room.
func TestUpstreamProxyWarnLimiter_Bounded(t *testing.T) {
	clk := newFakeClock()
	l := newUpstreamProxyWarnLimiter()
	l.now = clk.Now
	l.maxKeys = 4
	for i := range 4 {
		if w, _, _ := l.observe("L", fmt.Sprintf("t%d:80", i)); !w {
			t.Errorf("key %d: first failure did not warn", i)
		}
	}
	warns := 0
	for i := 4; i < 20; i++ {
		if w, _, _ := l.observe("L", fmt.Sprintf("t%d:80", i)); w {
			warns++
		}
	}
	if warns != 1 {
		t.Errorf("overflow keys warned %d times in one window, want 1", warns)
	}
	l.mu.Lock()
	n := len(l.entries)
	l.mu.Unlock()
	if n > l.maxKeys {
		t.Errorf("limiter holds %d keys, want <= %d", n, l.maxKeys)
	}
	clk.Advance(upstreamProxyWarnWindow)
	if w, s, o := l.observe("L", "fresh:80"); !w || s != 0 || o {
		t.Errorf("new key after the window = (%v, %d, overflow %v), want its own first Warn (true, 0, false)", w, s, o)
	}
	l.mu.Lock()
	_, own := l.entries["L\x00fresh:80"]
	n = len(l.entries)
	l.mu.Unlock()
	if !own {
		t.Error("expired keys were not swept: the fresh key went to the overflow bucket")
	}
	if n > l.maxKeys {
		t.Errorf("limiter holds %d keys after the sweep, want <= %d", n, l.maxKeys)
	}
}

// warnLines returns the captured Warn lines for the hop-failure message.
func warnLines(out string) []string {
	var got []string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, `msg="upstream proxy hop failed"`) {
			got = append(got, line)
		}
	}
	return got
}

// TestLogUpstreamProxyFailure_Attributes is test-plan T11 plus the Warn
// shape: a hop failure warns with listener / via / target / upstream_proxy
// / error / status / suppressed; a canceled dial and a non-proxy error
// log nothing.
func TestLogUpstreamProxyFailure_Attributes(t *testing.T) {
	ctx := ContextWithListenerName(context.Background(), "L1")
	t.Run("407 warns with every attribute", func(t *testing.T) {
		logs, logger := testutil.NewCaptureLogger()
		err := fmt.Errorf("connector: dial via upstream proxy: %w", &UpstreamProxyError{
			Proxy: "http://127.0.0.1:3128", Target: "198.51.100.20:443", StatusCode: 407,
			Err: errors.New("CONNECT to 198.51.100.20:443 via proxy 127.0.0.1:3128 failed: HTTP/1.1 407"),
		})
		if !LogUpstreamProxyFailure(ctx, logger, nil, "connect", err) {
			t.Error("LogUpstreamProxyFailure = false for a hop failure")
		}
		lines := warnLines(logs.Output())
		if len(lines) != 1 {
			t.Fatalf("%d hop-failure Warns, want 1; logs:\n%s", len(lines), logs.Output())
		}
		for _, want := range []string{"listener=L1", "via=connect", "target=198.51.100.20:443", "upstream_proxy=http://127.0.0.1:3128", "status=407", "suppressed=0", `error="connector: dial via upstream proxy: CONNECT to`} {
			if !strings.Contains(lines[0], want) {
				t.Errorf("Warn %q lacks %q", lines[0], want)
			}
		}
	})
	t.Run("no status attribute when 0", func(t *testing.T) {
		logs, logger := testutil.NewCaptureLogger()
		err := &UpstreamProxyError{Proxy: "socks5://127.0.0.1:1080", Target: "198.51.100.21:80", Err: context.DeadlineExceeded}
		LogUpstreamProxyFailure(ctx, logger, nil, "socks5", err)
		lines := warnLines(logs.Output())
		if len(lines) != 1 {
			t.Fatalf("%d hop-failure Warns for a proxy timeout, want 1; logs:\n%s", len(lines), logs.Output())
		}
		if strings.Contains(lines[0], "status=") {
			t.Errorf("Warn %q has a status attribute, want none for StatusCode 0", lines[0])
		}
	})
	t.Run("canceled dial does not warn", func(t *testing.T) {
		logs, logger := testutil.NewCaptureLogger()
		err := &UpstreamProxyError{Proxy: "http://127.0.0.1:3128", Target: "198.51.100.22:80", Err: fmt.Errorf("dial HTTP proxy 127.0.0.1:3128: %w", context.Canceled)}
		if !LogUpstreamProxyFailure(ctx, logger, nil, "http1-forward", err) {
			t.Error("LogUpstreamProxyFailure = false for a canceled hop failure, want true (it is one)")
		}
		if out := logs.Output(); out != "" {
			t.Errorf("canceled dial logged %q, want nothing", out)
		}
	})
	t.Run("non-proxy error is ignored", func(t *testing.T) {
		logs, logger := testutil.NewCaptureLogger()
		if LogUpstreamProxyFailure(ctx, logger, nil, "http1-forward", errors.New("connect: connection refused")) {
			t.Error("LogUpstreamProxyFailure = true for a direct dial error")
		}
		if out := logs.Output(); out != "" {
			t.Errorf("non-proxy error logged %q, want nothing", out)
		}
	})
}

// runForwardRequest drives a forward handler with req on listener L1 and
// returns what the client read.
func runForwardRequest(t *testing.T, handler HandlerFunc, req string) []byte {
	t.Helper()
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	read := make(chan []byte, 1)
	go func() {
		_, _ = clientA.Write([]byte(req))
		_ = clientA.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, _ := io.ReadAll(clientA)
		read <- got
	}()
	ctx := ContextWithListenerName(ContextWithClientAddr(context.Background(), "192.0.2.7:4242"), "L1")
	if err := handler(ctx, NewPeekConn(clientB)); err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	_ = clientB.Close()
	return <-read
}

// TestHTTP1ForwardHandler_UpstreamProxyWarnThrottled is test-plan T6 (AC3)
// and the AC2 guard: repeated hop failures to one target through a 407
// proxy warn once per 10 s (time injected), every failure keeps its Debug
// line, and a direct dial failure stays Debug only.
func TestHTTP1ForwardHandler_UpstreamProxyWarnThrottled(t *testing.T) {
	t.Run("407 proxy throttled", func(t *testing.T) {
		addr := startCONNECTStatusStub(t, proxy407Response)
		logs, logger := testutil.NewCaptureLogger()
		buildCfg := &BuildConfig{}
		buildCfg.SetUpstreamProxy(mustProxyURL(t, "http://usk1483user:"+proxyCredential+"@"+addr))
		clk := newFakeClock()
		buildCfg.upstreamProxyWarnLimiter().now = clk.Now
		handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{BuildCfg: buildCfg, Logger: logger})
		const target = "198.51.100.30:80"
		req := "GET http://" + target + "/usk1483 HTTP/1.1\r\nHost: " + target + "\r\n\r\n"

		for i := range 2 {
			if got := runForwardRequest(t, handler, req); !strings.HasPrefix(string(got), "HTTP/1.1 502 ") {
				t.Errorf("request %d answered %q, want 502", i, got)
			}
		}
		out := logs.Output()
		if n := len(warnLines(out)); n != 1 {
			t.Errorf("%d hop-failure Warns after two failures in one window, want 1; logs:\n%s", n, out)
		}
		if n := strings.Count(out, `msg="plain HTTP upstream dial failed"`); n != 2 {
			t.Errorf("%d Debug dial-failure lines, want 2", n)
		}
		lines := warnLines(out)
		if len(lines) == 1 {
			for _, want := range []string{"listener=L1", "via=http1-forward", "target=" + target, "upstream_proxy=http://" + addr, "status=407", "suppressed=0"} {
				if !strings.Contains(lines[0], want) {
					t.Errorf("Warn %q lacks %q", lines[0], want)
				}
			}
		}

		clk.Advance(upstreamProxyWarnWindow)
		runForwardRequest(t, handler, req)
		lines = warnLines(logs.Output())
		if len(lines) != 2 {
			t.Fatalf("%d hop-failure Warns after the window, want 2; logs:\n%s", len(lines), logs.Output())
		}
		if !strings.Contains(lines[1], "suppressed=1") {
			t.Errorf("second Warn %q, want suppressed=1", lines[1])
		}
		if strings.Contains(logs.Output(), proxyCredential) || strings.Contains(logs.Output(), "usk1483user") {
			t.Errorf("logs leak the proxy userinfo:\n%s", logs.Output())
		}
	})
	t.Run("direct dial failure stays Debug", func(t *testing.T) {
		logs, logger := testutil.NewCaptureLogger()
		handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{BuildCfg: &BuildConfig{}, Logger: logger})
		dead := deadLoopbackAddr(t)
		runForwardRequest(t, handler, "GET http://"+dead+"/ HTTP/1.1\r\nHost: "+dead+"\r\n\r\n")
		out := logs.Output()
		if strings.Contains(out, "level=WARN") {
			t.Errorf("direct dial failure logged a Warn:\n%s", out)
		}
		if !strings.Contains(out, `msg="plain HTTP upstream dial failed"`) {
			t.Errorf("direct dial failure lost its Debug line:\n%s", out)
		}
	})
}

// TestTransparentHandler_UpstreamProxyWarn is test-plan T10: a transparent
// HTTP connection whose upstream-proxy hop fails warns with
// via=transparent and the listener; a direct dial failure stays Debug.
func TestTransparentHandler_UpstreamProxyWarn(t *testing.T) {
	run := func(t *testing.T, buildCfg *BuildConfig, dst netip.AddrPort) string {
		t.Helper()
		logs, logger := testutil.NewCaptureLogger()
		h := NewTransparentHandler(TransparentHandlerConfig{BuildCfg: buildCfg, Logger: logger, DialTimeout: 2 * time.Second})
		clientA, clientB := net.Pipe()
		defer clientA.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.WriteString(clientA, "GET /usk1483 HTTP/1.1\r\nHost: origin.example\r\n\r\n")
			_ = clientA.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.ReadAll(clientA)
		}()
		ctx := ContextWithOriginalDst(ContextWithListenerName(context.Background(), "T1"), dst)
		_ = h.Handle(ctx, NewPeekConn(clientB))
		_ = clientB.Close()
		<-done
		return logs.Output()
	}
	t.Run("407 proxy warns", func(t *testing.T) {
		addr := startCONNECTStatusStub(t, proxy407Response)
		buildCfg := &BuildConfig{}
		buildCfg.SetUpstreamProxy(mustProxyURL(t, "http://usk1483user:"+proxyCredential+"@"+addr))
		dst := netip.MustParseAddrPort("198.51.100.40:80")
		out := run(t, buildCfg, dst)
		lines := warnLines(out)
		if len(lines) != 1 {
			t.Fatalf("%d hop-failure Warns, want 1; logs:\n%s", len(lines), out)
		}
		for _, want := range []string{"listener=T1", "via=transparent", "target=" + dst.String(), "upstream_proxy=http://" + addr, "status=407"} {
			if !strings.Contains(lines[0], want) {
				t.Errorf("Warn %q lacks %q", lines[0], want)
			}
		}
		if strings.Contains(out, proxyCredential) {
			t.Errorf("logs leak the proxy credential:\n%s", out)
		}
	})
	t.Run("direct dial failure stays Debug", func(t *testing.T) {
		dst := netip.MustParseAddrPort(deadLoopbackAddr(t))
		out := run(t, &BuildConfig{}, dst)
		if len(warnLines(out)) != 0 || !strings.Contains(out, `msg="transparent upstream dial failed"`) {
			t.Errorf("direct dial failure: want only the Debug line, got:\n%s", out)
		}
	})
}

// observeMany logs one hop failure per target on listener through
// buildCfg and returns the Warn lines.
func observeMany(t *testing.T, buildCfg *BuildConfig, listener string, targets []string) []string {
	t.Helper()
	logs, logger := testutil.NewCaptureLogger()
	ctx := ContextWithListenerName(context.Background(), listener)
	for _, target := range targets {
		LogUpstreamProxyFailure(ctx, logger, buildCfg, "connect", &UpstreamProxyError{
			Proxy: "http://127.0.0.1:3128", Target: target, StatusCode: 407, Err: errors.New("407"),
		})
	}
	return warnLines(logs.Output())
}

// TestLogUpstreamProxyFailure_OverflowLabelled is the F-1 review fix: a
// Warn from a bucket shared by several targets says so with overflow=true,
// so its suppressed count is not read as a per-target count; per-target
// Warns carry no overflow attribute.
func TestLogUpstreamProxyFailure_OverflowLabelled(t *testing.T) {
	buildCfg := &BuildConfig{}
	l := buildCfg.upstreamProxyWarnLimiter()
	l.now = newFakeClock().Now
	l.maxKeys = 2
	lines := observeMany(t, buildCfg, "L1", []string{"198.51.100.50:80", "198.51.100.51:80", "198.51.100.52:80", "198.51.100.53:80"})
	if len(lines) != 3 {
		t.Fatalf("%d Warns, want 3 (two per-target, one overflow); lines:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for i, line := range lines[:2] {
		if strings.Contains(line, "overflow=") {
			t.Errorf("per-target Warn %d %q has an overflow attribute", i, line)
		}
	}
	for _, want := range []string{"overflow=true", "target=198.51.100.52:80", "listener=L1"} {
		if !strings.Contains(lines[2], want) {
			t.Errorf("overflow Warn %q lacks %q", lines[2], want)
		}
	}
}

// TestLogUpstreamProxyFailure_PerListenerTargetCap is the S-1 review fix:
// a client rotating many distinct targets in one window gets at most 16
// per-target Warns per listener (upstreamProxyWarnMaxTargetsPerListener)
// plus one overflow Warn; another listener keeps its own budget, and the
// budget refills after the window.
func TestLogUpstreamProxyFailure_PerListenerTargetCap(t *testing.T) {
	const wantPerTarget = upstreamProxyWarnMaxTargetsPerListener
	buildCfg := &BuildConfig{}
	clk := newFakeClock()
	buildCfg.upstreamProxyWarnLimiter().now = clk.Now
	targets := make([]string, 64)
	for i := range targets {
		targets[i] = fmt.Sprintf("198.51.100.%d:80", 100+i)
	}
	lines := observeMany(t, buildCfg, "L1", targets)
	if len(lines) != wantPerTarget+1 {
		t.Fatalf("%d Warns for %d distinct targets in one window, want %d", len(lines), len(targets), wantPerTarget+1)
	}
	for i, line := range lines[:wantPerTarget] {
		if strings.Contains(line, "overflow=") {
			t.Errorf("Warn %d %q has an overflow attribute, want a per-target Warn", i, line)
		}
	}
	if last := lines[wantPerTarget]; !strings.Contains(last, "overflow=true") {
		t.Errorf("Warn past the cap %q lacks overflow=true", last)
	}
	if got := observeMany(t, buildCfg, "L2", targets[:1]); len(got) != 1 || strings.Contains(got[0], "overflow=") {
		t.Errorf("other listener Warns %q, want one per-target Warn", got)
	}
	clk.Advance(upstreamProxyWarnWindow)
	got := observeMany(t, buildCfg, "L1", targets[wantPerTarget:wantPerTarget+2])
	if len(got) != 2 {
		t.Fatalf("%d Warns after the window, want 2 per-target Warns", len(got))
	}
	for _, line := range got {
		if strings.Contains(line, "overflow=") {
			t.Errorf("Warn after the window %q has an overflow attribute", line)
		}
	}
}
