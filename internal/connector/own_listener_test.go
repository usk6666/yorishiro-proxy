package connector

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// USK-1540: a forward whose upstream is the accepting listener itself is
// refused at the dial, before connect(2).

func TestIsOwnListenerAddr(t *testing.T) {
	ap := netip.MustParseAddrPort
	localIP := netip.MustParseAddr("192.0.2.10")
	locals := func() []netip.Addr { return []netip.Addr{localIP, netip.MustParseAddr("2001:db8::10")} }
	tests := []struct {
		name string
		bind string
		dst  string
		want bool
	}{
		{"specific bind, same ip and port", "127.0.0.1:8080", "127.0.0.1:8080", true},
		{"specific bind, different ip", "127.0.0.1:8080", "127.0.0.2:8080", false},
		{"specific bind, different port", "127.0.0.1:8080", "127.0.0.1:8081", false},
		{"specific bind, mapped destination", "127.0.0.1:8080", "[::ffff:127.0.0.1]:8080", true},
		{"specific bind, destination 0.0.0.0", "127.0.0.1:8080", "0.0.0.0:8080", true},
		{"specific bind, non-loopback ip vs 0.0.0.0", "192.0.2.10:8080", "0.0.0.0:8080", false},
		{"specific v6 bind, destination ::", "[::1]:8080", "[::]:8080", true},
		{"0.0.0.0 bind, loopback /8", "0.0.0.0:8080", "127.0.0.2:8080", true},
		{"0.0.0.0 bind, local interface ip", "0.0.0.0:8080", "192.0.2.10:8080", true},
		{"0.0.0.0 bind, non-local ip", "0.0.0.0:8080", "198.51.100.1:8080", false},
		{"0.0.0.0 bind, ::1 (IPv4-only listener)", "0.0.0.0:8080", "[::1]:8080", false},
		{"0.0.0.0 bind, destination 0.0.0.0", "0.0.0.0:8080", "0.0.0.0:8080", true},
		{"0.0.0.0 bind, other port", "0.0.0.0:8080", "127.0.0.1:9090", false},
		{":: bind, 127.0.0.1", "[::]:8080", "127.0.0.1:8080", true},
		{":: bind, ::1", "[::]:8080", "[::1]:8080", true},
		{":: bind, local v6 interface", "[::]:8080", "[2001:db8::10]:8080", true},
		{":: bind, local v4 interface", "[::]:8080", "192.0.2.10:8080", true},
		{":: bind, destination ::", "[::]:8080", "[::]:8080", true},
		{":: bind, non-local v6", "[::]:8080", "[2001:db8::99]:8080", false},
		{"zoned link-local, same address", "[fe80::1%eth0]:8080", "[fe80::1%eth0]:8080", true},
		{"zoned link-local, other address", "[fe80::1%eth0]:8080", "[fe80::2%eth0]:8080", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isOwnListenerAddr(ap(tt.bind), ap(tt.dst), locals); got != tt.want {
				t.Errorf("isOwnListenerAddr(%s, %s) = %v, want %v", tt.bind, tt.dst, got, tt.want)
			}
		})
	}
}

// ownTestListener is a TCP listener standing in for the accepting
// listener; accepted reports whether anything connected to it.
type ownTestListener struct {
	ln       net.Listener
	accepted atomic.Int64
}

func startOwnTestListener(t *testing.T) *ownTestListener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	o := &ownTestListener{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			o.accepted.Add(1)
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return o
}

func (o *ownTestListener) port() string {
	_, p, _ := net.SplitHostPort(o.ln.Addr().String())
	return p
}

// guardedCtx is ctx as a forward handler sees it: the accepting
// listener's address plus the own-listener guard.
// The ctx is bounded like DialUpstreamRaw's, so a proxy handshake
// against the silent stand-in listener cannot block forever.
func guardedCtx(t *testing.T, addr net.Addr) context.Context {
	t.Helper()
	return contextWithOwnListenerGuard(boundedListenerCtx(t, addr))
}

// boundedListenerCtx carries addr as the listener address, with a 2s
// deadline.
func boundedListenerCtx(t *testing.T, addr net.Addr) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(ContextWithListenerAddr(context.Background(), addr), 2*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// wantOwnListenerErr fails unless err names the own-listener refusal and
// the stand-in listener accepted nothing.
func wantOwnListenerErr(t *testing.T, o *ownTestListener, err error) {
	t.Helper()
	if !errors.Is(err, ErrDialOwnListener) {
		t.Errorf("err = %v, want errors.Is(err, ErrDialOwnListener)", err)
	}
	var fr interface{ FailureReason() string }
	if !errors.As(err, &fr) || fr.FailureReason() != OwnListenerFailureReason {
		t.Errorf("err = %v, want a FailureReason() of %q", err, OwnListenerFailureReason)
	}
	time.Sleep(200 * time.Millisecond)
	if n := o.accepted.Load(); n != 0 {
		t.Errorf("own listener accepted %d connections, want 0", n)
	}
}

func TestDialTCP_OwnListenerGuard(t *testing.T) {
	t.Run("direct, guarded", func(t *testing.T) {
		o := startOwnTestListener(t)
		c, err := dialTCP(guardedCtx(t, o.ln.Addr()), o.ln.Addr().String(), nil, 2*time.Second)
		if c != nil {
			_ = c.Close()
		}
		wantOwnListenerErr(t, o, err)
	})
	t.Run("direct, localhost name", func(t *testing.T) {
		o := startOwnTestListener(t)
		c, err := dialTCP(guardedCtx(t, o.ln.Addr()), net.JoinHostPort("localhost", o.port()), nil, 2*time.Second)
		if c != nil {
			_ = c.Close()
		}
		wantOwnListenerErr(t, o, err)
	})
	t.Run("http proxy hop is own listener", func(t *testing.T) {
		o := startOwnTestListener(t)
		u := &url.URL{Scheme: "http", Host: o.ln.Addr().String()}
		c, err := dialTCP(guardedCtx(t, o.ln.Addr()), "example.com:80", u, 2*time.Second)
		if c != nil {
			_ = c.Close()
		}
		wantOwnListenerErr(t, o, err)
	})
	t.Run("socks5 proxy hop is own listener", func(t *testing.T) {
		o := startOwnTestListener(t)
		u := &url.URL{Scheme: "socks5", Host: o.ln.Addr().String()}
		c, err := dialTCP(guardedCtx(t, o.ln.Addr()), "example.com:80", u, 2*time.Second)
		if c != nil {
			_ = c.Close()
		}
		wantOwnListenerErr(t, o, err)
	})
	t.Run("listener addr without guard connects", func(t *testing.T) {
		o := startOwnTestListener(t)
		c, err := dialTCP(boundedListenerCtx(t, o.ln.Addr()), o.ln.Addr().String(), nil, 2*time.Second)
		if err != nil {
			t.Fatalf("dial without guard: %v", err)
		}
		_ = c.Close()
	})
	t.Run("guard, other port on same host connects", func(t *testing.T) {
		o := startOwnTestListener(t)
		other := startOwnTestListener(t)
		c, err := dialTCP(guardedCtx(t, o.ln.Addr()), other.ln.Addr().String(), nil, 2*time.Second)
		if err != nil {
			t.Fatalf("dial other port: %v", err)
		}
		_ = c.Close()
	})
	t.Run("proxy hops without guard reach the listener", func(t *testing.T) {
		for _, scheme := range []string{"http", "socks5"} {
			o := startOwnTestListener(t)
			u := &url.URL{Scheme: scheme, Host: o.ln.Addr().String()}
			ctx, cancel := context.WithTimeout(ContextWithListenerAddr(context.Background(), o.ln.Addr()), 300*time.Millisecond)
			c, err := dialTCP(ctx, "example.com:80", u, 300*time.Millisecond)
			cancel()
			if c != nil {
				_ = c.Close()
			}
			if errors.Is(err, ErrDialOwnListener) {
				t.Errorf("%s: unguarded dial refused as own listener: %v", scheme, err)
			}
			deadline := time.Now().Add(2 * time.Second)
			for o.accepted.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if o.accepted.Load() == 0 {
				t.Errorf("%s: the unguarded proxy hop never connected", scheme)
			}
		}
	})
}

func TestContextWithListenerAddr_RoundTrip(t *testing.T) {
	if got := ListenerAddrFromContext(context.Background()); got != nil {
		t.Errorf("ListenerAddrFromContext(empty) = %v, want nil", got)
	}
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
	if got := ListenerAddrFromContext(ContextWithListenerAddr(context.Background(), addr)); got == nil || got.String() != addr.String() {
		t.Errorf("ListenerAddrFromContext = %v, want %v", got, addr)
	}
}

// TestFullListener_ContextCarriesListenerAddr: handleConn puts the
// listener's bound address, with the real port of a :0 bind, on the
// handler ctx, for the explicit and for the transparent route.
func TestFullListener_ContextCarriesListenerAddr(t *testing.T) {
	capture := func(ch chan net.Addr) HandlerFunc {
		return func(ctx context.Context, pc *PeekConn) error {
			ch <- ListenerAddrFromContext(ctx)
			return pc.Close()
		}
	}
	check := func(t *testing.T, fl *FullListener, ch chan net.Addr) {
		t.Helper()
		select {
		case got := <-ch:
			if got == nil || got.String() != fl.Addr() {
				t.Errorf("ListenerAddrFromContext = %v, want %s", got, fl.Addr())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("handler not invoked within 5s")
		}
	}
	t.Run("explicit", func(t *testing.T) {
		ch := make(chan net.Addr, 1)
		fl := newTestFullListener(t, FullListenerConfig{OnHTTP1: capture(ch)})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		startFullListener(t, ctx, fl)
		conn, err := net.Dial("tcp", fl.Addr())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
		check(t, fl, ch)
	})
	t.Run("transparent", func(t *testing.T) {
		ch := make(chan net.Addr, 1)
		fl := NewFullListener(FullListenerConfig{
			Addr: "127.0.0.1:0",
			OriginalDst: OriginalDstFunc(func(net.Conn) (netip.AddrPort, error) {
				return netip.MustParseAddrPort("192.0.2.1:80"), nil
			}),
			OnTransparent: capture(ch),
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		startFullListener(t, ctx, fl)
		conn, err := net.Dial("tcp", fl.Addr())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		check(t, fl, ch)
	})
}

// TestNewHTTP1ForwardHandler_OwnListenerRefused: absolute-form and
// origin-form requests naming the accepting listener are answered 502
// with the own-listener body, reported as a dial failure carrying
// ErrDialOwnListener, and never reach OnStack. Without a listener address
// on ctx the handler dials as before.
func TestNewHTTP1ForwardHandler_OwnListenerRefused(t *testing.T) {
	run := func(t *testing.T, ctx context.Context, req string) ([]byte, []UpstreamDialFailure, bool) {
		t.Helper()
		var (
			mu       sync.Mutex
			failures []UpstreamDialFailure
		)
		var stackCalled atomic.Bool
		handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{
			BuildCfg: &BuildConfig{},
			OnStack: func(_ context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
				stackCalled.Store(true)
				_ = stack.Close()
			},
			OnUpstreamDialFailure: func(_ context.Context, f UpstreamDialFailure) {
				mu.Lock()
				failures = append(failures, f)
				mu.Unlock()
			},
		})
		clientA, clientB := net.Pipe()
		defer clientA.Close()
		var buf []byte
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = clientA.Write([]byte(req))
			buf = drainAndCapture(t, clientA)
		}()
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_ = handler(ctx, NewPeekConn(clientB))
		clientB.Close()
		wg.Wait()
		mu.Lock()
		defer mu.Unlock()
		return buf, append([]UpstreamDialFailure(nil), failures...), stackCalled.Load()
	}

	for _, form := range []string{"absolute-form", "origin-form"} {
		t.Run(form, func(t *testing.T) {
			o := startOwnTestListener(t)
			own := o.ln.Addr().String()
			req := "GET http://" + own + "/ HTTP/1.1\r\nHost: " + own + "\r\n\r\n"
			if form == "origin-form" {
				req = "GET / HTTP/1.1\r\nHost: " + own + "\r\n\r\n"
			}
			ctx := ContextWithListenerAddr(ContextWithConnID(context.Background(), "own"), o.ln.Addr())
			buf, failures, stackCalled := run(t, ctx, req)
			if !bytes.HasPrefix(buf, []byte("HTTP/1.1 502")) || !bytes.Contains(buf, []byte(ownListenerResponseBody)) {
				t.Errorf("response = %q, want 502 with body %q", buf, ownListenerResponseBody)
			}
			if stackCalled {
				t.Error("OnStack called for a request targeting the own listener")
			}
			if len(failures) != 1 {
				t.Fatalf("OnUpstreamDialFailure called %d times, want 1", len(failures))
			}
			if f := failures[0]; !errors.Is(f.Err, ErrDialOwnListener) || f.Via != "http1-forward" || f.Target != own {
				t.Errorf("failure = %+v, want via http1-forward, target %s, Err wrapping ErrDialOwnListener", f, own)
			}
			time.Sleep(100 * time.Millisecond)
			if n := o.accepted.Load(); n != 0 {
				t.Errorf("own listener accepted %d connections, want 0", n)
			}
		})
	}
	t.Run("no listener addr on ctx dials as before", func(t *testing.T) {
		o := startOwnTestListener(t)
		own := o.ln.Addr().String()
		_, failures, stackCalled := run(t, ContextWithConnID(context.Background(), "own"),
			"GET http://"+own+"/ HTTP/1.1\r\nHost: "+own+"\r\n\r\n")
		if len(failures) != 0 || !stackCalled {
			t.Errorf("failures=%v stackCalled=%v, want the dial to succeed and OnStack to run", failures, stackCalled)
		}
	})
}

// TestH2CForwardHandler_OwnListenerRefused: a first stream whose
// :authority is the accepting listener is answered :status 502 with the
// own-listener body and reported with ErrDialOwnListener.
func TestH2CForwardHandler_OwnListenerRefused(t *testing.T) {
	o := startOwnTestListener(t)
	own := o.ln.Addr().String()
	p, spy := startH2CForwardPeerCtx(t, 0, func(ctx context.Context) context.Context {
		return ContextWithListenerAddr(ctx, o.ln.Addr())
	})
	p.writeHeaders(t, 1, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":path", Value: "/x"},
		{Name: ":authority", Value: own},
	})
	frames := p.collect(t)
	p.waitHandler(t)

	dec := hpack.NewDecoder(4096)
	status := ""
	var body []byte
	for _, f := range frames {
		if f.Header.StreamID != 1 {
			continue
		}
		switch f.Header.Type {
		case frame.TypeHeaders:
			frag, _ := f.HeaderBlockFragment()
			fields, derr := dec.Decode(frag)
			if derr != nil {
				t.Fatalf("decode response HEADERS: %v", derr)
			}
			for _, hf := range fields {
				if hf.Name == ":status" {
					status = hf.Value
				}
			}
		case frame.TypeData:
			d, _ := f.DataPayload()
			body = append(body, d...)
		}
	}
	if status != "502" || !strings.Contains(string(body), ownListenerResponseBody) {
		t.Errorf(":status=%q body=%q, want 502 with %q", status, body, ownListenerResponseBody)
	}
	if got := spy.stackTargets(); len(got) != 0 {
		t.Errorf("OnHTTP2Stack called for %v, want never", got)
	}
	failures := spy.dialFailures()
	if len(failures) != 1 {
		t.Fatalf("OnUpstreamDialFailure called %d times, want 1", len(failures))
	}
	if f := failures[0]; !errors.Is(f.Err, ErrDialOwnListener) || f.Via != "h2c-forward" || f.Target != own {
		t.Errorf("failure = %+v, want via h2c-forward, target %s, Err wrapping ErrDialOwnListener", f, own)
	}
	if n := o.accepted.Load(); n != 0 {
		t.Errorf("own listener accepted %d connections, want 0", n)
	}
}
