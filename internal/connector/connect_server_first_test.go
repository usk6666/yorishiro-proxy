package connector

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/usk6666/yorishiro-proxy/internal/cert"
	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/bytechunk"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// USK-1533: a CONNECT / SOCKS5 tunnel whose client stays silent dials the
// upstream early and lets whichever side speaks first decide the route.

// serverFirstTestUpstream is a loopback TCP upstream that counts accepted
// connections and runs onConn on each. close closes the listener and
// every accepted connection and joins every goroutine.
type serverFirstTestUpstream struct {
	ln      net.Listener
	onConn  func(net.Conn)
	accepts atomic.Int64
	// firstAccept is the UnixNano time of the first accept, 0 before it.
	firstAccept atomic.Int64

	mu    sync.Mutex
	conns []net.Conn
	wg    sync.WaitGroup
}

func startServerFirstTestUpstream(t *testing.T, tlsCfg *tls.Config, onConn func(net.Conn)) *serverFirstTestUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	u := &serverFirstTestUpstream{ln: ln, onConn: onConn}
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.firstAccept.CompareAndSwap(0, time.Now().UnixNano())
			u.accepts.Add(1)
			if tlsCfg != nil {
				c = tls.Server(c, tlsCfg)
			}
			u.mu.Lock()
			u.conns = append(u.conns, c)
			u.mu.Unlock()
			u.wg.Add(1)
			go func() {
				defer u.wg.Done()
				defer c.Close()
				if u.onConn != nil {
					u.onConn(c)
				}
			}()
		}
	}()
	return u
}

func (u *serverFirstTestUpstream) addr() string { return u.ln.Addr().String() }

func (u *serverFirstTestUpstream) close() {
	_ = u.ln.Close()
	u.mu.Lock()
	for _, c := range u.conns {
		_ = c.Close()
	}
	u.mu.Unlock()
	u.wg.Wait()
}

// holdUntilClosed reads c until it errors and reports when that happened.
func holdUntilClosed(closed chan<- time.Time) func(net.Conn) {
	return func(c net.Conn) {
		_, _ = io.Copy(io.Discard, c)
		select {
		case closed <- time.Now():
		default:
		}
	}
}

// stackKinds is what an OnStack / OnHTTP2Stack callback observed.
type stackKinds struct {
	client, upstream string
	h2               bool
	// firstUpstream is the payload of the first upstream envelope of a
	// bytechunk stack, read inside the callback.
	firstUpstream []byte
}

// recordingDispatchConfig returns an innerDispatchConfig whose callbacks
// record the built stack into got (closed once a callback ran).
func recordingDispatchConfig(got chan<- stackKinds, readUpstream bool) innerDispatchConfig {
	return innerDispatchConfig{
		BuildCfg: &BuildConfig{ProxyConfig: &config.ProxyConfig{}},
		OnStack: func(ctx context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
			defer stack.Close()
			k := stackKinds{
				client:   fmt.Sprintf("%T", stack.ClientTopmost()),
				upstream: fmt.Sprintf("%T", stack.UpstreamTopmost()),
			}
			if readUpstream {
				k.firstUpstream = firstEnvelopePayload(ctx, stack.UpstreamTopmost())
			}
			got <- k
		},
		OnHTTP2Stack: func(_ context.Context, stack *ConnectionStack, _ *http2.Layer, _, _ *envelope.TLSSnapshot, _ string) {
			got <- stackKinds{h2: true}
		},
	}
}

// firstEnvelopePayload reads the first envelope of l's first channel and
// returns its raw bytes, or nil within 2 s.
func firstEnvelopePayload(ctx context.Context, l layer.Layer) []byte {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var ch layer.Channel
	select {
	case ch = <-l.Channels():
	case <-ctx.Done():
		return nil
	}
	env, err := ch.Next(ctx)
	if err != nil || env == nil {
		return nil
	}
	return env.Raw
}

var (
	bytechunkLayerType = fmt.Sprintf("%T", (*bytechunk.Layer)(nil))
	http1LayerType     = fmt.Sprintf("%T", (*http1.Layer)(nil))
)

// TestDispatchInnerProtocol_ServerFirst_UpstreamBannerRelayedRaw: a
// silent client and an upstream that greets first give a bytechunk stack
// whose upstream leg still holds the greeting the race peeked.
func TestDispatchInnerProtocol_ServerFirst_UpstreamBannerRelayedRaw(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	banner := []byte("220 smtp.example ESMTP ready\r\n")
	up := startServerFirstTestUpstream(t, nil, func(c net.Conn) {
		_, _ = c.Write(banner)
		_, _ = io.Copy(io.Discard, c)
	})
	defer up.close()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	got := make(chan stackKinds, 1)
	cfg := recordingDispatchConfig(got, true)
	cfg.PeekTimeout = 3 * time.Second
	handleAsTLS := dispatchInnerProtocol(context.Background(), NewPeekConn(serverConn), up.addr(), cfg)
	if handleAsTLS {
		t.Fatalf("handleAsTLS = true for a server-first upstream, want false")
	}
	select {
	case k := <-got:
		if k.client != bytechunkLayerType || k.upstream != bytechunkLayerType {
			t.Errorf("stack = %s / %s, want bytechunk on both legs", k.client, k.upstream)
		}
		if !bytes.Equal(k.firstUpstream, banner) {
			t.Errorf("first upstream envelope = %q, want the banner %q", k.firstUpstream, banner)
		}
	default:
		t.Fatalf("no stack was dispatched for a server-first upstream")
	}
	if n := up.accepts.Load(); n != 1 {
		t.Errorf("upstream accepted %d connections, want 1", n)
	}
}

// TestDispatchInnerProtocol_ServerFirst_ClientSpeaksAfterPreDial: a client
// that speaks after the early dial is classified as before and reuses the
// pre-dialed connection; a TLS client closes it and goes to the MITM path.
func TestDispatchInnerProtocol_ServerFirst_ClientSpeaksAfterPreDial(t *testing.T) {
	tests := []struct {
		name       string
		payload    []byte
		wantTLS    bool
		wantH2     bool
		wantClient string
	}{
		{name: "http1", payload: []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), wantClient: http1LayerType},
		{name: "raw", payload: []byte{0x00, 0x01, 'r', 'a', 'w'}, wantClient: bytechunkLayerType},
		{name: "h2c", payload: []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), wantH2: true},
		{name: "tls", payload: []byte{0x16, 0x03, 0x01, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o'}, wantTLS: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ignore := goleak.IgnoreCurrent()
			defer goleak.VerifyNone(t, ignore)

			closed := make(chan time.Time, 1)
			up := startServerFirstTestUpstream(t, nil, holdUntilClosed(closed))
			defer up.close()

			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()

			var wrote atomic.Int64
			writerDone := make(chan struct{})
			go func() {
				defer close(writerDone)
				time.Sleep(700 * time.Millisecond)
				wrote.Store(time.Now().UnixNano())
				_, _ = clientConn.Write(tc.payload)
			}()

			got := make(chan stackKinds, 1)
			cfg := recordingDispatchConfig(got, false)
			cfg.PeekTimeout = 5 * time.Second
			handleAsTLS := dispatchInnerProtocol(context.Background(), NewPeekConn(serverConn), up.addr(), cfg)
			if handleAsTLS != tc.wantTLS {
				t.Fatalf("handleAsTLS = %v, want %v", handleAsTLS, tc.wantTLS)
			}
			if n := up.accepts.Load(); n != 1 {
				t.Errorf("upstream accepted %d connections, want 1 (the early dial, reused)", n)
			}
			if first, w := up.firstAccept.Load(), wrote.Load(); first == 0 || w == 0 || first > w {
				t.Errorf("upstream was not dialed while the client was silent (accept %d, client write %d)", first, w)
			}
			if tc.wantTLS {
				select {
				case <-closed:
				case <-time.After(2 * time.Second):
					t.Errorf("the early upstream connection was not closed for a TLS client")
				}
				_ = clientConn.Close()
				<-writerDone
				return
			}
			select {
			case k := <-got:
				if tc.wantH2 != k.h2 {
					t.Errorf("h2c dispatch = %v, want %v", k.h2, tc.wantH2)
				}
				if !tc.wantH2 && k.client != tc.wantClient {
					t.Errorf("client layer = %s, want %s", k.client, tc.wantClient)
				}
			default:
				t.Errorf("no stack was dispatched")
			}
			_ = clientConn.Close()
			<-writerDone
		})
	}
}

// TestDispatchInnerProtocol_ServerFirst_BothSilentCloses: neither side
// speaks — the tunnel and the early connection close at the deadline and
// nothing is dispatched.
func TestDispatchInnerProtocol_ServerFirst_BothSilentCloses(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	closed := make(chan time.Time, 1)
	up := startServerFirstTestUpstream(t, nil, holdUntilClosed(closed))
	defer up.close()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	got := make(chan stackKinds, 1)
	cfg := recordingDispatchConfig(got, false)
	cfg.PeekTimeout = 300 * time.Millisecond
	start := time.Now()
	handleAsTLS := dispatchInnerProtocol(context.Background(), NewPeekConn(serverConn), up.addr(), cfg)
	elapsed := time.Since(start)
	if handleAsTLS {
		t.Errorf("handleAsTLS = true, want false")
	}
	if elapsed > 3*time.Second {
		t.Errorf("dispatch took %v, want it bounded by the 300 ms window plus the deadline", elapsed)
	}
	select {
	case <-got:
		t.Errorf("a stack was dispatched although neither side spoke")
	default:
	}
	if n := up.accepts.Load(); n != 1 {
		t.Errorf("upstream accepted %d connections, want 1 (the early dial)", n)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Errorf("the early upstream connection was not closed")
	}
}

// TestDispatchInnerProtocol_ServerFirst_UpstreamEOFIsNotFirst: an
// upstream that closes without a byte does not win the race; the client
// that speaks later is classified.
func TestDispatchInnerProtocol_ServerFirst_UpstreamEOFIsNotFirst(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	up := startServerFirstTestUpstream(t, nil, func(net.Conn) {})
	defer up.close()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		time.Sleep(700 * time.Millisecond)
		_, _ = clientConn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	}()

	got := make(chan stackKinds, 1)
	cfg := recordingDispatchConfig(got, false)
	cfg.PeekTimeout = 5 * time.Second
	if dispatchInnerProtocol(context.Background(), NewPeekConn(serverConn), up.addr(), cfg) {
		t.Fatalf("handleAsTLS = true, want false")
	}
	select {
	case k := <-got:
		if k.client != http1LayerType {
			t.Errorf("client layer = %s, want %s", k.client, http1LayerType)
		}
	default:
		t.Errorf("no stack was dispatched for the client that spoke after the upstream closed")
	}
	_ = clientConn.Close()
	<-writerDone
}

// TestDispatchInnerProtocol_ServerFirst_CtxCancelUnblocks: with no
// deadline at all, a cancelled ctx still ends the race promptly.
func TestDispatchInnerProtocol_ServerFirst_CtxCancelUnblocks(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	closed := make(chan time.Time, 1)
	up := startServerFirstTestUpstream(t, nil, holdUntilClosed(closed))
	defer up.close()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan stackKinds, 1)
	cfg := recordingDispatchConfig(got, false)
	cfg.PeekTimeoutDisabled = func() bool { return true }

	done := make(chan bool, 1)
	go func() { done <- dispatchInnerProtocol(ctx, NewPeekConn(serverConn), up.addr(), cfg) }()

	deadline := time.Now().Add(3 * time.Second)
	for up.accepts.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if up.accepts.Load() == 0 {
		cancel()
		_ = serverConn.Close() // unblocks a dispatch that ignores ctx
		<-done
		t.Fatalf("upstream was never dialed while the client was silent")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("dispatch did not return within 1s of ctx cancel")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Errorf("the early upstream connection was not closed on cancel")
	}
}

// TestDispatchInnerProtocol_ClientFirstDialsOnce: a client that speaks at
// once keeps today's single dial, made only after its first byte.
func TestDispatchInnerProtocol_ClientFirstDialsOnce(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		wantTLS bool
	}{
		{name: "http1", payload: []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")},
		{name: "h2c", payload: []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")},
		{name: "raw", payload: []byte{0x00, 0x01, 'r', 'a', 'w'}},
		{name: "tls", payload: []byte{0x16, 0x03, 0x01, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o'}, wantTLS: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			up := startServerFirstTestUpstream(t, nil, holdUntilClosed(make(chan time.Time, 1)))
			defer up.close()

			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			wrote := time.Now()
			go func() { _, _ = clientConn.Write(tc.payload) }()

			got := make(chan stackKinds, 1)
			cfg := recordingDispatchConfig(got, false)
			cfg.PeekTimeout = 5 * time.Second
			if handleAsTLS := dispatchInnerProtocol(context.Background(), NewPeekConn(serverConn), up.addr(), cfg); handleAsTLS != tc.wantTLS {
				t.Fatalf("handleAsTLS = %v, want %v", handleAsTLS, tc.wantTLS)
			}
			want := int64(1)
			if tc.wantTLS {
				want = 0 // the MITM path dials, not the dispatcher
			}
			// The dial has returned; give the accept goroutine a moment to
			// count it (and a stray second dial the same moment to show).
			settle := time.Now().Add(time.Second)
			for up.accepts.Load() < want && time.Now().Before(settle) {
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			if n := up.accepts.Load(); n != want {
				t.Errorf("upstream accepted %d connections, want %d", n, want)
			}
			if first := up.firstAccept.Load(); first != 0 && first < wrote.UnixNano() {
				t.Errorf("upstream was dialed before the client's first byte")
			}
		})
	}
}

// TestNewCONNECTHandler_ClientFirstTLSDialsOnce: through the CONNECT
// handler, an immediately speaking TLS client (with and without ALPN)
// costs exactly one upstream connection, made after its first byte.
func TestNewCONNECTHandler_ClientFirstTLSDialsOnce(t *testing.T) {
	for _, alpn := range [][]string{{"http/1.1"}, nil} {
		t.Run(fmt.Sprintf("alpn=%v", alpn), func(t *testing.T) {
			ca := &cert.CA{}
			if err := ca.Generate(); err != nil {
				t.Fatalf("ca.Generate: %v", err)
			}
			issuer := cert.NewIssuer(ca)
			leaf, err := issuer.GetCertificate("127.0.0.1")
			if err != nil {
				t.Fatalf("leaf: %v", err)
			}
			up := startServerFirstTestUpstream(t, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: alpn}, func(c net.Conn) {
				buf := make([]byte, 4096)
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, _ := c.Read(buf)
				if n > 0 {
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
				}
				_, _ = io.Copy(io.Discard, c)
			})
			defer up.close()

			stacked := make(chan struct{}, 1)
			handler := NewCONNECTHandler(CONNECTHandlerConfig{
				Negotiator:       NewCONNECTNegotiator(nil),
				BuildCfg:         &BuildConfig{ProxyConfig: &config.ProxyConfig{}, Issuer: issuer, InsecureSkipVerify: true},
				InnerPeekTimeout: 5 * time.Second,
				OnStack: func(_ context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
					stacked <- struct{}{}
					_ = stack.Close()
				},
			})

			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			pc := NewPeekConn(serverConn)
			done := make(chan error, 1)
			go func() {
				done <- handler(ContextWithConnID(context.Background(), "test-conn"), pc)
				_ = serverConn.Close()
			}()

			target := up.addr()
			_, _ = clientConn.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
			if err := readCONNECTReply(clientConn); err != nil {
				t.Fatalf("CONNECT reply: %v", err)
			}
			wrote := time.Now()
			tc := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true, NextProtos: alpn}) //nolint:gosec // proxy MITM leaf
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tc.Handshake(); err != nil {
				t.Fatalf("client handshake: %v", err)
			}
			_, _ = tc.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
			select {
			case <-stacked:
			case <-time.After(5 * time.Second):
				t.Fatalf("no stack was dispatched")
			}
			_ = tc.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("handler did not return")
			}
			if n := up.accepts.Load(); n != 1 {
				t.Errorf("upstream accepted %d connections, want 1", n)
			}
			if first := up.firstAccept.Load(); first != 0 && first < wrote.UnixNano() {
				t.Errorf("upstream was dialed before the client's first byte")
			}
		})
	}
}

// readCONNECTReply consumes a CONNECT response head and requires 200.
func readCONNECTReply(c net.Conn) error {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	var head []byte
	b := make([]byte, 1)
	for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
		if _, err := c.Read(b); err != nil {
			return err
		}
		head = append(head, b[0])
	}
	if !bytes.Contains(head, []byte(" 200 ")) {
		return errors.New(string(head))
	}
	return nil
}

// TestNewCONNECTHandler_TLSNoALPNRoute: through the CONNECT handler, a TLS
// client that negotiated no ALPN, with a silent TLS upstream, is routed by
// the decrypted first bytes. Both silent until request_timeout_ms, or a
// client that closes without a byte, keeps the http1 route: a timeout alone
// never makes a relay raw. A client that speaks HTTP/1.x late, or with a
// method outside the common nine, is http1 too; bytes that are not a
// request line are relayed raw.
func TestNewCONNECTHandler_TLSNoALPNRoute(t *testing.T) {
	const requestTimeout = time.Second
	tests := []struct {
		name string
		// act runs on the client's TLS conn after the handshake.
		act  func(tc *tls.Conn)
		want string
	}{
		{
			name: "both silent until the deadline",
			act:  func(*tls.Conn) {},
			want: http1LayerType,
		},
		{
			name: "client closes without a byte",
			act:  func(tc *tls.Conn) { _ = tc.Close() },
			want: http1LayerType,
		},
		{
			name: "client sends GET after a delay",
			act: func(tc *tls.Conn) {
				time.Sleep(requestTimeout / 3)
				_, _ = tc.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
			},
			want: http1LayerType,
		},
		{
			name: "client sends PROPFIND",
			act: func(tc *tls.Conn) {
				_, _ = tc.Write([]byte("PROPFIND /dav/ HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n"))
			},
			want: http1LayerType,
		},
		{
			name: "client sends a lowercase method",
			act: func(tc *tls.Conn) {
				_, _ = tc.Write([]byte("get / HTTP/1.1\r\nHost: x\r\n\r\n"))
			},
			want: http1LayerType,
		},
		{
			name: "client sends binary",
			act: func(tc *tls.Conn) {
				_, _ = tc.Write([]byte{0x00, 0x01, 0xfe, 'b', 'i', 'n'})
			},
			want: bytechunkLayerType,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ca := &cert.CA{}
			if err := ca.Generate(); err != nil {
				t.Fatalf("ca.Generate: %v", err)
			}
			issuer := cert.NewIssuer(ca)
			leaf, err := issuer.GetCertificate("127.0.0.1")
			if err != nil {
				t.Fatalf("leaf: %v", err)
			}
			// A TLS upstream that never writes.
			up := startServerFirstTestUpstream(t, &tls.Config{Certificates: []tls.Certificate{*leaf}}, holdUntilClosed(make(chan time.Time, 1)))
			defer up.close()

			buildCfg := &BuildConfig{ProxyConfig: &config.ProxyConfig{}, Issuer: issuer, InsecureSkipVerify: true}
			buildCfg.SetRequestHeaderTimeout(requestTimeout)
			got := make(chan string, 1)
			handler := NewCONNECTHandler(CONNECTHandlerConfig{
				Negotiator:       NewCONNECTNegotiator(nil),
				BuildCfg:         buildCfg,
				InnerPeekTimeout: 5 * time.Second,
				OnStack: func(_ context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
					got <- fmt.Sprintf("%T", stack.ClientTopmost())
					_ = stack.Close()
				},
			})

			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			pc := NewPeekConn(serverConn)
			done := make(chan error, 1)
			go func() {
				done <- handler(ContextWithConnID(context.Background(), "test-conn"), pc)
				_ = serverConn.Close()
			}()

			target := up.addr()
			_, _ = clientConn.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
			if err := readCONNECTReply(clientConn); err != nil {
				t.Fatalf("CONNECT reply: %v", err)
			}
			tc := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // proxy MITM leaf
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tc.Handshake(); err != nil {
				t.Fatalf("client handshake: %v", err)
			}
			if p := tc.ConnectionState().NegotiatedProtocol; p != "" {
				t.Fatalf("client negotiated ALPN %q, want none", p)
			}
			go tt.act(tc)

			select {
			case k := <-got:
				if k != tt.want {
					t.Errorf("client topmost Layer = %s, want %s", k, tt.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("no stack was dispatched")
			}
			// Close the pipe, not tc: a close_notify write would block on
			// a pipe nobody reads any more.
			_ = clientConn.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("handler did not return")
			}
		})
	}
}
