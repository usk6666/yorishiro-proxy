package connector

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// drainAndCapture reads all bytes from r until EOF or 1 second of inactivity.
// Used by tests to capture proxy error responses without hanging.
func drainAndCapture(t *testing.T, r net.Conn) []byte {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 512)
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			break
		}
	}
	return buf
}

func TestPeekForwardTarget_AbsoluteForm(t *testing.T) {
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	go func() {
		clientA.Write([]byte("GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	}()

	pc := NewPeekConn(clientB)
	target, err := peekForwardTarget(pc)
	if err != nil {
		t.Fatalf("peekForwardTarget: %v", err)
	}
	if target != "example.com:80" {
		t.Errorf("target = %q, want %q", target, "example.com:80")
	}
}

func TestPeekForwardTarget_AbsoluteFormWithPort(t *testing.T) {
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	go func() {
		clientA.Write([]byte("GET http://example.com:8080/path HTTP/1.1\r\nHost: example.com:8080\r\n\r\n"))
	}()

	pc := NewPeekConn(clientB)
	target, err := peekForwardTarget(pc)
	if err != nil {
		t.Fatalf("peekForwardTarget: %v", err)
	}
	if target != "example.com:8080" {
		t.Errorf("target = %q, want %q", target, "example.com:8080")
	}
}

func TestPeekForwardTarget_OriginFormHostHeader(t *testing.T) {
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	go func() {
		clientA.Write([]byte("GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	}()

	pc := NewPeekConn(clientB)
	target, err := peekForwardTarget(pc)
	if err != nil {
		t.Fatalf("peekForwardTarget: %v", err)
	}
	if target != "example.com:80" {
		t.Errorf("target = %q, want %q", target, "example.com:80")
	}
}

func TestPeekForwardTarget_OriginFormHostHeaderCaseInsensitive(t *testing.T) {
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	go func() {
		clientA.Write([]byte("GET /path HTTP/1.1\r\nhOsT: example.com:9000\r\n\r\n"))
	}()

	pc := NewPeekConn(clientB)
	target, err := peekForwardTarget(pc)
	if err != nil {
		t.Fatalf("peekForwardTarget: %v", err)
	}
	if target != "example.com:9000" {
		t.Errorf("target = %q, want %q", target, "example.com:9000")
	}
}

func TestPeekForwardTarget_PreservesBufferedBytes(t *testing.T) {
	// Verify Peek does not consume bytes — subsequent Read returns the
	// same bytes the http1 Layer would re-parse.
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	wire := "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n"
	go func() { clientA.Write([]byte(wire)) }()

	pc := NewPeekConn(clientB)
	if _, err := peekForwardTarget(pc); err != nil {
		t.Fatalf("peekForwardTarget: %v", err)
	}

	// Read what's buffered. Bytes peeked must still be readable.
	tmp := make([]byte, len(wire))
	n, err := io.ReadFull(pc, tmp)
	if err != nil {
		t.Fatalf("ReadFull after peek: %v", err)
	}
	if got := string(tmp[:n]); got != wire {
		t.Errorf("read after peek = %q, want %q", got, wire)
	}
}

func TestPeekForwardTarget_RejectsCONNECT(t *testing.T) {
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	go func() {
		clientA.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	}()

	pc := NewPeekConn(clientB)
	if _, err := peekForwardTarget(pc); err == nil {
		t.Error("expected error for CONNECT method, got nil")
	}
}

func TestPeekForwardTarget_MissingHostHeader(t *testing.T) {
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	go func() {
		clientA.Write([]byte("GET /path HTTP/1.1\r\nUser-Agent: x\r\n\r\n"))
	}()

	pc := NewPeekConn(clientB)
	if _, err := peekForwardTarget(pc); err == nil {
		t.Error("expected error for missing Host header, got nil")
	}
}

// TestPeekUntilHeadersEnd_DeadlineExceeded covers the Slowloris path: the
// client sends a partial request prefix without "\r\n\r\n", the handler's
// read deadline fires before any more bytes arrive, and the function must
// return an error that wraps os.ErrDeadlineExceeded so callers can produce
// accurate diagnostics instead of a misleading "malformed request line".
//
// This is the security-relevant codepath that pre-USK-710 silently mapped
// to a structural-parse error (F-2 in the review).
func TestPeekUntilHeadersEnd_DeadlineExceeded(t *testing.T) {
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	// Write a partial request prefix and stop. Do NOT close the writer —
	// we want the read side to block on more bytes, then trip the deadline.
	go func() {
		_, _ = clientA.Write([]byte("GET / HT"))
	}()

	pc := NewPeekConn(clientB)
	if err := pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}

	buf, err := peekUntilHeadersEnd(pc, peekHeaderSize)
	if err == nil {
		t.Fatalf("expected error on deadline expiry, got buf=%q nil", buf)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("error should wrap os.ErrDeadlineExceeded for diagnostics; got %v", err)
	}
	// Partial bytes should still be returned alongside the error so callers
	// retain visibility into what actually arrived on the wire.
	if !bytes.Equal(buf, []byte("GET / HT")) {
		t.Errorf("partial buf = %q, want %q", buf, "GET / HT")
	}
}

// TestNewHTTP1ForwardHandler_RequestTimeoutFires verifies the USK-844 wire:
// the configured RequestTimeout overrides the package default
// forwardPeekTimeout, so a slow-loris client whose headers do not arrive
// before the operator-tightened deadline is rejected with a 400 instead
// of dragging the handler goroutine for the full 30 s.
//
// The test pairs with TestPeekUntilHeadersEnd_DeadlineExceeded but
// asserts the end-to-end handler behaviour (response status code,
// connection closed, OnStack NOT invoked) rather than the deadline
// propagation alone.
func TestNewHTTP1ForwardHandler_RequestTimeoutFires(t *testing.T) {
	var stackCalled atomic.Bool
	handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{
		OnStack: func(ctx context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
			stackCalled.Store(true)
		},
		// 50ms is below any realistic slow-loris gap and well above the
		// scheduler jitter floor — the deadline fires deterministically.
		RequestTimeout: 50 * time.Millisecond,
	})

	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Write a partial header prefix and then stall — emulates the
		// Track F §F-6-c slow-loris client that sends headers over ~3 s.
		_, _ = clientA.Write([]byte("GET / HT"))
		buf := drainAndCapture(t, clientA)
		if !bytes.Contains(buf, []byte("400")) {
			t.Errorf("expected 400 response, got %q", buf)
		}
		if !bytes.Contains(buf, []byte("Server: yorishiro-proxy")) {
			t.Errorf("expected Server: yorishiro-proxy in response, got %q", buf)
		}
	}()

	pc := NewPeekConn(clientB)
	ctx := ContextWithConnID(context.Background(), "test-conn")
	start := time.Now()
	if err := handler(ctx, pc); err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	elapsed := time.Since(start)
	// Be generous on the upper bound to absorb scheduler noise on busy CI
	// runners, but the handler must NOT take anything close to the 30s
	// default — that's the regression we're guarding against.
	if elapsed > 5*time.Second {
		t.Errorf("handler took %v; expected to honour RequestTimeout=50ms (regression: default 30s applied)", elapsed)
	}
	clientB.Close()
	wg.Wait()

	if stackCalled.Load() {
		t.Error("OnStack should not be called when the request-timeout fires")
	}
}

// TestNewHTTP1ForwardHandler_RequestTimeoutProvider verifies the provider
// closure path: a runtime mutation to the captured atomic slot reaches
// the next invocation of the handler without rebuilding it (USK-844).
func TestNewHTTP1ForwardHandler_RequestTimeoutProvider(t *testing.T) {
	var current atomic.Int64
	handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{
		OnStack: func(ctx context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
		},
		// Static value left at zero so resolveForwardPeekTimeout falls
		// through to the provider tier on every call.
		RequestTimeoutProvider: func() time.Duration {
			return time.Duration(current.Load())
		},
	})

	// Tighten the runtime slot to 50ms BEFORE the first request hits.
	current.Store(int64(50 * time.Millisecond))

	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = clientA.Write([]byte("GET / HT"))
		buf := drainAndCapture(t, clientA)
		if !bytes.Contains(buf, []byte("400")) {
			t.Errorf("expected 400 response after provider-driven deadline, got %q", buf)
		}
	}()

	pc := NewPeekConn(clientB)
	ctx := ContextWithConnID(context.Background(), "test-conn")
	start := time.Now()
	if err := handler(ctx, pc); err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("handler took %v; provider-driven RequestTimeout did not engage", elapsed)
	}
	clientB.Close()
	wg.Wait()
}

// TestResolveForwardPeekTimeout exercises the precedence rules
// (provider > static > package default) used to plumb USK-844.
func TestResolveForwardPeekTimeout(t *testing.T) {
	tests := []struct {
		name     string
		cfg      HTTP1ForwardHandlerConfig
		want     time.Duration
		wantNote string
	}{
		{
			name:     "zero static, no provider → package default",
			cfg:      HTTP1ForwardHandlerConfig{},
			want:     forwardPeekTimeout,
			wantNote: "should fall through to 30s package default",
		},
		{
			name: "static value applied when no provider",
			cfg: HTTP1ForwardHandlerConfig{
				RequestTimeout: 200 * time.Millisecond,
			},
			want: 200 * time.Millisecond,
		},
		{
			name: "provider wins over static",
			cfg: HTTP1ForwardHandlerConfig{
				RequestTimeout:         200 * time.Millisecond,
				RequestTimeoutProvider: func() time.Duration { return 50 * time.Millisecond },
			},
			want: 50 * time.Millisecond,
		},
		{
			name: "provider zero falls through to static",
			cfg: HTTP1ForwardHandlerConfig{
				RequestTimeout:         200 * time.Millisecond,
				RequestTimeoutProvider: func() time.Duration { return 0 },
			},
			want: 200 * time.Millisecond,
		},
		{
			name: "provider zero, static zero → package default",
			cfg: HTTP1ForwardHandlerConfig{
				RequestTimeoutProvider: func() time.Duration { return 0 },
			},
			want: forwardPeekTimeout,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveForwardPeekTimeout(tc.cfg); got != tc.want {
				t.Errorf("resolveForwardPeekTimeout = %v, want %v (%s)", got, tc.want, tc.wantNote)
			}
		})
	}
}

// TestJoinDefaultPort covers the forward target's default-port join (it
// replaced ensurePort). USK-1264: a host with colons that is neither
// host:port nor an IPv6 literal must be an error, not wrapped as
// "[db.internal:5432:x]:80"; a bracket holding anything but an IPv6
// literal is an error too. An unbracketed valid IPv6 literal is still
// accepted and bracketed (decision record in JoinDefaultPort's doc).
func TestJoinDefaultPort(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "example.com", want: "example.com:80"},
		{in: "example.com:8080", want: "example.com:8080"},
		{in: "127.0.0.1", want: "127.0.0.1:80"},
		{in: "127.0.0.1:443", want: "127.0.0.1:443"},
		// IPv6 without port. JoinHostPort wraps in brackets.
		{in: "::1", want: "[::1]:80"},
		{in: "2001:db8::1:8080", want: "[2001:db8::1:8080]:80"},
		{in: "fe80::1%eth0", want: "[fe80::1%eth0]:80"},
		{in: "[::1]", want: "[::1]:80"},
		{in: "[::1]:8080", want: "[::1]:8080"},
		{in: "db.internal:5432:x", wantErr: true},
		{in: "db.internal:5432:80", wantErr: true},
		{in: "a:b:c", wantErr: true},
		{in: "[db.internal:5432]:80", wantErr: true},
		{in: "[db.internal]:80", wantErr: true},
		{in: "[db.internal]", wantErr: true},
		{in: "[localhost:1]", wantErr: true},
	}
	for _, c := range cases {
		got, err := JoinDefaultPort(c.in, "80")
		if c.wantErr {
			if err == nil {
				t.Errorf("JoinDefaultPort(%q) = %q, nil; want error", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("JoinDefaultPort(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

func TestNewHTTP1ForwardHandler_ScopeDenial(t *testing.T) {
	scope := NewTargetScope()
	scope.SetPolicyRules(nil, []TargetRule{
		{Hostname: "blocked.example.com"},
	})

	var stackCalled atomic.Bool
	handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{
		Scope: scope,
		OnStack: func(ctx context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
			stackCalled.Store(true)
		},
	})

	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		clientA.Write([]byte("GET http://blocked.example.com/path HTTP/1.1\r\nHost: blocked.example.com\r\n\r\n"))
		// Read the proxy's 403 response.
		buf := drainAndCapture(t, clientA)
		if !bytes.Contains(buf, []byte("403")) {
			t.Errorf("expected 403 response, got %q", buf)
		}
		if !bytes.Contains(buf, []byte("Server: yorishiro-proxy")) {
			t.Errorf("expected Server: yorishiro-proxy in response, got %q", buf)
		}
	}()

	pc := NewPeekConn(clientB)
	ctx := ContextWithConnID(context.Background(), "test-conn")
	if err := handler(ctx, pc); err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	clientB.Close()
	wg.Wait()

	if stackCalled.Load() {
		t.Error("OnStack should not be called when scope denies the target")
	}
}

func TestNewHTTP1ForwardHandler_CONNECTRejected(t *testing.T) {
	var stackCalled atomic.Bool
	handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{
		OnStack: func(ctx context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
			stackCalled.Store(true)
		},
	})

	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		clientA.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
		buf := drainAndCapture(t, clientA)
		if !bytes.Contains(buf, []byte("400")) {
			t.Errorf("expected 400 for CONNECT-method routed to OnHTTP1, got %q", buf)
		}
	}()

	pc := NewPeekConn(clientB)
	ctx := ContextWithConnID(context.Background(), "test-conn")
	if err := handler(ctx, pc); err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	clientB.Close()
	wg.Wait()

	if stackCalled.Load() {
		t.Error("OnStack should not be called for rejected CONNECT method")
	}
}

func TestNewHTTP1ForwardHandler_DialFailure(t *testing.T) {
	var stackCalled atomic.Bool
	handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{
		OnStack: func(ctx context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
			stackCalled.Store(true)
		},
	})

	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	// Pick a port that's almost certainly unbound to force dial failure.
	// 127.0.0.1:1 is reserved and refuses connections on most systems.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		clientA.Write([]byte("GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"))
		buf := drainAndCapture(t, clientA)
		if !bytes.Contains(buf, []byte("502")) {
			t.Errorf("expected 502 on dial failure, got %q", buf)
		}
	}()

	pc := NewPeekConn(clientB)
	ctx := ContextWithConnID(context.Background(), "test-conn")
	// Bound the dial wait so the test doesn't hang on a slow CI runner.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := handler(ctx, pc); err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	clientB.Close()
	wg.Wait()

	if stackCalled.Load() {
		t.Error("OnStack should not be called when upstream dial fails")
	}
}

// TestNewHTTP1ForwardHandler_RotationFailureReported covers the
// upstream-proxy rotation fail-closed branch (USK-1482 review F-2): a
// rotation resolver error is answered 502 and reported exactly once to
// OnUpstreamDialFailure, and the reported error carries no proxy
// credential from the template (review S-1, CWE-532).
func TestNewHTTP1ForwardHandler_RotationFailureReported(t *testing.T) {
	const secret = "s3cretpw"
	bc := &BuildConfig{}
	// The invalid port makes url.Parse reject the expanded URL; its
	// *url.Error would otherwise quote the whole URL, password included.
	bc.SetRotationForListener("rot", NewRotationResolver(RotationConfig{
		Template: "http://user:" + secret + "@proxy.example:%zz",
		Policy:   RotationPerRequest,
	}, 0, 0))

	var (
		mu       sync.Mutex
		failures []UpstreamDialFailure
	)
	var stackCalled atomic.Bool
	handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{
		BuildCfg: bc,
		OnStack: func(ctx context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
			stackCalled.Store(true)
		},
		OnUpstreamDialFailure: func(_ context.Context, f UpstreamDialFailure) {
			mu.Lock()
			failures = append(failures, f)
			mu.Unlock()
		},
	})

	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		clientA.Write([]byte("GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"))
		buf := drainAndCapture(t, clientA)
		if !bytes.Contains(buf, []byte("502")) {
			t.Errorf("expected 502 on rotation failure, got %q", buf)
		}
	}()

	pc := NewPeekConn(clientB)
	ctx := ContextWithConnID(context.Background(), "test-conn")
	ctx = ContextWithListenerName(ctx, "rot")
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := handler(ctx, pc); err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	clientB.Close()
	wg.Wait()

	if stackCalled.Load() {
		t.Error("OnStack should not be called when upstream proxy rotation fails")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(failures) != 1 {
		t.Fatalf("OnUpstreamDialFailure called %d times, want 1", len(failures))
	}
	f := failures[0]
	if f.Via != "http1-forward" || f.Target != "127.0.0.1:1" || f.Host != "127.0.0.1" {
		t.Errorf("failure Via=%q Target=%q Host=%q, want http1-forward / 127.0.0.1:1 / 127.0.0.1", f.Via, f.Target, f.Host)
	}
	if f.Protocol != "http" || f.Scheme != "http" {
		t.Errorf("failure Protocol=%q Scheme=%q, want http / http", f.Protocol, f.Scheme)
	}
	if f.Err == nil || !strings.Contains(f.Err.Error(), "upstream_proxy.url_template") {
		t.Fatalf("failure Err = %v, want the rotation error", f.Err)
	}
	if strings.Contains(f.Err.Error(), secret) {
		t.Errorf("failure Err leaks the proxy password: %q", f.Err.Error())
	}
}

func TestNewHTTP1ForwardHandler_RateLimitDenial(t *testing.T) {
	rl := NewRateLimiter()
	rl.SetPolicyLimits(RateLimitConfig{
		MaxRequestsPerSecond: 0.001,
	})
	rl.Check("rl.example.com")
	rl.Check("rl.example.com")
	rl.Check("rl.example.com")

	var stackCalled atomic.Bool
	handler := NewHTTP1ForwardHandler(HTTP1ForwardHandlerConfig{
		RateLimiter: rl,
		OnStack: func(ctx context.Context, stack *ConnectionStack, _, _ *envelope.TLSSnapshot, _ string) {
			stackCalled.Store(true)
		},
	})

	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		clientA.Write([]byte("GET http://rl.example.com/ HTTP/1.1\r\nHost: rl.example.com\r\n\r\n"))
		buf := drainAndCapture(t, clientA)
		if !bytes.Contains(buf, []byte("429")) {
			t.Errorf("expected 429 on rate limit denial, got %q", buf)
		}
	}()

	pc := NewPeekConn(clientB)
	ctx := ContextWithConnID(context.Background(), "test-conn")
	if err := handler(ctx, pc); err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	clientB.Close()
	wg.Wait()

	if stackCalled.Load() {
		t.Error("OnStack should not be called when rate limiter denies the target")
	}
}

func TestWriteForwardErrorResponse_Format(t *testing.T) {
	clientA, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	go func() {
		writeForwardErrorResponse(clientB, 502, "Bad Gateway", "test detail")
		clientB.Close()
	}()

	got, err := io.ReadAll(clientA)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	resp := string(got)
	if !strings.HasPrefix(resp, "HTTP/1.1 502 Bad Gateway\r\n") {
		t.Errorf("missing status line: %q", resp)
	}
	if !strings.Contains(resp, "Server: yorishiro-proxy\r\n") {
		t.Errorf("missing Server header: %q", resp)
	}
	if !strings.Contains(resp, "Connection: close\r\n") {
		t.Errorf("missing Connection: close: %q", resp)
	}
	if !strings.HasSuffix(resp, "test detail\r\n") {
		t.Errorf("missing body: %q", resp)
	}
}
