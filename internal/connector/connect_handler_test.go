package connector

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

func TestNewCONNECTHandler_SuccessfulPipeline(t *testing.T) {
	var stackReceived atomic.Bool

	// USK-1533: the client below stays silent after CONNECT, which now
	// makes the tunnel dial its target early, so the target is a local
	// listener that stays silent too.
	up := startServerFirstTestUpstream(t, nil, holdUntilClosed(nil))
	defer up.close()
	target := up.addr()

	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator: NewCONNECTNegotiator(nil),
		BuildCfg:   nil, // Will cause stack build to fail — that's OK for this test
		// Short inner-peek so the test does not wait the production default
		// (5s) for a client that sends no inner bytes.
		InnerPeekTimeout: 50 * time.Millisecond,
		OnStack: func(ctx context.Context, stack *ConnectionStack, clientSnap, upstreamSnap *envelope.TLSSnapshot, got string) {
			stackReceived.Store(true)
			defer stack.Close()
			if got != target {
				t.Errorf("target = %q, want %q", got, target)
			}
		},
	})

	// We can't test the full pipeline without a real TLS setup,
	// but we can test that the negotiation and scope check flow works.
	// BuildConnectionStack will fail with nil config, which is expected.
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	go func() {
		// Send CONNECT request
		_, _ = clientConn.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
		// Read 200 OK response
		buf := make([]byte, 256)
		_, _ = clientConn.Read(buf)
	}()

	pc := NewPeekConn(serverConn)
	ctx := ContextWithConnID(context.Background(), "test-conn")
	ctx = ContextWithClientAddr(ctx, "127.0.0.1:12345")

	// Handler should negotiate CONNECT then fail at stack build (nil config)
	// and return nil (not propagate error)
	err := handler(ctx, pc)
	if err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	// Stack not received because build fails with nil config
}

// connectDenialInnerPeek is far above connectDenialReturnWithin, so a
// CONNECT that slips past the policy gate parks in the inner peek on the
// silent client and the handler misses the return deadline.
const (
	connectDenialInnerPeek    = 30 * time.Second
	connectDenialReturnWithin = time.Second
)

// runDeniedCONNECT drives handler with a CONNECT for target over a
// net.Pipe whose client side then stays silent, requires the handler to
// return nil within connectDenialReturnWithin, and returns every byte the
// client side read before the connection closed.
func runDeniedCONNECT(t *testing.T, handler HandlerFunc, target string) string {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	read := make(chan []byte, 1)
	go func() {
		_, _ = clientConn.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
		_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, _ := io.ReadAll(clientConn)
		read <- got
	}()

	pc := NewPeekConn(serverConn)
	ctx := ContextWithConnID(context.Background(), "test-conn")

	done := make(chan error, 1)
	go func() { done <- handler(ctx, pc) }()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("handler returned error: %v", err)
		}
	case <-time.After(connectDenialReturnWithin):
		t.Fatalf("handler did not return within %v; the denied CONNECT reached the inner peek", connectDenialReturnWithin)
	}
	// FullListener closes the conn once the handler returns; do the same
	// so the client side reads EOF.
	_ = serverConn.Close()
	return string(<-read)
}

// assertCONNECTReject requires got to be exactly the connector's
// text/plain reject response for status (USK-1246).
func assertCONNECTReject(t *testing.T, got string, status int, reason, detail string) {
	t.Helper()
	want := string(forwardErrorResponse(status, reason, detail))
	if got != want {
		t.Errorf("client read %q, want %q", got, want)
	}
}

// assertSingleInfoLog requires exactly one Info record with msg.
func assertSingleInfoLog(t *testing.T, h *captureHandler, msg string) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		if r.msg == msg {
			n++
			if r.level != slog.LevelInfo {
				t.Errorf("%q logged at %v, want Info", msg, r.level)
			}
		}
	}
	if n != 1 {
		t.Errorf("%q logged %d times, want 1", msg, n)
	}
}

func TestNewCONNECTHandler_ScopeDenial(t *testing.T) {
	scope := NewTargetScope()
	scope.SetPolicyRules(nil, []TargetRule{
		{Hostname: "blocked.com"},
	})

	logs := &captureHandler{}
	var stackCalled atomic.Bool
	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator:       NewCONNECTNegotiator(nil),
		Scope:            scope,
		InnerPeekTimeout: connectDenialInnerPeek,
		Logger:           slog.New(logs),
		OnStack: func(ctx context.Context, stack *ConnectionStack, clientSnap, upstreamSnap *envelope.TLSSnapshot, target string) {
			stackCalled.Store(true)
		},
	})

	got := runDeniedCONNECT(t, handler, "blocked.com:443")
	assertCONNECTReject(t, got, 403, "Forbidden", "yorishiro-proxy: target blocked by scope")

	assertSingleInfoLog(t, logs, "CONNECT target blocked by scope")
	if stackCalled.Load() {
		t.Error("OnStack should not be called when target is blocked by scope")
	}
}

func TestNewCONNECTHandler_RateLimitDenial(t *testing.T) {
	rl := NewRateLimiter()
	// Set an extremely low rate limit so the second request is denied.
	rl.SetPolicyLimits(RateLimitConfig{
		MaxRequestsPerSecond: 0.001, // effectively blocks everything
	})
	// Pre-consume the tiny bucket.
	_ = rl.Check("limited.com")

	logs := &captureHandler{}
	var stackCalled atomic.Bool
	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator:       NewCONNECTNegotiator(nil),
		RateLimiter:      rl,
		InnerPeekTimeout: connectDenialInnerPeek,
		Logger:           slog.New(logs),
		OnStack: func(ctx context.Context, stack *ConnectionStack, clientSnap, upstreamSnap *envelope.TLSSnapshot, target string) {
			stackCalled.Store(true)
		},
	})

	got := runDeniedCONNECT(t, handler, "limited.com:443")
	assertCONNECTReject(t, got, 429, "Too Many Requests", "yorishiro-proxy: target blocked by rate limit")

	assertSingleInfoLog(t, logs, "CONNECT target blocked by rate limit")
	if stackCalled.Load() {
		t.Error("OnStack should not be called when target is rate limited")
	}
}

func TestNewCONNECTHandler_NotCONNECT(t *testing.T) {
	var stackCalled atomic.Bool
	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator: NewCONNECTNegotiator(nil),
		OnStack: func(ctx context.Context, stack *ConnectionStack, clientSnap, upstreamSnap *envelope.TLSSnapshot, target string) {
			stackCalled.Store(true)
		},
	})

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	go func() {
		// Send a GET request, not CONNECT
		_, _ = clientConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	}()

	pc := NewPeekConn(serverConn)
	ctx := context.Background()

	err := handler(ctx, pc)
	if err != nil {
		t.Errorf("handler returned error on non-CONNECT: %v", err)
	}
	if stackCalled.Load() {
		t.Error("OnStack should not be called for non-CONNECT request")
	}
}

func TestNewCONNECTHandler_NilOnStack(t *testing.T) {
	// When OnStack is nil, stack should be closed (not leaked)
	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator:       NewCONNECTNegotiator(nil),
		BuildCfg:         nil, // stack build will fail
		InnerPeekTimeout: 50 * time.Millisecond,
		OnStack:          nil,
	})

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	go func() {
		_, _ = clientConn.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
		buf := make([]byte, 256)
		_, _ = clientConn.Read(buf)
	}()

	pc := NewPeekConn(serverConn)
	ctx := context.Background()

	// Should not panic
	err := handler(ctx, pc)
	if err != nil {
		t.Errorf("handler returned error: %v", err)
	}
}

func TestNewCONNECTHandler_NilScope_NilRateLimiter(t *testing.T) {
	// Nil Scope and RateLimiter should not panic — just skip the checks
	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator:       NewCONNECTNegotiator(nil),
		BuildCfg:         nil, // stack build will fail
		Scope:            nil,
		RateLimiter:      nil,
		InnerPeekTimeout: 50 * time.Millisecond,
	})

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	go func() {
		_, _ = clientConn.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
		buf := make([]byte, 256)
		_, _ = clientConn.Read(buf)
	}()

	pc := NewPeekConn(serverConn)
	ctx := context.Background()

	err := handler(ctx, pc)
	if err != nil {
		t.Errorf("handler returned error: %v", err)
	}
}

// TestNewCONNECTHandler_UpstreamTLSError_FiresCallback proves the USK-784
// wiring: when CONNECT was accepted but BuildConnectionStack fails, the
// OnUpstreamTLSError callback is invoked with the original CONNECT
// authority and the underlying error so the recorder in proxybuild can
// persist a state="error" Stream.
//
// We trigger the failure via BuildCfg=nil (BuildConnectionStack rejects
// nil cfg with a synthetic "nil config" error). The exact error class
// does not matter for this contract test — we only assert that the
// callback fires AND receives the authority verbatim.
func TestNewCONNECTHandler_UpstreamTLSError_FiresCallback(t *testing.T) {
	var (
		callbackFired atomic.Bool
		gotTarget     atomic.Value // string
		gotErrText    atomic.Value // string
	)

	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator:       NewCONNECTNegotiator(nil),
		BuildCfg:         nil, // forces BuildConnectionStack failure
		InnerPeekTimeout: 50 * time.Millisecond,
		OnUpstreamTLSError: func(_ context.Context, target string, err error) {
			callbackFired.Store(true)
			gotTarget.Store(target)
			if err != nil {
				gotErrText.Store(err.Error())
			}
		},
	})

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	go func() {
		// Send CONNECT and the TLS Handshake first byte (0x16) so the
		// inner-byte peek classifies the tunnel as InnerTLS and the
		// handler invokes runTLSMITM (the path that invokes
		// OnUpstreamTLSError on failure). Without this byte the peek
		// would classify the connection as InnerUnknown / fall back to
		// bytechunk and the recorder path is skipped.
		_, _ = clientConn.Write([]byte("CONNECT badssl.example.test:443 HTTP/1.1\r\nHost: badssl.example.test:443\r\n\r\n"))
		buf := make([]byte, 256)
		_, _ = clientConn.Read(buf)
		// Send a complete (zero-length) TLS record header. The
		// sniff-first ClientHello peek needs the full 5-byte header;
		// a shorter write would stall it until clientHelloPeekTimeout.
		_, _ = clientConn.Write(tlsZeroLengthRecordHeader)
	}()

	pc := NewPeekConn(serverConn)
	ctx := ContextWithConnID(context.Background(), "usk-784-conn")
	ctx = ContextWithClientAddr(ctx, "127.0.0.1:54321")

	start := time.Now()
	if err := handler(ctx, pc); err != nil {
		t.Errorf("handler returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("handler took %v, want < 1s (ClientHello peek stalled?)", elapsed)
	}

	// Allow the synchronous OnUpstreamTLSError callback to land.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && !callbackFired.Load() {
		time.Sleep(10 * time.Millisecond)
	}

	if !callbackFired.Load() {
		t.Fatal("OnUpstreamTLSError was not invoked")
	}
	if got, _ := gotTarget.Load().(string); got != "badssl.example.test:443" {
		t.Errorf("OnUpstreamTLSError target = %q, want %q",
			got, "badssl.example.test:443")
	}
	if got, _ := gotErrText.Load().(string); got == "" {
		t.Error("OnUpstreamTLSError error message is empty")
	}
}

// TestNewCONNECTHandler_UpstreamTLSError_NilCallback verifies the legacy
// silent-drop behaviour holds when no callback is wired — proxy
// configurations that opt out of recording must continue to work.
func TestNewCONNECTHandler_UpstreamTLSError_NilCallback(t *testing.T) {
	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator:         NewCONNECTNegotiator(nil),
		BuildCfg:           nil, // forces BuildConnectionStack failure
		InnerPeekTimeout:   50 * time.Millisecond,
		OnUpstreamTLSError: nil, // explicit
	})

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	go func() {
		_, _ = clientConn.Write([]byte("CONNECT badssl.example.test:443 HTTP/1.1\r\nHost: badssl.example.test:443\r\n\r\n"))
		buf := make([]byte, 256)
		_, _ = clientConn.Read(buf)
		_, _ = clientConn.Write(tlsZeroLengthRecordHeader)
	}()

	pc := NewPeekConn(serverConn)
	ctx := ContextWithConnID(context.Background(), "usk-784-conn-nil")

	// Must not panic and must return nil — silent drop is the legacy
	// behaviour.
	start := time.Now()
	if err := handler(ctx, pc); err != nil {
		t.Errorf("handler returned error with nil callback: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("handler took %v, want < 1s (ClientHello peek stalled?)", elapsed)
	}
}

// tlsZeroLengthRecordHeader is a complete TLS record header (Handshake,
// TLS 1.0 legacy version, length 0). The inner-byte peek classifies it as
// TLS and the sniff-first ClientHello peek can read header + body without
// waiting, so the handler reaches BuildConnectionStack immediately.
var tlsZeroLengthRecordHeader = []byte{0x16, 0x03, 0x01, 0x00, 0x00}

func TestNewCONNECTHandler_NegotiationError(t *testing.T) {
	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator: NewCONNECTNegotiator(nil),
	})

	clientConn, serverConn := net.Pipe()

	go func() {
		// Send garbage and close immediately
		_, _ = clientConn.Write([]byte("garbage"))
		clientConn.Close()
	}()

	pc := NewPeekConn(serverConn)
	ctx := context.Background()

	// Should handle negotiation error gracefully
	err := handler(ctx, pc)
	if err != nil {
		t.Errorf("handler should return nil on negotiation error, got: %v", err)
	}
}

func TestNewCONNECTHandler_ScopeAllowed(t *testing.T) {
	scope := NewTargetScope()
	scope.SetPolicyRules([]TargetRule{
		{Hostname: "allowed.com"},
	}, nil)

	handler := NewCONNECTHandler(CONNECTHandlerConfig{
		Negotiator:       NewCONNECTNegotiator(nil),
		BuildCfg:         nil, // stack build fails — OK, just testing scope passes
		Scope:            scope,
		InnerPeekTimeout: 50 * time.Millisecond,
	})

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	go func() {
		_, _ = clientConn.Write([]byte("CONNECT allowed.com:443 HTTP/1.1\r\nHost: allowed.com:443\r\n\r\n"))
		buf := make([]byte, 256)
		_, _ = clientConn.Read(buf)
	}()

	pc := NewPeekConn(serverConn)
	ctx := ContextWithConnID(context.Background(), "test")

	// Should pass scope (allowed) then fail at stack build (nil config) — not an error
	err := handler(ctx, pc)
	if err != nil {
		t.Errorf("handler returned error: %v", err)
	}
}
