package session

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// USK-1504: a CONNECT relayed as HTTP/1.x to an upstream proxy that
// answers 2xx switches both sides to a raw relay on the same wires, the
// way a WebSocket 101 switches them to ws.Layers.

// envSeen is what tunnelCaptureStep saw of one envelope.
type envSeen struct {
	streamID string
	dir      envelope.Direction
	proto    envelope.Protocol
	seq      int
	raw      string
}

// tunnelCaptureStep records every envelope the Pipeline runs.
type tunnelCaptureStep struct {
	mu   sync.Mutex
	seen []envSeen
}

func (s *tunnelCaptureStep) Process(_ context.Context, env *envelope.Envelope) pipeline.Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, envSeen{env.StreamID, env.Direction, env.Protocol, env.Sequence, string(env.Raw)})
	return pipeline.Result{}
}

func (s *tunnelCaptureStep) snapshot() []envSeen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]envSeen(nil), s.seen...)
}

type connectTunnelFixture struct {
	browser  net.Conn
	browserR *bufio.Reader
	server   net.Conn
	serverR  *bufio.Reader
	capture  *tunnelCaptureStep
	done     chan error
}

// startConnectTunnelFixture runs RunStackSession over [http1 → http1]
// and lets the "browser" send connectReq. serverReply is what the fake
// upstream proxy writes after reading the CONNECT head.
func startConnectTunnelFixture(t *testing.T, ctx context.Context, connectReq, serverReply string) *connectTunnelFixture {
	t.Helper()
	browser, proxyClientSide := pipePair()
	proxyUpstreamSide, server := pipePair()
	t.Cleanup(func() {
		_ = browser.Close()
		_ = server.Close()
	})
	stack := connector.NewConnectionStack("test-connect-tunnel")
	clientLayer := http1.New(proxyClientSide, "client-stream", envelope.Send)
	upstreamLayer := http1.New(proxyUpstreamSide, "upstream-stream", envelope.Receive)
	stack.PushClient(clientLayer)
	stack.PushUpstream(upstreamLayer)

	f := &connectTunnelFixture{
		browser: browser, browserR: bufio.NewReader(browser),
		server: server, serverR: bufio.NewReader(server),
		capture: &tunnelCaptureStep{}, done: make(chan error, 1),
	}
	go func() {
		for {
			line, err := f.serverR.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(server, serverReply)
	}()
	dial := func(_ context.Context, _ *envelope.Envelope) (layer.Channel, error) {
		ch, ok := <-upstreamLayer.Channels()
		if !ok {
			return nil, errors.New("upstream Channels closed before yielding")
		}
		return ch, nil
	}
	go func() {
		f.done <- RunStackSession(ctx, stack, dial, pipeline.New(f.capture, NewUpgradeStep()))
	}()
	if _, err := io.WriteString(browser, connectReq); err != nil {
		t.Fatalf("browser write CONNECT: %v", err)
	}
	return f
}

// readHead reads a response head from br and returns its status line.
func readHead(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read head: %v", err)
		}
		if line == "\r\n" {
			return status
		}
	}
}

func TestRunStackSession_ConnectTunnel_RelaysBothWaysAsRaw(t *testing.T) {
	for _, tt := range []struct {
		name, reply string
	}{
		{"HTTP/1.1 200", "HTTP/1.1 200 Connection established\r\n\r\n"},
		{"HTTP/1.0 200", "HTTP/1.0 200 Connection established\r\n\r\n"},
		{"200 with Connection: close", "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			f := startConnectTunnelFixture(t, ctx, "CONNECT inner.example:443 HTTP/1.1\r\nHost: inner.example:443\r\n\r\n", tt.reply)

			_ = f.browser.SetReadDeadline(time.Now().Add(3 * time.Second))
			if status := readHead(t, f.browserR); !strings.Contains(status, " 200 ") {
				t.Fatalf("browser status = %q, want 200", status)
			}
			// Bytes after the 200 are tunnel bytes, not a next request.
			const hello = "\x16\x03\x01\x00\x05hello"
			if _, err := io.WriteString(f.browser, hello); err != nil {
				t.Fatalf("browser write: %v", err)
			}
			_ = f.server.SetReadDeadline(time.Now().Add(3 * time.Second))
			got := make([]byte, len(hello))
			if _, err := io.ReadFull(f.serverR, got); err != nil || string(got) != hello {
				t.Fatalf("server read %q, %v; want the tunnel bytes %q", got, err, hello)
			}
			if _, err := io.WriteString(f.server, "pong"); err != nil {
				t.Fatalf("server write: %v", err)
			}
			back := make([]byte, 4)
			if _, err := io.ReadFull(f.browserR, back); err != nil || string(back) != "pong" {
				t.Fatalf("browser read %q, %v; want pong", back, err)
			}

			_ = f.browser.Close()
			_ = f.server.Close()
			select {
			case <-f.done:
			case <-time.After(5 * time.Second):
				t.Fatal("session did not end after both peers closed")
			}

			seen := f.capture.snapshot()
			if len(seen) < 4 {
				t.Fatalf("Pipeline saw %d envelopes, want CONNECT, 200 and two raw chunks: %+v", len(seen), seen)
			}
			connectID := seen[0].streamID
			var raws []envSeen
			for _, s := range seen {
				if s.proto == envelope.ProtocolHTTP && s.dir == envelope.Send && s.seq != 0 {
					t.Errorf("a second HTTP request was parsed: %+v", s)
				}
				if s.proto == envelope.ProtocolRaw {
					raws = append(raws, s)
				}
			}
			if len(raws) != 2 {
				t.Fatalf("raw envelopes = %+v, want one per direction", raws)
			}
			for _, r := range raws {
				if r.streamID != connectID {
					t.Errorf("raw chunk StreamID = %q, want the CONNECT StreamID %q", r.streamID, connectID)
				}
				if r.seq != 2 {
					t.Errorf("raw chunk %v Sequence = %d, want 2", r.dir, r.seq)
				}
			}
		})
	}
}

// T4: a server-first protocol's bytes after the 200 reach a client that
// sends nothing — whether they arrive in the 200's write or later.
func TestRunStackSession_ConnectTunnel_ServerFirstBytesReachSilentClient(t *testing.T) {
	const banner = "220 smtp.test ESMTP\r\n"
	for _, tt := range []struct {
		name  string
		reply string
		later bool
	}{
		{"same write as the 200", "HTTP/1.1 200 Connection established\r\n\r\n" + banner, false},
		{"separate write", "HTTP/1.1 200 Connection established\r\n\r\n", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			f := startConnectTunnelFixture(t, ctx, "CONNECT mail.example:25 HTTP/1.1\r\n\r\n", tt.reply)
			_ = f.browser.SetReadDeadline(time.Now().Add(3 * time.Second))
			if status := readHead(t, f.browserR); !strings.Contains(status, " 200 ") {
				t.Fatalf("browser status = %q, want 200", status)
			}
			if tt.later {
				time.Sleep(100 * time.Millisecond)
				if _, err := io.WriteString(f.server, banner); err != nil {
					t.Fatalf("server write banner: %v", err)
				}
			}
			line, err := f.browserR.ReadString('\n')
			if err != nil || line != banner {
				t.Fatalf("browser read %q, %v; want the banner %q without sending a byte", line, err, banner)
			}
		})
	}
}

// T6: a 407 keeps the connection HTTP/1.x; the retry with credentials on
// the same connection then tunnels.
func TestRunStackSession_ConnectTunnel_407KeepsHTTP1(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	browser, proxyClientSide := pipePair()
	proxyUpstreamSide, server := pipePair()
	t.Cleanup(func() {
		_ = browser.Close()
		_ = server.Close()
	})
	stack := connector.NewConnectionStack("test-connect-407")
	clientLayer := http1.New(proxyClientSide, "client-stream", envelope.Send)
	upstreamLayer := http1.New(proxyUpstreamSide, "upstream-stream", envelope.Receive)
	stack.PushClient(clientLayer)
	stack.PushUpstream(upstreamLayer)

	serverR := bufio.NewReader(server)
	go func() {
		for i := 0; i < 2; i++ {
			for {
				line, err := serverR.ReadString('\n')
				if err != nil {
					return
				}
				if line == "\r\n" {
					break
				}
			}
			if i == 0 {
				_, _ = io.WriteString(server, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n")
			} else {
				_, _ = io.WriteString(server, "HTTP/1.1 200 Connection established\r\n\r\n")
			}
		}
	}()
	// The HTTP/1.x keep-alive loop as proxybuild runs it: one session per
	// client Channel, all sharing the upstream Layer.
	go func() {
		for ch := range clientLayer.Channels() {
			dial := func(_ context.Context, _ *envelope.Envelope) (layer.Channel, error) {
				return upstreamLayer.OpenExchange(), nil
			}
			if err := RunStackSessionExchange(ctx, stack, ch, dial, pipeline.New(NewUpgradeStep())); err != nil {
				return
			}
		}
	}()

	br := bufio.NewReader(browser)
	_ = browser.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(browser, "CONNECT inner.example:443 HTTP/1.1\r\nHost: inner.example:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if status := readHead(t, br); !strings.Contains(status, " 407 ") {
		t.Fatalf("first status = %q, want 407", status)
	}
	if _, err := io.WriteString(browser, "CONNECT inner.example:443 HTTP/1.1\r\nHost: inner.example:443\r\nProxy-Authorization: Basic dTpw\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if status := readHead(t, br); !strings.Contains(status, " 200 ") {
		t.Fatalf("retry status = %q, want 200", status)
	}
	if _, err := io.WriteString(browser, "tunnel-bytes"); err != nil {
		t.Fatal(err)
	}
	_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len("tunnel-bytes"))
	if _, err := io.ReadFull(serverR, got); err != nil || string(got) != "tunnel-bytes" {
		t.Fatalf("server read %q, %v; want the tunnel bytes", got, err)
	}
}

// Decision 8 (raw-relay admission gate after the swap): a tunnel the scope
// admits only for HTTP is refused before its first relayed byte. A
// path-scoped allow for the upstream proxy lets the CONNECT — an HTTP
// request — through HostScopeStep (the path is left to HTTPScopeStep),
// but raw bytes carry no path, so the swapped relay must not start. The
// scope never changes here, so only the gate can refuse: HostScopeStep
// checks Send envelopes only, and without the gate a server-first banner
// would reach the silent client.
func TestRunStackSession_ConnectTunnel_AdmissionGateRefusesPathScopedProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	browser, proxyClientSide := pipePair()
	proxyUpstreamSide, server := pipePair()
	t.Cleanup(func() {
		_ = browser.Close()
		_ = server.Close()
	})
	envCtx := envelope.EnvelopeContext{ConnID: "conn-gate", TargetHost: "proxy.example:3128"}
	stack := connector.NewConnectionStack("test-connect-gate")
	clientLayer := http1.New(proxyClientSide, "client-stream", envelope.Send, http1.WithEnvelopeContext(envCtx))
	upstreamLayer := http1.New(proxyUpstreamSide, "upstream-stream", envelope.Receive, http1.WithEnvelopeContext(envCtx))
	stack.PushClient(clientLayer)
	stack.PushUpstream(upstreamLayer)
	t.Cleanup(func() { _ = stack.Close() })

	scope := connector.NewTargetScope()
	scope.SetPolicyRules([]connector.TargetRule{{Hostname: "proxy.example", PathPrefix: "/"}}, nil)

	type drop struct {
		blockedBy string
		proto     envelope.Protocol
	}
	var dropMu sync.Mutex
	var drops []drop
	opts := SessionOptions{OnPipelineDrop: func(_ context.Context, env *envelope.Envelope, blockedBy string) {
		dropMu.Lock()
		defer dropMu.Unlock()
		drops = append(drops, drop{blockedBy, env.Protocol})
	}}

	serverR := bufio.NewReader(server)
	go func() {
		for {
			line, err := serverR.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(server, "HTTP/1.1 200 Connection established\r\n\r\n220 banner\r\n")
	}()
	dial := func(_ context.Context, _ *envelope.Envelope) (layer.Channel, error) {
		ch, ok := <-upstreamLayer.Channels()
		if !ok {
			return nil, errors.New("upstream Channels closed before yielding")
		}
		return ch, nil
	}
	capture := &tunnelCaptureStep{}
	done := make(chan error, 1)
	go func() {
		done <- RunStackSession(ctx, stack, dial,
			pipeline.New(pipeline.NewHostScopeStep(scope), capture, NewUpgradeStep()), opts)
	}()

	br := bufio.NewReader(browser)
	_ = browser.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(browser, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"); err != nil {
		t.Fatalf("browser write CONNECT: %v", err)
	}
	if status := readHead(t, br); !strings.Contains(status, " 200 ") {
		t.Fatalf("browser status = %q, want 200 (the CONNECT itself is HTTP and passes)", status)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("session still relaying the tunnel 5s after the 200, want the admission gate to refuse it")
	}
	_ = stack.Close()
	rest, _ := io.ReadAll(br)
	if len(rest) != 0 {
		t.Fatalf("browser read %q through a refused tunnel, want nothing", rest)
	}
	for _, s := range capture.snapshot() {
		if s.proto == envelope.ProtocolRaw {
			t.Fatalf("raw chunk %+v ran through the Pipeline of a refused tunnel", s)
		}
	}
	dropMu.Lock()
	defer dropMu.Unlock()
	if len(drops) != 1 || drops[0].blockedBy != pipeline.BlockedByTargetScope || drops[0].proto != envelope.ProtocolRaw {
		t.Fatalf("OnPipelineDrop calls = %+v, want one raw %q audit", drops, pipeline.BlockedByTargetScope)
	}
}
