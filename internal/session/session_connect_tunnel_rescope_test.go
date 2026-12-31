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

// USK-1513: a CONNECT tunnel relayed through an upstream proxy is a live
// connection to two targets — the proxy the gate admitted and the
// CONNECT's own target. A policy change that denies either must cut the
// open tunnel, as it refuses an identical new CONNECT.

const (
	rescopeProxy  = "proxy.example:3128"
	rescopeTarget = "allowed.example:443"
	rescopeChunk  = "server-chunk\n"
)

func rescopeAllows() []connector.TargetRule {
	return []connector.TargetRule{{Hostname: "proxy.example"}, {Hostname: "allowed.example"}}
}

type rescopeDrop struct {
	blockedBy string
	proto     envelope.Protocol
}

type rescopeFixture struct {
	scope    *connector.TargetScope
	reg      *connector.LiveConns
	browser  net.Conn
	browserR *bufio.Reader
	server   net.Conn
	serverR  *bufio.Reader
	capture  *tunnelCaptureStep
	done     chan error

	dropMu sync.Mutex
	drops  []rescopeDrop
}

func (f *rescopeFixture) dropsSnapshot() []rescopeDrop {
	f.dropMu.Lock()
	defer f.dropMu.Unlock()
	return append([]rescopeDrop(nil), f.drops...)
}

// startRescopeFixture runs RunStackSession over [http1 → http1] on a
// connection registered with the live-connection registry the way the
// CONNECT gate registers it (strict check of the proxy), with the
// production ctx watcher that closes the stack when the registration is
// cut. afterHead runs in the fake upstream proxy after it read the
// CONNECT head and before it answers; it returns what to write.
func startRescopeFixture(t *testing.T, afterHead func(f *rescopeFixture) string) *rescopeFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	browser, proxyClientSide := pipePair()
	proxyUpstreamSide, server := pipePair()
	t.Cleanup(func() {
		_ = browser.Close()
		_ = server.Close()
	})
	envCtx := envelope.EnvelopeContext{ConnID: "conn-rescope", TargetHost: rescopeProxy}
	stack := connector.NewConnectionStack("test-connect-rescope")
	clientLayer := http1.New(proxyClientSide, "client-stream", envelope.Send, http1.WithEnvelopeContext(envCtx))
	upstreamLayer := http1.New(proxyUpstreamSide, "upstream-stream", envelope.Receive, http1.WithEnvelopeContext(envCtx))
	stack.PushClient(clientLayer)
	stack.PushUpstream(upstreamLayer)
	t.Cleanup(func() { _ = stack.Close() })

	scope := connector.NewTargetScope()
	scope.SetPolicyRules(rescopeAllows(), nil)
	reg := connector.NewLiveConns(nil)
	rctx, release, err := reg.Register(ctx, connector.LiveConn{
		Via: "connect", Target: rescopeProxy,
		Admit: func() (bool, string) { return scope.CheckOpaqueTarget("https", "proxy.example", 3128) },
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	t.Cleanup(release)
	stop := context.AfterFunc(rctx, func() { _ = stack.Close() })
	t.Cleanup(func() { stop() })

	f := &rescopeFixture{
		scope: scope, reg: reg,
		browser: browser, browserR: bufio.NewReader(browser),
		server: server, serverR: bufio.NewReader(server),
		capture: &tunnelCaptureStep{}, done: make(chan error, 1),
	}
	opts := SessionOptions{OnPipelineDrop: func(_ context.Context, env *envelope.Envelope, blockedBy string) {
		f.dropMu.Lock()
		defer f.dropMu.Unlock()
		f.drops = append(f.drops, rescopeDrop{blockedBy, env.Protocol})
	}}

	go func() {
		for {
			line, err := f.serverR.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(server, afterHead(f))
	}()
	dial := func(_ context.Context, _ *envelope.Envelope) (layer.Channel, error) {
		ch, ok := <-upstreamLayer.Channels()
		if !ok {
			return nil, errors.New("upstream Channels closed before yielding")
		}
		return ch, nil
	}
	p := pipeline.New(pipeline.NewHostScopeStep(scope), pipeline.NewHTTPScopeStep(scope), f.capture, NewUpgradeStep())
	go func() { f.done <- RunStackSession(rctx, stack, dial, p, opts) }()

	_ = browser.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(browser, "CONNECT "+rescopeTarget+" HTTP/1.1\r\nHost: "+rescopeTarget+"\r\n\r\n"); err != nil {
		t.Fatalf("browser write CONNECT: %v", err)
	}
	if status := readHead(t, f.browserR); !strings.Contains(status, " 200 ") {
		t.Fatalf("browser status = %q, want 200", status)
	}
	return f
}

// openTunnel starts a fixture whose tunnel relays: the upstream keeps
// streaming chunks, and the test checks one chunk each way went through.
// serverGone is closed once the upstream side sees its leg end.
func openTunnel(t *testing.T) (f *rescopeFixture, serverGone <-chan struct{}) {
	t.Helper()
	f = startRescopeFixture(t, func(*rescopeFixture) string {
		return "HTTP/1.1 200 Connection established\r\n\r\n"
	})
	gone := make(chan struct{})
	var once sync.Once
	markGone := func() { once.Do(func() { close(gone) }) }
	go func() {
		for {
			if _, err := io.WriteString(f.server, rescopeChunk); err != nil {
				markGone()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	// The client→upstream bytes are read by the test itself (exchange);
	// the leg's end is also seen by the writer above.
	exchange(t, f, "hello-1\n")
	return f, gone
}

// exchange writes msg from the browser, expects it at the upstream, and
// expects a server chunk at the browser.
func exchange(t *testing.T, f *rescopeFixture, msg string) {
	t.Helper()
	if _, err := io.WriteString(f.browser, msg); err != nil {
		t.Fatalf("browser write: %v", err)
	}
	_ = f.server.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(f.serverR, got); err != nil || string(got) != msg {
		t.Fatalf("upstream read %q, %v; want %q through the tunnel", got, err, msg)
	}
	_ = f.browser.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := f.browserR.ReadString('\n')
	if err != nil || line != rescopeChunk {
		t.Fatalf("browser read %q, %v; want %q through the tunnel", line, err, rescopeChunk)
	}
}

// assertTunnelCut waits for both legs and the session to end.
func assertTunnelCut(t *testing.T, f *rescopeFixture, serverGone <-chan struct{}) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	_ = f.browser.SetReadDeadline(deadline)
	for {
		if _, err := f.browserR.ReadString('\n'); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("browser leg still open 2s after the tunnel was revoked, want it closed")
			}
			break
		}
	}
	select {
	case <-serverGone:
	case <-time.After(time.Until(deadline) + 100*time.Millisecond):
		t.Fatal("upstream leg still open 2s after the tunnel was revoked, want it closed")
	}
	select {
	case <-f.done:
	case <-time.After(2 * time.Second):
		t.Fatal("session still running after the tunnel was revoked")
	}
}

// T1: denying the CONNECT's target cuts the open tunnel.
func TestRunStackSession_ConnectTunnel_DenyTunnelTargetCutsOpenTunnel(t *testing.T) {
	f, serverGone := openTunnel(t)
	f.scope.SetPolicyRules(rescopeAllows(), []connector.TargetRule{{Hostname: "allowed.example"}})
	if got := f.reg.Reconcile("test"); got != 1 {
		t.Fatalf("Reconcile after denying the tunnel target = %d revoked, want 1", got)
	}
	assertTunnelCut(t, f, serverGone)
}

// T2: denying the upstream proxy still cuts it (regression guard).
func TestRunStackSession_ConnectTunnel_DenyProxyCutsOpenTunnel(t *testing.T) {
	f, serverGone := openTunnel(t)
	f.scope.SetPolicyRules(rescopeAllows(), []connector.TargetRule{{Hostname: "proxy.example"}})
	if got := f.reg.Reconcile("test"); got != 1 {
		t.Fatalf("Reconcile after denying the proxy = %d revoked, want 1", got)
	}
	assertTunnelCut(t, f, serverGone)
}

// T3: a policy change that keeps both the proxy and the target admitted
// leaves the tunnel relaying.
func TestRunStackSession_ConnectTunnel_ScopeChangeKeepingBothAllowedKeepsTunnel(t *testing.T) {
	f, _ := openTunnel(t)
	f.scope.SetPolicyRules(append(rescopeAllows(), connector.TargetRule{Hostname: "other.example"}),
		[]connector.TargetRule{{Hostname: "denied.example"}})
	if got := f.reg.Reconcile("test"); got != 0 {
		t.Fatalf("Reconcile keeping both admitted = %d revoked, want 0", got)
	}
	exchange(t, f, "hello-2\n")
}

// T4: the tunnel target is denied (and the registry reconciled) after the
// CONNECT passed its check but before the proxy's 200 arrives — while the
// swap is still ahead. The swapped tunnel must not relay a byte.
func TestRunStackSession_ConnectTunnel_DenyDuringSwapRefusesTunnel(t *testing.T) {
	const banner = "220 banner\r\n"
	f := startRescopeFixture(t, func(f *rescopeFixture) string {
		f.scope.SetPolicyRules(rescopeAllows(), []connector.TargetRule{{Hostname: "allowed.example"}})
		f.reg.Reconcile("test")
		return "HTTP/1.1 200 Connection established\r\n\r\n" + banner
	})

	select {
	case <-f.done:
	case <-time.After(5 * time.Second):
		t.Fatal("session still relaying 5s after the 200, want the denied tunnel refused")
	}
	_ = f.browser.SetReadDeadline(time.Now().Add(2 * time.Second))
	rest, _ := io.ReadAll(f.browserR)
	if len(rest) != 0 {
		t.Fatalf("browser read %q through a tunnel whose target was denied, want nothing", rest)
	}
	for _, s := range f.capture.snapshot() {
		if s.proto == envelope.ProtocolRaw {
			t.Fatalf("raw chunk %+v ran through the Pipeline of a refused tunnel", s)
		}
	}
	drops := f.dropsSnapshot()
	if len(drops) != 1 || drops[0].blockedBy != pipeline.BlockedByTargetScope || drops[0].proto != envelope.ProtocolRaw {
		t.Fatalf("OnPipelineDrop calls = %+v, want one raw %q audit", drops, pipeline.BlockedByTargetScope)
	}
}
