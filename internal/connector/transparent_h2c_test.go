package connector

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// transparentObserverSpy records the TransparentObserver calls.
type transparentObserverSpy struct {
	mu      sync.Mutex
	starts  []TransparentObservation
	blocked []TransparentBlock
}

func (s *transparentObserverSpy) OnStart(_ context.Context, obs TransparentObservation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starts = append(s.starts, obs)
}

func (s *transparentObserverSpy) OnComplete(context.Context, TransparentObservation) {}

func (s *transparentObserverSpy) OnBlocked(_ context.Context, b TransparentBlock) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blocked = append(s.blocked, b)
}

// h2cStackCall is one OnH2CStack invocation.
type h2cStackCall struct {
	target string
	scope  *TransparentScope
	host   string
}

// TestTransparentHandler_H2CRoute_RunsL7Stack: a transparent connection
// opening with the h2c preface is handed to OnH2CStack, pinned to the
// original destination (target, TransparentScope.Dst and every
// envelope's TargetHost), instead of the metadata-only passthrough relay.
func TestTransparentHandler_H2CRoute_RunsL7Stack(t *testing.T) {
	upstreamAddr, accepted := h2cAcceptCounter(t)
	dst := netip.MustParseAddrPort(upstreamAddr)

	calls := make(chan h2cStackCall, 1)
	obs := &transparentObserverSpy{}
	h := NewTransparentHandler(TransparentHandlerConfig{
		BuildCfg:    &BuildConfig{},
		PeekTimeout: time.Second,
		Observer:    obs,
		OnH2CStack: func(ctx context.Context, stack *ConnectionStack, _ *http2.Layer, clientSnap, upstreamSnap *envelope.TLSSnapshot, target string) {
			call := h2cStackCall{target: target, scope: TransparentScopeFromContext(ctx)}
			if cl, ok := stack.ClientTopmost().(*http2.Layer); ok {
				select {
				case ch := <-cl.Channels():
					if env, err := ch.Next(ctx); err == nil {
						call.host = env.Context.TargetHost
					}
				case <-time.After(3 * time.Second):
				}
			}
			calls <- call
		},
	})

	cliConn, srvConn := net.Pipe()
	t.Cleanup(func() { _ = cliConn.Close() })
	ctx := ContextWithOriginalDst(ContextWithConnID(context.Background(), "transparent-h2c-test"), dst)
	done := make(chan error, 1)
	go func() { done <- h.Handle(ctx, NewPeekConn(srvConn)) }()
	go func() {
		rd := frame.NewReader(cliConn)
		for {
			if _, err := rd.ReadFrame(); err != nil {
				return
			}
		}
	}()

	if _, err := cliConn.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatalf("write preface: %v", err)
	}
	wr := frame.NewWriter(cliConn)
	if err := wr.WriteSettings(nil); err != nil {
		t.Fatalf("write SETTINGS: %v", err)
	}
	enc := hpack.NewEncoder(4096, true)
	if err := wr.WriteHeaders(1, true, true, enc.Encode([]hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: "elsewhere.example"},
		{Name: ":path", Value: "/"},
	})); err != nil {
		t.Fatalf("write HEADERS: %v", err)
	}

	var call h2cStackCall
	select {
	case call = <-calls:
	case err := <-done:
		t.Fatalf("Handle returned %v without calling OnH2CStack", err)
	case <-time.After(5 * time.Second):
		t.Fatal("OnH2CStack not called within 5s")
	}
	if call.target != dst.String() {
		t.Errorf("OnH2CStack target = %q, want the original destination %s", call.target, dst)
	}
	if call.scope == nil || call.scope.Dst != dst || call.scope.AdmittedBySNI != "" {
		t.Errorf("TransparentScope on ctx = %+v, want Dst %s and no AdmittedBySNI", call.scope, dst)
	}
	if call.host != dst.String() {
		t.Errorf("first envelope TargetHost = %q, want %s", call.host, dst)
	}
	for deadline := time.Now().Add(2 * time.Second); accepted() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := accepted(); n != 1 {
		t.Errorf("original destination accepted %d connections, want 1", n)
	}
	_ = cliConn.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle did not return within 5s")
	}
	obs.mu.Lock()
	defer obs.mu.Unlock()
	if len(obs.starts) != 0 || len(obs.blocked) != 0 {
		t.Errorf("observer starts=%+v blocked=%+v, want none (no passthrough, no refusal)", obs.starts, obs.blocked)
	}
}
