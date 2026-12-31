package connector

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// The listener h2c path runs the same entry gate as the plain-HTTP forward
// handler (http1_forward_handler.go), on the target the first stream pins:
// scope, then LiveConns registration, then the rate limit, then the dial.
// A refused connection is answered on its first stream and never dialed.

// h2cFirstStreamResponse is what the peer saw on one stream.
type h2cFirstStreamResponse struct {
	status      string
	contentType string
	body        string
	goAway      bool
}

// h2cResponseOn decodes the response HEADERS / DATA of stream id from
// frames and reports whether a GOAWAY came after them.
func h2cResponseOn(t *testing.T, frames []*frame.Frame, id uint32) h2cFirstStreamResponse {
	t.Helper()
	dec := hpack.NewDecoder(4096)
	var r h2cFirstStreamResponse
	sawHeaders := false
	for _, f := range frames {
		switch f.Header.Type {
		case frame.TypeGoAway:
			if sawHeaders {
				r.goAway = true
			}
		case frame.TypeHeaders:
			if f.Header.StreamID != id {
				continue
			}
			frag, _ := f.HeaderBlockFragment()
			fields, err := dec.Decode(frag)
			if err != nil {
				t.Fatalf("decode response HEADERS: %v", err)
			}
			sawHeaders = true
			for _, hf := range fields {
				switch hf.Name {
				case ":status":
					r.status = hf.Value
				case "content-type":
					r.contentType = hf.Value
				}
			}
		case frame.TypeData:
			if f.Header.StreamID != id {
				continue
			}
			d, _ := f.DataPayload()
			r.body += string(d)
		}
	}
	return r
}

// h2cGET is a GET on :authority authority.
func h2cGET(authority string) []hpack.HeaderField {
	return []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":path", Value: "/gate"},
		{Name: ":authority", Value: authority},
	}
}

// checkH2CRefusal asserts the refusal answer on stream 1: status, a text
// body, then GOAWAY; and that nothing was dialed or handed on.
func checkH2CRefusal(t *testing.T, r h2cFirstStreamResponse, status, body string, spy *h2cForwardSpy, accepted func() int) {
	t.Helper()
	if r.status != status {
		t.Errorf(":status = %q, want %s", r.status, status)
	}
	if r.contentType != "text/plain; charset=utf-8" {
		t.Errorf("content-type = %q, want text/plain; charset=utf-8", r.contentType)
	}
	if r.body != body {
		t.Errorf("body = %q, want %q", r.body, body)
	}
	if !r.goAway {
		t.Error("no GOAWAY after the refusal")
	}
	if got := spy.stackTargets(); len(got) != 0 {
		t.Errorf("OnHTTP2Stack called with %v, want no call", got)
	}
	if got := spy.dialFailures(); len(got) != 0 {
		t.Errorf("OnUpstreamDialFailure called %d times, want 0", len(got))
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted(); n != 0 {
		t.Errorf("upstream accepted %d connections, want 0 (a refused connection is never dialed)", n)
	}
}

// TestH2CForwardHandler_ScopeDenial: a first stream whose :authority the
// scope denies is answered 403 then GOAWAY, never dialed, and reported
// once as a target_scope refusal via h2c-forward. Sibling:
// TestNewHTTP1ForwardHandler_ScopeDenial.
func TestH2CForwardHandler_ScopeDenial(t *testing.T) {
	upstreamAddr, accepted := h2cAcceptCounter(t)
	scope := NewTargetScope()
	scope.SetPolicyRules(nil, []TargetRule{{Hostname: "127.0.0.1"}})

	p, spy := startH2CForwardPeer(t, 0, func(c *H2CForwardHandlerConfig) { c.Scope = scope })
	p.writeHeaders(t, 1, h2cGET(upstreamAddr))
	frames := p.collect(t)
	p.waitHandler(t)

	checkH2CRefusal(t, h2cResponseOn(t, frames, 1), "403", "yorishiro-proxy: target blocked by scope", spy, accepted)
	assertScopeRefusal(t, spy.gate.calls(), "h2c-forward", upstreamAddr, "127.0.0.1", "blocked by policy deny rule")
}

// TestH2CForwardHandler_ScopeAdmissionRace: a connection the scope check
// admitted but LiveConns.Register's re-check refused is answered 403 like
// a gate denial and reported with the admission-race reason.
func TestH2CForwardHandler_ScopeAdmissionRace(t *testing.T) {
	upstreamAddr, accepted := h2cAcceptCounter(t)
	scope := NewTargetScope()
	scope.SetPolicyRules(allowOnly("127.0.0.1"), nil)
	var flipped atomic.Bool
	wrap := func(ctx context.Context) context.Context {
		// trackAdmitted is the handler's only reader of the listener
		// name: the flip lands between the gate's check and Register's.
		return &flipOnListenerNameCtx{
			Context: ContextWithListenerName(ctx, "h2c-race"),
			flip: func() {
				denyHost(scope, "127.0.0.1")
				flipped.Store(true)
			},
		}
	}
	p, spy := startH2CForwardPeerCtx(t, 0, wrap, func(c *H2CForwardHandlerConfig) {
		c.Scope = scope
		c.LiveConns = NewLiveConns(newTestLogger())
	})
	p.writeHeaders(t, 1, h2cGET(upstreamAddr))
	frames := p.collect(t)
	p.waitHandler(t)
	if !flipped.Load() {
		t.Fatal("scope flip never ran; fix the test seam")
	}

	checkH2CRefusal(t, h2cResponseOn(t, frames, 1), "403", "yorishiro-proxy: target blocked by scope", spy, accepted)
	assertScopeRefusal(t, spy.gate.calls(), "h2c-forward", upstreamAddr, "127.0.0.1", raceReasonPrefix+"blocked by policy deny rule")
}

// flipOnListenerNameCtx runs flip the first time the listener name is
// read from it.
type flipOnListenerNameCtx struct {
	context.Context
	done atomic.Bool
	flip func()
}

func (c *flipOnListenerNameCtx) Value(key any) any {
	if key == ctxKeyListenerName && c.done.CompareAndSwap(false, true) {
		c.flip()
	}
	return c.Context.Value(key)
}

// TestH2CForwardHandler_RateLimitDenial: an over-limit connection is
// answered 429 then GOAWAY, never dialed, and reported once as a
// rate_limit refusal via h2c-forward. Sibling:
// TestNewHTTP1ForwardHandler_RateLimitDenial.
func TestH2CForwardHandler_RateLimitDenial(t *testing.T) {
	upstreamAddr, accepted := h2cAcceptCounter(t)
	p, spy := startH2CForwardPeer(t, 0, func(c *H2CForwardHandlerConfig) { c.RateLimiter = spentLimiter() })
	p.writeHeaders(t, 1, h2cGET(upstreamAddr))
	frames := p.collect(t)
	p.waitHandler(t)

	checkH2CRefusal(t, h2cResponseOn(t, frames, 1), "429", connectRateLimitDenyDetail, spy, accepted)
	assertRateLimitRefusal(t, spy.gate.calls(), "h2c-forward", upstreamAddr, "127.0.0.1")
}

// TestH2CForwardHandler_ScopeDenialSpendsNoToken: the scope runs before
// the rate limit, so a scope-denied connection leaves the token for the
// next admitted one.
func TestH2CForwardHandler_ScopeDenialSpendsNoToken(t *testing.T) {
	upstreamAddr, accepted := h2cAcceptCounter(t)
	scope := NewTargetScope()
	scope.SetPolicyRules(nil, []TargetRule{{Hostname: "127.0.0.1"}})
	rl := NewRateLimiter()
	rl.SetPolicyLimits(RateLimitConfig{MaxRequestsPerSecond: 0.001})
	opts := func(c *H2CForwardHandlerConfig) {
		c.Scope = scope
		c.RateLimiter = rl
	}

	p, spy := startH2CForwardPeer(t, 0, opts)
	p.writeHeaders(t, 1, h2cGET(upstreamAddr))
	if r := h2cResponseOn(t, p.collect(t), 1); r.status != "403" {
		t.Fatalf("scope-denied stream :status = %q, want 403", r.status)
	}
	p.waitHandler(t)
	if calls := spy.gate.calls(); len(calls) != 1 || calls[0].BlockedBy != GateRefusalBlockedByTargetScope {
		t.Fatalf("refusals = %+v, want one target_scope", calls)
	}

	scope.SetPolicyRules(nil, nil)
	p2, spy2 := startH2CForwardPeer(t, 0, opts)
	p2.writeHeaders(t, 1, h2cGET(upstreamAddr))
	p2.waitHandler(t)
	if got := spy2.stackTargets(); len(got) != 1 || got[0] != upstreamAddr {
		t.Errorf("OnHTTP2Stack targets after lifting the deny = %v, want [%s] (the scope refusal must not spend the token)", got, upstreamAddr)
	}
	if calls := spy2.gate.calls(); len(calls) != 0 {
		t.Errorf("refusals after lifting the deny = %+v, want none", calls)
	}
	// The accept loop counts after Accept returns, which can trail the
	// handler's return.
	deadline := time.Now().Add(2 * time.Second)
	for accepted() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := accepted(); n != 1 {
		t.Errorf("upstream accepted %d connections, want 1", n)
	}
}

// TestH2CForwardHandler_LiveConns_CutOnReconcile: an admitted h2c
// connection is registered under its pinned target while it is served;
// a deny of that target cuts it (the OnHTTP2Stack ctx is cancelled with
// ErrTargetScopeRevoked) and the entry is gone. Sibling:
// TestHTTP1ForwardHandler_LiveConns_CutOnReconcile.
func TestH2CForwardHandler_LiveConns_CutOnReconcile(t *testing.T) {
	upstreamAddr, _ := h2cAcceptCounter(t)
	scope := NewTargetScope()
	reg := NewLiveConns(newTestLogger())
	causeCh := make(chan error, 1)
	targetCh := make(chan string, 1)

	p, _ := startH2CForwardPeer(t, 0, func(c *H2CForwardHandlerConfig) {
		c.Scope = scope
		c.LiveConns = reg
		c.OnHTTP2Stack = func(ctx context.Context, stack *ConnectionStack, _ *http2.Layer, _, _ *envelope.TLSSnapshot, target string) {
			targetCh <- target
			select {
			case <-ctx.Done():
				causeCh <- context.Cause(ctx)
			case <-time.After(10 * time.Second):
				causeCh <- errors.New("OnHTTP2Stack ctx never cancelled")
			}
		}
	})
	p.writeHeaders(t, 1, h2cGET(upstreamAddr))
	select {
	case got := <-targetCh:
		if got != upstreamAddr {
			t.Fatalf("OnHTTP2Stack target = %q, want %q", got, upstreamAddr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnHTTP2Stack not called")
	}
	if got := reg.Len(); got != 1 {
		t.Fatalf("registry Len with h2c conn open = %d, want 1", got)
	}

	scope.SetPolicyRules(nil, []TargetRule{{Hostname: "other.test"}})
	if n := reg.Reconcile("test"); n != 0 {
		t.Errorf("Reconcile for an unrelated deny closed %d, want 0", n)
	}
	scope.SetPolicyRules(nil, []TargetRule{{Hostname: "127.0.0.1"}})
	if n := reg.Reconcile("test"); n != 1 {
		t.Errorf("Reconcile closed %d, want 1", n)
	}
	if cause := <-causeCh; !errors.Is(cause, ErrTargetScopeRevoked) {
		t.Errorf("OnHTTP2Stack ctx cause = %v, want ErrTargetScopeRevoked", cause)
	}
	p.waitHandler(t)
	if got := reg.Len(); got != 0 {
		t.Errorf("registry Len after cut = %d, want 0", got)
	}
}
