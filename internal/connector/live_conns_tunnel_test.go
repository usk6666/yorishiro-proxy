package connector

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

// USK-1513: a CONNECT relayed to an upstream proxy becomes a tunnel to the
// CONNECT's target. ResolveOpaqueWith adds that target's check to the live
// connection, so a policy change that denies the tunnel target cuts the
// tunnel as it refuses an identical new one, while the check of the proxy
// the gate admitted keeps applying too.

// switchableCheck is a LiveConnAdmitFunc whose verdict the test flips.
type switchableCheck struct {
	deny   atomic.Bool
	reason string
	calls  atomic.Int32
}

func (c *switchableCheck) check() (bool, string) {
	c.calls.Add(1)
	if c.deny.Load() {
		return false, c.reason
	}
	return true, ""
}

func TestLiveConns_TunnelCheckDenyCutsOnReconcile(t *testing.T) {
	scope := NewTargetScope()
	scope.SetPolicyRules(allowOnly("proxy.test"), nil)
	reg := NewLiveConns(newTestLogger())
	ctx, h := registerProvisional(t, reg, scope, "proxy.test:3128")
	tunnel := &switchableCheck{reason: "tunnel target denied"}

	if allowed, reason := h.ResolveOpaqueWith("inner.test:443", tunnel.check); !allowed {
		t.Fatalf("ResolveOpaqueWith with both checks admitting = denied (%s), want allowed", reason)
	}
	if got := reg.Reconcile("test"); got != 0 {
		t.Fatalf("Reconcile with both checks admitting = %d revoked, want 0", got)
	}
	tunnel.deny.Store(true)
	if got := reg.Reconcile("test"); got != 1 {
		t.Fatalf("Reconcile after the tunnel target was denied = %d revoked, want 1", got)
	}
	cause := context.Cause(ctx)
	if !errors.Is(cause, ErrTargetScopeRevoked) {
		t.Fatalf("tunnel ctx cause = %v, want ErrTargetScopeRevoked", cause)
	}
	if !strings.Contains(cause.Error(), "tunnel target denied") {
		t.Errorf("tunnel ctx cause = %q, want the tunnel check's reason", cause)
	}
}

func TestLiveConns_TunnelCheckBaseDenyKeepsBaseReason(t *testing.T) {
	scope := NewTargetScope()
	scope.SetPolicyRules(allowOnly("proxy.test"), nil)
	reg := NewLiveConns(newTestLogger())
	ctx, h := registerProvisional(t, reg, scope, "proxy.test:3128")
	tunnel := &switchableCheck{reason: "tunnel target denied"}
	if allowed, reason := h.ResolveOpaqueWith("inner.test:443", tunnel.check); !allowed {
		t.Fatalf("ResolveOpaqueWith = denied (%s), want allowed", reason)
	}

	// Deny the proxy and the tunnel target: the proxy's verdict decides.
	scope.SetPolicyRules(allowOnly("other.test"), nil)
	tunnel.deny.Store(true)
	if got := reg.Reconcile("test"); got != 1 {
		t.Fatalf("Reconcile after the proxy was denied = %d revoked, want 1", got)
	}
	cause := context.Cause(ctx)
	if cause == nil || strings.Contains(cause.Error(), "tunnel target denied") {
		t.Errorf("ctx cause = %v, want the proxy check's reason, not the tunnel's", cause)
	}
}

func TestLiveConns_TunnelCheckOnlyEntryIsReconciled(t *testing.T) {
	// A registration without a gate check of its own is still judged by
	// its tunnel check once one is attached.
	reg := NewLiveConns(newTestLogger())
	ctx, rel, err := reg.Register(context.Background(), LiveConn{Via: "connect", Target: "proxy.test:3128"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	t.Cleanup(rel)
	tunnel := &switchableCheck{reason: "tunnel target denied"}
	if allowed, _ := LiveConnFromContext(ctx).ResolveOpaqueWith("inner.test:443", tunnel.check); !allowed {
		t.Fatal("ResolveOpaqueWith = denied, want allowed")
	}
	tunnel.deny.Store(true)
	if got := reg.Reconcile("test"); got != 1 {
		t.Fatalf("Reconcile = %d revoked, want 1 (the tunnel check fails)", got)
	}
	if !errors.Is(context.Cause(ctx), ErrTargetScopeRevoked) {
		t.Errorf("ctx cause = %v, want ErrTargetScopeRevoked", context.Cause(ctx))
	}
}

func TestLiveConns_TunnelCheckSettleUsesComposite(t *testing.T) {
	scope := NewTargetScope()
	scope.SetPolicyRules(allowOnly("proxy.test"), nil)
	reg := NewLiveConns(newTestLogger())
	ctx, h := registerProvisional(t, reg, scope, "proxy.test:3128")
	tunnel := &switchableCheck{reason: "tunnel target denied"}

	if !h.Pin() {
		t.Fatal("Pin = false on a live connection")
	}
	if allowed, reason := h.ResolveOpaqueWith("inner.test:443", tunnel.check); !allowed {
		t.Fatalf("ResolveOpaqueWith = denied (%s), want allowed", reason)
	}
	tunnel.deny.Store(true)
	revoked, deferred := reg.ReconcileWithDeferred("test")
	if revoked != 1 || deferred != 1 {
		t.Fatalf("ReconcileWithDeferred = (%d, %d), want (1, 1) for a pinned tunnel", revoked, deferred)
	}
	h.Unpin()
	h.Settle()
	if !errors.Is(context.Cause(ctx), ErrTargetScopeRevoked) {
		t.Errorf("Settle left the tunnel open (cause %v), want it cut", context.Cause(ctx))
	}
}

// The tunnel check is stored before it runs: a policy change that lands
// while the swap is resolving is caught either by the concurrent
// Reconcile (which must already judge the entry by the tunnel check) or
// by this call's own check.
func TestLiveConns_ResolveOpaqueWithStoresBeforeCheck(t *testing.T) {
	scope := NewTargetScope()
	scope.SetPolicyRules(allowOnly("proxy.test"), nil)
	reg := NewLiveConns(newTestLogger())
	ctx, h := registerProvisional(t, reg, scope, "proxy.test:3128")

	var inner int
	var narrowed atomic.Bool
	tunnel := func() (bool, string) {
		if narrowed.CompareAndSwap(false, true) {
			// A scope writer narrows the scope and reconciles while
			// ResolveOpaqueWith is evaluating.
			inner = reg.Reconcile("test")
		}
		if narrowed.Load() {
			return false, "tunnel target denied"
		}
		return true, ""
	}
	if allowed, _ := h.ResolveOpaqueWith("inner.test:443", tunnel); allowed {
		t.Error("ResolveOpaqueWith = allowed after the scope was narrowed during it, want refused")
	}
	if inner != 1 {
		t.Errorf("concurrent Reconcile revoked %d, want 1 (it must already judge the entry by the tunnel check)", inner)
	}
	if !errors.Is(context.Cause(ctx), ErrTargetScopeRevoked) {
		t.Errorf("ctx cause = %v, want ErrTargetScopeRevoked", context.Cause(ctx))
	}
}

func TestLiveConns_ResolveOpaqueWithNilHandle(t *testing.T) {
	var h *LiveConnHandle
	deny := func() (bool, string) { return false, "tunnel target denied" }
	if allowed, reason := h.ResolveOpaqueWith("inner.test:443", deny); allowed || reason != "tunnel target denied" {
		t.Errorf("nil handle ResolveOpaqueWith(deny) = (%v, %q), want (false, %q)", allowed, reason, "tunnel target denied")
	}
	if allowed, _ := h.ResolveOpaqueWith("", nil); !allowed {
		t.Error("nil handle ResolveOpaqueWith(nil) = denied, want allowed")
	}
}
