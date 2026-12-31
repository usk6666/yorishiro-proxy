package pipeline

import (
	"context"
	"net/netip"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1513: Pipeline.ConnectTunnelAdmit is the re-check of a relayed
// CONNECT's tunnel target that the live-connection registry runs on every
// policy change once the tunnel is open — HTTPScopeStep's own CONNECT
// authority check, so a tunnel survives iff an identical CONNECT would
// pass. Envelopes come from the real HTTP/1.x Layer.
func TestPipeline_ConnectTunnelAdmit(t *testing.T) {
	const proxy = "127.0.0.1:3128"
	const wire = "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"
	allows := []connector.TargetRule{{Hostname: "127.0.0.1"}, {Hostname: "allowed.example"}}

	t.Run("nil without an HTTPScopeStep", func(t *testing.T) {
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy}, wire)
		p := New(NewHostScopeStep(hostLegScope(allows, nil)))
		if fn := p.ConnectTunnelAdmit(context.Background(), env); fn != nil {
			t.Error("ConnectTunnelAdmit without HTTPScopeStep = non-nil, want nil")
		}
	})
	t.Run("nil for a request without a CONNECT authority", func(t *testing.T) {
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy},
			"GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
		p := New(NewHTTPScopeStep(hostLegScope(allows, nil)))
		if fn := p.ConnectTunnelAdmit(context.Background(), env); fn != nil {
			t.Error("ConnectTunnelAdmit for a GET = non-nil, want nil")
		}
		if fn := p.ConnectTunnelAdmit(context.Background(), nil); fn != nil {
			t.Error("ConnectTunnelAdmit(nil env) = non-nil, want nil")
		}
	})
	t.Run("follows the scope: allowed, then denied with a reason", func(t *testing.T) {
		scope := hostLegScope(allows, nil)
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy}, wire)
		fn := New(NewHTTPScopeStep(scope)).ConnectTunnelAdmit(context.Background(), env)
		if fn == nil {
			t.Fatal("ConnectTunnelAdmit = nil, want a check")
		}
		if allowed, reason := fn(); !allowed {
			t.Fatalf("check under an allowing scope = denied (%s), want allowed", reason)
		}
		scope.SetPolicyRules(allows, []connector.TargetRule{{Hostname: "allowed.example"}})
		if allowed, reason := fn(); allowed || reason == "" {
			t.Fatalf("check after denying the tunnel target = (%v, %q), want denied with a reason", allowed, reason)
		}
	})
	t.Run("path-scoped allow does not admit the tunnel", func(t *testing.T) {
		scope := hostLegScope(allows, nil)
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy}, wire)
		fn := New(NewHTTPScopeStep(scope)).ConnectTunnelAdmit(context.Background(), env)
		if fn == nil {
			t.Fatal("ConnectTunnelAdmit = nil, want a check")
		}
		scope.SetPolicyRules([]connector.TargetRule{{Hostname: "127.0.0.1"}, {Hostname: "allowed.example", PathPrefix: "/api"}}, nil)
		if allowed, reason := fn(); allowed || reason == "" {
			t.Fatalf("check under a path-scoped allow = (%v, %q), want denied with a reason", allowed, reason)
		}
	})
	t.Run("unparseable target fails closed with a reason", func(t *testing.T) {
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy},
			"CONNECT allowed.example HTTP/1.1\r\n\r\n")
		fn := New(NewHTTPScopeStep(hostLegScope(allows, nil))).ConnectTunnelAdmit(context.Background(), env)
		if fn == nil {
			t.Fatal("ConnectTunnelAdmit = nil, want a check")
		}
		if allowed, reason := fn(); allowed || reason == "" {
			t.Fatalf("check of a port-less target = (%v, %q), want denied with a reason", allowed, reason)
		}
	})
}

// On a transparent connection the proxy must be allow-listed itself, as
// at admission: a destination admitted only by DNS-binding a name may not
// keep a tunnel open.
func TestPipeline_ConnectTunnelAdmit_Transparent(t *testing.T) {
	const proxy = "192.0.2.10:3128"
	dst := netip.MustParseAddrPort(proxy)
	r := &recordingNameResolver{answers: map[string][]netip.Addr{
		"proxy.example":   {dst.Addr()},
		"allowed.example": {netip.MustParseAddr("198.51.100.7")},
	}}
	ctx := connector.ContextWithTransparentScope(context.Background(), &connector.TransparentScope{
		Dst:    dst,
		Binder: connector.NewNameBindingCache(r, connector.NameBindingConfig{}),
	})
	const wire = "CONNECT allowed.example:443 HTTP/1.1\r\nHost: proxy.example:3128\r\n\r\n"

	t.Run("destination not allow-listed is denied", func(t *testing.T) {
		scope := hostLegScope([]connector.TargetRule{{Hostname: "proxy.example"}, {Hostname: "allowed.example"}}, nil)
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy}, wire)
		fn := New(NewHTTPScopeStep(scope)).ConnectTunnelAdmit(ctx, env)
		if fn == nil {
			t.Fatal("ConnectTunnelAdmit = nil, want a check")
		}
		if allowed, reason := fn(); allowed || reason == "" {
			t.Fatalf("check = (%v, %q), want denied with a reason", allowed, reason)
		}
	})
	t.Run("allow-listed destination and allowed target pass", func(t *testing.T) {
		scope := hostLegScope([]connector.TargetRule{{Hostname: "192.0.2.10"}, {Hostname: "allowed.example"}}, nil)
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy}, wire)
		fn := New(NewHTTPScopeStep(scope)).ConnectTunnelAdmit(ctx, env)
		if fn == nil {
			t.Fatal("ConnectTunnelAdmit = nil, want a check")
		}
		if allowed, reason := fn(); !allowed {
			t.Fatalf("check = denied (%s), want allowed", reason)
		}
	})
}
