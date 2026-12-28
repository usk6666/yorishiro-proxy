package pipeline

import (
	"context"
	"net/netip"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1504 (T11): an upstream proxy routes a CONNECT on its
// request-target (RFC 9110 §9.3.6), not on Host, and the session relays
// the tunnel once the proxy answers 2xx. HTTPScopeStep checks that
// target strictly — deny and allow, no IP-literal (Option B) exemption,
// an unparseable target fails closed. Every envelope comes from the real
// HTTP/1.x Layer, so the test also pins that the Layer stamps
// EnvelopeContext.ConnectAuthority.
func TestHTTPScopeStep_ConnectAuthority(t *testing.T) {
	const proxy = "127.0.0.1:3128" // the dial target: the upstream proxy
	allowIP := []connector.TargetRule{{Hostname: "127.0.0.1"}, {Hostname: "allowed.example"}}
	denies := []connector.TargetRule{{Hostname: "denied.example"}}
	tests := []struct {
		name      string
		allows    []connector.TargetRule
		wire      string
		wantBlock bool
	}{
		{"(a) denied target behind an allowed Host", allowIP,
			"CONNECT denied.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n", true},
		{"(b) IP-literal allow does not exempt an unlisted target", allowIP,
			"CONNECT other.example:443 HTTP/1.1\r\nHost: " + proxy + "\r\n\r\n", true},
		{"(c) no Host header", allowIP,
			"CONNECT other.example:443 HTTP/1.1\r\n\r\n", true},
		{"lowercase method is checked too", allowIP,
			"connect denied.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n", true},
		{"port-less target fails closed", allowIP,
			"CONNECT allowed.example HTTP/1.1\r\nHost: allowed.example\r\n\r\n", true},
		{"out-of-range port fails closed", allowIP,
			"CONNECT allowed.example:99999 HTTP/1.1\r\nHost: allowed.example\r\n\r\n", true},
		{"path-scoped allow does not admit a tunnel",
			[]connector.TargetRule{{Hostname: "127.0.0.1"}, {Hostname: "allowed.example", PathPrefix: "/api"}},
			"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n", true},
		{"allowed target passes", allowIP,
			"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n", false},
		{"allowed target without Host passes", allowIP,
			"CONNECT allowed.example:443 HTTP/1.1\r\n\r\n", false},
		{"non-CONNECT request is unaffected", allowIP,
			"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy}, tt.wire)
			r := NewHTTPScopeStep(hostLegScope(tt.allows, denies)).Process(context.Background(), env)
			if tt.wantBlock {
				if r.Action != Respond || r.BlockedBy != BlockedByTargetScope {
					t.Fatalf("Action=%v BlockedBy=%q, want Respond / %q", r.Action, r.BlockedBy, BlockedByTargetScope)
				}
				return
			}
			if r.Action != Continue {
				t.Fatalf("Action=%v, want Continue", r.Action)
			}
		})
	}
}

// The Layer stamps the request-target verbatim on the request envelope
// only; every other method leaves it empty.
func TestHTTP1Layer_StampsConnectAuthority(t *testing.T) {
	for _, tt := range []struct{ wire, want string }{
		{"CONNECT Target.Example:443 HTTP/1.1\r\nHost: x\r\n\r\n", "Target.Example:443"},
		{"connect t.example:8443 HTTP/1.1\r\n\r\n", "t.example:8443"},
		{"GET http://t.example:443/ HTTP/1.1\r\nHost: t.example\r\n\r\n", ""},
	} {
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: "127.0.0.1:3128"}, tt.wire)
		if got := env.Context.ConnectAuthority; got != tt.want {
			t.Errorf("%q: ConnectAuthority = %q, want %q", tt.wire, got, tt.want)
		}
	}
}

// Transparent mode (decision 9): the CONNECT target takes no part in the
// DNS binding, so a CONNECT is admitted only when the upstream proxy (the
// original destination) is allow-listed by its own rule.
func TestHTTPScopeStep_ConnectAuthority_Transparent(t *testing.T) {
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

	t.Run("proxy admitted only by a bound name is refused", func(t *testing.T) {
		step := NewHTTPScopeStep(hostLegScope([]connector.TargetRule{{Hostname: "proxy.example"}, {Hostname: "allowed.example"}}, nil))
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy}, wire)
		if res := step.Process(ctx, env); res.Action != Respond || res.BlockedBy != BlockedByTargetScope {
			t.Fatalf("Action=%v BlockedBy=%q, want Respond / %q", res.Action, res.BlockedBy, BlockedByTargetScope)
		}
	})
	t.Run("allow-listed proxy and allowed target pass", func(t *testing.T) {
		step := NewHTTPScopeStep(hostLegScope([]connector.TargetRule{{Hostname: "192.0.2.10"}, {Hostname: "allowed.example"}}, nil))
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy}, wire)
		if res := step.Process(ctx, env); res.Action != Continue {
			t.Fatalf("Action=%v, want Continue", res.Action)
		}
	})
	t.Run("allow-listed proxy, unlisted target refused", func(t *testing.T) {
		step := NewHTTPScopeStep(hostLegScope([]connector.TargetRule{{Hostname: "192.0.2.10"}}, nil))
		env := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: proxy}, wire)
		if res := step.Process(ctx, env); res.Action != Respond {
			t.Fatalf("Action=%v, want Respond", res.Action)
		}
	})
}
