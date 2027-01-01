package pipeline

import (
	"bytes"
	"context"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1131: the live HTTPScopeStep judges a path_prefix rule against
// every reading of the request path an upstream may apply, identically on
// HTTP/1.x, HTTP/2 and gRPC, and never rewrites the path it judges.

// usk1131DenyForms are request paths a server may read as "/admin".
var usk1131DenyForms = []string{
	"//admin",
	"/./admin",
	"/x/../admin",
	"/%2e%2e/admin",
	"/x/..%2Fadmin",
	`/x\..\admin`,
	"/x/..;/admin",
}

// Test Plan 7: HTTP/1.x and HTTP/2.
func TestHTTPScopeStep_PathDeny_EveryReading(t *testing.T) {
	scope := hostLegScope(nil, []connector.TargetRule{{PathPrefix: "/admin"}})
	step := NewHTTPScopeStep(scope)
	for _, p := range usk1131DenyForms {
		t.Run("h1"+p, func(t *testing.T) {
			env := realH1RequestEnvelope(t, "http", "GET "+p+" HTTP/1.1\r\nHost: example.com\r\n\r\n")
			r := step.Process(context.Background(), env)
			if r.Action != Respond || r.BlockedBy != BlockedByTargetScope {
				t.Errorf("HTTP/1.x %s: Action=%v BlockedBy=%q, want a target_scope block", p, r.Action, r.BlockedBy)
			}
		})
		t.Run("h2"+p, func(t *testing.T) {
			env := realH2RequestEnvelope(t, "https", "example.com", p, "")
			r := step.Process(context.Background(), env)
			if r.Action != Respond || r.BlockedBy != BlockedByTargetScope {
				t.Errorf("HTTP/2 %s: Action=%v BlockedBy=%q, want a target_scope block", p, r.Action, r.BlockedBy)
			}
		})
	}
	// An unrelated path still passes on both.
	if r := step.Process(context.Background(), realH1RequestEnvelope(t, "http",
		"GET /files/a%2Fb HTTP/1.1\r\nHost: example.com\r\n\r\n")); r.Action != Continue {
		t.Errorf("HTTP/1.x /files/a%%2Fb: Action=%v, want Continue", r.Action)
	}
	if r := step.Process(context.Background(), realH2RequestEnvelope(t, "https", "example.com", "//static/app.js", "")); r.Action != Continue {
		t.Errorf("HTTP/2 //static/app.js: Action=%v, want Continue", r.Action)
	}
}

// Test Plan 7: native gRPC and gRPC-Web.
func TestHTTPScopeStep_GRPCPathDeny_DotSegments(t *testing.T) {
	scope := hostLegScope(
		[]connector.TargetRule{{Hostname: "127.0.0.1"}},
		[]connector.TargetRule{{Hostname: "127.0.0.1", PathPrefix: "/pkg.Svc/"}},
	)
	step := NewHTTPScopeStep(scope)
	for _, proto := range grpcScopeProtocols {
		t.Run(string(proto), func(t *testing.T) {
			m := &envelope.GRPCStartMessage{Service: "x/../pkg.Svc", Method: "M", Path: "/x/../pkg.Svc/M", Authority: grpcScopeTarget}
			env := grpcStartEnv(proto, grpcTLSCtx(), m)
			assertGRPCTargetScopeBlock(t, env, step.Process(context.Background(), env))
		})
	}
}

// Test Plan 8: an absolute-form request without a path is sent as "/"
// and is judged as "/"; a relayed CONNECT is still refused by a
// path-scoped allow.
func TestHTTPScopeStep_EmptyPathJudgedAsRoot(t *testing.T) {
	deny := NewHTTPScopeStep(hostLegScope(nil, []connector.TargetRule{{PathPrefix: "/"}}))
	env := realH1RequestEnvelope(t, "http", "GET http://example.com HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if got := env.Message.(*envelope.HTTPMessage).Path; got != "" {
		t.Fatalf("fixture: absolute-form without path parsed as Path %q, want empty", got)
	}
	if r := deny.Process(context.Background(), env); r.Action != Respond || r.BlockedBy != BlockedByTargetScope {
		t.Errorf(`absolute-form without path under a "/" deny: Action=%v BlockedBy=%q, want a target_scope block`, r.Action, r.BlockedBy)
	}

	allow := NewHTTPScopeStep(hostLegScope(
		[]connector.TargetRule{{Hostname: "127.0.0.1"}, {Hostname: "h.example", PathPrefix: "/"}}, nil))
	conn := realH1RequestEnvelopeWithContext(t, "http", envelope.EnvelopeContext{TargetHost: "127.0.0.1:3128"},
		"CONNECT h.example:443 HTTP/1.1\r\nHost: h.example:443\r\n\r\n")
	if r := allow.Process(context.Background(), conn); r.Action != Respond {
		t.Errorf(`CONNECT h.example:443 under a "/" path allow: Action=%v, want refused`, r.Action)
	}
}

// Test Plan 13: the judged path is never written back.
func TestHTTPScopeStep_PathReadings_DoNotRewrite(t *testing.T) {
	step := NewHTTPScopeStep(hostLegScope(nil, []connector.TargetRule{{PathPrefix: "/admin"}}))
	for _, p := range append([]string{"/public/./x", "/p;v=1/x"}, usk1131DenyForms...) {
		h1 := realH1RequestEnvelope(t, "http", "GET "+p+" HTTP/1.1\r\nHost: example.com\r\n\r\n")
		rawBefore := append([]byte(nil), h1.Raw...)
		step.Process(context.Background(), h1)
		if got := h1.Message.(*envelope.HTTPMessage).Path; got != p {
			t.Errorf("HTTP/1.x Path after Process = %q, want %q", got, p)
		}
		if !bytes.Equal(h1.Raw, rawBefore) {
			t.Errorf("HTTP/1.x %s: env.Raw changed by Process", p)
		}
		h2 := realH2RequestEnvelope(t, "https", "example.com", p, "")
		step.Process(context.Background(), h2)
		if got := h2.Message.(*envelope.HTTPMessage).Path; got != p {
			t.Errorf("HTTP/2 Path after Process = %q, want %q", got, p)
		}
	}
}
