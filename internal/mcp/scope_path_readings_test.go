package mcp

import (
	"context"
	"net/url"
	"runtime"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1131: resend_http, fuzz_http and security test_target judge a
// path_prefix rule with the same every-reading semantics as the live
// HTTPScopeStep.

// Test Plan 9: resend_http with a `path` holding an absolute URL or a
// doubled slash is refused by a deny on the path it carries, and nothing
// reaches the upstream.
func TestResendHTTP_PathReadingsDenied(t *testing.T) {
	up, hits := startReplayCapture(t)
	scope := newScopeWithRules(t, nil, []connector.TargetRule{{PathPrefix: "/admin"}}, nil, nil)
	cs, store := setupReplaySession(t, WithTargetScope(scope))
	id := seedReplayFlow(t, store, replaySeed{raw: "GET /x HTTP/1.1\r\nHost: " + up + "\r\n\r\n", version: "HTTP/1.1"})

	for _, p := range []string{"http://" + up + "/admin", "//admin", "/x/../admin"} {
		res, _ := callReplayResend(t, cs, map[string]any{"flow_id": id, "path": p})
		text := extractTextContent(res)
		if !res.IsError || !strings.Contains(text, "blocked by target scope") {
			t.Errorf("resend_http path %q = (IsError %v) %q, want a target scope block", p, res.IsError, text)
		}
		assertNoReplayHit(t, hits)
	}

	// An unrelated path is still sent.
	if res, _ := callReplayResend(t, cs, map[string]any{"flow_id": id, "path": "/public"}); res.IsError {
		t.Fatalf("resend_http path /public: %s", extractTextContent(res))
	}
	if b := waitReplayHit(t, hits); !strings.HasPrefix(string(b), "GET /public ") {
		t.Errorf("upstream got %q, want GET /public", b)
	}
}

// Test Plan 10: fuzz_http variants are judged per reading; a variant
// whose path reads as the denied prefix is blocked, an ordinary one is
// not.
func TestFuzzHTTPVariantScope_PathReadings(t *testing.T) {
	ts := connector.NewTargetScope()
	ts.SetPolicyRules(nil, []connector.TargetRule{{PathPrefix: "/admin"}})
	s := newServer(context.Background(), nil, newTestStore(t), nil, WithTargetScope(ts))
	plan, err := s.buildFuzzHTTPPlan(context.Background(), &fuzzHTTPInput{
		Method:    "GET",
		Scheme:    "http",
		Authority: "app.example:80",
		Path:      "/",
		Positions: []fuzzHTTPPosition{{Path: "path", Payloads: []string{"/x/../admin", "/ok"}}},
	})
	if err != nil {
		t.Fatalf("buildFuzzHTTPPlan: %v", err)
	}
	for _, tc := range []struct {
		payload   string
		wantBlock bool
	}{{"/x/../admin", true}, {"//admin", true}, {"/ok", false}, {"/files/a%2Fb", false}} {
		variant := cloneFuzzHTTPEnvelope(plan.baseEnv).Message.(*envelope.HTTPMessage)
		if err := applyFuzzHTTPPosition(variant, "path", tc.payload, plan.hostInjected, plan.userHeaderCount); err != nil {
			t.Fatalf("applyFuzzHTTPPosition: %v", err)
		}
		err := s.checkFuzzHTTPVariantScope(plan, variant)
		if blocked := err != nil; blocked != tc.wantBlock {
			t.Errorf("variant path %q: err = %v, want blocked=%v", tc.payload, err, tc.wantBlock)
		}
		if got := variant.Path; got != tc.payload {
			t.Errorf("variant path rewritten to %q, want %q", got, tc.payload)
		}
	}
}

// Test Plan 11: test_target reports the rule that decided, with the deny
// and allow semantics of the engine.
func TestFindMatchedRuleAndLayer_PathReadings(t *testing.T) {
	denyRule := connector.TargetRule{PathPrefix: "/admin"}
	allowRule := connector.TargetRule{PathPrefix: "/public"}
	rootDeny := connector.TargetRule{PathPrefix: "/"}

	tests := []struct {
		name        string
		allows      []connector.TargetRule
		denies      []connector.TargetRule
		raw         string
		wantAllowed bool
		wantRule    *connector.TargetRule
		wantLayer   string
	}{
		{"dot-segment deny", nil, []connector.TargetRule{denyRule}, "https://h/x/../admin", false, &denyRule, "policy"},
		{"encoded allow", []connector.TargetRule{allowRule}, nil, "https://h/%70ublic/x", true, &allowRule, "policy"},
		{"allow refuses a reading outside it", []connector.TargetRule{allowRule}, nil, "https://h/public/../admin", false, nil, "policy"},
		{"empty path judged as /", nil, []connector.TargetRule{rootDeny}, "http://h", false, &rootDeny, "policy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := connector.NewTargetScope()
			ts.SetPolicyRules(tt.allows, tt.denies)
			u, err := url.Parse(tt.raw)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", tt.raw, err)
			}
			allowed, reason := ts.CheckURL(u)
			if allowed != tt.wantAllowed {
				t.Fatalf("CheckURL(%q) allowed = %v (%s), want %v", tt.raw, allowed, reason, tt.wantAllowed)
			}
			rule, layer := findMatchedRuleAndLayer(ts, u, allowed, reason)
			if (rule == nil) != (tt.wantRule == nil) || (rule != nil && !connector.TargetRuleEqual(*rule, *tt.wantRule)) {
				t.Errorf("matched rule = %+v, want %+v", rule, tt.wantRule)
			}
			if layer != tt.wantLayer {
				t.Errorf("layer = %q, want %q", layer, tt.wantLayer)
			}
		})
	}
}

// bytesAllocatedBy returns the bytes allocated while f runs.
func bytesAllocatedBy(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// The readings of a resend's path are computed a fixed number of times
// per send, not once per Host value: the work with many Host values stays
// within a small factor of the work with one.
func TestCheckResendHTTPScope_PathReadings_NotPerHostValue(t *testing.T) {
	ts := connector.NewTargetScope()
	ts.SetPolicyRules(nil, []connector.TargetRule{{PathPrefix: "/admin"}})
	s := newServer(context.Background(), nil, newTestStore(t), nil, WithTargetScope(ts))
	// A long path that every reading axis changes.
	path := "/" + strings.Repeat(`a%2F.\;b//./`, (64<<10)/12+1)
	msg := func(hosts int) *envelope.HTTPMessage {
		m := &envelope.HTTPMessage{Method: "GET", Scheme: "http", Authority: "app.example", Path: path}
		for i := 0; i < hosts; i++ {
			m.Headers = append(m.Headers, envelope.KeyValue{Name: "Host", Value: "app.example"})
		}
		return m
	}
	one, many := msg(1), msg(16)
	var e1, e2 error
	b1 := bytesAllocatedBy(func() { e1 = s.checkResendHTTPScopeHostHeaders(one, "app.example:80", "", false, one.Headers, "") })
	b2 := bytesAllocatedBy(func() { e2 = s.checkResendHTTPScopeHostHeaders(many, "app.example:80", "", false, many.Headers, "") })
	if e1 != nil || e2 != nil {
		t.Fatalf("fixture: errors %v / %v, want nil for a path no reading denies", e1, e2)
	}
	if b2 > 2*b1 {
		t.Errorf("16 Host values allocated %d bytes, 1 Host value %d: the path readings are recomputed per leg", b2, b1)
	}
}
