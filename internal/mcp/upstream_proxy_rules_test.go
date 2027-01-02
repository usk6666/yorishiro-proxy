package mcp

import (
	"net/url"
	"strings"
	"testing"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
)

// sampleRulesArg is the upstream_proxy_rules argument of the Issue's
// example, with a password in each URL.
func sampleRulesArg() []any {
	return []any{
		map[string]any{
			"hosts": []any{"*.target-a.example"},
			"upstream_proxy": map[string]any{
				"url_template": "socks5://user-country-jp-§__nonce§:tpl-s3cret@res.example:1080",
				"rotation":     map[string]any{"policy": "per_target_host"},
			},
		},
		map[string]any{"hosts": []any{"lab.internal"}, "direct": true},
		map[string]any{
			"hosts":          []any{"b.example"},
			"upstream_proxy": map[string]any{"url": "http://user:url-s3cret@p2.example:8080"},
		},
	}
}

func queryStatusListeners(t *testing.T, cs *gomcp.ClientSession) (map[string][]queryUpstreamProxyRuleEntry, string) {
	t.Helper()
	result := callQuery(t, cs, queryInput{Resource: "status"})
	if result.IsError {
		t.Fatalf("query status: %v", result.Content)
	}
	var out queryStatusResult
	unmarshalQueryResult(t, result, &out)
	got := map[string][]queryUpstreamProxyRuleEntry{}
	for _, l := range out.Listeners {
		got[l.Name] = l.UpstreamProxyRules
	}
	text := result.Content[0].(*gomcp.TextContent).Text
	return got, text
}

func mustProxyStart(t *testing.T, cs *gomcp.ClientSession, args map[string]any) {
	t.Helper()
	result, err := callProxyStart(t, cs, args)
	if err != nil {
		t.Fatalf("proxy_start %v: %v", args, err)
	}
	if result.IsError {
		t.Fatalf("proxy_start %v: %v", args, result.Content)
	}
}

// TestProxyStart_UpstreamProxyRules_InstalledAndReported covers the
// proxy_start → BuildConfig → query status path: the rules reach the
// listener's dial path, the other listener has none, and status shows
// them without any password.
func TestProxyStart_UpstreamProxyRules_InstalledAndReported(t *testing.T) {
	bc := &connector.BuildConfig{}
	manager := newTestProxybuildManagerWithBuildConfig(t, bc)
	cs := setupTLSFingerprintTestSession(t, newTestStore(t), manager, &mockTLSFingerprintSetter{})

	mustProxyStart(t, cs, map[string]any{"name": "alpha", "listen_addr": "127.0.0.1:0", "upstream_proxy_rules": sampleRulesArg()})
	mustProxyStart(t, cs, map[string]any{"name": "beta", "listen_addr": "127.0.0.1:0"})

	if bc.UpstreamProxyRulesForListener("alpha") == nil {
		t.Fatal("alpha has no rules on the dial path")
	}
	if bc.UpstreamProxyRulesForListener("beta") != nil {
		t.Error("beta has rules; want none")
	}
	ctx := connector.ContextWithListenerName(t.Context(), "alpha")
	if u, err := bc.EffectiveUpstreamProxyForTargetErr(ctx, "b.example:443"); err != nil || u == nil || u.Host != "p2.example:8080" {
		t.Errorf("alpha b.example upstream = (%v, %v), want p2.example:8080", u, err)
	}

	got, text := queryStatusListeners(t, cs)
	rules := got["alpha"]
	if len(rules) != 3 {
		t.Fatalf("alpha status rules = %+v, want 3", rules)
	}
	if rules[0].UpstreamProxyTemplate == "" || rules[0].UpstreamProxyRotationPolicy != "per_target_host" || strings.Join(rules[0].Hosts, ",") != "*.target-a.example" {
		t.Errorf("rule 0 = %+v, want the template rule", rules[0])
	}
	if !rules[1].Direct || rules[1].UpstreamProxy != "" {
		t.Errorf("rule 1 = %+v, want direct", rules[1])
	}
	if !strings.Contains(rules[2].UpstreamProxy, "p2.example:8080") {
		t.Errorf("rule 2 = %+v, want the p2 URL", rules[2])
	}
	for _, secret := range []string{"tpl-s3cret", "url-s3cret"} {
		if strings.Contains(text, secret) {
			t.Errorf("query status leaks %q", secret)
		}
	}
	if len(got["beta"]) != 0 {
		t.Errorf("beta status rules = %+v, want none", got["beta"])
	}
}

// TestProxyStart_UpstreamProxyRules_Invalid checks an invalid rule fails
// the call and leaves no listener running.
func TestProxyStart_UpstreamProxyRules_Invalid(t *testing.T) {
	for name, rules := range map[string][]any{
		"bad pattern": {map[string]any{"hosts": []any{"*.10.0.0.1"}, "direct": true}},
		"bad url":     {map[string]any{"hosts": []any{"a.example"}, "upstream_proxy": map[string]any{"url": "ftp://u:s3cret@p.example:21"}}},
		"neither":     {map[string]any{"hosts": []any{"a.example"}}},
	} {
		t.Run(name, func(t *testing.T) {
			manager := newTestProxybuildManager(t)
			cs := setupTLSFingerprintTestSession(t, nil, manager, &mockTLSFingerprintSetter{})
			result, err := callProxyStart(t, cs, map[string]any{"listen_addr": "127.0.0.1:0", "upstream_proxy_rules": rules})
			if err != nil {
				t.Fatalf("CallTool: %v", err)
			}
			if !result.IsError {
				t.Fatal("proxy_start accepted invalid upstream_proxy_rules")
			}
			text := result.Content[0].(*gomcp.TextContent).Text
			if !strings.Contains(text, "upstream_proxy_rules") {
				t.Errorf("error %q does not name upstream_proxy_rules", text)
			}
			if strings.Contains(text, "s3cret") {
				t.Errorf("error %q leaks the password", text)
			}
			if n := manager.ListenerCount(); n != 0 {
				t.Errorf("ListenerCount = %d, want 0", n)
			}
		})
	}
}

// recordingUpstreamProxySetter counts SetUpstreamProxy calls, which only
// the post-start settings reset makes during proxy_start.
type recordingUpstreamProxySetter struct{ calls int }

func (r *recordingUpstreamProxySetter) SetUpstreamProxy(*url.URL) { r.calls++ }

// TestProxyStart_UpstreamProxyRules_InvalidRejectedBeforeStart checks an
// invalid list fails the call before the listener starts: the post-start
// reset never runs, so the global upstream proxy setters are untouched.
func TestProxyStart_UpstreamProxyRules_InvalidRejectedBeforeStart(t *testing.T) {
	manager := newTestProxybuildManager(t)
	setter := &recordingUpstreamProxySetter{}
	cs := setupTLSFingerprintTestSession(t, nil, manager, &mockTLSFingerprintSetter{}, WithUpstreamProxySetter(setter))

	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr":          "127.0.0.1:0",
		"upstream_proxy_rules": []any{map[string]any{"hosts": []any{"a.example"}}},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !result.IsError {
		t.Fatal("proxy_start accepted invalid upstream_proxy_rules")
	}
	if n := manager.ListenerCount(); n != 0 {
		t.Errorf("ListenerCount = %d, want 0", n)
	}
	if setter.calls != 0 {
		t.Errorf("SetUpstreamProxy called %d times by the rejected call, want 0 (the post-start reset must not have run)", setter.calls)
	}
}

// TestProxyStart_UpstreamProxyRules_OmitResets checks a restart without
// upstream_proxy_rules clears the listener's rules, or restores the
// config-file default when there is one; an explicit [] sets none.
func TestProxyStart_UpstreamProxyRules_OmitResets(t *testing.T) {
	restart := func(t *testing.T, cs *gomcp.ClientSession, extra map[string]any) {
		t.Helper()
		if result, err := cs.CallTool(t.Context(), &gomcp.CallToolParams{Name: "proxy_stop", Arguments: map[string]any{"name": "alpha"}}); err != nil || result.IsError {
			t.Fatalf("proxy_stop: %v %v", err, result)
		}
		args := map[string]any{"name": "alpha", "listen_addr": "127.0.0.1:0"}
		for k, v := range extra {
			args[k] = v
		}
		mustProxyStart(t, cs, args)
	}

	t.Run("no default", func(t *testing.T) {
		bc := &connector.BuildConfig{}
		manager := newTestProxybuildManagerWithBuildConfig(t, bc)
		cs := setupTLSFingerprintTestSession(t, newTestStore(t), manager, &mockTLSFingerprintSetter{})
		mustProxyStart(t, cs, map[string]any{"name": "alpha", "listen_addr": "127.0.0.1:0", "upstream_proxy_rules": sampleRulesArg()})
		restart(t, cs, nil)
		if bc.UpstreamProxyRulesForListener("alpha") != nil {
			t.Error("rules survive a proxy_start that omits them")
		}
		if got, _ := queryStatusListeners(t, cs); len(got["alpha"]) != 0 {
			t.Errorf("status rules = %+v, want none", got["alpha"])
		}
	})

	t.Run("config default", func(t *testing.T) {
		bc := &connector.BuildConfig{}
		manager := newTestProxybuildManagerWithBuildConfig(t, bc)
		defaults := &config.ProxyConfig{UpstreamProxyRules: []config.UpstreamProxyRule{
			{Hosts: []string{"lab.internal"}, Direct: true},
		}}
		cs := setupTLSFingerprintTestSession(t, newTestStore(t), manager, &mockTLSFingerprintSetter{}, WithProxyDefaults(defaults))
		mustProxyStart(t, cs, map[string]any{"name": "alpha", "listen_addr": "127.0.0.1:0", "upstream_proxy_rules": sampleRulesArg()})
		if got, _ := queryStatusListeners(t, cs); len(got["alpha"]) != 3 {
			t.Fatalf("explicit rules = %+v, want the 3 given (they replace the default)", got["alpha"])
		}
		restart(t, cs, nil)
		got, _ := queryStatusListeners(t, cs)
		if len(got["alpha"]) != 1 || strings.Join(got["alpha"][0].Hosts, ",") != "lab.internal" {
			t.Errorf("status rules after omitting = %+v, want the config-file default", got["alpha"])
		}
		restart(t, cs, map[string]any{"upstream_proxy_rules": []any{}})
		if bc.UpstreamProxyRulesForListener("alpha") != nil {
			t.Error("an explicit [] kept rules; want none")
		}
	})
}
