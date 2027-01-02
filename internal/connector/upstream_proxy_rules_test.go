package connector

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/config"
)

const rulesTestListener = "gw"

func mustCompileRules(t *testing.T, rules []config.UpstreamProxyRule) *UpstreamProxyRules {
	t.Helper()
	rs, err := CompileUpstreamProxyRules(rules, rulesTestListener)
	if err != nil {
		t.Fatalf("CompileUpstreamProxyRules: %v", err)
	}
	return rs
}

func ruleURL(hosts []string, u string) config.UpstreamProxyRule {
	return config.UpstreamProxyRule{Hosts: hosts, UpstreamProxy: &config.UpstreamProxyConfig{URL: u}}
}

func ruleDirect(hosts ...string) config.UpstreamProxyRule {
	return config.UpstreamProxyRule{Hosts: hosts, Direct: true}
}

// resolveFor is EffectiveUpstreamProxyForTargetErr as a string ("" for a
// direct dial), failing the test on an error.
func resolveFor(t *testing.T, cfg *BuildConfig, ctx context.Context, target string) string {
	t.Helper()
	u, err := cfg.EffectiveUpstreamProxyForTargetErr(ctx, target)
	if err != nil {
		t.Fatalf("EffectiveUpstreamProxyForTargetErr(%q): %v", target, err)
	}
	if u == nil {
		return ""
	}
	return u.String()
}

// TestUpstreamProxyRules_WildcardAnyDepth covers the "*." grammar: any
// subdomain depth, never the apex, never a look-alike suffix, never an IP.
func TestUpstreamProxyRules_WildcardAnyDepth(t *testing.T) {
	cfg := &BuildConfig{}
	cfg.SetUpstreamProxyRulesForListener(rulesTestListener, mustCompileRules(t, []config.UpstreamProxyRule{
		ruleURL([]string{"*.a.example"}, "http://p1.example:8080"),
	}))
	ctx := listenerCtx(rulesTestListener)
	const p1 = "http://p1.example:8080"
	tests := []struct {
		target string
		want   string
	}{
		{"x.a.example:443", p1},
		{"y.x.a.example:443", p1},
		{"X.A.Example:80", p1},
		{"x.a.example.:443", p1},
		{"a.example:443", ""},
		{"xa.example:443", ""},
		{"a.example.evil:443", ""},
		{"127.0.0.1:443", ""},
	}
	for _, tt := range tests {
		if got := resolveFor(t, cfg, ctx, tt.target); got != tt.want {
			t.Errorf("target %q: upstream = %q, want %q", tt.target, got, tt.want)
		}
	}
}

// TestUpstreamProxyRules_WildcardNeverNumericHost checks "*." never matches
// a host whose last label is a number but which is not an address
// (hostcanon.NumericUnparsable): a resolver may read it as an address.
func TestUpstreamProxyRules_WildcardNeverNumericHost(t *testing.T) {
	cfg := &BuildConfig{}
	cfg.SetUpstreamProxyRulesForListener(rulesTestListener, mustCompileRules(t, []config.UpstreamProxyRule{
		ruleURL([]string{"*.foo.123", "*.bar.0x1f"}, "http://p1.example:8080"),
	}))
	ctx := listenerCtx(rulesTestListener)
	for _, target := range []string{"x.foo.123:443", "y.x.foo.123:443", "x.bar.0x1f:443", "X.BAR.0X1F:443"} {
		if got := resolveFor(t, cfg, ctx, target); got != "" {
			t.Errorf("target %q: upstream = %q, want direct (no rule matches a numeric host)", target, got)
		}
	}
}

// TestUpstreamProxyRules_ExactHostAndIP covers exact patterns: the host is
// compared in the dial-equivalent form and the port is ignored.
func TestUpstreamProxyRules_ExactHostAndIP(t *testing.T) {
	cfg := &BuildConfig{}
	cfg.SetUpstreamProxyRulesForListener(rulesTestListener, mustCompileRules(t, []config.UpstreamProxyRule{
		ruleURL([]string{"b.example", "10.0.0.7", "::1"}, "http://p2.example:8080"),
	}))
	ctx := listenerCtx(rulesTestListener)
	const p2 = "http://p2.example:8080"
	for target, want := range map[string]string{
		"b.example:443":       p2,
		"B.EXAMPLE:8443":      p2,
		"b.example.:443":      p2,
		"x.b.example:443":     "",
		"10.0.0.7:22":         p2,
		"[::1]:443":           p2,
		"[::ffff:10.0.0.7]:1": p2,
		"10.0.0.8:22":         "",
	} {
		if got := resolveFor(t, cfg, ctx, target); got != want {
			t.Errorf("target %q: upstream = %q, want %q", target, got, want)
		}
	}
}

// TestEffectiveUpstreamProxyForTargetErr_ResolutionOrder pins decision 1:
// ctx override → listener rules (first match, final) → rotation → static
// listener URL → global.
func TestEffectiveUpstreamProxyForTargetErr_ResolutionOrder(t *testing.T) {
	global, _ := url.Parse("http://global.example:1")
	static, _ := url.Parse("http://static.example:2")
	override, _ := url.Parse("http://override.example:3")

	newCfg := func(t *testing.T) *BuildConfig {
		cfg := &BuildConfig{UpstreamProxy: global}
		cfg.SetUpstreamProxyForListener(rulesTestListener, static)
		cfg.SetUpstreamProxyRulesForListener(rulesTestListener, mustCompileRules(t, []config.UpstreamProxyRule{
			ruleDirect("lab.internal", "*.corp.example"),
			ruleURL([]string{"*.a.example"}, "http://p1.example:8080"),
			ruleURL([]string{"deep.x.a.example", "b.example"}, "http://p2.example:8080"),
		}))
		return cfg
	}

	t.Run("first match wins", func(t *testing.T) {
		cfg := newCfg(t)
		ctx := listenerCtx(rulesTestListener)
		if got := resolveFor(t, cfg, ctx, "deep.x.a.example:443"); got != "http://p1.example:8080" {
			t.Errorf("deep.x.a.example = %q, want the earlier *.a.example rule (p1)", got)
		}
		if got := resolveFor(t, cfg, ctx, "b.example:443"); got != "http://p2.example:8080" {
			t.Errorf("b.example = %q, want p2", got)
		}
	})
	t.Run("direct does not fall through", func(t *testing.T) {
		cfg := newCfg(t)
		ctx := listenerCtx(rulesTestListener)
		for _, target := range []string{"lab.internal:80", "x.y.corp.example:443"} {
			if got := resolveFor(t, cfg, ctx, target); got != "" {
				t.Errorf("%s = %q, want a direct dial (not the listener's static URL)", target, got)
			}
		}
	})
	t.Run("unmatched follows the listener setting", func(t *testing.T) {
		cfg := newCfg(t)
		if got := resolveFor(t, cfg, listenerCtx(rulesTestListener), "other.example:443"); got != static.String() {
			t.Errorf("unmatched = %q, want the listener's static URL %q", got, static)
		}
		cfg.SetRotationForListener(rulesTestListener, NewRotationResolver(RotationConfig{
			Template: "http://rot.example:9", Policy: RotationSticky,
		}, 0, 0))
		if got := resolveFor(t, cfg, listenerCtx(rulesTestListener), "other.example:443"); got != "http://rot.example:9" {
			t.Errorf("unmatched with rotation = %q, want the listener's rotation", got)
		}
		if got := resolveFor(t, cfg, listenerCtx(rulesTestListener), "b.example:443"); got != "http://p2.example:8080" {
			t.Errorf("matched with rotation = %q, want the rule (rules sit above rotation)", got)
		}
	})
	t.Run("ctx override beats rules", func(t *testing.T) {
		cfg := newCfg(t)
		ctx := ContextWithUpstreamProxyOverride(listenerCtx(rulesTestListener), override)
		if got := resolveFor(t, cfg, ctx, "b.example:443"); got != override.String() {
			t.Errorf("override = %q, want %q", got, override)
		}
	})
	t.Run("other listener is not affected", func(t *testing.T) {
		cfg := newCfg(t)
		if got := resolveFor(t, cfg, listenerCtx("other"), "b.example:443"); got != global.String() {
			t.Errorf("other listener = %q, want the global URL %q", got, global)
		}
	})
	t.Run("ctx accessor uses the dial target on ctx", func(t *testing.T) {
		cfg := newCfg(t)
		ctx := ContextWithDialTarget(listenerCtx(rulesTestListener), "lab.internal:80")
		u, err := cfg.EffectiveUpstreamProxyForCtxErr(ctx)
		if err != nil || u != nil {
			t.Errorf("EffectiveUpstreamProxyForCtxErr = (%v, %v), want a direct dial from the lab.internal rule", u, err)
		}
	})
	t.Run("cleared rules", func(t *testing.T) {
		cfg := newCfg(t)
		cfg.SetUpstreamProxyRulesForListener(rulesTestListener, nil)
		if got := resolveFor(t, cfg, listenerCtx(rulesTestListener), "b.example:443"); got != static.String() {
			t.Errorf("after clearing = %q, want the static URL", got)
		}
		if cfg.UpstreamProxyRulesForListener(rulesTestListener) != nil {
			t.Error("UpstreamProxyRulesForListener after clearing is non-nil")
		}
	})
}

// TestUpstreamProxyRules_TemplateRuleRotates checks a template rule owns
// its own RotationResolver: per_target_host keeps one URL per target, and
// per_connection state is dropped by ReleaseConnectionState.
func TestUpstreamProxyRules_TemplateRuleRotates(t *testing.T) {
	cfg := &BuildConfig{}
	cfg.SetUpstreamProxyRulesForListener(rulesTestListener, mustCompileRules(t, []config.UpstreamProxyRule{
		{Hosts: []string{"*.host.example"}, UpstreamProxy: &config.UpstreamProxyConfig{
			URLTemplate: "http://h-§__nonce§:pw@res.example:1080",
			Rotation:    &config.UpstreamProxyRotation{Policy: "per_target_host"},
		}},
		{Hosts: []string{"*.conn.example"}, UpstreamProxy: &config.UpstreamProxyConfig{
			URLTemplate: "http://c-§__nonce§:pw@res.example:1080",
			Rotation:    &config.UpstreamProxyRotation{Policy: "per_connection"},
		}},
	}))
	ctx := listenerCtx(rulesTestListener)

	a1 := resolveFor(t, cfg, ctx, "a.host.example:443")
	a2 := resolveFor(t, cfg, ctx, "a.host.example:443")
	b := resolveFor(t, cfg, ctx, "b.host.example:443")
	if !strings.HasPrefix(a1, "http://h-") {
		t.Fatalf("a.host.example = %q, want an expanded h-<nonce> URL", a1)
	}
	if a1 != a2 {
		t.Errorf("per_target_host: %q then %q for one target, want the same URL", a1, a2)
	}
	if a1 == b {
		t.Errorf("per_target_host: two targets share %q, want distinct URLs", a1)
	}

	cctx := ContextWithConnID(ctx, "conn-1")
	c1 := resolveFor(t, cfg, cctx, "x.conn.example:443")
	c2 := resolveFor(t, cfg, cctx, "y.conn.example:443")
	if !strings.HasPrefix(c1, "http://c-") || c1 != c2 {
		t.Fatalf("per_connection: %q / %q, want one c-<nonce> URL for the connection", c1, c2)
	}
	cfg.ReleaseConnectionState("conn-1")
	if c3 := resolveFor(t, cfg, cctx, "x.conn.example:443"); c3 == c1 {
		t.Errorf("per_connection after ReleaseConnectionState = %q, want a fresh URL (rule resolver state released)", c3)
	}
}

// TestCompileUpstreamProxyRules_Invalid checks compilation validates the
// rules, so proxy_start gets the same errors as the config file.
func TestCompileUpstreamProxyRules_Invalid(t *testing.T) {
	for name, rules := range map[string][]config.UpstreamProxyRule{
		"bad pattern": {ruleDirect("*.10.0.0.1")},
		"bad url":     {ruleURL([]string{"a.example"}, "http://user:s3cret@p1.example")},
		"neither":     {{Hosts: []string{"a.example"}}},
	} {
		if _, err := CompileUpstreamProxyRules(rules, rulesTestListener); err == nil {
			t.Errorf("%s: compiled, want an error", name)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: error %q leaks the password", name, err)
		}
	}
	if rs, err := CompileUpstreamProxyRules(nil, rulesTestListener); err != nil || rs != nil {
		t.Errorf("CompileUpstreamProxyRules(nil) = (%v, %v), want (nil, nil)", rs, err)
	}
}

// TestPoolKeyForH2_FollowsRules checks the h2 pool key resolves the
// upstream proxy from ut.Dial with the same rules as the dial, so two
// targets routed through different proxies never share a pooled
// connection key.
func TestPoolKeyForH2_FollowsRules(t *testing.T) {
	cfg := &BuildConfig{}
	cfg.SetUpstreamProxyRulesForListener(rulesTestListener, mustCompileRules(t, []config.UpstreamProxyRule{
		ruleURL([]string{"via.example"}, "http://p1.example:8080"),
	}))
	ctx := listenerCtx(rulesTestListener)
	via := UpstreamTarget{Dial: "via.example:443"}
	direct := &BuildConfig{}
	keyRules := poolKeyForH2(ctx, via, cfg, nil)
	keyDirect := poolKeyForH2(ctx, via, direct, nil)
	if keyRules == keyDirect {
		t.Errorf("pool key with a matching proxy rule equals the direct-dial key: the rule did not reach poolKeyForH2")
	}
}
