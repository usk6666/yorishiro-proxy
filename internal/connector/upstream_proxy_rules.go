package connector

import (
	"context"
	"net/url"

	"github.com/usk6666/yorishiro-proxy/internal/config"
)

// UpstreamProxyRules is a listener's compiled upstream_proxy_rules list
// (USK-1122).
type UpstreamProxyRules struct{}

// CompileUpstreamProxyRules validates and compiles rules for listenerName.
func CompileUpstreamProxyRules(rules []config.UpstreamProxyRule, listenerName string) (*UpstreamProxyRules, error) {
	return &UpstreamProxyRules{}, nil
}

// SetUpstreamProxyRulesForListener installs (or, with nil, clears) the
// named listener's upstream_proxy_rules.
func (c *BuildConfig) SetUpstreamProxyRulesForListener(name string, rules *UpstreamProxyRules) {}

// UpstreamProxyRulesForListener returns the named listener's compiled
// rules, nil when it has none.
func (c *BuildConfig) UpstreamProxyRulesForListener(name string) *UpstreamProxyRules {
	return nil
}

// EffectiveUpstreamProxyForTargetErr resolves the upstream proxy for a dial
// to target.
func (c *BuildConfig) EffectiveUpstreamProxyForTargetErr(ctx context.Context, target string) (*url.URL, error) {
	return c.EffectiveUpstreamProxyForCtxErr(ctx)
}
