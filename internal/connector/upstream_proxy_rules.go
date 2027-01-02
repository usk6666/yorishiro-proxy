package connector

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/hostcanon"
)

// UpstreamProxyRules is a listener's compiled upstream_proxy_rules list
// (USK-1122): ordered rules, each naming the upstream proxy (or a direct
// dial) for the dial targets whose host matches one of its patterns. The
// first matching rule is final. A value is immutable once compiled except
// for the rotation state inside a template rule's resolver.
type UpstreamProxyRules struct {
	rules []compiledUpstreamProxyRule
}

// compiledUpstreamProxyRule is one rule: its patterns and exactly one of
// direct, a literal url, or a rotating resolver.
type compiledUpstreamProxyRule struct {
	exact    map[string]struct{} // FoldDialEquivalent form of exact patterns
	suffixes []string            // ".domain" of "*.domain" patterns, folded
	direct   bool
	url      *url.URL
	resolver *RotationResolver
}

// CompileUpstreamProxyRules validates rules (config.ValidateUpstreamProxyRules,
// the same check the config file gets at boot) and compiles them for the
// listener. A template rule gets its own RotationResolver, so its rotation
// state is independent of the listener's own rotation and of other rules.
// Returns (nil, nil) for an empty list: no rules.
func CompileUpstreamProxyRules(rules []config.UpstreamProxyRule, listenerName string) (*UpstreamProxyRules, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	if err := config.ValidateUpstreamProxyRules(rules); err != nil {
		return nil, err
	}
	out := &UpstreamProxyRules{rules: make([]compiledUpstreamProxyRule, 0, len(rules))}
	for i, r := range rules {
		cr := compiledUpstreamProxyRule{exact: make(map[string]struct{})}
		for _, h := range r.Hosts {
			key := hostcanon.DialEquivalentPatternKey(h)
			if strings.HasPrefix(key, "*.") {
				cr.suffixes = append(cr.suffixes, key[1:])
			} else {
				cr.exact[key] = struct{}{}
			}
		}
		switch {
		case r.Direct:
			cr.direct = true
		case r.UpstreamProxy.IsRotating():
			cr.resolver = NewRotationResolver(RotationConfig{
				Template:     r.UpstreamProxy.URLTemplate,
				Policy:       RotationPolicy(r.UpstreamProxy.Rotation.Policy),
				ListenerName: listenerName,
			}, 0, 0)
		default:
			u, err := ParseUpstreamProxy(r.UpstreamProxy.URL)
			if err != nil {
				return nil, fmt.Errorf("upstream_proxy_rules[%d]: upstream_proxy: %w", i, err)
			}
			cr.url = u
		}
		out.rules = append(out.rules, cr)
	}
	return out, nil
}

// match returns the first rule whose patterns match the host of target
// (a dial target "host:port"; a bare host is accepted), or nil.
//
// An exact pattern matches the host in the FoldDialEquivalent form (case,
// one trailing dot, IPv6 brackets and spelling, IPv4-mapped IPv6). A
// "*.domain" pattern matches a host that ends in ".domain" at any depth;
// it never matches domain itself, an IP literal, a legacy IPv4
// spelling, or a host whose last label is a number
// (hostcanon.NumericUnparsable), which a resolver may read as an address. The matcher is deliberately not host_tls's, whose "*." is one
// level only.
func (rs *UpstreamProxyRules) match(target string) *compiledUpstreamProxyRule {
	if rs == nil || target == "" {
		return nil
	}
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	folded := hostcanon.FoldDialEquivalent(host)
	_, isIP := hostcanon.FoldIP(host)
	wildcardable := !isIP && !hostcanon.LegacyIPv4Spelling(host) && !hostcanon.NumericUnparsable(host)
	for i := range rs.rules {
		r := &rs.rules[i]
		if _, ok := r.exact[folded]; ok {
			return r
		}
		if !wildcardable {
			continue
		}
		for _, s := range r.suffixes {
			if len(folded) > len(s) && strings.HasSuffix(folded, s) {
				return r
			}
		}
	}
	return nil
}

// resolve returns the rule's upstream proxy (nil: direct).
func (r *compiledUpstreamProxyRule) resolve(ctx context.Context, listenerName, target string) (*url.URL, error) {
	switch {
	case r.direct:
		return nil, nil
	case r.resolver != nil:
		return r.resolver.Resolve(ctx, listenerName, target)
	default:
		return r.url, nil
	}
}

// releaseConnection drops per_connection state of every template rule.
func (rs *UpstreamProxyRules) releaseConnection(connID string) {
	if rs == nil {
		return
	}
	for i := range rs.rules {
		if r := rs.rules[i].resolver; r != nil {
			r.ReleaseConnection(connID)
		}
	}
}

// SetUpstreamProxyRulesForListener installs (or, with nil, clears) the
// named listener's upstream_proxy_rules (USK-1122). An empty name is
// treated as DefaultListenerName. Writers are proxy_start goroutines;
// readers are per-connection dial-path goroutines.
func (c *BuildConfig) SetUpstreamProxyRulesForListener(name string, rules *UpstreamProxyRules) {
	if c == nil {
		return
	}
	if name == "" {
		name = DefaultListenerName
	}
	c.upstreamProxyRulesMu.Lock()
	defer c.upstreamProxyRulesMu.Unlock()
	if rules == nil || len(rules.rules) == 0 {
		delete(c.upstreamProxyRules, name)
		return
	}
	if c.upstreamProxyRules == nil {
		c.upstreamProxyRules = make(map[string]*UpstreamProxyRules)
	}
	c.upstreamProxyRules[name] = rules
}

// UpstreamProxyRulesForListener returns the named listener's compiled
// rules, nil when it has none. An empty name is treated as
// DefaultListenerName.
func (c *BuildConfig) UpstreamProxyRulesForListener(name string) *UpstreamProxyRules {
	if c == nil {
		return nil
	}
	if name == "" {
		name = DefaultListenerName
	}
	c.upstreamProxyRulesMu.RLock()
	defer c.upstreamProxyRulesMu.RUnlock()
	return c.upstreamProxyRules[name]
}

// EffectiveUpstreamProxyForTargetErr resolves the upstream proxy for a
// dial to target ("host:port") on the listener named by ctx. It is the
// single resolution point of the live dial path; EffectiveUpstreamProxyForCtxErr
// calls it with the dial target stamped on ctx (ContextWithDialTarget).
//
// Resolution order (USK-1122):
//  0. Per-flow override (ContextWithUpstreamProxyOverride; resend / fuzz).
//     Present-but-nil is an explicit direct dial.
//  1. The listener's upstream_proxy_rules: the first rule whose host
//     pattern matches target decides, and it is final — a direct rule
//     dials directly and never falls through to the rules below.
//  2. The listener's RotationResolver (SetRotationForListener).
//  3. The listener's static URL (SetUpstreamProxyForListener).
//  4. Process-global override (SetUpstreamProxy), then the boot value.
//
// A non-nil error (a rotation template failed to expand or parse) must
// fail the dial closed, never fall back to a direct dial.
func (c *BuildConfig) EffectiveUpstreamProxyForTargetErr(ctx context.Context, target string) (*url.URL, error) {
	if c == nil {
		return nil, nil
	}
	if u, present := UpstreamProxyOverrideFromContext(ctx); present {
		return u, nil
	}
	if name := ListenerNameFromContext(ctx); name != "" {
		if r := c.UpstreamProxyRulesForListener(name).match(target); r != nil {
			return r.resolve(ctx, name, target)
		}
		c.rotationByListenerMu.RLock()
		resolver := c.rotationByListener[name]
		c.rotationByListenerMu.RUnlock()
		if resolver != nil {
			return resolver.Resolve(ctx, name, target)
		}
		c.upstreamProxyPerListenerMu.RLock()
		u, ok := c.upstreamProxyPerListener[name]
		c.upstreamProxyPerListenerMu.RUnlock()
		if ok {
			return u, nil
		}
	}
	return c.EffectiveUpstreamProxy(), nil
}

// releaseRuleConnectionState drops per_connection state held by the rule
// resolvers of every listener.
func (c *BuildConfig) releaseRuleConnectionState(connID string) {
	c.upstreamProxyRulesMu.RLock()
	all := make([]*UpstreamProxyRules, 0, len(c.upstreamProxyRules))
	for _, rs := range c.upstreamProxyRules {
		all = append(all, rs)
	}
	c.upstreamProxyRulesMu.RUnlock()
	for _, rs := range all {
		rs.releaseConnection(connID)
	}
}
