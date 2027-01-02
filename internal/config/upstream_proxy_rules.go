package config

import (
	"fmt"

	"github.com/usk6666/yorishiro-proxy/internal/hostcanon"
)

// UpstreamProxyRule picks the upstream proxy for the dial targets whose
// host matches one of Hosts (USK-1122). Exactly one of UpstreamProxy and
// Direct is set.
type UpstreamProxyRule struct {
	// Hosts are the host patterns of the rule: a hostname or IP literal
	// (exact match), or "*.domain", which matches every subdomain of
	// domain at any depth but neither domain itself nor an IP address.
	Hosts []string `json:"hosts" jsonschema:"host patterns matched against the dial target host (port ignored): hostname or IP literal (exact), or *.domain (any subdomain depth; not domain itself, never an IP)"`

	// UpstreamProxy is the upstream proxy for matching targets, in the
	// same form as the listener's upstream_proxy object: a literal url,
	// or url_template + rotation.
	UpstreamProxy *UpstreamProxyConfig `json:"upstream_proxy,omitempty" jsonschema:"upstream proxy for matching targets: {url} or {url_template, rotation:{policy}}; mutually exclusive with direct"`

	// Direct dials matching targets without any upstream proxy.
	Direct bool `json:"direct,omitempty" jsonschema:"true dials matching targets directly (no upstream proxy); mutually exclusive with upstream_proxy"`
}

// ValidateUpstreamProxyRules reports the first problem with a listener's
// upstream_proxy_rules list, prefixed with the rule's index. Each rule
// needs at least one host pattern (checked with the target scope grammar:
// no port, no trailing dot, "*." only as the first label and never on an
// IP literal) and exactly one of upstream_proxy or direct: true. A literal
// upstream_proxy.url is checked as the live dial parses it; a template is
// probe-expanded by UpstreamProxyConfig.Validate. Two patterns with the
// same comparison form (hostcanon.DialEquivalentPatternKey), in one rule
// or across rules, are rejected: the later one could never match. No
// error quotes a proxy URL, which may carry credentials.
func ValidateUpstreamProxyRules(rules []UpstreamProxyRule) error {
	type seenAt struct {
		pattern string
		rule    int
	}
	seen := make(map[string]seenAt)
	for i, r := range rules {
		if err := validateUpstreamProxyRule(r); err != nil {
			return fmt.Errorf("upstream_proxy_rules[%d]: %w", i, err)
		}
		for _, h := range r.Hosts {
			key := hostcanon.DialEquivalentPatternKey(h)
			if prev, dup := seen[key]; dup {
				return fmt.Errorf("upstream_proxy_rules[%d]: host %q duplicates %q of upstream_proxy_rules[%d]; only the first match is used", i, h, prev.pattern, prev.rule)
			}
			seen[key] = seenAt{pattern: h, rule: i}
		}
	}
	return nil
}

func validateUpstreamProxyRule(r UpstreamProxyRule) error {
	if len(r.Hosts) == 0 {
		return fmt.Errorf("hosts is required (at least one host pattern)")
	}
	for j, h := range r.Hosts {
		if h == "" {
			return fmt.Errorf("hosts[%d] is empty", j)
		}
		if err := validateTargetHostname(h); err != nil {
			return fmt.Errorf("hosts[%d]: %w", j, err)
		}
	}
	switch {
	case r.UpstreamProxy != nil && r.Direct:
		return fmt.Errorf("upstream_proxy and direct are mutually exclusive")
	case r.UpstreamProxy == nil && !r.Direct:
		return fmt.Errorf("one of upstream_proxy or direct: true is required")
	case r.Direct:
		return nil
	}
	if err := r.UpstreamProxy.Validate(); err != nil {
		return err
	}
	if r.UpstreamProxy.URL != "" {
		if err := checkUpstreamProxyURL(r.UpstreamProxy.URL, "url"); err != nil {
			return fmt.Errorf("upstream_proxy: %w", err)
		}
	}
	return nil
}
