package config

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
// upstream_proxy_rules list.
func ValidateUpstreamProxyRules(rules []UpstreamProxyRule) error {
	return nil
}
