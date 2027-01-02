package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func literalRule(hosts []string, u string) UpstreamProxyRule {
	return UpstreamProxyRule{Hosts: hosts, UpstreamProxy: &UpstreamProxyConfig{URL: u}}
}

func TestValidateUpstreamProxyRules_Accepts(t *testing.T) {
	tests := []struct {
		name  string
		rules []UpstreamProxyRule
	}{
		{"none", nil},
		{"literal url", []UpstreamProxyRule{literalRule([]string{"api.example.com"}, "http://user:pw@p1.example:8080")}},
		{"socks5 url", []UpstreamProxyRule{literalRule([]string{"*.example.com"}, "socks5://p2.example:1080")}},
		{"direct", []UpstreamProxyRule{{Hosts: []string{"lab.internal"}, Direct: true}}},
		{"ip literals", []UpstreamProxyRule{{Hosts: []string{"10.0.0.1", "::1", "[fd00::2]"}, Direct: true}}},
		{"template + rotation", []UpstreamProxyRule{{
			Hosts: []string{"*.target-a.example"},
			UpstreamProxy: &UpstreamProxyConfig{
				URLTemplate: "socks5://user-country-jp-§__nonce§:pw@res.example:1080",
				Rotation:    &UpstreamProxyRotation{Policy: "per_target_host"},
			},
		}}},
		{"exact and wildcard of one domain", []UpstreamProxyRule{
			{Hosts: []string{"a.example"}, Direct: true},
			literalRule([]string{"*.a.example"}, "http://p1.example:8080"),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateUpstreamProxyRules(tt.rules); err != nil {
				t.Errorf("ValidateUpstreamProxyRules() = %v, want nil", err)
			}
		})
	}
}

func TestValidateUpstreamProxyRules_Rejects(t *testing.T) {
	tests := []struct {
		name    string
		rules   []UpstreamProxyRule
		wantSub string
	}{
		{"no hosts", []UpstreamProxyRule{{Direct: true}}, "hosts"},
		{"empty host", []UpstreamProxyRule{{Hosts: []string{""}, Direct: true}}, "hosts"},
		{"host with port", []UpstreamProxyRule{{Hosts: []string{"a.example:443"}, Direct: true}}, "a.example:443"},
		{"bare star", []UpstreamProxyRule{{Hosts: []string{"*"}, Direct: true}}, "*"},
		{"inner wildcard", []UpstreamProxyRule{{Hosts: []string{"a.*.example"}, Direct: true}}, "a.*.example"},
		{"wildcard on ipv4", []UpstreamProxyRule{{Hosts: []string{"*.10.0.0.1"}, Direct: true}}, "wildcard"},
		{"trailing dot", []UpstreamProxyRule{{Hosts: []string{"a.example."}, Direct: true}}, "trailing dot"},
		{"url as host", []UpstreamProxyRule{{Hosts: []string{"https://a.example/"}, Direct: true}}, "https://a.example/"},
		{"neither proxy nor direct", []UpstreamProxyRule{{Hosts: []string{"a.example"}}}, "direct"},
		{"both proxy and direct", []UpstreamProxyRule{{
			Hosts: []string{"a.example"}, Direct: true,
			UpstreamProxy: &UpstreamProxyConfig{URL: "http://p1.example:8080"},
		}}, "mutually exclusive"},
		{"bad scheme", []UpstreamProxyRule{literalRule([]string{"a.example"}, "https://p1.example:8080")}, "scheme"},
		{"no port", []UpstreamProxyRule{literalRule([]string{"a.example"}, "http://p1.example")}, "port"},
		{"no host", []UpstreamProxyRule{literalRule([]string{"a.example"}, "http://:8080")}, "host"},
		{"template without rotation", []UpstreamProxyRule{{
			Hosts:         []string{"a.example"},
			UpstreamProxy: &UpstreamProxyConfig{URLTemplate: "http://u-§__nonce§:pw@p.example:1"},
		}}, "rotation"},
		{"duplicate exact", []UpstreamProxyRule{
			{Hosts: []string{"a.example"}, Direct: true},
			literalRule([]string{"A.Example"}, "http://p1.example:8080"),
		}, "a.example"},
		{"duplicate within rule", []UpstreamProxyRule{{Hosts: []string{"*.a.example", "*.A.EXAMPLE"}, Direct: true}}, "*.a.example"},
		{"duplicate ipv6 spelling", []UpstreamProxyRule{
			{Hosts: []string{"::1"}, Direct: true},
			{Hosts: []string{"[::1]"}, Direct: true},
		}, "::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateUpstreamProxyRules(tt.rules)
			if err == nil {
				t.Fatal("ValidateUpstreamProxyRules() = nil, want an error")
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Errorf("error %q does not contain %q", err, tt.wantSub)
			}
			if !strings.Contains(err.Error(), "upstream_proxy_rules[") {
				t.Errorf("error %q does not name the rule index", err)
			}
		})
	}
}

// TestValidateUpstreamProxyRules_NoPasswordInError checks that a rejected
// literal URL never echoes its credentials.
func TestValidateUpstreamProxyRules_NoPasswordInError(t *testing.T) {
	for _, u := range []string{
		"ftp://user:s3cret@p1.example:21",
		"http://user:s3cret@p1.example",
		"http://user:s3cret@p1.example:8080/%zz",
		"http://user:s3cret@[::1:8080",
	} {
		err := ValidateUpstreamProxyRules([]UpstreamProxyRule{literalRule([]string{"a.example"}, u)})
		if err == nil {
			t.Errorf("%q: accepted, want an error", u)
			continue
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: error %q leaks the password", u, err)
		}
	}
}

// TestProxyConfig_UpstreamProxyRules_FileForm decodes the config-file form
// and checks Validate applies the rule checks at load.
func TestProxyConfig_UpstreamProxyRules_FileForm(t *testing.T) {
	const doc = `{
	  "upstream_proxy": "http://fallback.example:3128",
	  "upstream_proxy_rules": [
	    {"hosts": ["*.target-a.example"], "upstream_proxy": {"url_template": "socks5://user-country-jp-§__nonce§:pw@res.example:1080", "rotation": {"policy": "per_target_host"}}},
	    {"hosts": ["lab.internal"], "direct": true},
	    {"hosts": ["b.example"], "upstream_proxy": {"url": "http://p2.example:8080"}}
	  ]
	}`
	var pc ProxyConfig
	if err := json.Unmarshal([]byte(doc), &pc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(pc.UpstreamProxyRules) != 3 {
		t.Fatalf("rules = %+v, want 3", pc.UpstreamProxyRules)
	}
	if r := pc.UpstreamProxyRules[0]; r.UpstreamProxy == nil || r.UpstreamProxy.Rotation == nil || r.UpstreamProxy.Rotation.Policy != "per_target_host" {
		t.Errorf("rule 0 = %+v, want the template rule", r)
	}
	if !pc.UpstreamProxyRules[1].Direct {
		t.Errorf("rule 1 = %+v, want direct", pc.UpstreamProxyRules[1])
	}
	if err := pc.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}

	pc.UpstreamProxyRules = append(pc.UpstreamProxyRules, UpstreamProxyRule{Hosts: []string{"*.10.0.0.1"}, Direct: true})
	if err := pc.Validate(); err == nil || !strings.Contains(err.Error(), "upstream_proxy_rules[3]") {
		t.Errorf("Validate() with a bad rule = %v, want an upstream_proxy_rules[3] error", err)
	}
}
