package mcpserver

import (
	"path/filepath"
	"strings"
	"testing"
)

// USK-1122: a config file with invalid upstream_proxy_rules is refused at
// boot, naming the rule, without echoing the URL's password.
func TestLoadConfigs_UpstreamProxyRules(t *testing.T) {
	for name, tc := range map[string]struct {
		rules   string
		wantErr string
	}{
		"valid":             {rules: `[{"hosts":["*.a.example"],"upstream_proxy":{"url":"http://u:s3cret@p1.example:8080"}},{"hosts":["lab.internal"],"direct":true}]`},
		"neither":           {rules: `[{"hosts":["a.example"]}]`, wantErr: "upstream_proxy_rules[0]"},
		"bad scheme":        {rules: `[{"hosts":["a.example"],"direct":true},{"hosts":["b.example"],"upstream_proxy":{"url":"https://u:s3cret@p.example:443"}}]`, wantErr: "upstream_proxy_rules[1]"},
		"wildcard on an IP": {rules: `[{"hosts":["*.10.0.0.1"],"direct":true}]`, wantErr: "upstream_proxy_rules[0]"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			writeTestFile(t, path, `{"upstream_proxy_rules":`+tc.rules+`}`)
			res, err := LoadConfigs(path, "")
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("LoadConfigs: %v", err)
				}
				if n := len(res.ProxyCfg.UpstreamProxyRules); n != 2 {
					t.Errorf("loaded %d rules, want 2", n)
				}
				return
			}
			if err == nil {
				t.Fatalf("LoadConfigs accepted invalid upstream_proxy_rules %s", tc.rules)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not name %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("error %q leaks the password", err)
			}
		})
	}
}
