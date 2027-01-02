package proxybuild

import (
	"context"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
)

// TestManager_UpstreamProxyRulesForListener covers USK-1122: rules are
// installed on the named listener only, reported by ListenerStatuses, and
// cleared by an empty list.
func TestManager_UpstreamProxyRulesForListener(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bc := &connector.BuildConfig{}
	mgr := newTestManagerWithBuildConfig(t, bc)
	for _, name := range []string{"alpha", "beta"} {
		if err := mgr.StartNamed(ctx, name, "127.0.0.1:0"); err != nil {
			t.Fatalf("StartNamed(%s): %v", name, err)
		}
	}
	defer mgr.StopAll(context.Background())

	rules := []config.UpstreamProxyRule{
		{Hosts: []string{"*.a.example"}, UpstreamProxy: &config.UpstreamProxyConfig{URL: "http://user:pw@p1.example:8080"}},
		{Hosts: []string{"lab.internal"}, Direct: true},
	}
	if err := mgr.SetUpstreamProxyRulesForListener("alpha", rules); err != nil {
		t.Fatalf("SetUpstreamProxyRulesForListener: %v", err)
	}
	if bc.UpstreamProxyRulesForListener("alpha") == nil {
		t.Error("alpha has no compiled rules on the BuildConfig")
	}
	if bc.UpstreamProxyRulesForListener("beta") != nil {
		t.Error("beta has rules; want none (rules are per listener)")
	}

	got := map[string][]config.UpstreamProxyRule{}
	for _, st := range mgr.ListenerStatuses() {
		got[st.Name] = st.UpstreamProxyRules
	}
	if len(got["alpha"]) != 2 || got["alpha"][0].UpstreamProxy.URL != "http://user:pw@p1.example:8080" || !got["alpha"][1].Direct {
		t.Errorf("alpha status rules = %+v, want the two installed rules", got["alpha"])
	}
	if len(got["beta"]) != 0 {
		t.Errorf("beta status rules = %+v, want none", got["beta"])
	}

	if err := mgr.SetUpstreamProxyRulesForListener("alpha", nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if bc.UpstreamProxyRulesForListener("alpha") != nil {
		t.Error("alpha rules survive a clear")
	}
}

// TestManager_UpstreamProxyRulesForListener_Invalid checks an invalid list
// is rejected and leaves the previous rules in place.
func TestManager_UpstreamProxyRulesForListener_Invalid(t *testing.T) {
	bc := &connector.BuildConfig{}
	mgr := newTestManagerWithBuildConfig(t, bc)
	good := []config.UpstreamProxyRule{{Hosts: []string{"lab.internal"}, Direct: true}}
	if err := mgr.SetUpstreamProxyRulesForListener("alpha", good); err != nil {
		t.Fatalf("good rules: %v", err)
	}
	bad := []config.UpstreamProxyRule{{Hosts: []string{"*.10.0.0.1"}, Direct: true}}
	if err := mgr.SetUpstreamProxyRulesForListener("alpha", bad); err == nil {
		t.Fatal("invalid rules accepted")
	}
	if bc.UpstreamProxyRulesForListener("alpha") == nil {
		t.Error("a rejected list cleared the previous rules")
	}
}
