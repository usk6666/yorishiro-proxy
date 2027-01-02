package proxybuild

import (
	"context"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
)

// newTestManagerWithBuildConfig is newTestManager with bc bound, so the
// per-listener fingerprint setters reach a BuildConfig.
func newTestManagerWithBuildConfig(t *testing.T, bc *connector.BuildConfig) *Manager {
	t.Helper()
	depsTpl := newTestDeps(t)
	mgr, err := NewManager(ManagerConfig{
		Logger: depsTpl.Logger,
		StackFactory: func(_ context.Context, name, addr string) (*Stack, error) {
			d := newTestDeps(t)
			d.ListenerName = name
			d.ListenAddr = addr
			return BuildLiveStack(context.Background(), d)
		},
		BuildConfig: bc,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

// TestManager_TLSFingerprintForListener covers USK-1124: a listener's own
// fingerprint is stored on the bound BuildConfig, does not touch the global
// value, and ListenerStatuses reports each listener's effective value.
func TestManager_TLSFingerprintForListener(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bc := &connector.BuildConfig{TLSFingerprint: "none"}
	mgr := newTestManagerWithBuildConfig(t, bc)
	for _, name := range []string{"alpha", "beta"} {
		if err := mgr.StartNamed(ctx, name, "127.0.0.1:0"); err != nil {
			t.Fatalf("StartNamed(%s): %v", name, err)
		}
	}
	defer mgr.StopAll(context.Background())

	mgr.SetTLSFingerprintForListener("alpha", "firefox")

	if got, ok := mgr.TLSFingerprintForListener("alpha"); !ok || got != "firefox" {
		t.Errorf("TLSFingerprintForListener(alpha) = %q, %v; want firefox, true", got, ok)
	}
	if got, ok := bc.TLSFingerprintForListener("alpha"); !ok || got != "firefox" {
		t.Errorf("BuildConfig.TLSFingerprintForListener(alpha) = %q, %v; want firefox, true", got, ok)
	}
	if _, ok := mgr.TLSFingerprintForListener("beta"); ok {
		t.Error("beta has an own value; want none")
	}
	if got := mgr.TLSFingerprint(); got != "none" {
		t.Errorf("global TLSFingerprint = %q, want none (unchanged)", got)
	}

	effective := func() map[string]string {
		out := map[string]string{}
		for _, s := range mgr.ListenerStatuses() {
			out[s.Name] = s.TLSFingerprint
		}
		return out
	}
	if got := effective(); got["alpha"] != "firefox" || got["beta"] != "none" {
		t.Errorf("ListenerStatuses TLSFingerprint = %v, want alpha=firefox beta=none", got)
	}

	// The global value changes only the listener without its own value.
	mgr.SetTLSFingerprint("chrome")
	if got := effective(); got["alpha"] != "firefox" || got["beta"] != "chrome" {
		t.Errorf("after global chrome: %v, want alpha=firefox beta=chrome", got)
	}

	mgr.ClearTLSFingerprintForListener("alpha")
	if _, ok := mgr.TLSFingerprintForListener("alpha"); ok {
		t.Error("alpha still has an own value after clear")
	}
	if got := effective(); got["alpha"] != "chrome" {
		t.Errorf("after clear: alpha = %q, want chrome (global)", got["alpha"])
	}
}
