package mcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/connector/transport"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

// assertListenerOnlyWarning checks the one-line notice proxy_start and
// configure-with-name return for a listener-scoped tls_fingerprint
// (USK-1124): it names resend / fuzz, the current global value and the
// configure tool that changes it.
func assertListenerOnlyWarning(t *testing.T, warnings []string, global string) {
	t.Helper()
	if len(warnings) != 1 {
		t.Fatalf("warnings = %q, want exactly one notice", warnings)
	}
	w := warnings[0]
	for _, want := range []string{"this listener", "resend", "fuzz", "global value (currently " + global + ")", "configure"} {
		if !strings.Contains(w, want) {
			t.Errorf("warning %q does not contain %q", w, want)
		}
	}
}

// TestProxyStart_TLSFingerprint_TwoListenersKeepOwnValues covers the core
// of USK-1124: two listeners started with different values keep them, and
// the global value stays as it was.
func TestProxyStart_TLSFingerprint_TwoListenersKeepOwnValues(t *testing.T) {
	manager := newTestProxybuildManager(t)
	setter := &mockTLSFingerprintSetter{}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter)

	for name, fp := range map[string]string{"alpha": "chrome", "beta": "firefox"} {
		result, err := callProxyStart(t, cs, map[string]any{
			"name":            name,
			"listen_addr":     "127.0.0.1:0",
			"tls_fingerprint": fp,
		})
		if err != nil {
			t.Fatalf("proxy_start %s: %v", name, err)
		}
		if result.IsError {
			t.Fatalf("proxy_start %s: %v", name, result.Content)
		}
	}
	for name, want := range map[string]string{"alpha": "chrome", "beta": "firefox"} {
		if got, ok := manager.TLSFingerprintForListener(name); !ok || got != want {
			t.Errorf("listener %s own value = (%q, %v), want (%q, true)", name, got, ok, want)
		}
	}
	if setter.profile != "" {
		t.Errorf("global value = %q, want untouched", setter.profile)
	}
}

// TestProxyStart_TLSFingerprint_InvalidRejectedBeforeStart checks that an
// unknown value fails the call before the listener starts, so the reset
// that follows a successful start never runs.
func TestProxyStart_TLSFingerprint_InvalidRejectedBeforeStart(t *testing.T) {
	manager := newTestProxybuildManager(t)
	setter := &mockTLSFingerprintSetter{profile: "chrome"}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter)

	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr":     "127.0.0.1:0",
		"tls_fingerprint": "netscape",
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !result.IsError {
		t.Fatal("expected an error for an unknown tls_fingerprint")
	}
	if n := manager.ListenerCount(); n != 0 {
		t.Errorf("ListenerCount = %d, want 0", n)
	}
	if setter.profile != "chrome" {
		t.Errorf("global value = %q after the rejected call, want chrome (the post-start reset must not have run)", setter.profile)
	}
}

// TestProxyStart_TLSFingerprint_CaseFoldedOwnValue checks that the own
// value is stored lowercased and trimmed, as the global value is.
func TestProxyStart_TLSFingerprint_CaseFoldedOwnValue(t *testing.T) {
	manager := newTestProxybuildManager(t)
	cs := setupTLSFingerprintTestSession(t, nil, manager, &mockTLSFingerprintSetter{})

	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr":     "127.0.0.1:0",
		"tls_fingerprint": " FireFox ",
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}
	if got, _ := manager.TLSFingerprintForListener(proxybuild.DefaultListenerName); got != "firefox" {
		t.Errorf("own value = %q, want firefox", got)
	}
}

// TestProxyStart_TLSFingerprint_NoWarningWithoutValue checks the notice is
// only returned when the call set a listener value.
func TestProxyStart_TLSFingerprint_NoWarningWithoutValue(t *testing.T) {
	manager := newTestProxybuildManager(t)
	cs := setupTLSFingerprintTestSession(t, nil, manager, &mockTLSFingerprintSetter{})

	result, err := callProxyStart(t, cs, map[string]any{"listen_addr": "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}
	if out := unmarshalProxyStartResult(t, result); len(out.Warnings) != 0 {
		t.Errorf("warnings = %q, want none", out.Warnings)
	}
}

// TestConfigure_TLSFingerprint_WithName_ChangesOnlyThatListener covers
// configure with name: only that listener's own value changes.
func TestConfigure_TLSFingerprint_WithName_ChangesOnlyThatListener(t *testing.T) {
	manager := newTestProxybuildManager(t)
	setter := &mockTLSFingerprintSetter{}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter,
		WithTLSTransport(&transport.StandardTransport{}))

	for _, name := range []string{"alpha", "beta"} {
		result, err := callProxyStart(t, cs, map[string]any{"name": name, "listen_addr": "127.0.0.1:0"})
		if err != nil || result.IsError {
			t.Fatalf("proxy_start %s: err=%v result=%v", name, err, result)
		}
	}

	fp := "Firefox"
	result := callConfigure(t, cs, configureInput{Name: "alpha", TLSFingerprint: &fp})
	if result.IsError {
		t.Fatalf("configure: %v", result.Content)
	}
	var out configureResult
	configureUnmarshalResult(t, result, &out)

	if out.TLSFingerprint == nil || *out.TLSFingerprint != "firefox" {
		t.Errorf("result tls_fingerprint = %v, want firefox", out.TLSFingerprint)
	}
	assertListenerOnlyWarning(t, out.Warnings, "none")
	if got, ok := manager.TLSFingerprintForListener("alpha"); !ok || got != "firefox" {
		t.Errorf("alpha own value = (%q, %v), want (firefox, true)", got, ok)
	}
	if got, ok := manager.TLSFingerprintForListener("beta"); ok {
		t.Errorf("beta own value = %q, want none set", got)
	}
	if setter.profile != "" || setter.transport != nil {
		t.Errorf("global value / transport changed (profile=%q transport=%T), want untouched", setter.profile, setter.transport)
	}
}

// TestConfigure_TLSFingerprint_WithName_NotRunning mirrors the
// upstream_proxy handling: a listener that is not running is an error and
// nothing changes.
func TestConfigure_TLSFingerprint_WithName_NotRunning(t *testing.T) {
	manager := newTestProxybuildManager(t)
	setter := &mockTLSFingerprintSetter{}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter)

	fp := "chrome"
	for _, name := range []string{"ghost", proxybuild.DefaultListenerName} {
		result := callConfigure(t, cs, configureInput{Name: name, TLSFingerprint: &fp})
		if !result.IsError {
			t.Errorf("configure name=%s: expected an error for a listener that is not running", name)
			continue
		}
		text := resultText(t, result)
		wantErr := proxybuild.ErrListenerNotFound
		if name == proxybuild.DefaultListenerName {
			wantErr = proxybuild.ErrNotRunning
		}
		if !strings.Contains(text, wantErr.Error()) {
			t.Errorf("configure name=%s: error %q does not contain %q", name, text, wantErr.Error())
		}
		if _, ok := manager.TLSFingerprintForListener(name); ok {
			t.Errorf("configure name=%s stored an own value for a listener that is not running", name)
		}
	}
	if setter.profile != "" {
		t.Errorf("global value = %q, want untouched", setter.profile)
	}
}

// TestConfigure_TLSFingerprint_NoName_GlobalAndDefault covers name-less
// configure: the global value changes, the default listener's own value is
// set to the same value, and other running listeners with their own value
// keep it and are listed.
func TestConfigure_TLSFingerprint_NoName_GlobalAndDefault(t *testing.T) {
	manager := newTestProxybuildManager(t)
	setter := &mockTLSFingerprintSetter{}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter,
		WithTLSTransport(&transport.StandardTransport{}))

	starts := []map[string]any{
		{"listen_addr": "127.0.0.1:0", "tls_fingerprint": "firefox"},
		{"name": "other", "listen_addr": "127.0.0.1:0", "tls_fingerprint": "chrome"},
		{"name": "plain", "listen_addr": "127.0.0.1:0"},
	}
	for _, args := range starts {
		result, err := callProxyStart(t, cs, args)
		if err != nil || result.IsError {
			t.Fatalf("proxy_start %v: err=%v result=%v", args, err, result)
		}
	}

	fp := "safari"
	result := callConfigure(t, cs, configureInput{TLSFingerprint: &fp})
	if result.IsError {
		t.Fatalf("configure: %v", result.Content)
	}
	var out configureResult
	configureUnmarshalResult(t, result, &out)

	if setter.profile != "safari" {
		t.Errorf("global value = %q, want safari", setter.profile)
	}
	if _, ok := setter.transport.(*transport.UTLSTransport); !ok {
		t.Errorf("resend transport = %T, want rebuilt *transport.UTLSTransport", setter.transport)
	}
	if got, ok := manager.TLSFingerprintForListener(proxybuild.DefaultListenerName); !ok || got != "safari" {
		t.Errorf("default own value = (%q, %v), want (safari, true)", got, ok)
	}
	if got, ok := manager.TLSFingerprintForListener("other"); !ok || got != "chrome" {
		t.Errorf("other own value = (%q, %v), want (chrome, true)", got, ok)
	}
	if !slices.Equal(out.TLSFingerprintUnchangedListeners, []string{"other"}) {
		t.Errorf("tls_fingerprint_unchanged_listeners = %q, want [other]", out.TLSFingerprintUnchangedListeners)
	}
	if len(out.Warnings) != 0 {
		t.Errorf("warnings = %q, want none for a global change", out.Warnings)
	}
}

// TestQuery_Status_ListenerTLSFingerprint checks listeners[*].tls_fingerprint
// shows each listener's effective value while the top level stays global.
func TestQuery_Status_ListenerTLSFingerprint(t *testing.T) {
	manager := newTestProxybuildManager(t)
	store := newTestStore(t)
	cs := setupTLSFingerprintTestSession(t, store, manager, &mockTLSFingerprintSetter{})

	for _, args := range []map[string]any{
		{"name": "alpha", "listen_addr": "127.0.0.1:0", "tls_fingerprint": "firefox"},
		{"name": "beta", "listen_addr": "127.0.0.1:0"},
	} {
		result, err := callProxyStart(t, cs, args)
		if err != nil || result.IsError {
			t.Fatalf("proxy_start %v: err=%v result=%v", args, err, result)
		}
	}

	result := callQuery(t, cs, queryInput{Resource: "status"})
	if result.IsError {
		t.Fatalf("query status: %v", result.Content)
	}
	var out queryStatusResult
	unmarshalQueryResult(t, result, &out)

	got := map[string]string{}
	for _, l := range out.Listeners {
		got[l.Name] = l.TLSFingerprint
	}
	if got["alpha"] != "firefox" || got["beta"] != "none" {
		t.Errorf("listeners tls_fingerprint = %v, want alpha=firefox beta=none", got)
	}
	if out.TLSFingerprint == "firefox" {
		t.Errorf("top-level tls_fingerprint = %q, want the global value, not a listener's", out.TLSFingerprint)
	}
}
