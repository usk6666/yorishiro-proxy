package mcp

import (
	"context"
	"encoding/json"
	"testing"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/connector/transport"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

// mockTLSFingerprintSetter implements tlsFingerprintSetter for testing.
type mockTLSFingerprintSetter struct {
	profile   string
	transport transport.TLSTransport
}

func (m *mockTLSFingerprintSetter) SetTLSFingerprint(profile string) {
	m.profile = profile
}

func (m *mockTLSFingerprintSetter) TLSFingerprint() string {
	return m.profile
}

func (m *mockTLSFingerprintSetter) SetTLSTransport(t transport.TLSTransport) {
	m.transport = t
}

// setupTLSFingerprintTestSession creates an MCP client session with TLS fingerprint setter.
func setupTLSFingerprintTestSession(t *testing.T, store flow.Store, manager proxyManager, setter *mockTLSFingerprintSetter, opts ...ServerOption) *gomcp.ClientSession {
	t.Helper()
	ctx := context.Background()

	ca := newTestCA(t)
	allOpts := []ServerOption{
		WithTLSFingerprintSetter(setter),
	}
	allOpts = append(allOpts, opts...)

	s := newServer(ctx, ca, store, manager, allOpts...)
	ct, st := gomcp.NewInMemoryTransports()

	ss, err := s.server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { ss.Close() })

	client := gomcp.NewClient(&gomcp.Implementation{
		Name:    "test-client",
		Version: "v0.0.1",
	}, nil)

	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })

	return cs
}

func TestConfigure_TLSFingerprint_ValidProfiles(t *testing.T) {
	profiles := []string{"chrome", "firefox", "safari", "edge", "random", "none"}

	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			setter := &mockTLSFingerprintSetter{}
			cs := setupTLSFingerprintTestSession(t, nil, nil, setter)

			input := configureInput{
				TLSFingerprint: &profile,
			}
			data, err := json.Marshal(input)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			var args map[string]json.RawMessage
			if err := json.Unmarshal(data, &args); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			result, err := cs.CallTool(context.Background(), &gomcp.CallToolParams{
				Name:      "configure",
				Arguments: args,
			})
			if err != nil {
				t.Fatalf("CallTool: %v", err)
			}
			if result.IsError {
				t.Fatalf("expected success, got error: %v", result.Content)
			}

			var out configureResult
			configureUnmarshalResult(t, result, &out)

			if out.TLSFingerprint == nil {
				t.Fatal("tls_fingerprint is nil in result")
			}
			if *out.TLSFingerprint != profile {
				t.Errorf("tls_fingerprint = %q, want %q", *out.TLSFingerprint, profile)
			}
			if setter.profile != profile {
				t.Errorf("setter.profile = %q, want %q", setter.profile, profile)
			}
		})
	}
}

func TestConfigure_TLSFingerprint_InvalidProfile(t *testing.T) {
	setter := &mockTLSFingerprintSetter{}
	cs := setupTLSFingerprintTestSession(t, nil, nil, setter)

	invalid := "invalid-browser"
	input := configureInput{
		TLSFingerprint: &invalid,
	}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(data, &args); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	result, err := cs.CallTool(context.Background(), &gomcp.CallToolParams{
		Name:      "configure",
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !result.IsError {
		t.Fatal("expected error for invalid profile, got success")
	}
}

func TestConfigure_TLSFingerprint_CaseInsensitive(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{"Chrome", "chrome"},
		{"FIREFOX", "firefox"},
		{"Safari", "safari"},
		{"EDGE", "edge"},
		{"Random", "random"},
		{"NONE", "none"},
	}

	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			setter := &mockTLSFingerprintSetter{}
			cs := setupTLSFingerprintTestSession(t, nil, nil, setter)

			input := configureInput{
				TLSFingerprint: &tc.input,
			}
			data, err := json.Marshal(input)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			var args map[string]json.RawMessage
			if err := json.Unmarshal(data, &args); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			result, err := cs.CallTool(context.Background(), &gomcp.CallToolParams{
				Name:      "configure",
				Arguments: args,
			})
			if err != nil {
				t.Fatalf("CallTool: %v", err)
			}
			if result.IsError {
				t.Fatalf("expected success for %q, got error: %v", tc.input, result.Content)
			}

			if setter.profile != tc.expected {
				t.Errorf("setter.profile = %q, want %q", setter.profile, tc.expected)
			}
		})
	}
}

func TestConfigure_TLSFingerprint_OmittedDoesNotChange(t *testing.T) {
	setter := &mockTLSFingerprintSetter{profile: "firefox"}
	cs := setupTLSFingerprintTestSession(t, nil, nil, setter)

	// Configure without tls_fingerprint (omitted).
	input := configureInput{}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(data, &args); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	result, err := cs.CallTool(context.Background(), &gomcp.CallToolParams{
		Name:      "configure",
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	var out configureResult
	configureUnmarshalResult(t, result, &out)

	if out.TLSFingerprint != nil {
		t.Errorf("tls_fingerprint should be nil when omitted, got %q", *out.TLSFingerprint)
	}
	if setter.profile != "firefox" {
		t.Errorf("setter.profile changed to %q, want unchanged firefox", setter.profile)
	}
}

func TestProxyStart_TLSFingerprint_ValidProfile(t *testing.T) {
	manager := newTestProxybuildManager(t)

	setter := &mockTLSFingerprintSetter{}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter)

	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr":     "127.0.0.1:0",
		"tls_fingerprint": "firefox",
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	// USK-1124: the value belongs to this listener only. The global value
	// (which resend and fuzz use) is untouched, and the result says so.
	if setter.profile != "" {
		t.Errorf("setter.profile = %q, want untouched (\"\"): proxy_start must not change the global value", setter.profile)
	}
	if got, ok := manager.TLSFingerprintForListener(proxybuild.DefaultListenerName); !ok || got != "firefox" {
		t.Errorf("listener own tls_fingerprint = (%q, %v), want (firefox, true)", got, ok)
	}
	if got := manager.TLSFingerprint(); got != "" {
		t.Errorf("global TLSFingerprint() = %q, want unchanged \"\"", got)
	}
	out := unmarshalProxyStartResult(t, result)
	assertListenerOnlyWarning(t, out.Warnings, "none")
}

func TestProxyStart_TLSFingerprint_InvalidProfile(t *testing.T) {
	manager := newTestProxybuildManager(t)

	setter := &mockTLSFingerprintSetter{}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter)

	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr":     "127.0.0.1:0",
		"tls_fingerprint": "netscape",
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !result.IsError {
		t.Fatal("expected error for invalid profile, got success")
	}
}

func TestProxyStart_TLSFingerprint_None(t *testing.T) {
	manager := newTestProxybuildManager(t)

	setter := &mockTLSFingerprintSetter{}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter)

	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr":     "127.0.0.1:0",
		"tls_fingerprint": "none",
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	if setter.profile != "" {
		t.Errorf("setter.profile = %q, want untouched (\"\")", setter.profile)
	}
	if got, ok := manager.TLSFingerprintForListener(proxybuild.DefaultListenerName); !ok || got != "none" {
		t.Errorf("listener own tls_fingerprint = (%q, %v), want (none, true)", got, ok)
	}
}

func TestProxyStart_TLSFingerprint_ConfigDefault(t *testing.T) {
	manager := newTestProxybuildManager(t)

	setter := &mockTLSFingerprintSetter{}
	ctx := context.Background()

	ca := newTestCA(t)
	proxyCfg := &config.ProxyConfig{
		TLSFingerprint: "safari",
	}
	s := newServer(ctx, ca, nil, manager,
		WithTLSFingerprintSetter(setter),
		WithProxyDefaults(proxyCfg),
	)
	ct, st := gomcp.NewInMemoryTransports()

	ss, err := s.server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { ss.Close() })

	client := gomcp.NewClient(&gomcp.Implementation{
		Name:    "test-client",
		Version: "v0.0.1",
	}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })

	// USK-1124: the config-file value is the global value, installed at
	// boot. proxy_start without tls_fingerprint must neither copy it into
	// the listener's own slot nor re-apply it to the global value.
	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr": "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	if setter.profile != "" {
		t.Errorf("setter.profile = %q, want untouched (\"\"): the config default is not re-applied by proxy_start", setter.profile)
	}
	if got, ok := manager.TLSFingerprintForListener(proxybuild.DefaultListenerName); ok {
		t.Errorf("listener own tls_fingerprint = %q, want none set (the config default stays global)", got)
	}
}

func TestConfigure_TLSFingerprint_TransportRebuilt(t *testing.T) {
	tests := []struct {
		profile       string
		wantUTLS      bool // true → UTLSTransport, false → StandardTransport
		wantProfileBP transport.BrowserProfile
	}{
		{"chrome", true, transport.ProfileChrome},
		{"firefox", true, transport.ProfileFirefox},
		{"safari", true, transport.ProfileSafari},
		{"edge", true, transport.ProfileEdge},
		{"random", true, transport.ProfileRandom},
		{"none", false, 0},
	}

	for _, tt := range tests {
		t.Run(tt.profile, func(t *testing.T) {
			setter := &mockTLSFingerprintSetter{}
			// Provide an initial transport so InsecureSkipVerify can be read.
			initialTransport := &transport.UTLSTransport{
				Profile:            transport.ProfileChrome,
				InsecureSkipVerify: true,
			}
			cs := setupTLSFingerprintTestSession(t, nil, nil, setter,
				WithTLSTransport(initialTransport),
			)

			input := configureInput{TLSFingerprint: &tt.profile}
			data, err := json.Marshal(input)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			var args map[string]json.RawMessage
			if err := json.Unmarshal(data, &args); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}

			result, err := cs.CallTool(context.Background(), &gomcp.CallToolParams{
				Name:      "configure",
				Arguments: args,
			})
			if err != nil {
				t.Fatalf("CallTool: %v", err)
			}
			if result.IsError {
				t.Fatalf("expected success, got error: %v", result.Content)
			}

			// Verify transport was set on the setter.
			if setter.transport == nil {
				t.Fatal("transport was not set on setter")
			}

			if tt.wantUTLS {
				ut, ok := setter.transport.(*transport.UTLSTransport)
				if !ok {
					t.Fatalf("transport type = %T, want *transport.UTLSTransport", setter.transport)
				}
				if ut.Profile != tt.wantProfileBP {
					t.Errorf("transport profile = %v, want %v", ut.Profile, tt.wantProfileBP)
				}
				if !ut.InsecureSkipVerify {
					t.Error("InsecureSkipVerify not inherited from initial transport")
				}
			} else {
				st, ok := setter.transport.(*transport.StandardTransport)
				if !ok {
					t.Fatalf("transport type = %T, want *transport.StandardTransport", setter.transport)
				}
				if !st.InsecureSkipVerify {
					t.Error("InsecureSkipVerify not inherited from initial transport")
				}
			}
		})
	}
}

func TestProxyStart_TLSFingerprint_TransportRebuilt(t *testing.T) {
	manager := newTestProxybuildManager(t)

	setter := &mockTLSFingerprintSetter{}
	initialTransport := &transport.UTLSTransport{
		Profile:            transport.ProfileChrome,
		InsecureSkipVerify: true,
	}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter,
		WithTLSTransport(initialTransport),
	)

	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr":     "127.0.0.1:0",
		"tls_fingerprint": "firefox",
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	// USK-1124: the resend transport follows the global value only, so a
	// listener-scoped proxy_start value must not rebuild it.
	if setter.transport != nil {
		t.Errorf("transport rebuilt to %T; proxy_start tls_fingerprint must leave the resend transport alone", setter.transport)
	}
}

func TestProxyStart_TLSFingerprint_NoneUsesStandardTransport(t *testing.T) {
	manager := newTestProxybuildManager(t)

	setter := &mockTLSFingerprintSetter{}
	cs := setupTLSFingerprintTestSession(t, nil, manager, setter,
		WithTLSTransport(&transport.StandardTransport{}),
	)

	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr":     "127.0.0.1:0",
		"tls_fingerprint": "none",
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	if setter.transport != nil {
		t.Errorf("transport rebuilt to %T; proxy_start tls_fingerprint must leave the resend transport alone", setter.transport)
	}
	if got, ok := manager.TLSFingerprintForListener(proxybuild.DefaultListenerName); !ok || got != "none" {
		t.Errorf("listener own tls_fingerprint = (%q, %v), want (none, true)", got, ok)
	}
}

func TestResetSettingsToDefaults_ClearsOnlyListenerTLSFingerprint(t *testing.T) {
	// USK-1124: proxy_start's reset clears only the restarting listener's
	// own tls_fingerprint. The global value, the resend transport and the
	// other listeners' own values stay as they are.
	manager := newTestProxybuildManager(t)
	setter := &mockTLSFingerprintSetter{profile: "chrome"}
	initialTransport := &transport.UTLSTransport{
		Profile:            transport.ProfileChrome,
		InsecureSkipVerify: true,
	}

	ctx := context.Background()
	ca := newTestCA(t)
	s := newServer(ctx, ca, nil, manager,
		WithTLSFingerprintSetter(setter),
		WithTLSTransport(initialTransport),
	)
	manager.SetTLSFingerprint("chrome")
	manager.SetTLSFingerprintForListener(proxybuild.DefaultListenerName, "firefox")
	manager.SetTLSFingerprintForListener("other", "safari")

	s.resetSettingsToDefaults(proxybuild.DefaultListenerName)

	if got, ok := manager.TLSFingerprintForListener(proxybuild.DefaultListenerName); ok {
		t.Errorf("default listener own tls_fingerprint = %q after reset, want cleared", got)
	}
	if got, ok := manager.TLSFingerprintForListener("other"); !ok || got != "safari" {
		t.Errorf("other listener own tls_fingerprint = (%q, %v), want (safari, true)", got, ok)
	}
	if got := manager.TLSFingerprint(); got != "chrome" {
		t.Errorf("global TLSFingerprint() = %q after reset, want chrome (unchanged)", got)
	}
	if setter.profile != "chrome" {
		t.Errorf("setter.profile = %q after reset, want chrome (unchanged)", setter.profile)
	}
	if setter.transport != nil {
		t.Errorf("transport rebuilt to %T by reset; the resend transport must stay as it was", setter.transport)
	}
}

// setupLiveBuildConfigSession wires an MCP session to a proxybuild.Manager
// bound to buildCfg. Unlike setupTLSFingerprintTestSession (which passes a
// nil manager and only observes the test-only tlsFingerprintSetter), this
// harness exercises the production path: proxy_start / configure install
// their runtime override on a real *connector.BuildConfig, so the test can
// assert what the LIVE MITM upstream dial would actually do.
func setupLiveBuildConfigSession(t *testing.T, buildCfg *connector.BuildConfig, opts ...ServerOption) *gomcp.ClientSession {
	t.Helper()
	ctx := context.Background()

	manager := newTestProxybuildManagerWithBuildConfig(t, buildCfg)
	ca := newTestCA(t)
	s := newServer(ctx, ca, nil, manager, opts...)

	ct, st := gomcp.NewInMemoryTransports()
	ss, err := s.server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { ss.Close() })

	client := gomcp.NewClient(&gomcp.Implementation{Name: "test-client", Version: "v0.0.1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })

	return cs
}

// assertLiveDialOptsOut is the shared assertion for the USK-1021 fix: the
// live dial must select the standard crypto/tls stack (empty uTLS profile)
// while the reported identity still says "none". Reporting "" here would be
// the USK-809 lying-reporter class; dialing "none" is the USK-1021 crash.
func assertLiveDialOptsOut(t *testing.T, buildCfg *connector.BuildConfig) {
	t.Helper()
	if got := buildCfg.EffectiveUTLSProfile(); got != "" {
		t.Errorf("EffectiveUTLSProfile() = %q, want %q — tlslayer hard-errors on any name outside its parrot table, so the live MITM dial fails", got, "")
	}
	if got := buildCfg.EffectiveTLSFingerprint(); got != "none" {
		t.Errorf("EffectiveTLSFingerprint() = %q, want %q (claimed identity must survive the dial-seam resolution)", got, "none")
	}
}

// TestProxyStart_TLSFingerprint_NoneFromConfigDefault_LiveDialUsesStandardTLS
// is the USK-1021 Case A regression through the real MCP surface: a server
// booted with `-tls-fingerprint none` and then hit with a plain proxy_start
// (no explicit tls_fingerprint) used to install the raw "none" sentinel as
// the live-dial override, so every MITM upstream dial failed with
// `tlslayer: unsupported uTLS profile "none"`.
func TestProxyStart_TLSFingerprint_NoneFromConfigDefault_LiveDialUsesStandardTLS(t *testing.T) {
	buildCfg := &connector.BuildConfig{TLSFingerprint: "none"}
	cs := setupLiveBuildConfigSession(t, buildCfg,
		WithProxyDefaults(&config.ProxyConfig{TLSFingerprint: "none"}),
	)

	result, err := callProxyStart(t, cs, map[string]any{"listen_addr": "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	assertLiveDialOptsOut(t, buildCfg)
}

// TestProxyStart_TLSFingerprint_NoneOverBootFirefox_LiveDialUsesStandardTLS
// is the USK-1021 Case B regression: an explicit runtime opt-out layered on
// top of a spoofing boot value must actually stop spoofing. The naive fix
// (mapping "none" to "" before Manager.SetTLSFingerprint) would CLEAR the
// override instead, silently falling back to the boot-time firefox parrot.
func TestProxyStart_TLSFingerprint_NoneOverBootFirefox_LiveDialUsesStandardTLS(t *testing.T) {
	buildCfg := &connector.BuildConfig{TLSFingerprint: "firefox"}
	cs := setupLiveBuildConfigSession(t, buildCfg)

	result, err := callProxyStart(t, cs, map[string]any{
		"listen_addr":     "127.0.0.1:0",
		"tls_fingerprint": "none",
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	// USK-1124: the opt-out is this listener's own value. Its dials use
	// standard crypto/tls while the global value stays firefox.
	lctx := connector.ContextWithListenerName(context.Background(), proxybuild.DefaultListenerName)
	if got := buildCfg.EffectiveUTLSProfileForCtx(lctx); got != "" {
		t.Errorf("listener EffectiveUTLSProfileForCtx = %q, want \"\" (standard crypto/tls)", got)
	}
	if got := buildCfg.EffectiveTLSFingerprintForCtx(lctx); got != "none" {
		t.Errorf("listener EffectiveTLSFingerprintForCtx = %q, want none", got)
	}
	if got := buildCfg.EffectiveTLSFingerprint(); got != "firefox" {
		t.Errorf("global EffectiveTLSFingerprint() = %q, want firefox (unchanged)", got)
	}
}

// TestConfigure_TLSFingerprint_NoneOverBootFirefox_LiveDialUsesStandardTLS
// is Case B through the configure tool, plus the positive control: switching
// back to firefox must re-enable the uTLS parrot on the live dial path.
func TestConfigure_TLSFingerprint_NoneOverBootFirefox_LiveDialUsesStandardTLS(t *testing.T) {
	buildCfg := &connector.BuildConfig{TLSFingerprint: "firefox"}
	cs := setupLiveBuildConfigSession(t, buildCfg)

	none := "none"
	if result := callConfigure(t, cs, configureInput{TLSFingerprint: &none}); result.IsError {
		t.Fatalf("configure none: expected success, got error: %v", result.Content)
	}
	assertLiveDialOptsOut(t, buildCfg)

	// Positive control: the opt-out is not sticky — a later firefox
	// selection must reach the dial path as a real uTLS parrot.
	firefox := "firefox"
	if result := callConfigure(t, cs, configureInput{TLSFingerprint: &firefox}); result.IsError {
		t.Fatalf("configure firefox: expected success, got error: %v", result.Content)
	}
	if got := buildCfg.EffectiveUTLSProfile(); got != "firefox" {
		t.Errorf("EffectiveUTLSProfile() = %q, want firefox after switching back", got)
	}
	if got := buildCfg.EffectiveTLSFingerprint(); got != "firefox" {
		t.Errorf("EffectiveTLSFingerprint() = %q, want firefox after switching back", got)
	}
}

func TestQuery_Status_TLSFingerprint_AfterSet(t *testing.T) {
	store := newTestStore(t)
	setter := &mockTLSFingerprintSetter{profile: "edge"}
	cs := setupTLSFingerprintTestSession(t, store, nil, setter)

	result := callQuery(t, cs, queryInput{Resource: "status"})
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	var out queryStatusResult
	unmarshalQueryResult(t, result, &out)

	if out.TLSFingerprint != "edge" {
		t.Errorf("tls_fingerprint = %q, want edge", out.TLSFingerprint)
	}
}
