package connector

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
)

// USK-1124: tls_fingerprint per listener. Resolution order is
// ctx stamp > the listener's own value > global runtime override >
// boot-time value.

func listenerCtx(name string) context.Context {
	return ContextWithListenerName(context.Background(), name)
}

func TestEffectiveTLSFingerprintForCtx_ResolutionOrder(t *testing.T) {
	cfg := &BuildConfig{TLSFingerprint: "safari"}

	// Boot tier.
	if got := cfg.EffectiveTLSFingerprintForCtx(listenerCtx("a")); got != "safari" {
		t.Errorf("boot tier: got %q, want safari", got)
	}
	// Global runtime tier beats boot.
	cfg.SetTLSFingerprint("edge")
	if got := cfg.EffectiveTLSFingerprintForCtx(listenerCtx("a")); got != "edge" {
		t.Errorf("global tier: got %q, want edge", got)
	}
	// Listener tier beats global, only for that listener.
	cfg.SetTLSFingerprintForListener("a", "chrome")
	if got := cfg.EffectiveTLSFingerprintForCtx(listenerCtx("a")); got != "chrome" {
		t.Errorf("listener a: got %q, want chrome", got)
	}
	if got := cfg.EffectiveTLSFingerprintForCtx(listenerCtx("b")); got != "edge" {
		t.Errorf("listener b (no own value): got %q, want edge (global)", got)
	}
	if got := cfg.EffectiveTLSFingerprintForCtx(context.Background()); got != "edge" {
		t.Errorf("ctx without listener: got %q, want edge (global)", got)
	}
	if got, ok := cfg.TLSFingerprintForListener("a"); !ok || got != "chrome" {
		t.Errorf("TLSFingerprintForListener(a) = %q, %v; want chrome, true", got, ok)
	}
	if got, ok := cfg.TLSFingerprintForListener("b"); ok || got != "" {
		t.Errorf("TLSFingerprintForListener(b) = %q, %v; want \"\", false", got, ok)
	}

	// The stamp beats everything and is fixed at stamp time.
	stamped := cfg.withTLSFingerprintStamp(listenerCtx("a"))
	cfg.SetTLSFingerprintForListener("a", "firefox")
	if got := cfg.EffectiveTLSFingerprintForCtx(stamped); got != "chrome" {
		t.Errorf("stamped ctx after change: got %q, want chrome (stamped value)", got)
	}
	if got := cfg.EffectiveTLSFingerprintForCtx(listenerCtx("a")); got != "firefox" {
		t.Errorf("fresh ctx after change: got %q, want firefox", got)
	}

	// Clearing the listener's own value falls back to global.
	cfg.SetTLSFingerprintForListener("a", "")
	if got := cfg.EffectiveTLSFingerprintForCtx(listenerCtx("a")); got != "edge" {
		t.Errorf("after clear: got %q, want edge (global)", got)
	}
	if _, ok := cfg.TLSFingerprintForListener("a"); ok {
		t.Error("TLSFingerprintForListener(a) still present after clear")
	}

	// An empty name is the default listener.
	cfg.SetTLSFingerprintForListener("", "firefox")
	if got, ok := cfg.TLSFingerprintForListener(DefaultListenerName); !ok || got != "firefox" {
		t.Errorf("TLSFingerprintForListener(default) = %q, %v; want firefox, true", got, ok)
	}
	if got := cfg.EffectiveTLSFingerprintForCtx(listenerCtx(DefaultListenerName)); got != "firefox" {
		t.Errorf("default listener: got %q, want firefox", got)
	}

	// The dial value resolves the none sentinel.
	cfg.SetTLSFingerprintForListener("n", "none")
	if got := cfg.EffectiveTLSFingerprintForCtx(listenerCtx("n")); got != "none" {
		t.Errorf("identity for none listener: got %q, want none", got)
	}
	if got := cfg.EffectiveUTLSProfileForCtx(listenerCtx("n")); got != "" {
		t.Errorf("dial value for none listener: got %q, want \"\"", got)
	}
	if got := cfg.EffectiveUTLSProfileForCtx(listenerCtx(DefaultListenerName)); got != "firefox" {
		t.Errorf("dial value for default listener: got %q, want firefox", got)
	}
}

func TestPoolKeyForH2_DiffersPerListenerFingerprint(t *testing.T) {
	cfg := &BuildConfig{TLSFingerprint: "none"}
	cfg.SetTLSFingerprintForListener("a", "chrome")
	cfg.SetTLSFingerprintForListener("b", "firefox")
	ut := SameUpstreamTarget("example.com:443")

	keyA := poolKeyForH2(listenerCtx("a"), ut, cfg, nil)
	keyB := poolKeyForH2(listenerCtx("b"), ut, cfg, nil)
	keyC := poolKeyForH2(listenerCtx("c"), ut, cfg, nil)
	if keyA == keyB {
		t.Error("pool keys equal for chrome and firefox listeners; an h2 connection would be shared across fingerprints")
	}
	if keyA == keyC || keyB == keyC {
		t.Error("pool key of a listener without its own value equals a fingerprinted listener's key")
	}
	// Same fingerprint from two listeners keys identically (no proxy
	// difference): sharing is fine when the shape is the same.
	cfg.SetTLSFingerprintForListener("d", "chrome")
	if keyD := poolKeyForH2(listenerCtx("d"), ut, cfg, nil); keyD != keyA {
		t.Error("pool keys differ for two chrome listeners with the same dial state")
	}
}

func TestALPNCacheKeyFromConfig_FollowsListenerFingerprint(t *testing.T) {
	cfg := &BuildConfig{TLSFingerprint: "none"}
	cfg.SetTLSFingerprintForListener("a", "chrome")
	ut := SameUpstreamTarget("example.com:443")

	if got := ALPNCacheKeyFromConfig(listenerCtx("a"), ut, cfg).Fingerprint; got != "chrome" {
		t.Errorf("listener a Fingerprint = %q, want chrome", got)
	}
	if got := ALPNCacheKeyFromConfig(listenerCtx("b"), ut, cfg).Fingerprint; got != "" {
		t.Errorf("listener b Fingerprint = %q, want \"\" (global none resolved)", got)
	}
}

func TestTLSFingerprintStamp_ReadOnceForPoolKeyAndH2Shape(t *testing.T) {
	cfg := &BuildConfig{}
	cfg.SetTLSFingerprintForListener("a", "chrome")
	ut := SameUpstreamTarget("example.com:443")

	stamped := cfg.withTLSFingerprintStamp(listenerCtx("a"))
	before := poolKeyForH2(stamped, ut, cfg, nil)

	// A configure lands between the pool lookup and the Layer creation.
	cfg.SetTLSFingerprintForListener("a", "firefox")

	if after := poolKeyForH2(stamped, ut, cfg, nil); after != before {
		t.Error("pool key changed within one unit after the listener value changed; the stamp must pin it")
	}
	if got := cfg.EffectiveTLSFingerprintForCtx(stamped); got != "chrome" {
		t.Errorf("H2 shape identity within the unit = %q, want chrome (stamped)", got)
	}
	if got := ALPNCacheKeyFromConfig(stamped, ut, cfg).Fingerprint; got != "chrome" {
		t.Errorf("ALPN cache key within the unit = %q, want chrome (stamped)", got)
	}
}

// readH2CUpstreamSettings builds the plain h2c upstream Layer on one end of
// a net.Pipe and returns the SETTINGS it puts on the wire.
func readH2CUpstreamSettings(t *testing.T, ctx context.Context, cfg *BuildConfig) []frame.Setting {
	t.Helper()
	proxySide, upstreamSide := net.Pipe()
	got := make(chan []frame.Setting, 1)
	go func() {
		defer func() { _, _ = io.Copy(io.Discard, upstreamSide) }()
		preface := make([]byte, 24)
		if _, err := io.ReadFull(upstreamSide, preface); err != nil {
			got <- nil
			return
		}
		rd := frame.NewReader(upstreamSide)
		for {
			f, err := rd.ReadFrame()
			if err != nil {
				got <- nil
				return
			}
			if f.Header.Type == frame.TypeSettings && !f.Header.Flags.Has(frame.FlagAck) {
				p, _ := f.SettingsParams()
				got <- p
				return
			}
		}
	}()
	l, err := newPlainH2CUpstreamLayer(ctx, proxySide, "conn", "example.test:80", cfg)
	if err != nil {
		t.Fatalf("newPlainH2CUpstreamLayer: %v", err)
	}
	defer func() {
		_ = l.Close()
		_ = upstreamSide.Close()
	}()
	select {
	case s := <-got:
		if s == nil {
			t.Fatal("no SETTINGS frame read from the h2c upstream Layer")
		}
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("timed out reading SETTINGS")
	}
	return nil
}

func initialWindow(settings []frame.Setting) uint32 {
	for _, s := range settings {
		if s.ID == frame.SettingInitialWindowSize {
			return s.Value
		}
	}
	return 0
}

func TestNewPlainH2CUpstreamLayer_SendsListenerShape(t *testing.T) {
	cfg := &BuildConfig{ProxyConfig: &config.ProxyConfig{}, TLSFingerprint: "none"}
	cfg.SetTLSFingerprintForListener("c", "chrome")
	cfg.SetTLSFingerprintForListener("f", "firefox")

	tests := []struct {
		listener string
		want     uint32
	}{
		{"c", 6291456},  // Chromium
		{"f", 131072},   // Firefox
		{"g", 16777216}, // global none: the default shape
	}
	for _, tt := range tests {
		t.Run(tt.listener, func(t *testing.T) {
			s := readH2CUpstreamSettings(t, listenerCtx(tt.listener), cfg)
			if got := initialWindow(s); got != tt.want {
				t.Errorf("SETTINGS_INITIAL_WINDOW_SIZE = %d, want %d (settings %v)", got, tt.want, s)
			}
		})
	}
}

// redialCfg is a BuildConfig whose global fingerprint is none (standard TLS)
// and whose listener "ff" has its own firefox value.
func redialCfg(t *testing.T) *BuildConfig {
	t.Helper()
	cfg := &BuildConfig{
		ProxyConfig:        &config.ProxyConfig{},
		Issuer:             newUpstreamTargetTestIssuer(t),
		InsecureSkipVerify: true,
		TLSFingerprint:     "none",
	}
	cfg.SetTLSFingerprintForListener("ff", "firefox")
	return cfg
}

func TestRedialUpstreamH1_UsesListenerFingerprint(t *testing.T) {
	for _, tc := range []struct {
		listener   string
		wantFFDHE  bool
		wantReason string
	}{
		{"ff", true, "listener ff has its own firefox value"},
		{"other", false, "listener other follows the global none"},
	} {
		t.Run(tc.listener, func(t *testing.T) {
			up := startSNIRecordingUpstream(t, []string{"http/1.1"})
			cfg := redialCfg(t)
			ut := up.splitTarget("a.example")
			got := buildThroughClient(t, ut, cfg, []string{"http/1.1"}, ClientHelloPeek{})
			if got.err != nil {
				t.Fatalf("BuildConnectionStack: %v", got.err)
			}
			stale, ok := got.stack.UpstreamTopmost().(*http1.Layer)
			if !ok {
				t.Fatalf("UpstreamTopmost = %T, want *http1.Layer", got.stack.UpstreamTopmost())
			}
			fresh, err := RedialUpstreamH1(listenerCtx(tc.listener), UpstreamTargetOf(got.stack, ut.Dial), UpstreamTLSShapeOf(got.stack), stale, cfg, 1)
			if err != nil {
				t.Fatalf("RedialUpstreamH1: %v", err)
			}
			t.Cleanup(func() { _ = fresh.Close() })
			hellos := up.recordedHellos()
			if len(hellos) != 2 {
				t.Fatalf("upstream saw %d ClientHellos, want 2", len(hellos))
			}
			if got := hasFFDHEGroup(hellos[1].curves); got != tc.wantFFDHE {
				t.Errorf("redial ClientHello Firefox groups = %v, want %v (%s)", got, tc.wantFFDHE, tc.wantReason)
			}
		})
	}
}

func TestRedialUpstreamH2_UsesListenerFingerprint(t *testing.T) {
	for _, tc := range []struct {
		listener  string
		wantFFDHE bool
	}{
		{"ff", true},
		{"other", false},
	} {
		t.Run(tc.listener, func(t *testing.T) {
			up := startSNIRecordingUpstream(t, []string{"h2"})
			cfg := redialCfg(t)
			ut := up.splitTarget("a.example")
			stack := buildH2ThroughClient(t, ut, cfg)
			stale := stack.UpstreamH2Layer()
			if stale == nil {
				t.Fatal("UpstreamH2Layer is nil")
			}
			t.Cleanup(func() { _ = stale.Close() })
			fresh, err := RedialUpstreamH2(listenerCtx(tc.listener), UpstreamTargetOf(stack, ut.Dial), stale, cfg, 1, nil)
			if err != nil {
				t.Fatalf("RedialUpstreamH2: %v", err)
			}
			t.Cleanup(func() { _ = fresh.Close() })
			hellos := up.recordedHellos()
			if len(hellos) != 2 {
				t.Fatalf("upstream saw %d ClientHellos, want 2", len(hellos))
			}
			if got := hasFFDHEGroup(hellos[1].curves); got != tc.wantFFDHE {
				t.Errorf("redial ClientHello Firefox groups = %v, want %v", got, tc.wantFFDHE)
			}
		})
	}
}
