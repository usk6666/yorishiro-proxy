//go:build e2e && !e2e_smoke

// USK-1124: tls_fingerprint is resolved per listener. These tests drive real
// HTTP/2 traffic through proxy listeners that carry different values and read
// each upstream connection's ClientHello and HTTP/2 send-shape from the
// capture upstream (UpstreamCapture.Connections), so a value that leaks from
// one listener to another, or from a listener into resend / fuzz, shows up as
// the wrong browser shape on the wire.
package mcptest_test

import (
	"encoding/json"
	"io"
	"net"
	gohttp "net/http"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// tlsfpProfile is what one tls_fingerprint value must look like upstream.
type tlsfpProfile struct {
	name    string
	helloID *utls.ClientHelloID // nil: standard crypto/tls
	h2      fpH2Shape
}

var (
	tlsfpFirefox = tlsfpProfile{"firefox", &utls.HelloFirefox_Auto, firefoxH2Shape}
	tlsfpChrome  = tlsfpProfile{"chrome", &utls.HelloChrome_Auto, chromeH2Shape}
)

// tlsfpStartListener starts a named listener, with an own tls_fingerprint
// when fingerprint is non-empty, and returns its address and result.
func tlsfpStartListener(t *testing.T, h *mcptest.Harness, name, fingerprint string) (string, mcptest.ToolResult) {
	t.Helper()
	args := map[string]any{"name": name, "listen_addr": "127.0.0.1:0"}
	if fingerprint != "" {
		args["tls_fingerprint"] = fingerprint
	}
	res := h.MustOK(t, "proxy_start", args)
	addr, _ := res.Decoded["listen_addr"].(string)
	if addr == "" {
		t.Fatalf("proxy_start %s: missing listen_addr: %s", name, res.Text)
	}
	return addr, res
}

// tlsfpCaptureTarget returns the CONNECT target (localhost:port, so the
// proxy sends a DNS-name SNI like the uTLS reference) for the capture.
func tlsfpCaptureTarget(t *testing.T, h *mcptest.Harness) string {
	t.Helper()
	if h.UpstreamCapture == nil {
		t.Fatal("UpstreamCapture is nil; harness wiring regressed")
	}
	_, port, err := net.SplitHostPort(h.UpstreamCapture.Addr())
	if err != nil {
		t.Fatalf("split capture addr %q: %v", h.UpstreamCapture.Addr(), err)
	}
	return net.JoinHostPort("localhost", port)
}

// tlsfpGetThrough drives one h2 request through proxyAddr to path on the
// capture upstream and checks the client received the capture's response.
func tlsfpGetThrough(t *testing.T, proxyAddr, target, path string) {
	t.Helper()
	client := fpH2ClientThroughProxy(proxyAddr, target, "localhost")
	resp, err := client.Get("https://" + target + path)
	if err != nil {
		t.Fatalf("GET %s through %s: %v", path, proxyAddr, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != gohttp.StatusOK {
		t.Errorf("GET %s: status = %d, want 200", path, resp.StatusCode)
	}
	if !strings.Contains(string(body), "fingerprint-coherence-ok") {
		t.Errorf("GET %s: body = %q, want the capture's response", path, body)
	}
}

// tlsfpNthConnection waits until n upstream connections are complete and
// returns the n-th (1-based) one. The callers open connections one at a
// time, so accept order is the order they were driven in.
func tlsfpNthConnection(t *testing.T, h *mcptest.Harness, n int) mcptest.CaptureResult {
	t.Helper()
	if !h.UpstreamCapture.WaitConnections(n, 10*time.Second) {
		t.Fatalf("capture did not see %d complete upstream connections; got %+v", n, h.UpstreamCapture.Connections())
	}
	conns := h.UpstreamCapture.Connections()
	if len(conns) < n {
		t.Fatalf("Connections() = %d entries, want >= %d", len(conns), n)
	}
	c := conns[n-1]
	if c.ALPN != "h2" {
		t.Fatalf("connection %d ALPN = %q, want h2", n, c.ALPN)
	}
	return c
}

// tlsfpAssertShape checks both fingerprint axes of one upstream connection.
// checkPseudo is false for resend / fuzz, whose pseudo-header order comes
// from the recorded or constructed request rather than the profile alone.
func tlsfpAssertShape(t *testing.T, label string, want tlsfpProfile, got mcptest.CaptureResult, checkPseudo bool) {
	t.Helper()
	t.Run(label, func(t *testing.T) {
		assertTLSCoherence(t, want.name, want.helloID, "localhost", got.ClientHelloRecord)
		fpAssertSettingsEqual(t, got.Settings, want.h2.settings)
		if got.ConnWindowIncrement != want.h2.connWindow {
			t.Errorf("conn WINDOW_UPDATE increment = %d, want %d (%s)", got.ConnWindowIncrement, want.h2.connWindow, want.name)
		}
		if checkPseudo && !fpStringSliceEqual(got.PseudoOrder, want.h2.pseudo) {
			t.Errorf("pseudo-header order = %v, want %v (%s)", got.PseudoOrder, want.h2.pseudo, want.name)
		}
	})
}

// tlsfpListenerStatus returns name → tls_fingerprint from query status, and
// the top-level (global) tls_fingerprint.
func tlsfpListenerStatus(t *testing.T, h *mcptest.Harness) (map[string]string, string) {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{"resource": "status"})
	var parsed struct {
		TLSFingerprint string `json:"tls_fingerprint"`
		Listeners      []struct {
			Name           string `json:"name"`
			TLSFingerprint string `json:"tls_fingerprint"`
		} `json:"listeners"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatalf("decode query(status): %v (%s)", err, res.Text)
	}
	out := make(map[string]string, len(parsed.Listeners))
	for _, l := range parsed.Listeners {
		out[l.Name] = l.TLSFingerprint
	}
	return out, parsed.TLSFingerprint
}

// TestE2E_TLSFingerprintPerListener_TwoListenersKeepOwnShapes: a firefox
// listener and a chrome listener run side by side; each one's upstream
// connection carries its own ClientHello and HTTP/2 shape, whichever was
// started last, and both flows record.
func TestE2E_TLSFingerprintPerListener_TwoListenersKeepOwnShapes(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{UpstreamProto: "capture"})
	target := tlsfpCaptureTarget(t, h)

	ffAddr, ffRes := tlsfpStartListener(t, h, "ff", "firefox")
	chAddr, _ := tlsfpStartListener(t, h, "ch", "chrome")

	warnings, _ := ffRes.Decoded["warnings"].([]any)
	if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "only to this listener") {
		t.Errorf("proxy_start warnings = %v, want the one-line listener-only notice", ffRes.Decoded["warnings"])
	}

	// Drive the firefox listener after the chrome one was started, then
	// the chrome listener: neither start may overwrite the other's value.
	tlsfpGetThrough(t, ffAddr, target, "/per-listener-ff")
	ff := tlsfpNthConnection(t, h, 1)
	tlsfpGetThrough(t, chAddr, target, "/per-listener-ch")
	ch := tlsfpNthConnection(t, h, 2)

	tlsfpAssertShape(t, "ff listener", tlsfpFirefox, ff, true)
	tlsfpAssertShape(t, "ch listener", tlsfpChrome, ch, true)

	assertRecording(t, h, "/per-listener-ff")
	assertRecording(t, h, "/per-listener-ch")

	status, global := tlsfpListenerStatus(t, h)
	if status["ff"] != "firefox" || status["ch"] != "chrome" {
		t.Errorf("listeners[*].tls_fingerprint = %v, want ff=firefox ch=chrome", status)
	}
	if global != "none" {
		t.Errorf("global tls_fingerprint = %q, want none (proxy_start must not change it)", global)
	}
}

// TestE2E_TLSFingerprintPerListener_ResendAndFuzzUseGlobal: with the global
// value chrome and a firefox listener, resend_http of a flow recorded on
// that listener, and fuzz_http, dial with chrome.
func TestE2E_TLSFingerprintPerListener_ResendAndFuzzUseGlobal(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{TLSFingerprint: "chrome", UpstreamProto: "capture"})
	target := tlsfpCaptureTarget(t, h)

	ffAddr, _ := tlsfpStartListener(t, h, "ff", "firefox")
	tlsfpGetThrough(t, ffAddr, target, "/resend-seed")
	tlsfpAssertShape(t, "listener", tlsfpFirefox, tlsfpNthConnection(t, h, 1), true)
	flow := fpWaitForFlow(t, h, "/resend-seed", 5*time.Second)

	res := h.MustOK(t, "resend_http", map[string]any{"flow_id": flow.ID, "http_version": "h2"})
	if res.IsError {
		t.Fatalf("resend_http: %s", res.Text)
	}
	tlsfpAssertShape(t, "resend_http", tlsfpChrome, tlsfpNthConnection(t, h, 2), false)

	fuzz := decodeFuzzScopeRecheckResult(t, h.CallTool(t, "fuzz_http", map[string]any{
		"method":       "GET",
		"scheme":       "https",
		"authority":    target,
		"path":         "/fuzz-seed",
		"http_version": "h2",
		"positions": []map[string]any{{
			"path":     "path",
			"payloads": []string{"/fuzz-global"},
		}},
		"timeout_ms": 10000,
	}))
	if len(fuzz.Variants) != 1 || fuzz.Variants[0].StatusCode != gohttp.StatusOK {
		t.Fatalf("fuzz_http variants = %+v, want one 200", fuzz.Variants)
	}
	tlsfpAssertShape(t, "fuzz_http", tlsfpChrome, tlsfpNthConnection(t, h, 3), false)
}

// TestE2E_TLSFingerprintPerListener_ConfigGlobalAndListenerOwn: the config
// file's tls_fingerprint (firefox) is the global value; a listener started
// without one inherits it, a listener started with chrome keeps chrome, and
// query status reports both.
func TestE2E_TLSFingerprintPerListener_ConfigGlobalAndListenerOwn(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{
		UpstreamProto: "capture",
		ConfigJSON:    `{"tls_fingerprint": "firefox"}`,
	})
	target := tlsfpCaptureTarget(t, h)

	ownAddr, _ := tlsfpStartListener(t, h, "own", "chrome")
	inhAddr, inhRes := tlsfpStartListener(t, h, "inherit", "")
	if w, ok := inhRes.Decoded["warnings"]; ok {
		t.Errorf("proxy_start without tls_fingerprint returned warnings %v, want none", w)
	}

	status, global := tlsfpListenerStatus(t, h)
	if status["own"] != "chrome" || status["inherit"] != "firefox" {
		t.Errorf("listeners[*].tls_fingerprint = %v, want own=chrome inherit=firefox", status)
	}
	if global != "firefox" {
		t.Errorf("global tls_fingerprint = %q, want firefox from the config file", global)
	}

	tlsfpGetThrough(t, ownAddr, target, "/config-own")
	own := tlsfpNthConnection(t, h, 1)
	tlsfpGetThrough(t, inhAddr, target, "/config-inherit")
	inh := tlsfpNthConnection(t, h, 2)

	tlsfpAssertShape(t, "own listener", tlsfpChrome, own, true)
	tlsfpAssertShape(t, "inheriting listener", tlsfpFirefox, inh, true)
	assertRecording(t, h, "/config-own")
	assertRecording(t, h, "/config-inherit")
}
