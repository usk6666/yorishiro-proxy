package http2

import (
	"context"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// historicalConnWindowIncrement is the stream-0 WINDOW_UPDATE increment of
// the historical default (and none) shape: 16 MiB - 65535.
const historicalConnWindowIncrement = uint32(defaultLargeConnWindow - defaultConnectionWindowSize)

// Chromium HTTP/2 goldens (USK-1565), from Chromium
// net/http/http_network_session.cc / .h and net/spdy/spdy_http_utils.cc,
// Chrome 133 (uTLS HelloChrome_Auto). Akamai passive-HTTP/2 fingerprint:
// 1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p.
var chromeWantSettings = []frame.Setting{
	{ID: frame.SettingHeaderTableSize, Value: 65536},
	{ID: frame.SettingEnablePush, Value: 0},
	{ID: frame.SettingInitialWindowSize, Value: 6291456},
	{ID: frame.SettingMaxHeaderListSize, Value: 262144},
}

const chromeWantConnWindowIncrement uint32 = 15663105 // 15 MiB - 65535

// TestResolveH2Fingerprint verifies that only "firefox" on a ClientRole
// Layer resolves to the Firefox shape, "" / "none" on a ClientRole Layer to
// the None shape (USK-1438), and every other profile and every ServerRole
// Layer to the default (USK-1007 U1/U2).
func TestResolveH2Fingerprint(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		role    Role
		want    H2Fingerprint
	}{
		{"firefox_client", "firefox", ClientRole, H2FingerprintFirefox},
		{"firefox_mixed_case_client", "FireFox", ClientRole, H2FingerprintFirefox},
		{"firefox_padded_client", "  firefox  ", ClientRole, H2FingerprintFirefox},
		{"firefox_server_ignored", "firefox", ServerRole, H2FingerprintDefault},
		{"chrome_client", "chrome", ClientRole, H2FingerprintChrome},
		{"chrome_padded_mixed_case_client", " Chrome ", ClientRole, H2FingerprintChrome},
		{"edge_client", "edge", ClientRole, H2FingerprintChrome},
		{"edge_upper_case_client", "EDGE", ClientRole, H2FingerprintChrome},
		{"chrome_server_ignored", "chrome", ServerRole, H2FingerprintDefault},
		{"edge_server_ignored", "edge", ServerRole, H2FingerprintDefault},
		{"safari_client", "safari", ClientRole, H2FingerprintDefault},
		{"random_client", "random", ClientRole, H2FingerprintDefault},
		{"none_client", "none", ClientRole, H2FingerprintNone},
		{"none_padded_mixed_case_client", "  NoNe ", ClientRole, H2FingerprintNone},
		{"empty_client", "", ClientRole, H2FingerprintNone},
		{"whitespace_client", "   ", ClientRole, H2FingerprintNone},
		{"none_server_ignored", "none", ServerRole, H2FingerprintDefault},
		{"empty_server_ignored", "", ServerRole, H2FingerprintDefault},
		{"unknown_client", "brave", ClientRole, H2FingerprintDefault},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveH2Fingerprint(tt.profile, tt.role); got != tt.want {
				t.Errorf("resolveH2Fingerprint(%q, %v) = %d, want %d", tt.profile, tt.role, got, tt.want)
			}
		})
	}
}

// TestFirefoxSettingsFrame_GoldenOrder pins the Firefox SETTINGS wire order
// and values against the FF120 capture: HEADER_TABLE_SIZE=65536,
// ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=131072, MAX_FRAME_SIZE=16384, with
// MAX_CONCURRENT_STREAMS dropped.
func TestFirefoxSettingsFrame_GoldenOrder(t *testing.T) {
	got := firefoxSettingsFrame(firefoxClientSettings())
	want := []frame.Setting{
		{ID: frame.SettingHeaderTableSize, Value: 65536},
		{ID: frame.SettingEnablePush, Value: 0},
		{ID: frame.SettingInitialWindowSize, Value: 131072},
		{ID: frame.SettingMaxFrameSize, Value: 16384},
	}
	assertSettingsEqual(t, got, want)

	// MAX_CONCURRENT_STREAMS must never appear.
	if _, ok := findSetting(got, frame.SettingMaxConcurrentStreams); ok {
		t.Errorf("firefoxSettingsFrame emitted MAX_CONCURRENT_STREAMS, want absent: %+v", got)
	}
}

// TestFirefoxSettingsFrame_MaxHeaderListSizeConditional confirms the
// conditional-emission contract carries over: MAX_HEADER_LIST_SIZE is
// appended only when explicitly non-zero (e.g. the gRPC WithMaxHeaderListSize
// path), never in the pure Firefox shape.
func TestFirefoxSettingsFrame_MaxHeaderListSizeConditional(t *testing.T) {
	s := firefoxClientSettings()
	s.MaxHeaderListSize = 262144
	got := firefoxSettingsFrame(s)
	v, ok := findSetting(got, frame.SettingMaxHeaderListSize)
	if !ok || v != 262144 {
		t.Fatalf("MAX_HEADER_LIST_SIZE = (%d, %v), want (262144, true); got %+v", v, ok, got)
	}
	// It must be appended last, after MAX_FRAME_SIZE.
	if got[len(got)-1].ID != frame.SettingMaxHeaderListSize {
		t.Errorf("MAX_HEADER_LIST_SIZE not emitted last: %+v", got)
	}
}

// TestConnWindowIncrement verifies the fingerprint-selected stream-0
// WINDOW_UPDATE increment.
func TestConnWindowIncrement(t *testing.T) {
	if got := connWindowIncrement(H2FingerprintFirefox); got != firefoxConnWindowIncrement {
		t.Errorf("connWindowIncrement(firefox) = %d, want %d", got, firefoxConnWindowIncrement)
	}
	if got := connWindowIncrement(H2FingerprintDefault); got != historicalConnWindowIncrement {
		t.Errorf("connWindowIncrement(default) = %d, want %d", got, historicalConnWindowIncrement)
	}
	if got := connWindowIncrement(H2FingerprintNone); got != historicalConnWindowIncrement {
		t.Errorf("connWindowIncrement(none) = %d, want %d", got, historicalConnWindowIncrement)
	}
	if got := connWindowIncrement(H2FingerprintChrome); got != chromeWantConnWindowIncrement {
		t.Errorf("connWindowIncrement(chrome) = %d, want %d", got, chromeWantConnWindowIncrement)
	}
}

// TestConnCreditPolicyFor pins the connection WINDOW_UPDATE cadence per
// (fingerprint, role) and checks that every batch leaves the peer at least
// half of the connection window, so withheld credit can never stall it.
func TestConnCreditPolicyFor(t *testing.T) {
	for _, tc := range []struct {
		name string
		fp   H2Fingerprint
		role Role
		want connCreditPolicy
	}{
		{"firefox client", H2FingerprintFirefox, ClientRole, connCreditPolicy{batch: 4 << 20}},
		{"default client", H2FingerprintDefault, ClientRole, connCreditPolicy{batch: 8 << 20, strict: true, idle: 5 * time.Second}},
		{"none client", H2FingerprintNone, ClientRole, connCreditPolicy{batch: 8 << 20, strict: true, idle: 5 * time.Second}},
		// Half of the 15 MiB Chromium connection window: (65535 + 15663105) / 2.
		{"chrome client", H2FingerprintChrome, ClientRole, connCreditPolicy{batch: 7864320, strict: true, idle: 5 * time.Second}},
		{"chrome server", H2FingerprintChrome, ServerRole, connCreditPolicy{}},
		{"default server", H2FingerprintDefault, ServerRole, connCreditPolicy{}},
		{"firefox server", H2FingerprintFirefox, ServerRole, connCreditPolicy{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := connCreditPolicyFor(tc.fp, tc.role)
			if got != tc.want {
				t.Fatalf("connCreditPolicyFor = %+v, want %+v", got, tc.want)
			}
			window := uint64(defaultConnectionWindowSize) + uint64(connWindowIncrement(tc.fp))
			if uint64(got.batch) > window/2 {
				t.Fatalf("batch %d exceeds half the connection window %d", got.batch, window)
			}
		})
	}
}

// TestDefaultLocalSettings verifies the fingerprint-selected local SETTINGS
// applied when no WithInitialSettings override is supplied.
func TestDefaultLocalSettings(t *testing.T) {
	ff := defaultLocalSettings(H2FingerprintFirefox)
	if ff.HeaderTableSize != firefoxHeaderTableSize ||
		ff.InitialWindowSize != firefoxInitialWindowSize ||
		ff.MaxFrameSize != firefoxMaxFrameSize {
		t.Errorf("defaultLocalSettings(firefox) = %+v, want firefox values", ff)
	}

	cr := defaultLocalSettings(H2FingerprintChrome)
	wantCr := Settings{
		HeaderTableSize:   65536,
		EnablePush:        0,
		InitialWindowSize: 6291456,
		MaxFrameSize:      16384,
		MaxHeaderListSize: 262144,
	}
	if cr != wantCr {
		t.Errorf("defaultLocalSettings(chrome) = %+v, want %+v", cr, wantCr)
	}

	def := defaultLocalSettings(H2FingerprintDefault)
	if def.InitialWindowSize != defaultLargeStreamWindow {
		t.Errorf("defaultLocalSettings(default) InitialWindowSize = %d, want %d (16 MiB)",
			def.InitialWindowSize, defaultLargeStreamWindow)
	}
	if def.HeaderTableSize != defaultHeaderTableSize {
		t.Errorf("defaultLocalSettings(default) HeaderTableSize = %d, want %d",
			def.HeaderTableSize, defaultHeaderTableSize)
	}
}

// TestLayer_ClientRole_FirefoxSettings_Wire drives the full New() boot with
// WithH2Fingerprint("firefox") and asserts the wire SETTINGS frame's exact
// order+values and the conn-level WINDOW_UPDATE increment (12517377).
func TestLayer_ClientRole_FirefoxSettings_Wire(t *testing.T) {
	_, peer, cleanup := startClientLayer(t, WithH2Fingerprint("firefox"))
	defer cleanup()

	params, inc := readInitialSettingsAndConnWindow(t, peer)

	want := []frame.Setting{
		{ID: frame.SettingHeaderTableSize, Value: 65536},
		{ID: frame.SettingEnablePush, Value: 0},
		{ID: frame.SettingInitialWindowSize, Value: 131072},
		{ID: frame.SettingMaxFrameSize, Value: 16384},
	}
	assertSettingsEqual(t, params, want)

	if _, ok := findSetting(params, frame.SettingMaxConcurrentStreams); ok {
		t.Errorf("firefox ClientRole SETTINGS contains MAX_CONCURRENT_STREAMS, want absent: %+v", params)
	}
	if inc != firefoxConnWindowIncrement {
		t.Errorf("firefox conn WINDOW_UPDATE increment = %d, want %d", inc, firefoxConnWindowIncrement)
	}
}

// TestLayer_ClientRole_DefaultSettings_NoRegression locks the pre-USK-1007
// historical ClientRole wire output for every profile without a dedicated
// H2 shape (unset, none, random, safari, unknown). Any drift here is a
// backward-compat break. chrome / edge have their own shape since USK-1565
// (TestLayer_ClientRole_ChromeSettings_Wire).
func TestLayer_ClientRole_DefaultSettings_NoRegression(t *testing.T) {
	cases := []struct {
		name string
		opts []Option
	}{
		{"unset", nil},
		{"none", []Option{WithH2Fingerprint("none")}},
		{"random", []Option{WithH2Fingerprint("random")}},
		{"safari", []Option{WithH2Fingerprint("safari")}},
		{"unknown_profile", []Option{WithH2Fingerprint("brave")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, peer, cleanup := startClientLayer(t, tc.opts...)
			defer cleanup()

			params, inc := readInitialSettingsAndConnWindow(t, peer)
			want := []frame.Setting{
				{ID: frame.SettingHeaderTableSize, Value: defaultHeaderTableSize},
				{ID: frame.SettingEnablePush, Value: 0},
				{ID: frame.SettingMaxConcurrentStreams, Value: defaultMaxConcurrentStreams},
				{ID: frame.SettingInitialWindowSize, Value: defaultLargeStreamWindow},
				{ID: frame.SettingMaxFrameSize, Value: defaultMaxFrameSize},
			}
			assertSettingsEqual(t, params, want)
			if inc != historicalConnWindowIncrement {
				t.Errorf("default conn WINDOW_UPDATE increment = %d, want %d", inc, historicalConnWindowIncrement)
			}
		})
	}
}

// TestLayer_ClientRole_ChromeSettings_Wire drives the full New() boot with
// WithH2Fingerprint("chrome" / "edge") and asserts the wire SETTINGS frame
// carries exactly Chromium's 1:65536, 2:0, 4:6291456, 6:262144 in that
// order (no MAX_CONCURRENT_STREAMS, no MAX_FRAME_SIZE) and that the
// connection WINDOW_UPDATE raises the window to 15 MiB (USK-1565).
func TestLayer_ClientRole_ChromeSettings_Wire(t *testing.T) {
	for _, profile := range []string{"chrome", "edge", " Chrome ", "EDGE"} {
		t.Run(profile, func(t *testing.T) {
			_, peer, cleanup := startClientLayer(t, WithH2Fingerprint(profile))
			defer cleanup()

			params, inc := readInitialSettingsAndConnWindow(t, peer)
			assertSettingsEqual(t, params, chromeWantSettings)
			for _, id := range []frame.SettingID{frame.SettingMaxConcurrentStreams, frame.SettingMaxFrameSize} {
				if _, ok := findSetting(params, id); ok {
					t.Errorf("chrome SETTINGS contains setting 0x%x, want absent: %+v", id, params)
				}
			}
			if inc != chromeWantConnWindowIncrement {
				t.Errorf("chrome conn WINDOW_UPDATE increment = %d, want %d", inc, chromeWantConnWindowIncrement)
			}
		})
	}
}

// TestLayer_ServerRole_ChromeIgnored: WithH2Fingerprint("chrome") leaves a
// ServerRole Layer on the historical shape.
func TestLayer_ServerRole_ChromeIgnored(t *testing.T) {
	_, peer, cleanup := startServerLayer(t, WithH2Fingerprint("chrome"))
	defer cleanup()

	params := readInitialSettings(t, peer)
	v, ok := findSetting(params, frame.SettingHeaderTableSize)
	if !ok || v != defaultHeaderTableSize {
		t.Errorf("ServerRole HEADER_TABLE_SIZE = (%d, %v), want (%d, true) — chrome must not apply",
			v, ok, defaultHeaderTableSize)
	}
	if v, ok := findSetting(params, frame.SettingMaxConcurrentStreams); !ok || v != defaultMaxConcurrentStreams {
		t.Errorf("ServerRole MAX_CONCURRENT_STREAMS = (%d, %v), want (%d, true)", v, ok, defaultMaxConcurrentStreams)
	}
}

// TestLayer_ServerRole_FirefoxIgnored verifies WithH2Fingerprint("firefox")
// has no effect on a ServerRole (client-facing) Layer — browser fingerprinting
// concerns the upstream send-shape only.
func TestLayer_ServerRole_FirefoxIgnored(t *testing.T) {
	_, peer, cleanup := startServerLayer(t, WithH2Fingerprint("firefox"))
	defer cleanup()

	params := readInitialSettings(t, peer)
	// ServerRole omits ENABLE_PUSH (RFC 9113 §7.2.2, USK-825) and advertises
	// the default header table size — not the Firefox 65536.
	v, ok := findSetting(params, frame.SettingHeaderTableSize)
	if !ok || v != defaultHeaderTableSize {
		t.Errorf("ServerRole HEADER_TABLE_SIZE = (%d, %v), want (%d, true) — firefox must not apply",
			v, ok, defaultHeaderTableSize)
	}
	if _, ok := findSetting(params, frame.SettingEnablePush); ok {
		t.Errorf("ServerRole SETTINGS contains ENABLE_PUSH, want absent (firefox must not apply): %+v", params)
	}
}

// TestAppendRequestPseudoHeaders_Order verifies the pseudo-header order the
// wire encoder produces for each fingerprint via the exported
// BuildHeaderFieldsFromEventWithFingerprint, including the backward-compatible
// 2-arg default, the empty-:authority case, and extended-CONNECT :protocol.
func TestAppendRequestPseudoHeaders_Order(t *testing.T) {
	base := &H2HeadersEvent{Method: "GET", Scheme: "https", Authority: "example.com", Path: "/x"}
	env := &envelope.Envelope{Direction: envelope.Send}

	t.Run("firefox_order", func(t *testing.T) {
		fields := BuildHeaderFieldsFromEventWithFingerprint(env, base, H2FingerprintFirefox)
		assertPseudoOrder(t, fields, []string{":method", ":path", ":authority", ":scheme"})
	})
	t.Run("default_order", func(t *testing.T) {
		fields := BuildHeaderFieldsFromEventWithFingerprint(env, base, H2FingerprintDefault)
		assertPseudoOrder(t, fields, []string{":method", ":scheme", ":authority", ":path"})
	})
	t.Run("backward_compat_2arg_is_default", func(t *testing.T) {
		fields := BuildHeaderFieldsFromEvent(env, base)
		assertPseudoOrder(t, fields, []string{":method", ":scheme", ":authority", ":path"})
	})
	t.Run("firefox_empty_authority", func(t *testing.T) {
		evt := &H2HeadersEvent{Method: "GET", Scheme: "https", Path: "/"}
		fields := BuildHeaderFieldsFromEventWithFingerprint(env, evt, H2FingerprintFirefox)
		assertPseudoOrder(t, fields, []string{":method", ":path", ":scheme"})
	})
	t.Run("chrome_order", func(t *testing.T) {
		fields := BuildHeaderFieldsFromEventWithFingerprint(env, base, H2FingerprintChrome)
		assertPseudoOrder(t, fields, []string{":method", ":authority", ":scheme", ":path"})
	})
	t.Run("chrome_empty_authority", func(t *testing.T) {
		evt := &H2HeadersEvent{Method: "GET", Scheme: "https", Path: "/"}
		fields := BuildHeaderFieldsFromEventWithFingerprint(env, evt, H2FingerprintChrome)
		assertPseudoOrder(t, fields, []string{":method", ":scheme", ":path"})
	})
	t.Run("chrome_extended_connect_protocol_last", func(t *testing.T) {
		evt := &H2HeadersEvent{Method: "CONNECT", Scheme: "https", Authority: "example.com", Path: "/", ConnectProtocol: "websocket"}
		fields := BuildHeaderFieldsFromEventWithFingerprint(env, evt, H2FingerprintChrome)
		assertPseudoOrder(t, fields, []string{":method", ":authority", ":scheme", ":path", ":protocol"})
	})
	t.Run("chrome_ignores_relayed_order", func(t *testing.T) {
		evt := *base
		evt.PseudoOrder = []string{":path", ":scheme", ":method", ":authority"}
		fields := BuildHeaderFieldsFromEventWithFingerprint(env, &evt, H2FingerprintChrome)
		assertPseudoOrder(t, fields, []string{":method", ":authority", ":scheme", ":path"})
	})
	t.Run("firefox_extended_connect_protocol_last", func(t *testing.T) {
		evt := &H2HeadersEvent{Method: "CONNECT", Scheme: "https", Authority: "example.com", Path: "/", ConnectProtocol: "websocket"}
		fields := BuildHeaderFieldsFromEventWithFingerprint(env, evt, H2FingerprintFirefox)
		assertPseudoOrder(t, fields, []string{":method", ":path", ":authority", ":scheme", ":protocol"})
	})
}

// TestLayer_Firefox_NativeSend_PseudoOrder is the end-to-end wire assertion:
// a firefox ClientRole Layer's native send path (sendHeadersEvent →
// c.layer.h2Fingerprint) must place the request pseudo-headers on the wire in
// Firefox order. The default (chrome) counterpart proves no regression.
func TestLayer_Firefox_NativeSend_PseudoOrder(t *testing.T) {
	cases := []struct {
		name string
		opts []Option
		want []string
	}{
		{"firefox", []Option{WithH2Fingerprint("firefox")}, []string{":method", ":path", ":authority", ":scheme"}},
		{"chrome", []Option{WithH2Fingerprint("chrome")}, []string{":method", ":authority", ":scheme", ":path"}},
		{"edge", []Option{WithH2Fingerprint("edge")}, []string{":method", ":authority", ":scheme", ":path"}},
		{"default", nil, []string{":method", ":scheme", ":authority", ":path"}},
		{"safari", []Option{WithH2Fingerprint("safari")}, []string{":method", ":scheme", ":authority", ":path"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, peer, cleanup := startClientLayer(t, tc.opts...)
			defer cleanup()
			peer.consumePeerSettings(t)

			ch, err := l.OpenStream(context.Background())
			if err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			go func() {
				_ = ch.Send(context.Background(), &envelope.Envelope{
					Direction: envelope.Send,
					Message: &H2HeadersEvent{
						Method: "GET", Scheme: "https", Authority: "example.com", Path: "/p",
						EndStream: true,
					},
				})
			}()

			fields := readHeadersFields(t, peer)
			got := pseudoNames(fields)
			assertStringSliceEqual(t, got, tc.want)
		})
	}
}

// TestLayer_FirstHeaderBlock_NoTableSizeUpdate: a ClientRole Layer whose
// local HEADER_TABLE_SIZE is 65536 (chrome, firefox) must not open its first
// HEADERS block with an HPACK dynamic table size update (RFC 7541 §6.3,
// 001xxxxx) while the peer's HEADER_TABLE_SIZE is still the initial 4096:
// the encoder table is sized by the peer's setting (RFC 9113 §6.5.2), not
// by our own, and Chromium / Firefox send no such prefix (USK-1565).
func TestLayer_FirstHeaderBlock_NoTableSizeUpdate(t *testing.T) {
	for _, profile := range []string{"chrome", "edge", "firefox", "none"} {
		t.Run(profile, func(t *testing.T) {
			l, peer, cleanup := startClientLayer(t, WithH2Fingerprint(profile))
			defer cleanup()
			peer.consumePeerSettings(t)

			ch, err := l.OpenStream(context.Background())
			if err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			go func() {
				_ = ch.Send(context.Background(), &envelope.Envelope{
					Direction: envelope.Send,
					Message: &H2HeadersEvent{
						Method: "GET", Scheme: "https", Authority: "example.com", Path: "/p",
						EndStream: true,
					},
				})
			}()

			block := readHeadersBlock(t, peer)
			if len(block) == 0 {
				t.Fatal("empty HEADERS block")
			}
			if block[0]&0xe0 == 0x20 {
				t.Errorf("first HEADERS block starts with a dynamic table size update (0x%02x): %x", block[0], block)
			}
			if _, err := hpack.NewDecoder(4096).Decode(block); err != nil {
				t.Errorf("block does not decode with a 4096 table: %v", err)
			}
		})
	}
}

// --- helpers ---

// readHeadersBlock returns the header block fragment of the first HEADERS
// frame the peer reads.
func readHeadersBlock(t *testing.T, p *h2Peer) []byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f, err := p.rd.ReadFrame()
		if err != nil {
			t.Fatalf("read HEADERS: %v", err)
		}
		if f.Header.Type != frame.TypeHeaders {
			continue
		}
		block, berr := f.HeaderBlockFragment()
		if berr != nil {
			t.Fatalf("HeaderBlockFragment: %v", berr)
		}
		return append([]byte(nil), block...)
	}
	t.Fatal("did not observe HEADERS within deadline")
	return nil
}

func assertSettingsEqual(t *testing.T, got, want []frame.Setting) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("SETTINGS length = %d, want %d\n got=%+v\nwant=%+v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i].ID != want[i].ID || got[i].Value != want[i].Value {
			t.Fatalf("SETTINGS[%d] = {ID:%d Value:%d}, want {ID:%d Value:%d}\n got=%+v\nwant=%+v",
				i, got[i].ID, got[i].Value, want[i].ID, want[i].Value, got, want)
		}
	}
}

// readInitialSettingsAndConnWindow drains frames until it has captured the
// first non-ACK SETTINGS params and the first stream-0 WINDOW_UPDATE
// increment, returning both.
func readInitialSettingsAndConnWindow(t *testing.T, p *h2Peer) ([]frame.Setting, uint32) {
	t.Helper()
	var params []frame.Setting
	var inc uint32
	haveSettings := false
	haveWU := false
	deadline := time.Now().Add(2 * time.Second)
	for (!haveSettings || !haveWU) && time.Now().Before(deadline) {
		f, err := p.rd.ReadFrame()
		if err != nil {
			t.Fatalf("read peer setup: %v", err)
		}
		switch f.Header.Type {
		case frame.TypeSettings:
			if f.Header.Flags.Has(frame.FlagAck) {
				continue
			}
			sp, perr := f.SettingsParams()
			if perr != nil {
				t.Fatalf("SettingsParams: %v", perr)
			}
			params = sp
			haveSettings = true
		case frame.TypeWindowUpdate:
			if f.Header.StreamID != 0 {
				continue
			}
			v, werr := f.WindowUpdateIncrement()
			if werr != nil {
				t.Fatalf("WindowUpdateIncrement: %v", werr)
			}
			inc = v
			haveWU = true
		}
	}
	if !haveSettings || !haveWU {
		t.Fatalf("did not observe both SETTINGS and conn WINDOW_UPDATE within deadline (settings=%v, wu=%v)",
			haveSettings, haveWU)
	}
	return params, inc
}

// readHeadersFields reads frames from the peer until the first HEADERS frame,
// then HPACK-decodes its block. A 65536-byte decoder table is used so the
// firefox layer's larger encoder table never trips a table-size-update limit.
func readHeadersFields(t *testing.T, p *h2Peer) []hpack.HeaderField {
	t.Helper()
	dec := hpack.NewDecoder(65536)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f, err := p.rd.ReadFrame()
		if err != nil {
			t.Fatalf("read HEADERS: %v", err)
		}
		if f.Header.Type != frame.TypeHeaders {
			continue
		}
		block, berr := f.HeaderBlockFragment()
		if berr != nil {
			t.Fatalf("HeaderBlockFragment: %v", berr)
		}
		fields, derr := dec.Decode(block)
		if derr != nil {
			t.Fatalf("hpack decode: %v", derr)
		}
		return fields
	}
	t.Fatal("did not observe HEADERS within deadline")
	return nil
}

// pseudoNames returns the names of the leading pseudo-header fields (":"
// prefix) in wire order.
func pseudoNames(fields []hpack.HeaderField) []string {
	var out []string
	for _, f := range fields {
		if len(f.Name) == 0 || f.Name[0] != ':' {
			break
		}
		out = append(out, f.Name)
	}
	return out
}

func assertPseudoOrder(t *testing.T, fields []hpack.HeaderField, want []string) {
	t.Helper()
	assertStringSliceEqual(t, pseudoNames(fields), want)
}

func assertStringSliceEqual(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("pseudo-header order = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("pseudo-header order = %v, want %v", got, want)
		}
	}
}
