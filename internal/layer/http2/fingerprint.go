package http2

import (
	"strings"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
)

// H2Fingerprint selects the browser-shaped HTTP/2 send-fingerprint a
// ClientRole (upstream) Layer presents to the peer. Cloudflare / Akamai and
// similar anti-bot frontends fingerprint the *HTTP/2* behaviour of a client
// (SETTINGS values + order, the connection-level WINDOW_UPDATE increment, and
// the request pseudo-header order) in addition to the TLS ClientHello. For a
// MITM proxy to present a coherent browser identity, the proxy's own upstream
// H2 shape must match the browser it claims to be via tls_fingerprint.
//
// H2FingerprintFirefox and H2FingerprintChrome diverge from the historical
// shape in SETTINGS, the connection WINDOW_UPDATE increment and the request
// pseudo-header order: Firefox for "firefox", Chromium for "chrome" and
// "edge" (USK-1565). H2FingerprintNone ("none" or unset, the default since
// USK-1438) keeps the historical SETTINGS and window and differs only in the
// pseudo-header order: it sends the order the client used
// (H2HeadersEvent.PseudoOrder). safari / random / unknown resolve to
// H2FingerprintDefault and keep the pre-USK-1007 wire output byte-for-byte,
// except the connection WINDOW_UPDATE cadence, which follows Chromium's rule
// on ClientRole for Default, None and Chrome (connCreditPolicyFor). The
// historical shape is the proxy's own, not a copy of any browser. See
// docs/rfc/envelope.md §3.4.3.
type H2Fingerprint int

const (
	// H2FingerprintDefault is the historical ClientRole H2 send-fingerprint
	// (not a browser copy). It is the fallback for every profile without a
	// dedicated shape (safari / random / unknown) and for every ServerRole
	// Layer.
	H2FingerprintDefault H2Fingerprint = iota
	// H2FingerprintFirefox emits a Firefox-shaped ClientRole H2
	// send-fingerprint (SETTINGS, WINDOW_UPDATE increment, pseudo-header
	// order). Applies to the upstream (ClientRole) send-shape only.
	H2FingerprintFirefox
	// H2FingerprintNone is the ClientRole send-fingerprint for
	// tls_fingerprint "none" or unset (USK-1438): the SETTINGS, window
	// increment and WINDOW_UPDATE cadence of H2FingerprintDefault, and the
	// request pseudo-headers in the order the client sent them
	// (H2HeadersEvent.PseudoOrder; :method :scheme :authority :path when
	// there is none).
	H2FingerprintNone
	// H2FingerprintChrome emits a Chromium-shaped ClientRole H2
	// send-fingerprint (SETTINGS, WINDOW_UPDATE increment, pseudo-header
	// order) for tls_fingerprint "chrome" and "edge" (USK-1565). Applies to
	// the upstream (ClientRole) send-shape only.
	H2FingerprintChrome
)

// Firefox HTTP/2 wire constants.
//
// Pinned against a Firefox 120 capture (coherent with the uTLS Firefox_120
// ClientHello selected by tls_fingerprint=firefox, USK-1014). The Akamai
// passive-HTTP/2 fingerprint for this shape is:
//
//	1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s
//
// decoded as SETTINGS HEADER_TABLE_SIZE=65536, ENABLE_PUSH=0,
// INITIAL_WINDOW_SIZE=131072, MAX_FRAME_SIZE=16384 (in that wire order;
// MAX_CONCURRENT_STREAMS and MAX_HEADER_LIST_SIZE are not sent); a stream-0
// WINDOW_UPDATE increment of 12517377; no PRIORITY tree (deferred, USK-1018);
// and request pseudo-header order :method :path :authority :scheme.
const (
	firefoxHeaderTableSize   uint32 = 65536
	firefoxInitialWindowSize uint32 = 131072
	firefoxMaxFrameSize      uint32 = 16384

	// firefoxConnWindowIncrement is the stream-0 WINDOW_UPDATE increment
	// Firefox sends immediately after its SETTINGS frame, raising the
	// connection-level receive window from the RFC 9113 default of 65535 to
	// 12 MiB (12582912). 12582912 - 65535 = 12517377.
	firefoxConnWindowIncrement uint32 = 12517377
)

// Chromium HTTP/2 wire constants (USK-1565).
//
// Pinned to Chrome 133 (uTLS v1.8.2 HelloChrome_Auto = HelloChrome_133, the
// ClientHello tls_fingerprint=chrome selects); unchanged on Chromium main as
// of 2027-01-02. Taken from Chromium net/http/http_network_session.cc / .h
// (SETTINGS, session receive window) and net/spdy/spdy_http_utils.cc
// (pseudo-header order); no capture of a real Chrome. The Akamai
// passive-HTTP/2 fingerprint for this shape is:
//
//	1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p
//
// decoded as SETTINGS HEADER_TABLE_SIZE=65536, ENABLE_PUSH=0,
// INITIAL_WINDOW_SIZE=6291456, MAX_HEADER_LIST_SIZE=262144 (in that wire
// order; MAX_CONCURRENT_STREAMS and MAX_FRAME_SIZE are not sent); a
// stream-0 WINDOW_UPDATE increment of 15663105; no PRIORITY tree; and
// request pseudo-header order :method :authority :scheme :path.
// tls_fingerprint=edge uses the same shape (its uTLS ClientHello,
// HelloEdge_85, is older).
const (
	chromeHeaderTableSize   uint32 = 65536
	chromeInitialWindowSize uint32 = 6291456 // 6 MiB
	chromeMaxHeaderListSize uint32 = 262144

	// chromeMaxFrameSize is the local MAX_FRAME_SIZE. Chromium does not
	// send the setting, so the peer assumes the RFC 9113 initial 16384;
	// the local value must match (and be non-zero for SetLocalSettings).
	// chromeSettingsFrame never emits it.
	chromeMaxFrameSize uint32 = defaultMaxFrameSize

	// chromeConnWindowIncrement is the stream-0 WINDOW_UPDATE increment
	// Chromium sends after its SETTINGS, raising the connection receive
	// window from 65535 to 15 MiB (kSpdySessionMaxRecvWindowSize,
	// 15728640). 15728640 - 65535 = 15663105.
	chromeConnWindowIncrement uint32 = 15663105
)

// ClientFingerprint is the H2 send-fingerprint a ClientRole Layer built
// with WithH2Fingerprint(profile) presents. Callers that pre-encode a
// request header block outside the Layer (the MCP resend producers,
// USK-1454) use it to pick the same pseudo-header order.
func ClientFingerprint(profile string) H2Fingerprint {
	return resolveH2Fingerprint(profile, ClientRole)
}

// resolveH2Fingerprint maps a tls_fingerprint profile string to the H2
// send-fingerprint the Layer should present. Firefox and Chrome shaping
// apply to the upstream (ClientRole) send-shape only; ServerRole
// (client-facing) Layers always use the default shape. "chrome" and "edge"
// resolve to H2FingerprintChrome (USK-1565). "" and "none" (case-insensitive, trimmed)
// resolve to H2FingerprintNone (USK-1438). Unknown profiles fall back to the
// default with no error (mirrors the uTLS layer's fallback, USK-1007 U2).
func resolveH2Fingerprint(profile string, role Role) H2Fingerprint {
	if role != ClientRole {
		return H2FingerprintDefault
	}
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "firefox":
		return H2FingerprintFirefox
	case "chrome", "edge":
		return H2FingerprintChrome
	case "", "none":
		return H2FingerprintNone
	default:
		return H2FingerprintDefault
	}
}

// firefoxClientSettings returns the local SETTINGS a Firefox-shaped
// ClientRole Layer applies (and therefore both advertises on the wire and
// enforces for receive-side flow control). Unlike the default ClientRole
// path — which advertises a 16 MiB stream window — Firefox advertises a
// 131072-byte stream window, so the local settings must match to keep the
// flow-control accounting coherent with what the wire announced.
//
// EnablePush is left 0 here; applyEnablePushDefault re-affirms it for
// ClientRole per RFC 9113 §6.5.2. MaxConcurrentStreams / MaxHeaderListSize
// are intentionally left 0 so firefoxSettingsFrame omits them from the wire.
func firefoxClientSettings() Settings {
	return Settings{
		HeaderTableSize:   firefoxHeaderTableSize,
		EnablePush:        0,
		InitialWindowSize: firefoxInitialWindowSize,
		MaxFrameSize:      firefoxMaxFrameSize,
	}
}

// firefoxSettingsFrame serializes s into the Firefox SETTINGS wire order:
// HEADER_TABLE_SIZE (0x1), ENABLE_PUSH (0x2), INITIAL_WINDOW_SIZE (0x4),
// MAX_FRAME_SIZE (0x5). MAX_CONCURRENT_STREAMS is dropped entirely (Firefox
// does not advertise it). MAX_HEADER_LIST_SIZE is emitted only when a caller
// explicitly set a non-zero value (the pure Firefox shape leaves it 0 and
// therefore off the wire), preserving the same conditional-emission contract
// settingsToFrame applies for the default shape (e.g. the gRPC layer's
// WithMaxHeaderListSize).
func firefoxSettingsFrame(s Settings) []frame.Setting {
	out := []frame.Setting{
		{ID: frame.SettingHeaderTableSize, Value: s.HeaderTableSize},
		{ID: frame.SettingEnablePush, Value: s.EnablePush},
		{ID: frame.SettingInitialWindowSize, Value: s.InitialWindowSize},
		{ID: frame.SettingMaxFrameSize, Value: s.MaxFrameSize},
	}
	if s.MaxHeaderListSize != 0 {
		out = append(out, frame.Setting{
			ID:    frame.SettingMaxHeaderListSize,
			Value: s.MaxHeaderListSize,
		})
	}
	return out
}

// chromeClientSettings returns the local SETTINGS a Chromium-shaped
// ClientRole Layer applies, so the flow-control accounting matches the
// 6 MiB stream window the wire announces. EnablePush is left 0 here
// (applyEnablePushDefault re-affirms it for ClientRole).
// MaxConcurrentStreams is 0 so it stays off the wire; MaxFrameSize is the
// RFC 9113 initial value Chromium leaves unadvertised.
//
// MaxHeaderListSize is advertised only: the receive-side limit stays the
// decoder's (WithMaxHeaderListSize / the HPACK default), unchanged.
func chromeClientSettings() Settings {
	return Settings{
		HeaderTableSize:   chromeHeaderTableSize,
		EnablePush:        0,
		InitialWindowSize: chromeInitialWindowSize,
		MaxFrameSize:      chromeMaxFrameSize,
		MaxHeaderListSize: chromeMaxHeaderListSize,
	}
}

// chromeSettingsFrame serializes s into the Chromium SETTINGS wire order:
// HEADER_TABLE_SIZE (0x1), ENABLE_PUSH (0x2), INITIAL_WINDOW_SIZE (0x4),
// MAX_HEADER_LIST_SIZE (0x6). MAX_CONCURRENT_STREAMS (0x3) and
// MAX_FRAME_SIZE (0x5) are never emitted, as Chromium does not send them.
// MAX_HEADER_LIST_SIZE is emitted only when non-zero, the same conditional
// contract as firefoxSettingsFrame.
func chromeSettingsFrame(s Settings) []frame.Setting {
	out := []frame.Setting{
		{ID: frame.SettingHeaderTableSize, Value: s.HeaderTableSize},
		{ID: frame.SettingEnablePush, Value: s.EnablePush},
		{ID: frame.SettingInitialWindowSize, Value: s.InitialWindowSize},
	}
	if s.MaxHeaderListSize != 0 {
		out = append(out, frame.Setting{
			ID:    frame.SettingMaxHeaderListSize,
			Value: s.MaxHeaderListSize,
		})
	}
	return out
}

// defaultLocalSettings returns the local SETTINGS a Layer applies when the
// caller did not supply an explicit WithInitialSettings override, selected by
// fingerprint. The historical path advertises a 16 MiB stream window, the
// Firefox path Firefox's 131072-byte window, the Chrome path Chromium's
// 6 MiB window.
func defaultLocalSettings(fp H2Fingerprint) Settings {
	switch fp {
	case H2FingerprintFirefox:
		return firefoxClientSettings()
	case H2FingerprintChrome:
		return chromeClientSettings()
	}
	def := DefaultSettings()
	def.InitialWindowSize = defaultLargeStreamWindow
	return def
}

// connWindowIncrement returns the stream-0 WINDOW_UPDATE increment sent after
// the preface SETTINGS, selected by fingerprint. Default raises the
// connection window to 16 MiB, Firefox to 12 MiB, Chrome to 15 MiB.
func connWindowIncrement(fp H2Fingerprint) uint32 {
	switch fp {
	case H2FingerprintFirefox:
		return firefoxConnWindowIncrement
	case H2FingerprintChrome:
		return chromeConnWindowIncrement
	}
	return uint32(defaultLargeConnWindow - defaultConnectionWindowSize)
}

// connCreditPolicy is when a Layer writes the connection-level
// WINDOW_UPDATE that returns credit for DATA that arrived (RFC-001 §9.1
// point 2). Credit is still counted on arrival; the policy only decides
// when the accumulated, unacknowledged total is written, so a ClientRole
// Layer returns it at the cadence of the browser its fingerprint claims.
type connCreditPolicy struct {
	// batch is the unacknowledged total that triggers a WINDOW_UPDATE.
	// 0 writes one for every arrival (the ServerRole behaviour).
	batch uint32
	// strict fires only when the total is greater than batch (Chromium
	// compares with '>'); otherwise when it is greater than or equal to
	// batch (Firefox compares with '>=').
	strict bool
	// idle, when non-zero, also fires when DATA arrives idle or more after
	// the last connection WINDOW_UPDATE. The clock is read only when
	// credit arrives; there is no timer.
	idle time.Duration
}

// firefoxConnCreditBatch is the unacknowledged connection credit at which
// Firefox writes a connection WINDOW_UPDATE carrying the whole total:
// Firefox 120 Http2Session.h kMinimumToAck = 4 * 1024 * 1024, applied in
// Http2Session::UpdateLocalSessionWindow. (Its small-window branch cannot
// fire with the 12 MiB window Firefox advertises.)
const firefoxConnCreditBatch = 4 << 20

// chromeConnCreditIdle is Chromium's kDefaultTimeToBufferSmallWindowUpdates
// (net/spdy/spdy_session.cc): SpdySession::IncreaseRecvWindowSize also
// writes the connection WINDOW_UPDATE when this long has passed since the
// last one.
const chromeConnCreditIdle = 5 * time.Second

// connCreditPolicyFor returns the connection WINDOW_UPDATE cadence for a
// Layer with fingerprint fp and role role:
//
//   - ClientRole, Firefox: once at least firefoxConnCreditBatch is
//     unacknowledged; no time rule.
//   - ClientRole, Chrome / default / none (Chromium's rule): once more than
//     half of the connection window (65535 + connWindowIncrement) is
//     unacknowledged — 7864320 for Chrome's 15 MiB window, 8388608 for the
//     historical 16 MiB one —
//     or when DATA arrives chromeConnCreditIdle or more after the last one
//     (Chromium SpdySession::IncreaseRecvWindowSize).
//   - ServerRole: for every arrival, as before (RFC-001 §3.4.3).
//
// Every batch is at most half the connection window, so the peer always has
// at least half a window to send into while credit is withheld.
func connCreditPolicyFor(fp H2Fingerprint, role Role) connCreditPolicy {
	if role != ClientRole {
		return connCreditPolicy{}
	}
	if fp == H2FingerprintFirefox {
		return connCreditPolicy{batch: firefoxConnCreditBatch}
	}
	window := uint32(defaultConnectionWindowSize) + connWindowIncrement(fp)
	return connCreditPolicy{batch: window / 2, strict: true, idle: chromeConnCreditIdle}
}
