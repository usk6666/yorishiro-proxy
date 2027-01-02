// Package mcp resend_ws_helpers.go holds the building blocks used by
// resend_ws.go: input validation, plan recovery (flow_id lookup +
// extension negotiation), envelope construction, scope checking, the
// resend pipeline factory, the upstream upgrade dance, the send/receive
// run loop, and result formatting.
//
// These are split out so resend_ws.go reads as a top-level orchestration
// while every step has a single responsibility documented in isolation.
package mcp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	httputilpkg "github.com/usk6666/yorishiro-proxy/internal/connector/transport"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/layer/ws"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// resendWSSupportedProtocols lists the flow.Stream.Protocol values that
// resend_ws accepts via flow_id. Non-WS protocols are rejected with an
// explicit pointer to the protocol-typed counterpart tool.
var resendWSSupportedProtocols = map[string]bool{
	"WebSocket":        true,
	"SOCKS5+WebSocket": true,
	"ws":               true,
}

// validResendWSOpcodes maps schema opcode strings to WSOpcode constants.
// Continuation frames are excluded — a resend always starts a new message.
var validResendWSOpcodes = map[string]envelope.WSOpcode{
	"text":   envelope.WSText,
	"binary": envelope.WSBinary,
	"close":  envelope.WSClose,
	"ping":   envelope.WSPing,
	"pong":   envelope.WSPong,
}

// maxResendWSPayload caps the payload size accepted at the schema
// boundary. Mirrors the WS Layer's 16 MiB frame cap so callers see a
// clean error rather than a mid-Send StreamError.
const maxResendWSPayload = 16 << 20

// validateResendWSInput rejects malformed inputs at the schema boundary
// before any expensive lookups (flow store, dial) run.
//
// CRLF guards on user-supplied URL components (path, raw_query, scheme,
// target_addr) defend against CWE-93 request smuggling on the upstream
// upgrade leg: serializeRequestLine writes the supplied path verbatim
// into the request line without sanitization, so an embedded "\r\n"
// would inject a second request onto the upstream socket. Recovered
// headers from the flow store are NOT sanitized — preserving wire
// reality on recorded inputs is a project MITM principle.
func validateResendWSInput(input *resendWSInput) error {
	if input.Opcode == "" {
		return errors.New("opcode is required (text|binary|close|ping|pong)")
	}
	if _, ok := validResendWSOpcodes[strings.ToLower(input.Opcode)]; !ok {
		return fmt.Errorf("unsupported opcode %q: must be text|binary|close|ping|pong", input.Opcode)
	}
	if input.BodyEncoding != "" && input.BodyEncoding != "text" && input.BodyEncoding != "base64" {
		return fmt.Errorf("unsupported body_encoding %q: must be text or base64", input.BodyEncoding)
	}
	if err := validateResendWSNoCRLF("path", input.Path); err != nil {
		return err
	}
	if err := validateResendWSNoCRLF("raw_query", input.RawQuery); err != nil {
		return err
	}
	if err := validateResendWSNoCRLF("scheme", input.Scheme); err != nil {
		return err
	}
	if err := validateResendWSScheme(input.Scheme); err != nil {
		return err
	}
	if err := validateResendWSNoCRLF("target_addr", input.TargetAddr); err != nil {
		return err
	}
	if input.Mask != "" {
		// Mask is informational on Send (RoleClient regenerates), but
		// reject malformed encoding so callers don't pass nonsense by
		// accident.
		if _, err := decodeBodyEncoded(input.Mask, "base64", "mask"); err != nil {
			return fmt.Errorf("invalid mask: %w", err)
		}
	}
	if input.FlowID == "" {
		if err := validateResendWSFromScratch(input); err != nil {
			return err
		}
	}
	return nil
}

// validateResendWSNoCRLF rejects values containing CR/LF. Used on
// user-supplied URL components that are written verbatim into the
// HTTP/1.1 upgrade request line or Host header.
func validateResendWSNoCRLF(field, v string) error {
	if strings.ContainsAny(v, "\r\n") {
		return fmt.Errorf("%s contains CR/LF characters", field)
	}
	return nil
}

// validateResendWSScheme applies the ws/wss allowlist to a user-supplied
// scheme. An empty value is accepted — it means "not supplied", and
// resolveResendWSAddress then defaults it to "ws".
//
// USK-1061: the allowlist lives here — not in validateResendWSFromScratch
// — because it must cover the flow_id path too, applying the USK-1051
// precedent already in force for resend_grpc (see
// validateResendGRPCStringFields). input.Scheme wins over the recovered
// value (mergeResendWSURL falls back only when the user value is empty),
// and the resolved value drives two decisions that then disagree:
//
//	resend_ws {flow_id: "f", scheme: "https"}
//	  1. plan.useTLS = scheme == "wss"  -> false, so the dial is PLAINTEXT
//	  2. resendWSUpgradeURL maps only ws/wss, so "https" falls through its
//	     switch unchanged -> upgradeURL.Scheme == "https"
//	  3. a recorded authority already carrying :80 makes dialAddr equal
//	     upgradeURL.Host, so the override leg is skipped entirely
//	  => the canonical leg is handed "https" and an allow rule of
//	     {"hostname": "example.com", "schemes": ["https"]} approves a
//	     cleartext dial to port 80, replaying recorded credentials
//	     (Cookie / Authorization) in the clear — CWE-319.
//
// Rejecting the value up front keeps the transport decision and the
// scope-checked scheme derived from one validated input. The
// recovered-from-flow scheme is deliberately left unchecked: recorded wire
// values must not be sanitized (MITM Principle 1).
func validateResendWSScheme(scheme string) error {
	if s := strings.ToLower(scheme); s != "" && s != "ws" && s != "wss" {
		return fmt.Errorf("unsupported scheme %q: only ws and wss are allowed", scheme)
	}
	return nil
}

// validateResendWSFromScratch checks the required fields when flow_id is
// omitted. Compressed=true is rejected here because there's no recorded
// extension header to drive deflate. The scheme's value is allowlist-checked
// on both paths by validateResendWSScheme, which runs unconditionally.
func validateResendWSFromScratch(input *resendWSInput) error {
	missing := []string{}
	if input.TargetAddr == "" {
		missing = append(missing, "target_addr")
	}
	if input.Path == "" {
		missing = append(missing, "path")
	}
	if len(missing) > 0 {
		return fmt.Errorf("flow_id is empty; %s required", strings.Join(missing, ", "))
	}
	if input.Compressed != nil && *input.Compressed {
		return errors.New("compressed=true requires flow_id to recover negotiated permessage-deflate parameters")
	}
	return nil
}

// resendWSPlan is the resolved frame + dial parameters produced by
// buildResendWSPlan. Consumed by every downstream helper; never escapes
// the resend_ws handler scope.
type resendWSPlan struct {
	streamID string
	connID   string

	// upgradeURL is the canonical URL used for safety/scope checks. ws →
	// http; wss → https. Built directly from validated fields (no
	// String/Parse round-trip — CWE-918 lesson from USK-672).
	upgradeURL *url.URL

	// useTLS, dialAddr, sni resolve the upstream dial target.
	useTLS   bool
	dialAddr string
	sni      string

	// upgradeHeaders are the request-side headers replayed on the upgrade
	// GET (Cookie, Authorization, Sec-WebSocket-Protocol, etc.). The
	// authoritative WebSocket handshake headers (Upgrade, Connection,
	// Sec-WebSocket-Key, Sec-WebSocket-Version, Host) are injected by
	// buildResendWSUpgradeHeaders.
	upgradeHeaders []envelope.KeyValue

	// extensionHeader is the server-negotiated Sec-WebSocket-Extensions
	// value recovered from the recorded 101 response. Empty when no
	// flow was supplied or no deflate was negotiated.
	extensionHeader string

	// frame fields
	opcode      envelope.WSOpcode
	fin         bool
	masked      bool
	mask        [4]byte
	payload     []byte
	closeCode   uint16
	closeReason string
	compressed  bool

	// USK-1065 dial provenance (flow_id path only). recordedHTTPVersion is
	// the recorded send Flow's HTTPVersion, declaredScheme its raw URL
	// scheme (client-declared on a WebSocket-over-HTTP/2 flow), and
	// observedUpstreamTLSVersion the recorded Stream's ConnInfo.TLSVersion.
	// tlsUpgradedFromObservation reports that applyResendWSDialGroundTruth
	// turned the dial into a TLS dial; warnings is what the caller is told
	// about the dial.
	recordedHTTPVersion        string
	declaredScheme             string
	observedUpstreamTLSVersion string
	tlsUpgradedFromObservation bool
	warnings                   []string
}

// buildResendWSPlan resolves the input into a fully-specified plan. When
// flow_id is set, the upgrade Stream's send Flow supplies URL + headers
// and the receive Flow supplies the negotiated extension header. User-
// supplied fields override their inherited counterparts.
func (s *Server) buildResendWSPlan(ctx context.Context, input *resendWSInput) (*resendWSPlan, error) {
	plan := &resendWSPlan{
		streamID: uuid.NewString(),
		connID:   uuid.NewString(),
	}

	scheme, authority, upgradePath, rawQuery, err := s.resolveResendWSAddress(ctx, input, plan)
	if err != nil {
		return nil, err
	}

	dialAuthority := authority
	if input.TargetAddr != "" {
		dialAuthority = input.TargetAddr
	}
	plan.useTLS = scheme == "wss"
	// Before the dial target is resolved, so an upgraded dial takes the
	// TLS default port (443) when the authority carries none.
	applyResendWSDialGroundTruth(ctx, input, plan, scheme, authority)
	plan.dialAddr, plan.sni, err = resolveResendWSDialTarget(dialAuthority, plan.useTLS)
	if err != nil {
		return nil, err
	}
	plan.upgradeURL = resendWSUpgradeURL(scheme, authority, upgradePath, rawQuery)

	if err := populateResendWSFrame(input, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

// resolveResendWSAddress recovers (scheme, authority, path, rawQuery)
// from the optional flow_id and merges in user-supplied overrides.
// Populates plan.upgradeHeaders + plan.extensionHeader as a side effect
// when flow_id is set.
func (s *Server) resolveResendWSAddress(ctx context.Context, input *resendWSInput, plan *resendWSPlan) (scheme, authority, upgradePath, rawQuery string, err error) {
	scheme = strings.ToLower(input.Scheme)
	upgradePath = input.Path
	rawQuery = input.RawQuery

	if input.FlowID != "" {
		stream, sendFlow, recvFlow, lerr := s.loadResendWSFlows(ctx, input.FlowID)
		if lerr != nil {
			return "", "", "", "", lerr
		}
		if !resendWSSupportedProtocols[stream.Protocol] {
			return "", "", "", "", fmt.Errorf("resend_ws: protocol %q not supported by this tool — use resend_http / resend_grpc / resend_raw for non-WebSocket flows", stream.Protocol)
		}
		scheme, authority, upgradePath, rawQuery = mergeResendWSURL(sendFlow.URL, scheme, authority, upgradePath, rawQuery)
		plan.upgradeHeaders = flowMapToKeyValues(sendFlow.Headers)
		// USK-1065: the inputs of applyResendWSDialGroundTruth, read
		// from the recording before any fallback fills the scheme.
		plan.recordedHTTPVersion = sendFlow.HTTPVersion
		if sendFlow.URL != nil {
			plan.declaredScheme = sendFlow.URL.Scheme
		}
		if stream.ConnInfo != nil {
			plan.observedUpstreamTLSVersion = stream.ConnInfo.TLSVersion
		}
		if recvFlow != nil {
			plan.extensionHeader = firstFlowHeaderValue(recvFlow.Headers, "Sec-WebSocket-Extensions")
		}
	}

	if scheme == "" {
		scheme = "ws"
	}
	if authority == "" && input.TargetAddr != "" {
		authority = input.TargetAddr
	}
	if authority == "" {
		return "", "", "", "", errors.New("resend_ws: authority is empty (no recovered URL and no target_addr)")
	}
	if upgradePath == "" {
		upgradePath = "/"
	}
	return scheme, authority, upgradePath, rawQuery, nil
}

// mergeResendWSURL fills empty (scheme, authority, path, rawQuery)
// slots from a recovered URL, leaving non-empty user-supplied fields
// untouched. Defensive against a nil URL.
func mergeResendWSURL(u *url.URL, scheme, authority, upgradePath, rawQuery string) (string, string, string, string) {
	if u == nil {
		return scheme, authority, upgradePath, rawQuery
	}
	if scheme == "" {
		scheme = mapHTTPSchemeToWS(u.Scheme)
	}
	if authority == "" {
		authority = u.Host
	}
	if upgradePath == "" {
		upgradePath = envelope.WirePath(u)
		if upgradePath == "" {
			upgradePath = "/"
		}
	}
	if rawQuery == "" {
		rawQuery = u.RawQuery
	}
	return scheme, authority, upgradePath, rawQuery
}

// populateResendWSFrame copies the frame fields from input into plan,
// handling encoding, payload caps, and the compressed-needs-flow-id
// invariant.
func populateResendWSFrame(input *resendWSInput, plan *resendWSPlan) error {
	plan.opcode = validResendWSOpcodes[strings.ToLower(input.Opcode)]
	plan.fin = true
	if input.Fin != nil {
		plan.fin = *input.Fin
	}
	if input.Masked != nil {
		plan.masked = *input.Masked
	}
	if input.Mask != "" {
		raw, _ := decodeBodyEncoded(input.Mask, "base64", "mask")
		copy(plan.mask[:], raw)
	}
	if input.CloseCode != nil {
		if *input.CloseCode < 0 || *input.CloseCode > 0xFFFF {
			return fmt.Errorf("close_code %d out of uint16 range", *input.CloseCode)
		}
		plan.closeCode = uint16(*input.CloseCode)
	}
	plan.closeReason = input.CloseReason

	if input.Payload != "" || input.PayloadSet {
		decoded, err := decodeBodyEncoded(input.Payload, input.BodyEncoding, "payload")
		if err != nil {
			return err
		}
		plan.payload = decoded
	}
	if len(plan.payload) > maxResendWSPayload {
		return fmt.Errorf("payload too large: %d > %d", len(plan.payload), maxResendWSPayload)
	}
	if input.Compressed != nil && *input.Compressed {
		if plan.extensionHeader == "" {
			return errors.New("compressed=true but no permessage-deflate extension recovered from flow_id")
		}
		plan.compressed = true
	}
	return nil
}

// mapHTTPSchemeToWS maps an HTTP-flavoured scheme back into the WS
// scheme used in URI form. https → wss, http → ws. Empty in, empty out.
func mapHTTPSchemeToWS(s string) string {
	switch strings.ToLower(s) {
	case "https", "wss":
		return "wss"
	case "http", "ws":
		return "ws"
	default:
		return ""
	}
}

// loadResendWSFlows fetches the Stream, the first send-direction Flow
// (the upgrade GET), and the first receive-direction Flow (the 101
// response — needed for Sec-WebSocket-Extensions). The receive Flow is
// allowed to be missing; only the send Flow is required.
func (s *Server) loadResendWSFlows(ctx context.Context, flowID string) (*flow.Stream, *flow.Flow, *flow.Flow, error) {
	if s.flowStore.store == nil {
		return nil, nil, nil, errors.New("resend_ws: flow store is not initialized")
	}
	stream, err := s.flowStore.store.GetStream(ctx, flowID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resend_ws: get stream %s: %w", flowID, err)
	}
	// USK-930: pass explicit semantic so future WS-over-h2 / WS-over-h1
	// overlay rows do not bleed into the resend helper's [0]-index
	// assumption (the projection invariant guarantees the GET upgrade is
	// the first semantic send envelope and the 101 response is the first
	// semantic receive envelope).
	sendFlows, err := s.flowStore.store.GetFlows(ctx, flowID, flow.FlowListOptions{Direction: "send", WireLevel: flow.WireLevelSemantic})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resend_ws: get send flows %s: %w", flowID, err)
	}
	if len(sendFlows) == 0 {
		return nil, nil, nil, fmt.Errorf("resend_ws: stream %s has no send-direction flows", flowID)
	}
	recvFlows, err := s.flowStore.store.GetFlows(ctx, flowID, flow.FlowListOptions{Direction: "receive", WireLevel: flow.WireLevelSemantic})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resend_ws: get receive flows %s: %w", flowID, err)
	}
	var recvFlow *flow.Flow
	if len(recvFlows) > 0 {
		recvFlow = recvFlows[0]
	}
	return stream, sendFlows[0], recvFlow, nil
}

// firstFlowHeaderValue returns the first value for name (case-insensitive)
// from a flow.Flow.Headers multimap. Empty when not present.
func firstFlowHeaderValue(headers map[string][]string, name string) string {
	for k, vs := range headers {
		if strings.EqualFold(k, name) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

// resolveResendWSDialTarget produces the (host:port, sni) pair for the
// upstream connection. authority may be host:port or just host; an
// authority resolveDialAuthority refuses (USK-1264) is an error before
// any dial.
func resolveResendWSDialTarget(authority string, useTLS bool) (addr, sni string, err error) {
	addr, sni, err = resolveDialAuthority(authority, useTLS)
	if err != nil {
		return "", "", fmt.Errorf("resend_ws: %w", err)
	}
	return addr, sni, nil
}

// applyResendWSDialGroundTruth is USK-1065, the WebSocket twin of
// resend_grpc's applyResendGRPCDialGroundTruth (USK-1056) and resend_http's
// applyResendHTTPDialGroundTruth (USK-1064). It runs only on the flow_id
// path: without a recording there is nothing to reconcile. scheme and
// authority are the resolved values buildResendWSPlan dials from.
//
// The scheme a flow_id resend recovers is ground truth on an HTTP/1.1
// WebSocket flow — the HTTP/1 Layer stamps it from its own config — but
// client-declared on a WebSocket-over-HTTP/2 flow (RFC 8441 extended
// CONNECT): the h2 assembler records `:scheme` verbatim, so a TLS stream
// that declared `:scheme: http` (or omitted it) would be replayed in
// cleartext on port 80, recorded Cookie / Authorization included. The
// second, independently recorded source is Stream.ConnInfo.TLSVersion. It
// is used as a one-sided oracle:
//
//   - Upgrade only. An observed TLS version turns a ws dial into a TLS
//     dial; its absence is never evidence of cleartext, and a wss
//     recording stays on TLS.
//   - HTTP/2 origin only, decided on the recorded Flow.HTTPVersion ("h2"
//     or "h2c"; h2 vs h2c is itself derived from the declared :scheme).
//     An HTTP/1.1, empty or unknown version is not upgraded.
//   - The caller's word wins: an explicit scheme (the escape hatch is
//     scheme "ws") disables it. An explicit target_addr does not: it
//     moves the dial, not its transport.
//   - Only the transport changes: plan.useTLS, and the default dial port
//     derived from it. The scheme, the authority, plan.upgradeURL (whose
//     Scheme stays the declared one), the Host header and the recorded
//     Flow / Stream are never rewritten (MITM Principle 1). The ALPN of
//     the upgraded dial stays http/1.1 (dialResendWSUpstream).
//
// Known false positive, as for USK-1056 / USK-1064: a tcp_forwards h2
// listener with tls:false and upstream_tls:true records h2c with a TLS
// observation; the upgraded dial then goes TLS to the client-written
// authority and fails at the handshake, and wrapResendWSRunError names
// the escape hatch.
//
// Separately, without target_addr the dial target is the recorded
// authority, which is client-declared on every HTTP version; the caller is
// told so.
func applyResendWSDialGroundTruth(ctx context.Context, input *resendWSInput, plan *resendWSPlan, scheme, authority string) {
	if input.FlowID == "" {
		return
	}
	if resendWSUpgradeEligible(input, plan, scheme) {
		plan.useTLS = true
		plan.tlsUpgradedFromObservation = true
		// %q on both recorded strings: ConnInfo.TLSVersion is copied
		// verbatim by manage import_flows, and warnings[] reaches the AI
		// agent without the Output Filter (CWE-117).
		plan.warnings = append(plan.warnings, fmt.Sprintf("resend_ws: the recorded flow declares scheme %q, but the proxy observed %q on that stream's connection; dialling with TLS. Pass scheme=\"ws\" to force a cleartext replay.",
			plan.declaredScheme, plan.observedUpstreamTLSVersion))
		slog.WarnContext(ctx, "resend_ws: upgrading resend dial to TLS from observed transport",
			"flow_id", input.FlowID,
			"declared_scheme", plan.declaredScheme,
			"observed_tls_version", plan.observedUpstreamTLSVersion,
			"authority", authority,
		)
	}
	if input.TargetAddr == "" {
		// Normal operation, so Debug (Log Level Guidelines); the caller,
		// who can pass target_addr, is told through warnings[].
		plan.warnings = append(plan.warnings, fmt.Sprintf("resend_ws: the dial target was derived from the recorded flow's client-declared authority (%q); no recorded field pins the address the proxy originally connected to. Pass target_addr to control the dial explicitly.",
			authority))
		slog.DebugContext(ctx, "resend_ws: dial target derived from client-declared authority",
			"flow_id", input.FlowID,
			"authority", authority,
		)
	}
}

// resendWSUpgradeEligible is the USK-1065 upgrade condition; see
// applyResendWSDialGroundTruth.
func resendWSUpgradeEligible(input *resendWSInput, plan *resendWSPlan, scheme string) bool {
	if input.Scheme != "" || scheme == "wss" || plan.observedUpstreamTLSVersion == "" {
		return false
	}
	switch strings.ToLower(plan.recordedHTTPVersion) {
	case envelope.HTTPVersionH2, envelope.HTTPVersionH2C:
		return true
	}
	return false
}

// wrapResendWSRunError applies the tool's error prefix to a failure from
// runResendWS and — only when USK-1065 upgraded the dial to TLS — names
// that decision and the escape hatch out of it. The warnings in the plan
// reach the caller only through a successful result, so without this a
// failed upgraded dial (the accepted tcp_forwards false positive, see
// applyResendWSDialGroundTruth) would surface as a bare handshake error.
// The non-upgraded wrap is byte-identical to the previous text; the
// recorded strings are %q-quoted as in the warning.
func wrapResendWSRunError(plan *resendWSPlan, err error) error {
	if plan == nil || !plan.tlsUpgradedFromObservation {
		return fmt.Errorf("resend_ws: %w", err)
	}
	return fmt.Errorf("resend_ws: %w (the dial was upgraded to TLS because the proxy observed %q on the recorded stream while its scheme was %q; pass scheme=\"ws\" to force a cleartext replay)",
		err, plan.observedUpstreamTLSVersion, plan.declaredScheme)
}

// resendWSUpgradeURL builds the canonical *url.URL used for scope and
// safety checks. ws → http, wss → https mapping aligns with RFC 6455 §3
// where the WebSocket URI scheme is overlaid on top of the HTTP origin.
//
// Built directly from validated fields (no String → Parse round-trip)
// to avoid the CWE-918 footgun documented in resend_http review S-1.
func resendWSUpgradeURL(scheme, authority, path, rawQuery string) *url.URL {
	mapped := scheme
	switch strings.ToLower(scheme) {
	case "ws":
		mapped = "http"
	case "wss":
		mapped = "https"
	}
	// USK-1139: path is the wire-form upgrade path; read it back with
	// envelope.WirePath, never URL.Path (decoded).
	return envelope.URLFromWirePath(mapped, authority, path, rawQuery)
}

// checkResendWSScope enforces TargetScope rules on both the canonical
// upgrade URL and (when target_addr redirects the dial) the override
// target. Both must pass; an override that bypasses scope is rejected
// even when the canonical authority is in-scope.
//
// Note: the dialAddr/upgradeURL.Host comparison can fire on the no-port
// recovered-flow path (e.g. canonical Host "example.com" vs dialAddr
// "example.com:80"). Both legs target the same logical host in that
// case, so the extra check is redundant but safe. The simpler rule is
// preferred over a port-normalizing comparison so the override path
// stays explicit when target_addr really does redirect the dial.
//
// USK-1061: the override leg reads plan.upgradeURL.Scheme, which
// resendWSUpgradeURL has already mapped into the scope engine's
// vocabulary (ws -> http, wss -> https). It used to derive "https"/""
// from plan.useTLS, and the blank made every `schemes`-bearing rule stop
// matching there — a plaintext-scoped deny no-opped (bypass), a
// plaintext-scoped allow false-blocked. Passing "ws"/"wss" instead would
// reproduce the identical never-matches defect, because no rule can contain
// them: config.ValidateTargetRule rejects any scheme outside {http, https}
// for Agent-layer rules (validateTargetRules) and Policy-layer rules
// (config.TargetScopePolicyConfig.Validate, refusing startup — USK-1084)
// alike. Reading the
// canonical leg's own value also keeps the two legs of one check from
// disagreeing on the scheme axis; lowercasing mirrors TargetScope.CheckURL,
// which lowercases before matching.
//
// USK-1304 / USK-1306: the upgrade request's Host header is always
// plan.upgradeURL.Host (buildResendWSUpgradeHeaders), so it is also
// checked as a name leg against the dial address (checkHostHeaderLegs):
// a port-scoped deny matches on the dial port too, and every
// comma-separated part is deny-checked. fuzz_ws reaches this for its base
// plan and for every variant.
//
// USK-1065: as on resend_http (USK-1064), the canonical leg keeps the
// declared scheme (plan.upgradeURL.Scheme), while the wire legs — the dial
// address and the Host value — are judged on the transport scheme, https
// when the plan dials TLS, because `schemes` is a transport-confidentiality
// predicate (RFC-001 §3.8). The two differ only when
// applyResendWSDialGroundTruth upgraded the dial; both must pass, and the
// dial-address leg then runs even when dialAddr equals the canonical
// authority. A non-upgraded plan judges every leg on the canonical scheme,
// exactly as before. resend_grpc deliberately differs: its override leg
// follows the plan's scheme (see checkResendGRPCScope).
func (s *Server) checkResendWSScope(plan *resendWSPlan) error {
	if err := s.checkTargetScopeURL(plan.upgradeURL); err != nil {
		return err
	}
	canonical := strings.ToLower(plan.upgradeURL.Scheme)
	scheme := canonical
	if plan.useTLS {
		scheme = "https"
	}
	if plan.dialAddr != plan.upgradeURL.Host || scheme != canonical {
		if err := s.checkTargetScopeAddr(scheme, plan.dialAddr); err != nil {
			return err
		}
	}
	host := []envelope.KeyValue{{Name: "Host", Value: plan.upgradeURL.Host}}
	return checkHostHeaderLegs(s.connector.targetScope, scheme, host, connector.NewScopePath(envelope.WirePath(plan.upgradeURL)), plan.dialAddr)
}

// buildResendWSEnvelope constructs the Send envelope and the wire bytes
// the resend-side WS encoder will record. The wire bytes are pre-
// computed here (rather than left for the Layer's Send to render at
// write time) so RecordStep records meaningful Flow.RawBytes for both
// compressed and uncompressed sends. The encoder uses a throwaway
// deflateState so it does not corrupt the live Layer's LZ77 dictionary;
// for the synthetic resend (one frame, no prior dict) the produced wire
// bytes match what Layer.Send produces modulo the random per-frame mask
// (RoleClient regenerates the mask on Send per RFC 6455 §5.3).
//
// The returned WireEncoderRegistry is shared between PluginStepPost and
// RecordStep on the resend pipeline so MessageOnly mutations regenerate
// Raw consistently with what RecordStep records as the modified-variant
// bytes.
func (s *Server) buildResendWSEnvelope(plan *resendWSPlan) (*pipeline.WireEncoderRegistry, *envelope.Envelope, []byte, error) {
	msg := &envelope.WSMessage{
		Opcode:      plan.opcode,
		Fin:         plan.fin,
		Masked:      plan.masked,
		Mask:        plan.mask,
		Payload:     plan.payload,
		CloseCode:   plan.closeCode,
		CloseReason: plan.closeReason,
		Compressed:  plan.compressed,
	}

	encoder := ws.NewResendWireEncoder(plan.extensionHeader)
	tmpEnv := &envelope.Envelope{
		StreamID:  plan.streamID,
		FlowID:    uuid.NewString(),
		Sequence:  0,
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message:   msg,
		Context: envelope.EnvelopeContext{
			ConnID:       plan.connID,
			UpgradePath:  envelope.WirePath(plan.upgradeURL),
			UpgradeQuery: plan.upgradeURL.RawQuery,
		},
	}
	rawBytes, err := encoder(tmpEnv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resend_ws: pre-encode: %w", err)
	}

	encoders := pipeline.NewWireEncoderRegistry()
	encoders.Register(envelope.ProtocolWebSocket, encoder)

	return encoders, tmpEnv, rawBytes, nil
}

// buildResendWSPipeline constructs the resend Pipeline:
//
//	PluginStepPost → RecordStep
//
// PluginStepPre and InterceptStep are intentionally absent (RFC §9.3 D1
// resend bypass). HostScope and Safety are handled at the handler level
// before the envelope reaches the pipeline.
func (s *Server) buildResendWSPipeline(encoders *pipeline.WireEncoderRegistry) *pipeline.Pipeline {
	steps := []pipeline.Step{
		// USK-818: BudgetStep at position #1. The resend_ws synthetic
		// Send envelope is a WSMessage, which BudgetStep filters out as
		// "post-Upgrade" — so the budget counter ONLY increments for
		// the implicit Upgrade Send recorded by performResendWSUpgrade
		// via the dedicated http1 Channel. Calling RunWithBlockedBy
		// here is still the right shape for symmetry with the other
		// dispatch paths and to make a future "WS open Upgrade through
		// the resend pipeline" change side-effect-free.
		pipeline.NewBudgetStep(s.misc.budgetManager),
		pipeline.NewPluginStepPost(pluginEngineForResend(s), encoders, slog.Default()),
		pipeline.NewRecordStep(
			s.flowStore.store,
			slog.Default(),
			pipeline.WithWireEncoderRegistry(encoders),
			// USK-785: stamp resend-originated streams so query (USK-786)
			// can filter them from live capture views.
			pipeline.WithOrigin(flow.OriginResend),
		),
	}
	return pipeline.New(steps...)
}

// dialResendWSUpstream dials addr (TLS-upgraded for wss). Returns a
// connection owned by the caller.
//
// For wss the TLSTransport is cloned with NextProtos=["http/1.1"]: the
// WebSocket Upgrade dance speaks HTTP/1.1 on the post-handshake conn, so
// silently negotiating h2 from the default ALPN (StandardTransport offers
// ["h2","http/1.1"], uTLS Chrome offers the same) would break the upgrade
// (USK-717).
func dialResendWSUpstream(ctx context.Context, transport httputilpkg.TLSTransport, addr string, useTLS bool, sni string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: defaultReplayTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	if useTLS {
		if transport == nil {
			_ = conn.Close()
			return nil, errors.New("resend_ws: TLS upstream requires a configured TLSTransport")
		}
		http1Transport := httputilpkg.WithNextProtos(transport, []string{"http/1.1"})
		tlsConn, _, tlsErr := http1Transport.TLSConnect(ctx, conn, sni)
		if tlsErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("tls handshake %s: %w", sni, tlsErr)
		}
		conn = tlsConn
	}
	return conn, nil
}

// performResendWSUpgrade drives the HTTP/1.1 Upgrade dance via the
// http1 Layer (no net/http per RFC-001 principle 6). Returns the
// post-101 reader/writer/closer triple plus the server-negotiated
// Sec-WebSocket-Extensions header value.
//
// Caller owns conn lifecycle: this helper does NOT close conn on error;
// the handler's defer chain handles cleanup.
func performResendWSUpgrade(ctx context.Context, conn net.Conn, plan *resendWSPlan) (io.Reader, io.Writer, io.Closer, string, error) {
	wsKey := generateResendWSKey()
	headers := buildResendWSUpgradeHeaders(plan.upgradeHeaders, plan.upgradeURL.Host, wsKey, plan.compressed, plan.extensionHeader)
	upgradeEnv := http1.BuildSendEnvelope("GET", plan.upgradeURL.Scheme, plan.upgradeURL.Host, envelope.WirePath(plan.upgradeURL), plan.upgradeURL.RawQuery, headers, nil)

	// Receive direction = upstream-client side: writes requests on Send,
	// parses responses on Next. Same pattern as resend_http L410.
	l := http1.New(conn, "", envelope.Receive)
	ch := <-l.Channels()

	if err := ch.Send(ctx, upgradeEnv); err != nil {
		return nil, nil, nil, "", fmt.Errorf("upgrade send: %w", err)
	}
	respEnv, err := ch.Next(ctx)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("upgrade response: %w", err)
	}
	respMsg, ok := respEnv.Message.(*envelope.HTTPMessage)
	if !ok {
		return nil, nil, nil, "", fmt.Errorf("upgrade response: unexpected message type %T", respEnv.Message)
	}
	if respMsg.Status != 101 {
		return nil, nil, nil, "", fmt.Errorf("upstream upgrade returned status %d, want 101", respMsg.Status)
	}

	extension := lookupKVHeader(respMsg.Headers, "Sec-WebSocket-Extensions")

	reader, writer, closer, err := l.DetachStream()
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("detach stream: %w", err)
	}
	return reader, writer, closer, extension, nil
}

// generateResendWSKey produces a fresh 16-byte Sec-WebSocket-Key value
// per RFC 6455 §4.1 and base64-encodes it for the request header.
func generateResendWSKey() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is fatal; no safe fallback.
		panic("crypto/rand: " + err.Error())
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

// buildResendWSUpgradeHeaders merges recovered request headers with the
// minimum required WebSocket handshake set. RFC 6455-mandated values
// (Upgrade, Connection, Sec-WebSocket-Version, Sec-WebSocket-Key, Host)
// always override inherited values to ensure a valid handshake.
//
// When compressed=true and the recovered extension header is non-empty,
// it is forwarded as Sec-WebSocket-Extensions so the upstream re-
// negotiates the same parameters. When compressed=false, any inherited
// Sec-WebSocket-Extensions is dropped to prevent unintended deflate.
func buildResendWSUpgradeHeaders(recovered []envelope.KeyValue, host, wsKey string, compressed bool, extensionHeader string) []envelope.KeyValue {
	dropped := map[string]bool{
		"upgrade":                  true,
		"connection":               true,
		"sec-websocket-key":        true,
		"sec-websocket-version":    true,
		"sec-websocket-accept":     true,
		"sec-websocket-extensions": true,
		"host":                     true,
	}
	out := make([]envelope.KeyValue, 0, len(recovered)+6)
	out = append(out, envelope.KeyValue{Name: "Host", Value: host})
	out = append(out, envelope.KeyValue{Name: "Upgrade", Value: "websocket"})
	out = append(out, envelope.KeyValue{Name: "Connection", Value: "Upgrade"})
	out = append(out, envelope.KeyValue{Name: "Sec-WebSocket-Version", Value: "13"})
	out = append(out, envelope.KeyValue{Name: "Sec-WebSocket-Key", Value: wsKey})
	if compressed && extensionHeader != "" {
		out = append(out, envelope.KeyValue{Name: "Sec-WebSocket-Extensions", Value: extensionHeader})
	}
	for _, kv := range recovered {
		if dropped[strings.ToLower(kv.Name)] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// lookupKVHeader returns the first value matching name (case-insensitive)
// from an ordered KeyValue slice.
func lookupKVHeader(headers []envelope.KeyValue, name string) string {
	for _, kv := range headers {
		if strings.EqualFold(kv.Name, name) {
			return kv.Value
		}
	}
	return ""
}

// runResendWS dials, performs the upgrade dance, switches to the WS
// layer, runs the Send envelope through the resend pipeline, writes the
// frame, and reads frames until the first non-control frame OR a Close
// OR ctx times out. Auto-Pong replies are emitted for incoming Ping
// frames per RFC 6455 §5.5.3 (control bypass — not pipelined). Pong
// frames are recorded but do not terminate the loop.
//
// Returns the terminating envelope (the result frame). nil is returned
// when the pipeline drops the send envelope before it reaches the wire.
//
// origin is the caller's flow.Origin (flow.OriginResend from resend_ws,
// flow.OriginFuzz from fuzz_ws). It stamps the budget audit Stream left
// when the call is over budget, so it must match the WithOrigin value of
// the caller's pipeline.
func (s *Server) runResendWS(ctx context.Context, plan *resendWSPlan, sendEnv *envelope.Envelope, p *pipeline.Pipeline, origin flow.Origin) (*envelope.Envelope, error) {
	if p == nil {
		return nil, errors.New("resend pipeline is nil")
	}

	// USK-818: explicit budget check. The synthetic WSMessage envelope
	// passed through the pipeline is filtered by BudgetStep (treated as
	// post-Upgrade), but the user-facing resend_ws / fuzz_ws invocation
	// should count as one request. Check before the upstream dial so an
	// over-budget call short-circuits without performing the Upgrade.
	if err := s.budgetCheckResendUpgrade(ctx, sendEnv, sendEnv.StreamID, origin); err != nil {
		return nil, err
	}

	postSendEnv, short, err := s.runResendWSPreSend(ctx, sendEnv, p, origin)
	if err != nil {
		return nil, err
	}
	if short != nil {
		return short, nil
	}

	conn, err := dialResendWSUpstream(ctx, s.connector.tlsTransport, plan.dialAddr, plan.useTLS, plan.sni)
	if err != nil {
		return nil, err
	}

	reader, writer, _, negotiatedExt, err := performResendWSUpgrade(ctx, conn, plan)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	useExt := plan.extensionHeader
	if negotiatedExt != "" {
		useExt = negotiatedExt
	}
	l := ws.New(reader, writer, conn, plan.streamID, ws.RoleClient, buildResendWSLayerOpts(plan, useExt)...)
	defer l.Close()
	ch := <-l.Channels()

	if err := ch.Send(ctx, postSendEnv); err != nil {
		return nil, fmt.Errorf("upstream send: %w", err)
	}

	return runResendWSReceiveLoop(ctx, plan, ch, postSendEnv.StreamID, p)
}

// runResendWSPreSend runs the synthetic Send envelope through the
// resend Pipeline. Returns (postEnv, nil, nil) on the normal path that
// proceeds to dial; (nil, customRespEnv, nil) when the pipeline
// short-circuits via Respond; (nil, nil, err) on Drop. A plugin Drop /
// Respond is recorded by the pipeline itself (USK-1393); a plugin Drop
// also gets blocked_by="plugin" (resendSendDropError).
func (s *Server) runResendWSPreSend(ctx context.Context, sendEnv *envelope.Envelope, p *pipeline.Pipeline, origin flow.Origin) (*envelope.Envelope, *envelope.Envelope, error) {
	postSendEnv, action, custom, blockedBy := p.RunWithBlockedBy(ctx, sendEnv)
	switch action {
	case pipeline.Drop:
		return nil, nil, s.resendSendDropError(ctx, postSendEnv, sendEnv.StreamID, blockedBy, origin)
	case pipeline.Respond:
		if custom == nil {
			return nil, nil, errors.New("pipeline returned Respond with nil response envelope")
		}
		// The pipeline already recorded the synthetic reply (USK-1393).
		return nil, custom, nil
	}
	return postSendEnv, nil, nil
}

// buildResendWSLayerOpts constructs the WS Layer Options for the
// upstream-facing Channel. Always sets the EnvelopeContext template;
// adds deflate when a non-empty extension header is supplied.
func buildResendWSLayerOpts(plan *resendWSPlan, extensionHeader string) []ws.Option {
	opts := []ws.Option{
		ws.WithEnvelopeContext(envelope.EnvelopeContext{
			ConnID:       plan.connID,
			UpgradePath:  envelope.WirePath(plan.upgradeURL),
			UpgradeQuery: plan.upgradeURL.RawQuery,
		}),
	}
	if extensionHeader != "" {
		opts = append(opts, ws.WithDeflateFromExtensionHeader(extensionHeader))
	}
	return opts
}

// runResendWSReceiveLoop reads frames from ch, runs each through the
// resend Pipeline, auto-Pongs any incoming Pings (control-frame bypass),
// and returns a terminating envelope. Pong handling is plan-aware
// (USK-880): when the local plan opcode is Ping, the first inbound Pong
// terminates the loop (RFC 6455 §5.5.3 — a Pong is the canonical reply
// to a Ping). For any other plan opcode the inbound Pong is treated as
// an upstream-initiated keepalive reply and absorbed via continue, so a
// text/binary/close plan still completes on the first non-control frame.
func runResendWSReceiveLoop(ctx context.Context, plan *resendWSPlan, ch interface {
	Next(context.Context) (*envelope.Envelope, error)
	Send(context.Context, *envelope.Envelope) error
}, streamID string, p *pipeline.Pipeline) (*envelope.Envelope, error) {
	seq := 1
	for {
		respEnv, err := ch.Next(ctx)
		if err != nil {
			return nil, fmt.Errorf("upstream receive: %w", err)
		}
		respEnv.StreamID = streamID
		respEnv.Sequence = seq
		seq++

		// Drop / Respond on the receive-side pipeline are intentionally
		// ignored on resend: the tool surfaces what the upstream
		// actually sent so a diagnostic caller sees end-to-end
		// behaviour even when a plugin would normally suppress or
		// rewrite the frame on the live data path.
		respEnv, _, _ = p.Run(ctx, respEnv)

		respMsg, ok := respEnv.Message.(*envelope.WSMessage)
		if !ok {
			return respEnv, nil
		}
		switch respMsg.Opcode {
		case envelope.WSPing:
			// RFC 6455 §5.5.3: Pong with identical payload. Bypass the
			// pipeline (reflexive control, not user-driven send).
			pongEnv := buildResendWSPongEnvelope(plan, streamID, seq, respMsg.Payload)
			seq++
			if err := ch.Send(ctx, pongEnv); err != nil {
				return nil, fmt.Errorf("auto-pong send: %w", err)
			}
			continue
		case envelope.WSPong:
			// Plan-aware completion (USK-880): a local Ping plan
			// terminates on the first inbound Pong regardless of
			// payload match (both frames are already recorded by the
			// Pipeline, so an operator inspecting the flow sees any
			// payload mismatch). For non-Ping plans, an inbound Pong is
			// an upstream-initiated keepalive reply we absorb.
			if plan.opcode == envelope.WSPing {
				return respEnv, nil
			}
			continue
		default:
			return respEnv, nil
		}
	}
}

// buildResendWSPongEnvelope constructs the synthetic Pong envelope sent
// in reply to an incoming Ping. Direction=Send, RoleClient masks at
// write time; the Layer regenerates per-frame mask per RFC 6455 §5.3.
func buildResendWSPongEnvelope(plan *resendWSPlan, streamID string, sequence int, payload []byte) *envelope.Envelope {
	return &envelope.Envelope{
		StreamID:  streamID,
		FlowID:    uuid.NewString(),
		Sequence:  sequence,
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message: &envelope.WSMessage{
			Opcode:  envelope.WSPong,
			Fin:     true,
			Payload: payload,
		},
		Context: envelope.EnvelopeContext{
			ConnID:       plan.connID,
			UpgradePath:  envelope.WirePath(plan.upgradeURL),
			UpgradeQuery: plan.upgradeURL.RawQuery,
		},
	}
}

// formatResendWSResult turns the response envelope into the wire-shape
// MCP result. SafetyFilter output masking is applied to the payload
// before it leaves the proxy boundary; the unmasked variant is on disk
// via RecordStep.
func (s *Server) formatResendWSResult(streamID string, respEnv *envelope.Envelope, tag string, duration time.Duration) *resendWSResult {
	result := &resendWSResult{
		StreamID:   streamID,
		DurationMs: duration.Milliseconds(),
		Tag:        tag,
	}
	if respEnv == nil {
		result.Opcode = "text"
		result.PayloadEncoding = "text"
		return result
	}
	msg, ok := respEnv.Message.(*envelope.WSMessage)
	if !ok {
		result.Opcode = "text"
		result.PayloadEncoding = "text"
		return result
	}
	result.Opcode = wsOpcodeName(msg.Opcode)
	result.Fin = msg.Fin
	result.Compressed = msg.Compressed
	result.CloseCode = msg.CloseCode
	result.CloseReason = msg.CloseReason
	maskedPayload := s.filterOutputBody(msg.Payload)
	result.Payload, result.PayloadEncoding = encodeResendWSPayload(maskedPayload, msg.Opcode)
	return result
}

// encodeResendWSPayload returns the payload string and its declared
// encoding. For Text and Close opcodes the payload is reported as text
// when it round-trips through utf8.Valid; otherwise base64. Empty
// payloads always report "text" so the schema stays consistent.
func encodeResendWSPayload(payload []byte, opcode envelope.WSOpcode) (string, string) {
	if len(payload) == 0 {
		return "", "text"
	}
	if (opcode == envelope.WSText || opcode == envelope.WSClose) && utf8.Valid(payload) {
		return string(payload), "text"
	}
	return base64.StdEncoding.EncodeToString(payload), "base64"
}

// wsOpcodeName turns a WSOpcode into its schema string. Unknown opcodes
// (which the parser would surface as Anomalies) report a hex form so AI
// agents see something meaningful.
func wsOpcodeName(o envelope.WSOpcode) string {
	switch o {
	case envelope.WSText:
		return "text"
	case envelope.WSBinary:
		return "binary"
	case envelope.WSClose:
		return "close"
	case envelope.WSPing:
		return "ping"
	case envelope.WSPong:
		return "pong"
	case envelope.WSContinuation:
		return "continuation"
	default:
		return fmt.Sprintf("0x%X", uint8(o))
	}
}
