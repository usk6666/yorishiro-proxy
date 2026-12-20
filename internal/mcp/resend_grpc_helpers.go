// Package mcp resend_grpc_helpers.go holds the building blocks used by
// resend_grpc.go: input validation, plan recovery (flow_id lookup +
// envelope / metadata reconstruction), envelope construction, scope
// checking, the resend pipeline factory, the upstream dial + HTTP/2
// Layer + gRPC Layer wrap, the send / receive loop, and result
// formatting.
//
// These are split out so resend_grpc.go reads as a top-level
// orchestration while every step has a single responsibility documented
// in isolation.
package mcp

import (
	"context"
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

	httputilpkg "github.com/usk6666/yorishiro-proxy/internal/connector/transport"
	"github.com/usk6666/yorishiro-proxy/internal/encoding/protobuf"
	"github.com/usk6666/yorishiro-proxy/internal/encoding/protoschema"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	grpclayer "github.com/usk6666/yorishiro-proxy/internal/layer/grpc"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// resendGRPCSupportedProtocols lists the flow.Stream.Protocol values that
// resend_grpc accepts via flow_id. Non-gRPC protocols are rejected with
// an explicit pointer to the protocol-typed counterpart tool. The new
// pipeline writes Stream.Protocol = string(envelope.ProtocolGRPC) =
// "grpc"; the legacy projection tagged streams as "gRPC" / "gRPC-Web".
// We accept the new spelling here and reject the legacy gRPC-Web spelling
// (gRPC-Web is owned by a future tool).
var resendGRPCSupportedProtocols = map[string]bool{
	"grpc":        true,
	"gRPC":        true,
	"SOCKS5+grpc": true,
	"SOCKS5+gRPC": true,
}

// maxResendGRPCPayload caps each message's payload size accepted at the
// schema boundary. Mirrors resend_ws's frame cap so callers see a clean
// error rather than a mid-Send StreamError. The Layer enforces a higher
// cap via config.MaxGRPCMessageSize (254 MiB) — the schema-side cap is
// fail-fast for misuse, not a security boundary on its own.
//
// A var only so tests can lower it (setMaxResendGRPCPayloadForTest);
// never reassigned in production code.
var maxResendGRPCPayload = 16 << 20

// validateResendGRPCInput rejects malformed inputs at the schema boundary
// before any expensive lookups (flow store, dial) run.
//
// CRLF guards on user-supplied URL components (service, method, scheme,
// target_addr) defend against CWE-93 request smuggling on the upstream
// leg even though gRPC HEADERS are HPACK-encoded — we keep the same
// hygiene as resend_ws so the schema-level guarantees do not depend on
// downstream encoding details. Recovered metadata from the flow store is
// NOT sanitized (preserving wire reality on recorded inputs is a project
// MITM principle).
func validateResendGRPCInput(input *resendGRPCInput) error {
	if err := validateResendGRPCStringFields(input); err != nil {
		return err
	}
	if err := validateResendGRPCMetadataAndEncoding(input); err != nil {
		return err
	}
	if err := validateResendGRPCMessagesShape(input); err != nil {
		return err
	}
	if input.FlowID == "" {
		return validateResendGRPCFromScratch(input)
	}
	return nil
}

// validateResendGRPCStringFields runs CRLF guards on every user-supplied
// URL / RPC name component, plus the http/https allowlist on a
// user-supplied scheme. Recovered headers are NOT sanitized (MITM
// principle); these guards apply only to user-input fields.
//
// USK-1051: the scheme allowlist lives here — not in
// validateResendGRPCFromScratch — because it must cover the flow_id path
// too. input.Scheme takes precedence over the recovered scheme in
// resolveResendGRPCStart, and since this PR the resolved value reaches the
// wire as the :scheme pseudo-header (plan.scheme →
// GRPCStartMessage.Scheme). fuzz_grpc rebuilds the scope/safety
// canonicalURL per variant, so an unvalidated third value would make the
// checked URL and the wire disagree. The recovered-from-flow scheme is
// deliberately left unchecked: recorded wire values must not be sanitized.
//
// USK-1056: the rebuild now reads plan.scheme rather than re-deriving it
// from plan.useTLS (see rebuildFuzzGRPCCanonicalURL), because those two can
// diverge once the dial decision consults observed transport. That makes
// this allowlist the single gate on the one value both the wire and the
// checked URL come from.
func validateResendGRPCStringFields(input *resendGRPCInput) error {
	if err := validateResendGRPCNoCRLF("service", input.Service); err != nil {
		return err
	}
	if err := validateResendGRPCNoCRLF("method", input.Method); err != nil {
		return err
	}
	if err := validateResendGRPCNoCRLF("scheme", input.Scheme); err != nil {
		return err
	}
	if scheme := strings.ToLower(input.Scheme); scheme != "" && scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported scheme %q: only http and https are allowed", input.Scheme)
	}
	return validateResendGRPCNoCRLF("target_addr", input.TargetAddr)
}

// validateResendGRPCMetadataAndEncoding runs the per-list header guards,
// the encoding allowlist check and the content_type CR/LF check.
func validateResendGRPCMetadataAndEncoding(input *resendGRPCInput) error {
	if err := validateHeaderKVList(input.Metadata, "metadata"); err != nil {
		return err
	}
	if err := validateHeaderKVList(input.TrailerMetadata, "trailer_metadata"); err != nil {
		return err
	}
	if input.Encoding != "" && input.Encoding != "identity" && input.Encoding != "gzip" {
		return fmt.Errorf("unsupported encoding %q: must be identity or gzip", input.Encoding)
	}
	// content_type is sent verbatim as a header value (no allow-list:
	// unusual values are a diagnostic use case), so only header injection
	// is rejected.
	return validateResendGRPCNoCRLF("content_type", input.ContentType)
}

// validateResendGRPCMessagesShape rejects an empty messages list and any
// message with an unsupported body_encoding. The "proto-schemaless-json"
// value (USK-922) and "proto-json" (USK-923) are accepted in addition to
// "text" and "base64"; the payload is then re-encoded to proto wire bytes
// via internal/encoding/protobuf or internal/encoding/protoschema in
// populateResendGRPCMessages.
func validateResendGRPCMessagesShape(input *resendGRPCInput) error {
	if len(input.Messages) == 0 {
		return errors.New("messages must contain at least one element (a gRPC RPC requires at least one DATA frame)")
	}
	for i, m := range input.Messages {
		switch m.BodyEncoding {
		case "", "text", "base64", "proto-schemaless-json", "proto-json":
			// supported
		default:
			return fmt.Errorf("messages[%d]: unsupported body_encoding %q: must be text, base64, proto-schemaless-json, or proto-json", i, m.BodyEncoding)
		}
	}
	return nil
}

// validateResendGRPCNoCRLF rejects values containing CR/LF. Used on
// user-supplied URL / RPC name components.
func validateResendGRPCNoCRLF(field, v string) error {
	if strings.ContainsAny(v, "\r\n") {
		return fmt.Errorf("%s contains CR/LF characters", field)
	}
	return nil
}

// validateResendGRPCFromScratch checks the required fields when flow_id
// is omitted. Service / Method / target_addr must be supplied; the scheme
// defaults to https (and is allowlist-checked on both paths by
// validateResendGRPCStringFields, which runs unconditionally);
// compressed=true on any message requires Encoding to be set up-front so
// the LPM compression byte makes sense to the Layer.
func validateResendGRPCFromScratch(input *resendGRPCInput) error {
	missing := []string{}
	if input.TargetAddr == "" {
		missing = append(missing, "target_addr")
	}
	if input.Service == "" {
		missing = append(missing, "service")
	}
	if input.Method == "" {
		missing = append(missing, "method")
	}
	if len(missing) > 0 {
		return fmt.Errorf("flow_id is empty; %s required", strings.Join(missing, ", "))
	}
	for i, m := range input.Messages {
		if m.Compressed && input.Encoding == "" {
			return fmt.Errorf("messages[%d]: compressed=true requires encoding to be set (identity or gzip)", i)
		}
	}
	return nil
}

// resendGRPCPlan is the resolved RPC + dial parameters produced by
// buildResendGRPCPlan. Consumed by every downstream helper; never escapes
// the resend_grpc handler scope.
type resendGRPCPlan struct {
	streamID string
	connID   string

	// canonicalURL is the URL used for safety/scope checks. Built directly
	// from validated fields (no String/Parse round-trip — CWE-918 lesson
	// from USK-672). Scheme is "https" (TLS+ALPN h2) or "http" (h2c);
	// Path is "/Service/Method".
	canonicalURL *url.URL

	// useTLS, dialAddr, sni, authority resolve the upstream dial target.
	// authority is the value used for the :authority pseudo-header and the
	// HEADERS frame; dialAddr is the actual host:port the dialer sees
	// (overridden by target_addr when supplied).
	//
	// USK-1056: useTLS is a transport decision, not a projection of scheme.
	// The two agree on the from-scratch path, but on the flow_id path
	// applyResendGRPCDialGroundTruth may set useTLS=true while scheme stays
	// "http" — see that function for why.
	useTLS    bool
	dialAddr  string
	sni       string
	authority string

	// scheme is the resolved ":scheme" pseudo-header value ("https" or
	// "http"), carried explicitly rather than re-derived from
	// canonicalURL: cloneFuzzGRPCPlan nils canonicalURL so the caller can
	// rebuild it after per-variant service/method substitution, so reading
	// it at envelope-build time would be order-dependent (USK-1051).
	//
	// USK-1056: never derive scheme from useTLS and never rewrite scheme
	// from observed transport. On the flow_id path this is the recorded
	// client-declared :scheme, and reproducing it byte-for-byte on the
	// resent HEADERS frame is the point of the tool.
	scheme string

	// observedUpstreamTLSVersion is the transport ground truth recovered
	// alongside the flow: Stream.ConnInfo.TLSVersion, which
	// RecordStep.updateStreamTLS writes from the *upstream* leg's TLS
	// snapshot on every Receive envelope. Non-empty means the proxy itself
	// completed a TLS handshake with the upstream while recording. Empty is
	// ambiguous (genuine cleartext, an h2c leg, or simply no Receive
	// envelope yet), which is why it is a one-sided oracle — see
	// applyResendGRPCDialGroundTruth. Always empty on the from-scratch path.
	observedUpstreamTLSVersion string

	// tlsUpgradedFromObservation records that applyResendGRPCDialGroundTruth
	// flipped useTLS on from observedUpstreamTLSVersion rather than from the
	// recovered scheme. It exists so a *failed* run can name the proxy's own
	// transport decision in the returned error: warnings[] is only attached
	// to a successful result, and the one topology this upgrade is knowingly
	// wrong for (a tcp_forwards plaintext client leg fronting an
	// upstream_tls upstream) always fails at the handshake. See
	// wrapResendGRPCRunError.
	tlsUpgradedFromObservation bool

	// service / method are the post-override values that populate
	// :path and the GRPCStartMessage.
	service string
	method  string

	// metadata is the ordered metadata list (post-override).
	metadata []envelope.KeyValue

	// encoding / acceptEncoding feed GRPCStartMessage.
	encoding       string
	acceptEncoding []string

	// contentType feeds GRPCStartMessage.ContentType: the user input, else
	// the recorded Send Start's grpc_content_type. Empty means "use the
	// default", which buildResendGRPCStartEnvelope applies.
	contentType string

	// messages are the per-LPM payloads ready for envelope construction.
	messages []resendGRPCDataPlan

	// trailerMetadata, when non-nil, terminates the stream via a
	// Send-direction trailer HEADERS frame.
	trailerMetadata []envelope.KeyValue

	// warnings collects non-fatal advisories raised while resolving the
	// plan (USK-1056: dial-provenance and TLS-upgrade notices). The
	// resend_grpc handler prepends them to the tool result's warnings[].
	warnings []string
}

// resendGRPCDataPlan is one LPM ready for envelope construction.
//
// jsonPayload holds the original proto-schemaless-json source string when
// body_encoding=="proto-schemaless-json" was used at plan resolution time;
// empty for any other encoding. Used by fuzz_grpc (USK-925) to drive JSON-
// path position substitution against the proto field tree without
// round-tripping through Decode (which heuristic-types raw bytes and could
// reshape the tree).
type resendGRPCDataPlan struct {
	payload      []byte
	compressed   bool
	jsonPayload  string
	bodyEncoding string
}

// buildResendGRPCPlan resolves the input into a fully-specified plan.
// When flow_id is set, the original RPC's send-direction GRPCStart Flow
// supplies Service / Method / Metadata / Encoding / AcceptEncoding /
// ContentType when not user-overridden (the two encodings and the
// content-type from its Flow.Metadata, USK-1462 / USK-1455).
// When flow_id is empty, every Start field comes from the user.
//
// USK-1056: the recovered authority / scheme are client-declared values and
// must not decide the socket on their own. applyResendGRPCDialGroundTruth
// runs between the scheme resolution and the dial-target resolution to
// reconcile them against the recorded transport observation.
func (s *Server) buildResendGRPCPlan(ctx context.Context, input *resendGRPCInput) (*resendGRPCPlan, error) {
	plan := &resendGRPCPlan{
		streamID: uuid.NewString(),
		connID:   uuid.NewString(),
	}

	authority, scheme, recoveredMeta, recoveredEncoding, recoveredAccept, err := s.resolveResendGRPCStart(ctx, input, plan)
	if err != nil {
		return nil, err
	}

	plan.authority = authority
	plan.scheme = scheme
	plan.useTLS = scheme == "https"

	// USK-1056: reconcile the transport decision with what the proxy
	// actually observed BEFORE the dial target is resolved — the default
	// port that resolveResendGRPCDialTarget appends (443 vs 80) follows
	// plan.useTLS.
	applyResendGRPCDialGroundTruth(ctx, input, plan)

	dialAuthority := authority
	if input.TargetAddr != "" {
		dialAuthority = input.TargetAddr
	}
	var dialErr error
	plan.dialAddr, plan.sni, dialErr = resolveResendGRPCDialTarget(dialAuthority, plan.useTLS)
	if dialErr != nil {
		return nil, dialErr
	}
	plan.canonicalURL = resendGRPCCanonicalURL(plan.scheme, authority, plan.service, plan.method)

	if len(plan.metadata) == 0 {
		plan.metadata = recoveredMeta
	}
	if plan.encoding == "" {
		plan.encoding = recoveredEncoding
	}
	if len(plan.acceptEncoding) == 0 {
		plan.acceptEncoding = recoveredAccept
	}

	if err := s.populateResendGRPCMessages(input, plan); err != nil {
		return nil, err
	}
	if len(input.TrailerMetadata) > 0 {
		plan.trailerMetadata = headerKVsToKeyValues(input.TrailerMetadata)
	}
	return plan, nil
}

// applyResendGRPCDialGroundTruth reconciles the dial parameters recovered
// from a recorded flow against the transport the proxy actually observed,
// and records advisories for the parts that cannot be reconciled
// (USK-1056). No-op on the from-scratch path, where every field is the
// caller's own input.
//
// # Why the recovered scheme cannot decide the socket
//
// Flow.URL on a gRPC stream is projected (record_step.go projectGRPCStart)
// straight from GRPCStartMessage.Authority / .Scheme, which the HTTP/2
// assembler copies verbatim out of the client's HEADERS block. Recording
// them unvalidated is correct — MITM Principle 1 — but it means both are
// client-declared, i.e. untrusted, and this tool turns them into a dial.
// A client that sends ":scheme: http" inside an otherwise TLS session gets
// the recorded metadata (including `authorization`) replayed in cleartext
// on port 80: CWE-319, reached through a CWE-918-shaped dial.
//
// # The one-sided oracle
//
// Stream.ConnInfo.TLSVersion is an independently observed L4 fact:
// RecordStep.updateStreamTLS writes it from the upstream leg's TLS
// snapshot. Non-empty therefore means "the proxy completed a TLS handshake
// with the upstream while recording this stream" and is trustworthy.
// Empty means only "TLS was not observed" — which also covers a stream
// that never received a response, and genuine h2c. So the oracle may
// upgrade a recovered "http" to a TLS dial, and must NEVER downgrade: an
// empty TLSVersion leaves the recovered decision untouched.
//
// Note the residual gap this leaves, which is stronger than "ambiguous":
// the observation is written only by RecordStep.updateStreamTLS, which
// fires exclusively on Receive envelopes carrying a TLS snapshot, so the
// recorded client — the very actor this guard is aimed at — can suppress
// the oracle deterministically by never letting a response be observed
// (abort after HEADERS, or target a hanging endpoint), and the original
// cleartext replay is then unchanged. There is no second source to fall
// back on: Stream.Scheme is projected from the same client-declared
// GRPCStartMessage.Scheme, and updateStreamClientFingerprint writes only
// JA3/JA4. Closing it needs a connector-level change — stamp the upstream
// TLS snapshot at connect time instead of on first Receive — which is out
// of scope here; `target_addr` plus an explicit `scheme` remain the
// caller-side pin.
//
// # What is deliberately NOT changed
//
//   - plan.scheme keeps the recorded value. The resent HEADERS frame must
//     carry the same ":scheme" the wire carried, so a byte-diff of the
//     recorded flow and the outgoing frame stays empty; only the TCP/TLS
//     handshake differs. Rewriting it would reverse USK-1051.
//   - plan.authority keeps the recorded value, and so does the dial target
//     derived from it. Stream.ConnInfo.ServerAddr is the upstream socket
//     peer, which is the upstream proxy when one was used and is empty for
//     streams that never received an upstream envelope, so it is not a
//     dependable dial target either — there is no better address to
//     substitute, only a warning to raise, and `target_addr` to pin it
//     with.
//
// An explicit input.Scheme always wins: it is the caller's own decision,
// already allowlist-checked by validateResendGRPCStringFields, and is the
// documented way to force a cleartext replay.
func applyResendGRPCDialGroundTruth(ctx context.Context, input *resendGRPCInput, plan *resendGRPCPlan) {
	if input.FlowID == "" {
		return
	}
	if input.Scheme == "" && !plan.useTLS && plan.observedUpstreamTLSVersion != "" {
		plan.useTLS = true
		plan.tlsUpgradedFromObservation = true
		// %q on the observed version, matching plan.scheme beside it:
		// ConnInfo.TLSVersion is bounded on the live recorder path
		// (envelope.TLSSnapshot.VersionName), but manage{action:
		// "import_flows"} copies it verbatim out of caller-supplied JSONL
		// (internal/flow/import.go) and warnings[] is returned to the AI
		// agent without passing through the Output Filter. Quoting keeps a
		// crafted multi-line value from restructuring the advisory
		// (CWE-117).
		w := fmt.Sprintf("resend_grpc: the recorded flow declares :scheme=%q, but the proxy observed %q on the upstream leg of that stream; dialling with TLS. The resent HEADERS frame still carries :scheme=%q (wire fidelity). Pass scheme=\"http\" to force a cleartext replay.",
			plan.scheme, plan.observedUpstreamTLSVersion, plan.scheme)
		plan.warnings = append(plan.warnings, w)
		slog.WarnContext(ctx, "resend_grpc: upgrading resend dial to TLS from observed transport",
			"flow_id", input.FlowID,
			"declared_scheme", plan.scheme,
			"observed_tls_version", plan.observedUpstreamTLSVersion,
			"authority", plan.authority,
		)
	}
	if input.TargetAddr == "" {
		// Not an anomaly — this is Mode A working as documented — so it is
		// surfaced to the caller (who is the party that can pass
		// target_addr) but logged at Debug: CLAUDE.md's Log Level
		// Guidelines demote a Warn that fires on every normal operation.
		plan.warnings = append(plan.warnings,
			fmt.Sprintf("resend_grpc: the dial target was derived from the recorded flow's client-declared :authority (%q); no recorded field pins the address the proxy originally connected to. Pass target_addr to control the dial explicitly.",
				plan.authority))
		slog.DebugContext(ctx, "resend_grpc: dial target derived from client-declared :authority",
			"flow_id", input.FlowID,
			"authority", plan.authority,
		)
	}
}

// wrapResendGRPCRunError applies the tool's error prefix to a failure from
// runResendGRPCDispatch, and — only when USK-1056 upgraded the dial to TLS from the
// recorded transport observation — names that decision and the escape
// hatch out of it.
//
// plan.warnings reaches the caller solely through result.Warnings, which is
// built after this point, so on a failed run the MCP caller would otherwise
// see a bare `tls handshake ...: EOF` with nothing connecting it to a
// transport the proxy chose against the flow's recorded :scheme. That is
// exactly the accepted false positive of this PR: a tcp_forwards topology
// with a plaintext client leg and upstream_tls=true records the forward
// listener as :authority while the observed TLS belongs to the upstream
// beyond it, so the upgrade dials TLS at a plaintext listener and always
// fails at the handshake.
//
// The non-upgraded wrap is byte-identical to the previous text so existing
// error assertions are unaffected. The observed version is %q-quoted for
// the same CWE-117 reason as the warning it mirrors: it can carry imported,
// unvalidated bytes.
func wrapResendGRPCRunError(plan *resendGRPCPlan, err error) error {
	if plan == nil || !plan.tlsUpgradedFromObservation {
		return fmt.Errorf("resend_grpc: %w", err)
	}
	return fmt.Errorf("resend_grpc: %w (the dial was upgraded to TLS because the proxy observed %q on the recorded stream's upstream leg while its :scheme was %q; pass scheme=\"http\" to force a cleartext replay)",
		err, plan.observedUpstreamTLSVersion, plan.scheme)
}

// resolveResendGRPCStart pulls Service / Method / Metadata / Encoding /
// AcceptEncoding from the recovered Send-side GRPCStart Flow when
// flow_id is set, then layers user-supplied overrides on top. Returns
// the resolved (authority, scheme) plus the recovered metadata /
// encoding values for the caller to merge.
func (s *Server) resolveResendGRPCStart(ctx context.Context, input *resendGRPCInput, plan *resendGRPCPlan) (authority, scheme string, recoveredMeta []envelope.KeyValue, recoveredEncoding string, recoveredAccept []string, err error) {
	scheme = strings.ToLower(input.Scheme)
	applyResendGRPCUserStartFields(input, plan)

	if input.FlowID != "" {
		recAuthority, recScheme, recMeta, recEnc, recAccept, lerr := s.recoverResendGRPCStartFromFlow(ctx, input.FlowID, plan)
		if lerr != nil {
			return "", "", nil, "", nil, lerr
		}
		authority = recAuthority
		if scheme == "" {
			scheme = recScheme
		}
		recoveredMeta = recMeta
		recoveredEncoding = recEnc
		recoveredAccept = recAccept
	}

	authority, scheme, err = finalizeResendGRPCAuthorityScheme(input, plan, authority, scheme)
	if err != nil {
		return "", "", nil, "", nil, err
	}
	return authority, scheme, recoveredMeta, recoveredEncoding, recoveredAccept, nil
}

// applyResendGRPCUserStartFields copies user-supplied Service / Method /
// Metadata / Encoding / AcceptEncoding / ContentType into the plan. Empty user fields
// stay zero so the recovery step can fill them.
func applyResendGRPCUserStartFields(input *resendGRPCInput, plan *resendGRPCPlan) {
	plan.service = input.Service
	plan.method = input.Method
	if input.Metadata != nil {
		plan.metadata = headerKVsToKeyValues(input.Metadata)
	}
	plan.encoding = input.Encoding
	plan.contentType = input.ContentType
	if len(input.AcceptEncoding) > 0 {
		plan.acceptEncoding = append([]string(nil), input.AcceptEncoding...)
	}
}

// recoverResendGRPCStartFromFlow loads the original RPC's Send / Receive
// GRPCStart Flows and returns the recovered (authority, scheme,
// metadata, encoding, accept-encoding) values. Side-effects: fills empty
// plan.service / plan.method from the recovered URL.Path (or Metadata
// fallback for legacy flows that pre-date USK-920), fills an empty
// plan.contentType from the recorded content-type (USK-1455), and stamps
// plan.observedUpstreamTLSVersion from Stream.ConnInfo (USK-1056).
//
// USK-920: Stream.Scheme is consulted as a secondary scheme source so
// listener-captured gRPC flows (where the gRPC Layer's GRPCStartMessage
// did not carry pseudo-headers until USK-920) still resolve to a valid
// scheme without forcing the operator to pass one in by hand.
func (s *Server) recoverResendGRPCStartFromFlow(ctx context.Context, flowID string, plan *resendGRPCPlan) (authority, scheme string, meta []envelope.KeyValue, encoding string, accept []string, err error) {
	stream, sendStart, _, lerr := s.loadResendGRPCFlows(ctx, flowID)
	if lerr != nil {
		return "", "", nil, "", nil, lerr
	}
	if !resendGRPCSupportedProtocols[stream.Protocol] {
		return "", "", nil, "", nil, fmt.Errorf("resend_grpc: protocol %q not supported by this tool — use resend_http / resend_ws / resend_raw for non-gRPC flows", stream.Protocol)
	}
	// USK-1056: carry the observed upstream transport alongside the
	// declared L7 overlay so the dial decision has a second, independently
	// recorded source. ConnInfo is nil for every stream that never saw a
	// Receive envelope carrying a TLS snapshot (h2c, pre-response, imported
	// rows), hence the nil guard — absence is never treated as evidence.
	if stream.ConnInfo != nil {
		plan.observedUpstreamTLSVersion = stream.ConnInfo.TLSVersion
	}
	recAuthority, recService, recMethod, recScheme := extractResendGRPCStartFields(sendStart)
	if plan.service == "" {
		plan.service = recService
	}
	if plan.method == "" {
		plan.method = recMethod
	}
	authority = recAuthority
	scheme = recScheme
	// USK-920: when the recorded Flow's URL did not carry a scheme (legacy
	// rows pre-dating the pseudo-header projection), fall back to the
	// stream-level handshake transport. Stream.Scheme is "https" / "http"
	// / "tcp" per types.go; only the first two are meaningful to gRPC.
	//
	// USK-1056: this fallback is NOT a second, independent source —
	// createStream sets Stream.Scheme from the same client-declared
	// GRPCStartMessage.Scheme — so it inherits the same untrusted
	// provenance and is reconciled by the same ground-truth check.
	if scheme == "" && stream.Scheme != "" {
		if s := strings.ToLower(stream.Scheme); s == "http" || s == "https" {
			scheme = s
		}
	}
	meta = flowMapToKeyValues(sendStart.Headers)
	// USK-1462: the Layers strip grpc-encoding / grpc-accept-encoding from
	// the Start metadata, so Flow.Headers never carries them. RecordStep
	// (projectGRPCStart, USK-1452) keeps them in Flow.Metadata instead.
	// Both come from the Send Start: they are the request's own headers.
	encoding = sendStart.Metadata["grpc_encoding"]
	accept = splitAndTrimComma(sendStart.Metadata["grpc_accept_encoding"])
	// USK-1455: the content-type is likewise kept out of Flow.Headers and
	// recorded as grpc_content_type. Taken verbatim from the Send Start
	// (the request's own header, not the response's); absent → the
	// default applied by buildResendGRPCStartEnvelope.
	if plan.contentType == "" {
		plan.contentType = sendStart.Metadata["grpc_content_type"]
	}
	return authority, scheme, meta, encoding, accept, nil
}

// finalizeResendGRPCAuthorityScheme defaults scheme to https, fills
// authority from target_addr when no recovered URL is available, and
// rejects malformed RPCs lacking service/method.
func finalizeResendGRPCAuthorityScheme(input *resendGRPCInput, plan *resendGRPCPlan, authority, scheme string) (string, string, error) {
	if scheme == "" {
		scheme = "https"
	}
	if authority == "" && input.TargetAddr != "" {
		authority = input.TargetAddr
	}
	if authority == "" {
		return "", "", errors.New("resend_grpc: authority is empty (no recovered URL and no target_addr)")
	}
	if plan.service == "" || plan.method == "" {
		return "", "", errors.New("resend_grpc: service and method are required (recovered RPC was malformed; pass overrides)")
	}
	return authority, scheme, nil
}

// extractResendGRPCStartFields pulls (authority, service, method, scheme)
// from the recorded Send-direction GRPCStart Flow. URL.Path is "/S/M";
// authority is URL.Host; scheme is URL.Scheme (mapped from h2 vs h2c).
// Empty-tolerant — any missing field surfaces as "" and the caller's
// validation requires the user to supply a non-empty override.
//
// USK-920: Flow.URL is the primary source (populated by record_step.go
// projectGRPCStart now that GRPCStartMessage carries the pseudo-headers).
// For flows recorded before USK-920 (where Flow.URL is nil but the
// projection wrote grpc_service / grpc_method into Flow.Metadata), the
// helper falls back to Metadata so already-recorded flows also recover
// service / method without a manual override. Authority and scheme remain
// recoverable only via URL — for true legacy rows the caller still needs
// target_addr / scheme, which is acceptable because the breaking change
// (listener-captured flows after USK-911~917) lands together with this
// fix.
func extractResendGRPCStartFields(f *flow.Flow) (authority, service, method, scheme string) {
	if f == nil {
		return "", "", "", ""
	}
	if f.URL != nil {
		authority = f.URL.Host
		scheme = f.URL.Scheme
		parts := strings.SplitN(strings.TrimPrefix(envelope.WirePath(f.URL), "/"), "/", 2)
		if len(parts) == 2 {
			service = parts[0]
			method = parts[1]
		}
	}
	// Metadata fallback for legacy flows: projectGRPCStart writes
	// grpc_service / grpc_method unconditionally (see record_step.go), so
	// flows recorded before USK-920 still carry the RPC identity even
	// when the URL projection was missing.
	if service == "" {
		service = f.Metadata["grpc_service"]
	}
	if method == "" {
		method = f.Metadata["grpc_method"]
	}
	return authority, service, method, scheme
}

// loadResendGRPCFlows fetches the Stream and the Send-side / Receive-side
// GRPCStart Flows. The Receive Flow is allowed to be missing (a request
// that never got a response is still resendable).
//
// USK-930: requests flow.WireLevelSemantic explicitly on every GetFlows
// call. The MCP query boundary defaults to semantic (USK-921) but the
// flow.Store layer returns rows of every wire_level when the predicate
// is empty (intentional backward compatibility), so the resend helpers
// must opt in for the semantic-only projection to skip overlay rows
// (h2-frame / grpc-lpm-frame). Under that opt-in, the first Send Flow IS
// the GRPCStart envelope per the RecordStep projection invariant
// (projectGRPCStart writes Start first, then Data*, optionally End).
func (s *Server) loadResendGRPCFlows(ctx context.Context, flowID string) (*flow.Stream, *flow.Flow, *flow.Flow, error) {
	if s.flowStore.store == nil {
		return nil, nil, nil, errors.New("resend_grpc: flow store is not initialized")
	}
	stream, err := s.flowStore.store.GetStream(ctx, flowID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resend_grpc: get stream %s: %w", flowID, err)
	}
	sendFlows, err := s.flowStore.store.GetFlows(ctx, flowID, flow.FlowListOptions{Direction: "send", WireLevel: flow.WireLevelSemantic})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resend_grpc: get send flows %s: %w", flowID, err)
	}
	if len(sendFlows) == 0 {
		return nil, nil, nil, fmt.Errorf("resend_grpc: stream %s has no send-direction flows", flowID)
	}
	recvFlows, err := s.flowStore.store.GetFlows(ctx, flowID, flow.FlowListOptions{Direction: "receive", WireLevel: flow.WireLevelSemantic})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resend_grpc: get receive flows %s: %w", flowID, err)
	}
	return stream, pickGRPCStartFlow(sendFlows), pickGRPCStartFlow(recvFlows), nil
}

// pickGRPCStartFlow returns the first Flow in flows, which the
// projection-ordered semantic stream guarantees to be the GRPCStart
// envelope when callers pass FlowListOptions{WireLevel:
// flow.WireLevelSemantic} (RecordStep.projectGRPCStart writes Start
// first, then Data*, optionally End — see internal/pipeline/record_step.go).
// Returns nil when flows is empty.
//
// Historical context: USK-920 introduced a defensive
// Metadata["grpc_event"]=="start" scan to work around per-frame
// wire_level overlay rows (h2-frame / grpc-lpm-frame) that were
// interleaved at the Store layer. USK-921 made semantic the MCP-default
// filter, and USK-930 lifted explicit semantic to callers below the
// MCP boundary, so this wrapper became a one-liner. The wrapper is
// retained (rather than inlined) as the single contract surface so
// future overlay additions only need a single audit point.
func pickGRPCStartFlow(flows []*flow.Flow) *flow.Flow {
	if len(flows) == 0 {
		return nil
	}
	return flows[0]
}

// splitAndTrimComma splits on commas and trims whitespace from each
// element, dropping empty strings. Used to parse the recorded
// grpc_accept_encoding value from the Send Start Flow.Metadata (the raw
// wire header value, or the parsed list joined with ","). Returns nil for
// an empty input.
func splitAndTrimComma(s string) []string {
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	res := make([]string, len(out))
	copy(res, out)
	return res
}

// resolveResendGRPCDialTarget produces the (host:port, sni) pair for the
// upstream connection. authority may be host:port or just host; an
// authority resolveDialAuthority refuses (USK-1264) is an error before
// any dial.
func resolveResendGRPCDialTarget(authority string, useTLS bool) (addr, sni string, err error) {
	addr, sni, err = resolveDialAuthority(authority, useTLS)
	if err != nil {
		return "", "", fmt.Errorf("resend_grpc: %w", err)
	}
	return addr, sni, nil
}

// resendGRPCCanonicalURL builds the canonical *url.URL used for scope
// and safety checks. Path is "/Service/Method". Built directly from
// validated fields (no String → Parse round-trip — CWE-918 lesson from
// USK-672).
func resendGRPCCanonicalURL(scheme, authority, service, method string) *url.URL {
	// USK-1139: "/Service/Method" is the :path sent on the wire.
	return envelope.URLFromWirePath(scheme, authority, "/"+service+"/"+method, "")
}

// populateResendGRPCMessages decodes each message's payload per
// body_encoding, enforces the per-message size cap, and rejects
// compressed=true on any message when the resolved Encoding is empty
// (the Layer's Send path treats Compressed=true with no encoding as
// passthrough — useful for fuzzing but a footgun for diagnostic resend).
//
// USK-922: body_encoding="proto-schemaless-json" routes the payload
// through internal/encoding/protobuf.Encode to produce the proto wire bytes
// the gRPC Layer will LPM-frame. The size cap is enforced AFTER encoding so
// a small JSON input that expands to a huge proto payload still trips the
// cap (JSON-amplification guard).
//
// USK-923: body_encoding="proto-json" routes the payload through
// protoschema.Encode using the registered schema for plan.service /
// plan.method. The schema lookup is hard-errored when no entry is
// registered (the AI agent must call grpc_schema register first).
func (s *Server) populateResendGRPCMessages(input *resendGRPCInput, plan *resendGRPCPlan) error {
	// Look up the input MessageDescriptor up-front so proto-json messages
	// resolve against the same descriptor for every entry in the array.
	// nil-receiver-safe when no proto-json entry is present.
	var inputDesc = s.resolveResendGRPCInputDesc(plan, input)

	plan.messages = make([]resendGRPCDataPlan, 0, len(input.Messages))
	for i, m := range input.Messages {
		decoded, err := s.decodeResendGRPCPayload(m.Payload, m.BodyEncoding, i, plan, inputDesc)
		if err != nil {
			return err
		}
		if len(decoded) > maxResendGRPCPayload {
			return fmt.Errorf("messages[%d]: payload too large: %d > %d", i, len(decoded), maxResendGRPCPayload)
		}
		if m.Compressed && plan.encoding == "" {
			return fmt.Errorf("messages[%d]: compressed=true requires encoding to be set (identity or gzip)", i)
		}
		// USK-1462: an encoding recovered from the recorded flow is
		// forwarded verbatim, so it may name a codec the gRPC Layer
		// cannot compress with. Reject that here, before the Start
		// HEADERS go upstream, instead of failing inside the Layer.
		// The Layer lowercases and trims the value before picking a
		// codec, so compare the same way; the value sent stays verbatim.
		if codec := strings.ToLower(strings.TrimSpace(plan.encoding)); m.Compressed && codec != "identity" && codec != "gzip" {
			return fmt.Errorf("messages[%d]: compressed=true is not supported with grpc-encoding %q (only identity or gzip); pass encoding to override the recorded value, or set compressed=false", i, plan.encoding)
		}
		entry := resendGRPCDataPlan{
			payload:      decoded,
			compressed:   m.Compressed,
			bodyEncoding: m.BodyEncoding,
		}
		// Preserve the proto-schemaless-json source string so fuzz_grpc can
		// mutate individual proto fields by JSON path without re-decoding
		// the raw bytes (USK-925). Stored verbatim — re-encoding is the
		// caller's responsibility.
		if m.BodyEncoding == "proto-schemaless-json" {
			entry.jsonPayload = m.Payload
		}
		plan.messages = append(plan.messages, entry)
	}
	return nil
}

// resolveResendGRPCInputDesc returns the input MessageDescriptor for
// the resend's (plan.service, plan.method). Returns nil when no
// proto-json message is in the input (so we don't fail an unrelated
// resend just because no schema is registered).
func (s *Server) resolveResendGRPCInputDesc(plan *resendGRPCPlan, input *resendGRPCInput) *protoschema.MethodSpec {
	wantSchema := false
	for _, m := range input.Messages {
		if m.BodyEncoding == "proto-json" {
			wantSchema = true
			break
		}
	}
	if !wantSchema {
		return nil
	}
	if s == nil {
		return nil
	}
	return s.lookupGRPCSchema(plan.service, plan.method)
}

// decodeResendGRPCPayload converts the per-message payload string to the
// raw proto bytes the gRPC Layer will LPM-frame. body_encoding "text" and
// "base64" pass through decodeBodyEncoded; "proto-schemaless-json"
// re-encodes via internal/encoding/protobuf.Encode (USK-922);
// "proto-json" re-encodes via protoschema.Encode using the registered
// schema for plan.service / plan.method (USK-923).
func (s *Server) decodeResendGRPCPayload(payload, bodyEncoding string, index int, plan *resendGRPCPlan, spec *protoschema.MethodSpec) ([]byte, error) {
	switch bodyEncoding {
	case "proto-schemaless-json":
		encoded, err := protobuf.Encode(payload)
		if err != nil {
			return nil, fmt.Errorf("messages[%d]: invalid proto-schemaless-json: %w", index, err)
		}
		return encoded, nil
	case "proto-json":
		if spec == nil || spec.InputDesc == nil {
			return nil, fmt.Errorf("messages[%d]: body_encoding=proto-json requires a registered schema for service=%q method=%q (register one via the grpc_schema tool)", index, plan.service, plan.method)
		}
		encoded, err := protoschema.Encode(payload, spec.InputDesc)
		if err != nil {
			return nil, fmt.Errorf("messages[%d]: invalid proto-json: %w", index, err)
		}
		return encoded, nil
	}
	return decodeBodyEncoded(payload, bodyEncoding, fmt.Sprintf("messages[%d].payload", index))
}

// concatResendGRPCPayloads returns the concatenation of every plan
// message's payload bytes. Used as the safety filter input — cheap
// approximation (the wire form is per-LPM, but the safety patterns
// match plain text irrespective of LPM framing).
func concatResendGRPCPayloads(plan *resendGRPCPlan) []byte {
	total := 0
	for _, m := range plan.messages {
		total += len(m.payload)
	}
	if total == 0 {
		return nil
	}
	out := make([]byte, 0, total)
	for _, m := range plan.messages {
		out = append(out, m.payload...)
	}
	return out
}

// checkResendGRPCScope enforces TargetScope rules on both the canonical
// RPC URL and (when target_addr redirects the dial) the override
// target. Both must pass; an override that bypasses scope is rejected
// even when the canonical authority is in-scope.
//
// USK-1061: the override leg reads plan.scheme, not plan.useTLS. It used
// to derive "https"/"" from useTLS, and the blank made every
// `schemes`-bearing rule stop matching there — a plaintext-scoped deny
// no-opped (bypass), a plaintext-scoped allow false-blocked. Three
// reasons plan.scheme is the right source rather than a repaired
// useTLS mapping:
//
//  1. The canonical leg already matches on plan.scheme (via
//     canonicalURL). Two legs of one check disagreeing on the scheme
//     axis is incoherent regardless of which value is "better".
//  2. USK-1056's acceptance criterion is "never derive scheme from
//     useTLS, and never rewrite scheme from useTLS" (see plan.scheme's
//     doc). Reading useTLS at this seam is deriving it.
//  3. plan.scheme is what `test_target` and the recorded flow both
//     show, so it is the value an operator can predict a verdict from.
//
// The two agree everywhere except the observed-TLS-upgrade path in
// applyResendGRPCDialGroundTruth (scheme stays "http", useTLS flips to
// true); neither is fail-safe there, so precedent decides. plan.scheme
// is never empty — finalizeResendGRPCAuthorityScheme defaults it to
// "https" — and is already lowercased by resolveResendGRPCStart, but
// the recovered-from-flow value bypasses that ToLower, so lowercase
// here as CheckURL does on the canonical leg.
//
// Both legs read resendGRPCScopeScheme, not plan.scheme directly — see
// that function for why the value has to be clamped into the scope
// engine's vocabulary before it is matched against a rule.
func (s *Server) checkResendGRPCScope(plan *resendGRPCPlan) error {
	scopeScheme := resendGRPCScopeScheme(plan)
	canonical := plan.canonicalURL
	if canonical != nil && canonical.Scheme != scopeScheme {
		clamped := *canonical
		clamped.Scheme = scopeScheme
		canonical = &clamped
	}
	if err := s.checkTargetScopeURL(canonical); err != nil {
		return err
	}
	if plan.dialAddr != plan.canonicalURL.Host {
		if err := s.checkTargetScopeAddr(scopeScheme, plan.dialAddr); err != nil {
			return err
		}
	}
	return nil
}

// resendGRPCScopeScheme clamps plan.scheme into the TargetScope `schemes`
// vocabulary, for the scope check only. Never returns anything but "http"
// or "https".
//
// USK-1061 (review round 1): plan.scheme is unconstrained on the flow_id
// path. extractResendGRPCStartFields reads Flow.URL.Scheme with no
// allowlist, and that value is the client-declared `:scheme` pseudo-header —
// attacker-controlled. The asymmetry is visible in this file: the USK-920
// Stream.Scheme fallback in resolveResendGRPCStart *is* allowlisted to
// {http, https}; its primary source is not. validateResendGRPCStringFields
// covers only the user-supplied override.
//
// Passing an out-of-vocabulary value straight through would matter here
// specifically because of the applyResendGRPCDialGroundTruth upgrade path
// (input.Scheme == "" && !plan.useTLS && plan.observedUpstreamTLSVersion !=
// ""): the dial becomes TLS while plan.scheme stays at the recorded value,
// so the override leg — which before USK-1061 derived "https" from useTLS
// and did match a `schemes: ["https"]` deny — would start passing e.g.
// "gopher" and match nothing at all. Turning a matching deny into a
// never-matching one is a deny-direction weakening, and it is not covered by
// the http-vs-https reasoning above: where the value is inside the
// vocabulary "neither is fail-safe" is a fair call, but where it is outside
// it entirely, "no rule can ever match" is not defensible in either list.
//
// The clamp lives at this seam rather than on plan.scheme itself because
// plan.scheme is a *wire* value: USK-1056's acceptance criterion is that it
// is never derived from or rewritten by useTLS, and reproducing the recorded
// `:scheme` byte-for-byte on the resent HEADERS frame is the point of the
// tool. Rewriting it would also change what the recorded resend Flow shows.
// Only the policy predicate is normalized; the bytes are not touched.
//
// An in-vocabulary plan.scheme always wins over useTLS, which is what keeps
// the USK-1056 divergence case (scheme "http" + useTLS true) pinned to
// "http". useTLS is consulted only when plan.scheme carries no usable
// answer, and there it is the transport the socket will actually use.
func resendGRPCScopeScheme(plan *resendGRPCPlan) string {
	switch s := strings.ToLower(plan.scheme); s {
	case "http", "https":
		return s
	}
	if plan.useTLS {
		return "https"
	}
	return "http"
}

// buildResendGRPCEncoderRegistry constructs the WireEncoderRegistry
// shared between PluginStepPost and RecordStep for the resend pipeline.
// The gRPC EncodeWireBytes is the only encoder needed; it returns
// (nil, nil) fail-soft for Start and End (HPACK lives in the HTTP/2
// layer, not regenerable in isolation) and for Compressed=true Data
// (encoding lives on per-channel directionState). RecordStep preserves
// the original Raw on fail-soft per the USK-666 contract. The gRPC
// raw-wins policy refuses a plugin msg["raw"] on Start/End (HPACK header
// blocks) and honours it on Data (RFC-001 §9.3 D4).
func buildResendGRPCEncoderRegistry() *pipeline.WireEncoderRegistry {
	encoders := pipeline.NewWireEncoderRegistry()
	encoders.Register(envelope.ProtocolGRPC, grpclayer.EncodeWireBytes)
	encoders.RegisterRawWinsPolicy(envelope.ProtocolGRPC, grpclayer.RawWinsSupported)
	return encoders
}

// buildResendGRPCPipeline constructs the resend Pipeline:
//
//	PluginStepPost → RecordStep
//
// PluginStepPre and InterceptStep are intentionally absent (RFC §9.3 D1
// resend bypass). HostScope and Safety are handled at the handler level
// before the envelope reaches the pipeline.
func (s *Server) buildResendGRPCPipeline(encoders *pipeline.WireEncoderRegistry) *pipeline.Pipeline {
	steps := []pipeline.Step{
		// USK-818: BudgetStep at position #1 — only the GRPCStartMessage
		// Send counts (BudgetStep filters mid-stream Data/End). On Drop
		// runResendGRPCDispatch writes a state="error" + blocked_by="budget"
		// audit Stream.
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

// runResendGRPCDispatch dials, opens an HTTP/2 stream, wraps in the gRPC
// Layer, runs each request envelope (Start → Data* → optional End) through
// the resend pipeline + Channel.Send, then reads response envelopes until
// GRPCEnd OR Channel close OR ctx timeout. Each response envelope is
// pinned to the resend StreamID + an incrementing receive Sequence and
// run through the pipeline.
//
// endEnv is nil when the stream terminated without a trailer HEADERS
// frame — callers surface this in the result as "end omitted" and may
// inspect the Channel's terminal Err() via the Layer.
//
// When the Start envelope's pipeline pass returns Respond (plugin custom
// response) the custom End is returned as endEnv without a dial. A plugin
// Drop / Respond on the Start is recorded by the pipeline itself
// (USK-1393), so plan.streamID names a Stream on every path.
//
// origin is the caller's flow.Origin (flow.OriginResend from resend_grpc,
// flow.OriginFuzz from fuzz_grpc). It stamps the budget audit Stream left
// when BudgetStep drops the Start envelope, so it must match the
// WithOrigin value of the caller's pipeline.
func (s *Server) runResendGRPCDispatch(ctx context.Context, plan *resendGRPCPlan, p *pipeline.Pipeline, origin flow.Origin) (endEnv *envelope.Envelope, recvData []*envelope.Envelope, recvStartMeta []envelope.KeyValue, err error) {
	if p == nil {
		return nil, nil, nil, errors.New("resend pipeline is nil")
	}

	startEnv := buildResendGRPCStartEnvelope(plan)
	// USK-818: pin StreamID before pipe.Run so the budget audit Stream
	// (recorded inside recordBudgetBlockedStream on Drop) lines up with
	// the streamID the rest of the resend run would have used.
	startEnv.StreamID = plan.streamID
	// USK-1454: the send rows record what goes on the wire; one encoder
	// carries the call's HPACK state from the Start to the End.
	sendRaw := grpclayer.NewSendRawEncoder()
	fillResendGRPCSendRaw(ctx, sendRaw, startEnv)
	postStart, action, custom, blockedBy := p.RunWithBlockedBy(ctx, startEnv)
	switch action {
	case pipeline.Drop:
		return nil, nil, nil, s.resendSendDropError(ctx, postStart, plan.streamID, blockedBy, origin)
	case pipeline.Respond:
		if custom == nil {
			return nil, nil, nil, errors.New("pipeline returned Respond with nil response envelope")
		}
		// Synthesise a result shape: the custom response is the End
		// envelope from the caller's perspective (the pipeline already
		// recorded it). No data envelopes; no real receive metadata.
		return custom, nil, nil, nil
	}

	return s.exchangeResendGRPC(ctx, plan, p, postStart, sendRaw)
}

// exchangeResendGRPC is the wire half of runResendGRPCDispatch: it dials,
// sends the pipeline-processed Start envelope and the request Data / End
// envelopes, and reads the response envelopes.
func (s *Server) exchangeResendGRPC(ctx context.Context, plan *resendGRPCPlan, p *pipeline.Pipeline, postStart *envelope.Envelope, sendRaw *grpclayer.SendRawEncoder) (*envelope.Envelope, []*envelope.Envelope, []envelope.KeyValue, error) {
	conn, err := dialResendGRPCUpstream(ctx, s.connector.tlsTransport, plan.dialAddr, plan.useTLS, plan.sni)
	if err != nil {
		return nil, nil, nil, err
	}

	// SETTINGS_MAX_HEADER_LIST_SIZE = 1 MiB. The default (0) is honored by
	// strict peers (notably google.golang.org/grpc) as "0 bytes allowed",
	// which RST_STREAMs every HEADERS frame the upstream sends back. The
	// 1 MiB ceiling matches the value the layer/grpc e2e harness uses to
	// negotiate with grpc-go and bounds memory exposure on response HEADERS
	// (CWE-770 envelope).
	initialSettings := http2.DefaultSettings()
	initialSettings.MaxHeaderListSize = 1 << 20
	l, err := http2.New(conn, "", http2.ClientRole,
		http2.WithEnvelopeContext(envelope.EnvelopeContext{
			ConnID: plan.connID,
		}),
		http2.WithInitialSettings(initialSettings),
	)
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("http2 layer: %w", err)
	}
	defer l.Close()

	innerCh, err := l.OpenStream(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open stream: %w", err)
	}

	// Synthetic firstHeaders=nil: triggers D5 discard so the wrapper's
	// first Next() reads a real envelope from the inner H2 channel
	// (i.e., the response HEADERS frame the upstream sends back).
	ch := grpclayer.Wrap(innerCh, nil, grpclayer.RoleClient)

	// Send Start envelope. Pin StreamID before the wire goes out so
	// receive-side rewriting stays consistent.
	postStart.StreamID = plan.streamID
	if err := ch.Send(ctx, postStart); err != nil {
		return nil, nil, nil, fmt.Errorf("upstream send Start: %w", err)
	}

	if err := sendResendGRPCDataAndEnd(ctx, plan, ch, p, sendRaw); err != nil {
		return nil, nil, nil, err
	}

	endEnv, recvData, recvStartMeta, err := receiveResendGRPCResponses(ctx, plan, ch, p)
	if err != nil {
		return nil, nil, nil, err
	}
	return endEnv, recvData, recvStartMeta, nil
}

// sendResendGRPCDataAndEnd sends each Data envelope (with EndStream on
// the last when no trailer is supplied) and the optional End envelope.
// Each envelope is run through the pipeline first (so PluginStepPost
// fires per envelope and RecordStep records each Send Flow).
func sendResendGRPCDataAndEnd(ctx context.Context, plan *resendGRPCPlan, ch layer.Channel, p *pipeline.Pipeline, sendRaw *grpclayer.SendRawEncoder) error {
	wantTrailer := plan.trailerMetadata != nil
	for i, m := range plan.messages {
		envData := buildResendGRPCDataEnvelope(plan, i, m)
		if !wantTrailer && i == len(plan.messages)-1 {
			envData.Message.(*envelope.GRPCDataMessage).EndStream = true
		}
		fillResendGRPCSendRaw(ctx, sendRaw, envData)
		postData, action, _ := p.Run(ctx, envData)
		// Drop / Respond on mid-stream Data: the surface table rejects
		// these on ("grpc","on_data") so PluginStepPost's dispatcher
		// already fail-softed them. The action returned to us is
		// effectively Continue. Handle defensively in case future
		// refactors loosen the surface.
		if action == pipeline.Drop {
			return fmt.Errorf("messages[%d] dropped by pipeline (mid-stream drop is not supported)", i)
		}
		postData.StreamID = plan.streamID
		if err := ch.Send(ctx, postData); err != nil {
			return fmt.Errorf("upstream send Data[%d]: %w", i, err)
		}
	}
	if !wantTrailer {
		return nil
	}
	envEnd := buildResendGRPCEndEnvelope(plan)
	fillResendGRPCSendRaw(ctx, sendRaw, envEnd)
	postEnd, action, _ := p.Run(ctx, envEnd)
	if action == pipeline.Drop {
		return errors.New("trailer envelope dropped by pipeline")
	}
	postEnd.StreamID = plan.streamID
	if err := ch.Send(ctx, postEnd); err != nil {
		return fmt.Errorf("upstream send End: %w", err)
	}
	return nil
}

// receiveResendGRPCResponses reads response envelopes until a
// GRPCEndMessage is observed OR the channel terminates. Each envelope
// is pinned to the resend StreamID + a per-direction monotonic Sequence
// (independent of the layer-internal counter — schema v8
// UNIQUE(stream_id, sequence, direction) makes this safe) and run
// through the pipeline. Drop / Respond on receive side is intentionally
// ignored (mirror resend_ws): the diagnostic caller sees what the
// upstream actually sent.
func receiveResendGRPCResponses(ctx context.Context, plan *resendGRPCPlan, ch layer.Channel, p *pipeline.Pipeline) (*envelope.Envelope, []*envelope.Envelope, []envelope.KeyValue, error) {
	var (
		endEnv    *envelope.Envelope
		recvData  []*envelope.Envelope
		startMeta []envelope.KeyValue
		recvSeq   int
	)
	for {
		respEnv, err := ch.Next(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return endEnv, recvData, startMeta, nil
			}
			// Non-EOF error: surface what we collected so far plus the
			// error so the diagnostic caller can correlate via tag.
			if endEnv == nil && len(recvData) == 0 {
				return nil, nil, nil, fmt.Errorf("upstream receive: %w", err)
			}
			slog.WarnContext(ctx, "resend_grpc: stream terminated abnormally; returning partial results",
				"stream_id", plan.streamID,
				"error", err,
			)
			return endEnv, recvData, startMeta, nil
		}
		respEnv.StreamID = plan.streamID
		respEnv.Sequence = recvSeq
		recvSeq++

		respEnv, _, _ = p.Run(ctx, respEnv)

		switch m := respEnv.Message.(type) {
		case *envelope.GRPCStartMessage:
			startMeta = append([]envelope.KeyValue(nil), m.Metadata...)
		case *envelope.GRPCDataMessage:
			recvData = append(recvData, respEnv)
		case *envelope.GRPCEndMessage:
			endEnv = respEnv
			return endEnv, recvData, startMeta, nil
		}
	}
}

// defaultResendGRPCContentType is the content-type sent when neither the
// caller nor the recorded flow supplies one.
const defaultResendGRPCContentType = "application/grpc+proto"

// buildResendGRPCStartEnvelope synthesises the Send-side GRPCStart
// envelope. Service / Method / Metadata / Encoding / AcceptEncoding /
// ContentType are resolved from the plan (the gRPC Layer's sendStart emits
// ContentType as the content-type header). plan.contentType carries the
// user input or the recorded value verbatim (USK-1455); only when both are
// absent does it fall back to defaultResendGRPCContentType. The default
// lives here, not in plan resolution, so every plan — including the
// fuzz_grpc variant clones — gets it.
//
// USK-1051: Authority / Scheme must be set on the message, not left to the
// Layer. The gRPC Layer derives the :authority / :scheme pseudo-headers
// from the GRPCStartMessage overlay alone (there is no Context.TargetHost
// fallback by design), and this synthetic envelope's Context carries only
// a ConnID. Without these two fields the HEADERS frame would go out with
// no :authority at all, which gRPC servers reject with codes.Internal
// ("no host or :authority header present") since grpc-go 1.83.2.
//
// fuzz_grpc shares this builder via cloneFuzzGRPCPlan (a by-value struct
// copy), so both tools are covered here.
func buildResendGRPCStartEnvelope(plan *resendGRPCPlan) *envelope.Envelope {
	msg := &envelope.GRPCStartMessage{
		Service:        plan.service,
		Method:         plan.method,
		Authority:      plan.authority,
		Scheme:         plan.scheme,
		Metadata:       plan.metadata,
		Encoding:       plan.encoding,
		AcceptEncoding: plan.acceptEncoding,
		ContentType:    plan.contentType,
	}
	if msg.ContentType == "" {
		msg.ContentType = defaultResendGRPCContentType
	}
	return &envelope.Envelope{
		StreamID:  plan.streamID,
		FlowID:    uuid.NewString(),
		Sequence:  0,
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPC,
		Message:   msg,
		Context: envelope.EnvelopeContext{
			ConnID: plan.connID,
		},
	}
}

// buildResendGRPCDataEnvelope synthesises one Send-side GRPCData
// envelope. WireLength is derived from len(payload) — the Layer's
// sendData rebuilds the LPM prefix from the same value.
func buildResendGRPCDataEnvelope(plan *resendGRPCPlan, index int, m resendGRPCDataPlan) *envelope.Envelope {
	return &envelope.Envelope{
		StreamID:  plan.streamID,
		FlowID:    uuid.NewString(),
		Sequence:  index + 1,
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPC,
		Message: &envelope.GRPCDataMessage{
			Service:    plan.service,
			Method:     plan.method,
			Compressed: m.compressed,
			WireLength: uint32(len(m.payload)),
			Payload:    m.payload,
		},
		Context: envelope.EnvelopeContext{
			ConnID: plan.connID,
		},
	}
}

// buildResendGRPCEndEnvelope synthesises the Send-side GRPCEnd envelope
// when trailer_metadata is supplied. Status defaults to 0 (OK); callers
// that want non-zero status must encode it via grpc-status in the
// trailer_metadata directly (mirrors the Layer's parse-by-name path).
func buildResendGRPCEndEnvelope(plan *resendGRPCPlan) *envelope.Envelope {
	msg := &envelope.GRPCEndMessage{
		Trailers: plan.trailerMetadata,
	}
	return &envelope.Envelope{
		StreamID:  plan.streamID,
		FlowID:    uuid.NewString(),
		Sequence:  len(plan.messages) + 1,
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPC,
		Message:   msg,
		Context: envelope.EnvelopeContext{
			ConnID: plan.connID,
		},
	}
}

// dialResendGRPCUpstream dials addr (TLS-upgraded for scheme=https with
// ALPN h2). Returns a connection owned by the caller.
func dialResendGRPCUpstream(ctx context.Context, transport httputilpkg.TLSTransport, addr string, useTLS bool, sni string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: defaultReplayTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	if useTLS {
		if transport == nil {
			_ = conn.Close()
			return nil, errors.New("resend_grpc: TLS upstream requires a configured TLSTransport")
		}
		tlsConn, _, tlsErr := transport.TLSConnect(ctx, conn, sni)
		if tlsErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("tls handshake %s: %w", sni, tlsErr)
		}
		conn = tlsConn
	}
	return conn, nil
}

// formatResendGRPCResult turns the collected response envelopes into
// the wire-shape MCP result. SafetyFilter output masking is applied to
// each Data payload (body-target rules) and to the start metadata and
// trailers (header-target rules, order and casing preserved — the same
// projection query uses for gRPC metadata) before they leave the proxy
// boundary; the unmasked variant is on disk via RecordStep. End.Message
// (grpc-message) is returned as received, as in query.
func (s *Server) formatResendGRPCResult(streamID string, startMeta []envelope.KeyValue, dataEnvs []*envelope.Envelope, endEnv *envelope.Envelope, tag string, duration time.Duration) *resendGRPCResult {
	result := &resendGRPCResult{
		StreamID:      streamID,
		StartMetadata: s.filterOutputHeaderKVs(startMeta),
		DurationMs:    duration.Milliseconds(),
		Tag:           tag,
	}
	result.Messages = make([]resendGRPCDataResult, 0, len(dataEnvs))
	for _, env := range dataEnvs {
		msg, ok := env.Message.(*envelope.GRPCDataMessage)
		if !ok {
			continue
		}
		masked := s.filterOutputBody(msg.Payload)
		payload, encoding := encodeResendGRPCPayload(masked)
		result.Messages = append(result.Messages, resendGRPCDataResult{
			Payload:         payload,
			PayloadEncoding: encoding,
			Compressed:      msg.Compressed,
		})
	}
	if endEnv != nil {
		if endMsg, ok := endEnv.Message.(*envelope.GRPCEndMessage); ok {
			result.End = &resendGRPCEndResult{
				Status:   endMsg.Status,
				Message:  endMsg.Message,
				Trailers: s.filterOutputHeaderKVs(endMsg.Trailers),
			}
		}
	}
	return result
}

// collectResendGRPCUnknownFieldWarnings returns the non-fatal warning
// list when a proto-json body_encoding message in the resend input would
// drop bytes during round-trip. Inspects the source flow's send-direction
// data envelopes against the registered schema; non-empty UnknownFields()
// produces one warning per data flow that has unknowns.
//
// Returns nil when the resend is from-scratch (no FlowID supplied), when
// no proto-json message is present, or when no schema is registered.
func (s *Server) collectResendGRPCUnknownFieldWarnings(ctx context.Context, input *resendGRPCInput, plan *resendGRPCPlan) []string {
	if !resendGRPCWantsProtoJSON(input) {
		return nil
	}
	if s == nil || s.flowStore.store == nil {
		return nil
	}
	spec := s.lookupGRPCSchema(plan.service, plan.method)
	if spec == nil || spec.InputDesc == nil {
		return nil
	}
	// USK-930: pass explicit semantic so we only inspect canonical L7 Data
	// envelopes against the schema, skipping wire-level overlay rows
	// (h2-frame / grpc-lpm-frame).
	sendFlows, err := s.flowStore.store.GetFlows(ctx, input.FlowID, flow.FlowListOptions{Direction: "send", WireLevel: flow.WireLevelSemantic})
	if err != nil || len(sendFlows) == 0 {
		return nil
	}
	return buildUnknownFieldWarnings(sendFlows, spec)
}

// resendGRPCWantsProtoJSON reports whether the resend input requires a
// schema lookup. True when FlowID is non-empty AND at least one message
// uses body_encoding="proto-json". From-scratch resends and pure
// schemaless / base64 / text bodies skip the unknown-field probe.
func resendGRPCWantsProtoJSON(input *resendGRPCInput) bool {
	if input.FlowID == "" {
		return false
	}
	for _, m := range input.Messages {
		if m.BodyEncoding == "proto-json" {
			return true
		}
	}
	return false
}

// buildUnknownFieldWarnings inspects each data-direction flow in
// sendFlows for fields outside the registered schema and returns one
// human-readable warning per offending flow.
func buildUnknownFieldWarnings(sendFlows []*flow.Flow, spec *protoschema.MethodSpec) []string {
	var warnings []string
	for i, fl := range sendFlows {
		if fl == nil || len(fl.Body) == 0 {
			continue
		}
		// Only inspect data envelopes — Start (headers-only) carries no
		// proto body. record_step.go stamps grpc_event=data.
		if fl.Metadata == nil || fl.Metadata["grpc_event"] != "data" {
			continue
		}
		if protoschema.HasUnknownFields(fl.Body, spec.InputDesc) {
			warnings = append(warnings,
				fmt.Sprintf("source flow message %d carries fields not in the registered schema; proto-json round-trip will drop those bytes — consider body_encoding=base64 or proto-schemaless-json for lossless preservation",
					i))
		}
	}
	return warnings
}

// encodeResendGRPCPayload returns the payload string and its declared
// encoding. UTF-8-clean payloads report as text; otherwise base64. Empty
// payloads always report "text" so the schema stays consistent.
func encodeResendGRPCPayload(payload []byte) (string, string) {
	if len(payload) == 0 {
		return "", "text"
	}
	if utf8.Valid(payload) {
		return string(payload), "text"
	}
	return base64.StdEncoding.EncodeToString(payload), "base64"
}
