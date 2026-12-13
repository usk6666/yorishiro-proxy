package envelope

import (
	"strconv"
	"strings"
	"time"
)

// gRPC (native, over HTTP/2) LPM framing anomalies (USK-1254). Both are
// attached to GRPCDataMessage.Anomalies on a wire_level=grpc-lpm-frame
// overlay envelope that records the bytes of an LPM the reassembler could
// not complete. The stream itself still terminates with a
// *layer.StreamError; the anomaly row exists so the partial LPM bytes are
// recorded alongside a structured tag (MITM Principle #5). They are
// distinct from the gRPC-Web AnomalyMalformedGRPCWebLPM, which marks a
// whole-body parse failure on the gRPC-Web Layer.
const (
	// AnomalyGRPCLPMTooLarge marks an LPM whose declared length exceeds
	// the per-Channel message-size cap. Raw carries the 5 observed prefix
	// bytes plus whatever payload bytes the same DATA frame carried (up to
	// the declared length). Detail: "declared=N cap=M captured=K".
	AnomalyGRPCLPMTooLarge AnomalyType = "GRPCLPMTooLarge"

	// AnomalyGRPCLPMTruncated marks an LPM cut short by END_STREAM: either
	// the 5-byte prefix itself is incomplete (Detail "prefix_bytes=N") or
	// the payload is shorter than the declared length (Detail
	// "declared=N observed=M"). Raw carries every observed byte of the
	// incomplete LPM.
	AnomalyGRPCLPMTruncated AnomalyType = "GRPCLPMTruncated"
)

// AnomalyGRPCMissingStatus marks a Receive GRPCEndMessage of the native
// gRPC Layer for a response that ended without any grpc-status. Two
// shapes produce it:
//
//   - (USK-1251) a Receive HEADERS frame carrying END_STREAM but no
//     grpc-status, e.g. a load balancer's bare
//     "HEADERS(:status 503, server: lb, END_STREAM)": the End is a
//     synthesized placeholder with Raw=nil.
//   - (USK-1459) a response trailer block without grpc-status: the End
//     is the trailer block's (Raw = its HPACK bytes).
//
// There is no RPC status anywhere on the wire, so Status 0 means "absent",
// not OK: RecordStep records no grpc_status for it, and the opposite-side
// Send fabricates no grpc-status. Request (Send) trailers never get it —
// grpc-status is response-only. The native twin of the gRPC-Web
// AnomalyMissingGRPCWebTrailer.
const AnomalyGRPCMissingStatus AnomalyType = "GRPCMissingStatus"

// AnomalyGRPCInvalidStatus marks a GRPCEndMessage whose grpc-status value
// (the occurrence the Layer parses: the last one) is not a decimal uint32 —
// empty, a word such as "thirteen", a sign, or an overflow (USK-1459).
// Surrounding whitespace and leading zeros are accepted, and so is any
// code outside the registered range. The value names no RPC status, so
// Status stays 0 — meaning "unknown", not OK — and RecordStep records no
// grpc_status for it unless the Status was edited. The observed value is
// kept in the Detail (built by GRPCInvalidStatusAnomaly) and relayed on the
// wire unchanged. The name is protocol-neutral; the native gRPC Layer and
// the gRPC-Web Layer (trailer frame or trailers-only headers, USK-1460)
// produce it.
const AnomalyGRPCInvalidStatus AnomalyType = "GRPCInvalidStatus"

// GRPCInvalidStatusAnomaly returns the AnomalyGRPCInvalidStatus for the
// observed grpc-status value. Detail is `grpc-status="<value>"` with the
// value quoted by strconv.Quote (it is attacker-controlled). A Detail that
// would exceed grpcDuplicateDetailMax drops the value whole and ends with
// " ...(truncated)"; the full value stays on the wire bytes (Envelope.Raw).
func GRPCInvalidStatusAnomaly(value string) Anomaly {
	const prefix = "grpc-status="
	detail := prefix + strconv.Quote(value)
	if len(detail) > grpcDuplicateDetailMax {
		detail = prefix + grpcDuplicateDetailTruncated
	}
	return Anomaly{Type: AnomalyGRPCInvalidStatus, Detail: detail}
}

// AnomalyGRPCDuplicateControlHeader marks a GRPCStartMessage whose header
// block carried one of the control headers the gRPC / gRPC-Web Layers
// parse into Start fields (content-type, grpc-encoding,
// grpc-accept-encoding, grpc-timeout) more than once. Both Layers pick
// the same occurrence (content-type: first; the grpc-* headers: last) and
// forward every entry verbatim; the anomaly keeps the values the parsed
// fields do not show. Detail is built by GRPCDuplicateControlHeaders.
const AnomalyGRPCDuplicateControlHeader AnomalyType = "GRPCDuplicateControlHeader"

// GRPCDuplicateControlHeaders reports whether headers carry any gRPC
// control header (content-type, grpc-encoding, grpc-accept-encoding,
// grpc-timeout; names compared case-insensitively) more than once, and if
// so returns the single AnomalyGRPCDuplicateControlHeader to attach to the
// Start. Duplicates are flagged even when their values are equal. Other
// headers, including duplicated ordinary metadata, are ignored.
//
// Detail lists each duplicated header by lowercased name in first-seen
// wire order, with every observed value quoted by strconv.Quote (values
// are attacker-controlled), separated by "; ":
//
//	grpc-timeout=["5S","7S"]; grpc-encoding=["identity","gzip"]
//
// The Detail is capped at grpcDuplicateDetailMax bytes: entries that would
// cross the cap are dropped whole (a value is never cut mid-quote) and the
// Detail ends with " ...(truncated)".
//
// Both the gRPC and gRPC-Web Layers call it on the same header list, so
// the same wire yields a byte-identical Detail on either path.
func GRPCDuplicateControlHeaders(headers []KeyValue) (Anomaly, bool) {
	var (
		order  []string
		values map[string][]string
	)
	for _, kv := range headers {
		name := strings.ToLower(kv.Name)
		switch name {
		case "content-type", "grpc-encoding", "grpc-accept-encoding", "grpc-timeout":
		default:
			continue
		}
		if values == nil {
			values = make(map[string][]string, 4)
		}
		if _, seen := values[name]; !seen {
			order = append(order, name)
		}
		values[name] = append(values[name], kv.Value)
	}
	var b strings.Builder
	for _, name := range order {
		vs := values[name]
		if len(vs) < 2 {
			continue
		}
		if !appendDuplicateDetailEntry(&b, name, vs) {
			b.WriteString(grpcDuplicateDetailTruncated)
			break
		}
	}
	if b.Len() == 0 {
		return Anomaly{}, false
	}
	return Anomaly{Type: AnomalyGRPCDuplicateControlHeader, Detail: b.String()}, true
}

// appendDuplicateDetailEntry writes one `name=["v1","v2",...]` entry (with
// its "; " separator) to b. A piece that would push b past
// grpcDuplicateDetailMax is dropped whole and the function reports false,
// so the caller stops and marks the Detail truncated.
func appendDuplicateDetailEntry(b *strings.Builder, name string, vs []string) bool {
	put := func(s string) bool {
		if b.Len()+len(s) > grpcDuplicateDetailMax {
			return false
		}
		b.WriteString(s)
		return true
	}
	sep := ""
	if b.Len() > 0 {
		sep = "; "
	}
	if !put(sep + name + "=[") {
		return false
	}
	for i, v := range vs {
		q := strconv.Quote(v)
		if i > 0 {
			q = "," + q
		}
		if !put(q) {
			return false
		}
	}
	return put("]")
}

// grpcDuplicateDetailMax bounds the AnomalyGRPCDuplicateControlHeader
// Detail (before the truncation marker). The values are attacker-supplied
// and strconv.Quote can quadruple non-printable bytes, so an h2 header list
// at the hpack cap could otherwise yield a multi-megabyte Detail on one
// Start. The full values stay on the wire bytes (Envelope.Raw).
const grpcDuplicateDetailMax = 4096

// grpcDuplicateDetailTruncated is appended to a Detail cut at
// grpcDuplicateDetailMax, so the recording is visibly — not silently —
// incomplete.
const grpcDuplicateDetailTruncated = " ...(truncated)"

// GRPCStartMessage carries the gRPC metadata (HEADERS frame) that opens
// one direction of a gRPC RPC. See RFC-001 section 3.2.3.
//
// One GRPCStartMessage envelope is emitted for the request side
// (Direction=Send, Sequence=0) and one for the response side
// (Direction=Receive, Sequence=0). Both share the RPC's Envelope.StreamID.
//
// USK-920: Authority / Scheme / Path are projected out of the HTTP/2
// pseudo-headers on the request side so downstream consumers (notably
// RecordStep → Flow.URL) can reconstruct the RPC's URL without re-parsing
// the wire HPACK block. The pseudo-header wire bytes remain in
// Envelope.Raw (untouched); these fields are a derived L7 overlay,
// matching the existing HTTPMessage.Authority / Scheme / Path pattern.
// Empty on the response side (response HEADERS only carry :status).
type GRPCStartMessage struct {
	// Service is the gRPC service name (derived from :path on the request
	// side and mirrored on the response side).
	Service string

	// Method is the gRPC method name.
	Method string

	// Authority is the :authority pseudo-header from the request-side
	// HEADERS frame. Empty on the response side. USK-920.
	Authority string

	// Scheme is the :scheme pseudo-header from the request-side HEADERS
	// frame ("http" for h2c, "https" for TLS+ALPN h2). Empty on the
	// response side. USK-920.
	Scheme string

	// Path is the :path pseudo-header from the request-side HEADERS
	// frame ("/Service/Method"), minus any query string (which lives on
	// RawQuery). Empty on the response side. USK-920. Service / Method
	// are also parsed out individually; Path is retained so a malformed
	// :path (which yields Service="" Method="") still leaves an
	// inspectable trace.
	//
	// USK-1053 made Path authoritative on Send under a narrow rule: the
	// derived Service/Method view wins whenever the observed :path was
	// parseable into it, and Path wins only when it was not (no inner
	// slash, leading "//" with a single remaining segment, trailing "/",
	// no leading "/"). That keeps the intercept / plugin service+method
	// override working on any parseable :path while stopping the gRPC
	// Layer from normalizing a malformed :path into "/Service/Method" or
	// "/" on the way to the upstream (MITM Principle #1). The narrower
	// scope is deliberate: on an unparseable observed :path a service /
	// method override no longer reaches the wire, because rebuilding
	// there would destroy the malformed path the wire actually carried —
	// the overlay is the only faithful representation, so it wins. An
	// empty Path falls through to the rebuild, so synthetic producers
	// (resend_grpc / fuzz_grpc) that never set it are unaffected. See
	// pathForStart in internal/layer/grpc/channel.go.
	//
	// Two residual losses remain, both inherited from the HTTP/2 Layer's
	// Path/RawQuery split and shared verbatim with HTTPMessage — they are
	// not specific to gRPC and are not fixable here:
	//   - ":path: \"\"" is re-emitted as "/" (appendRequestPseudoHeaders
	//     substitutes "/" for an empty path).
	//   - a bare trailing "?" is destroyed: splitPath yields
	//     RawQuery="", and the rejoin only re-adds "?" when RawQuery is
	//     non-empty.
	// The full wire bytes remain in Envelope.Raw in both cases.
	Path string

	// RawQuery is the query component of the request-side :path, without
	// the leading "?" — the same split the HTTP/2 Layer performs into
	// H2HeadersEvent.Path + .RawQuery, and the same representation
	// HTTPMessage uses. Empty on the response side, and empty when the
	// observed :path carried no query. USK-1053.
	RawQuery string

	// HTTPMethod is the HTTP request method observed on the request that
	// carried this Start (the HTTP/1.x request-line method or the HTTP/2
	// :method pseudo-header), verbatim — no case folding (RFC 9110 §9.1
	// methods are case-sensitive). Populated on the request side
	// (Direction=Send) by the gRPC-Web Layer, which relays it to the
	// upstream; empty on the response side. The native gRPC Layer does
	// not populate it yet. An empty value (synthetic producers such as
	// resend / fuzz) is sent as POST. A derived L7 overlay like
	// Authority / Scheme / Path — the wire bytes stay in Envelope.Raw.
	// USK-1252.
	HTTPMethod string

	// HTTPStatus is the HTTP status code of the response that carried
	// this Start (the HTTP/1.x status line or the HTTP/2 :status
	// pseudo-header). Populated on the response side (Direction=Receive)
	// by the gRPC-Web Layer (USK-1219) and the native gRPC Layer
	// (USK-1251), and relayed by the opposite-side Send — a proxy or load
	// balancer in front of a gRPC service can answer 503, and that must
	// not reach the client as 200. Zero on the request side; a zero
	// Receive Start (synthetic producers, unparseable status) is sent as
	// 200. A derived L7 overlay like Authority / Scheme / Path — the wire
	// bytes stay in Envelope.Raw.
	HTTPStatus int

	// HTTPStatusReason is the HTTP/1.x reason phrase observed alongside
	// HTTPStatus. Empty when the response arrived over HTTP/2 (which has
	// no reason phrase) or on the request side. USK-1219.
	HTTPStatusReason string

	// Metadata is the gRPC metadata list, order and casing preserved as
	// observed on the wire. Pseudo-headers are NOT included here: the
	// request-side ones (and the response status) are projected onto the
	// overlay fields above, and their wire bytes stay in Envelope.Raw. The
	// four control headers parsed into Timeout / ContentType / Encoding /
	// AcceptEncoding are stripped from it too (D7); the gRPC-Web and native
	// gRPC Layers restore their observed layout on send (USK-1219,
	// USK-1251).
	Metadata []KeyValue

	// Timeout is the parsed grpc-timeout value. Zero when unset. When the
	// header was duplicated, both Layers parse the LAST occurrence and
	// flag the duplicate with AnomalyGRPCDuplicateControlHeader (USK-1463).
	Timeout time.Duration

	// ContentType is the application/grpc[+proto|+json|...] content-type.
	// When duplicated, both Layers keep the FIRST occurrence — the value
	// the connector dispatch routed on (USK-1463).
	ContentType string

	// Encoding is the parsed grpc-encoding value (identity, gzip, deflate,
	// ...). When duplicated, the LAST occurrence, which also selects the
	// decompression codec (USK-1463).
	Encoding string

	// AcceptEncoding is the parsed grpc-accept-encoding list, from the
	// LAST occurrence when duplicated (not merged across entries; the
	// anomaly Detail keeps every value — USK-1463).
	AcceptEncoding []string

	// RawTimeout is the grpc-timeout header value exactly as observed on
	// the wire (e.g. "1000m", or an unparseable "soon" for which Timeout
	// stays zero). It is a read-only L7 overlay filled by the gRPC and
	// gRPC-Web Layers from the same occurrence they parse into Timeout (the
	// last one, USK-1463), so the two always agree; empty when the header was absent (or for
	// synthetic producers). RecordStep records it as the grpc_timeout
	// Flow metadata key. A plugin that changes Timeout clears it, and the
	// recording then renders Timeout instead. USK-1452.
	RawTimeout string

	// RawAcceptEncoding is the grpc-accept-encoding header value exactly
	// as observed on the wire (e.g. "gzip, identity"), the source of
	// AcceptEncoding (the last occurrence, never a joined value). Same
	// overlay rules as RawTimeout; recorded as the
	// grpc_accept_encoding Flow metadata key. USK-1452.
	RawAcceptEncoding string

	// RawTimeoutPresent / RawAcceptEncodingPresent report that the Layer
	// observed the header at all, so a header sent with an empty value
	// ("grpc-timeout:") — which the Layer forwards as observed — is told
	// apart from an absent one and recorded as an empty-string metadata
	// entry. Same overlay rules as the Raw* strings: set together with
	// them by the Layers, cleared together with them on edit. USK-1452.
	RawTimeoutPresent        bool
	RawAcceptEncodingPresent bool

	// Anomalies records parser-detected deviations observed while
	// constructing this Start envelope from the underlying HTTP body.
	// Wire-format failures (malformed base64, malformed LPM framing,
	// malformed trailer text) populate this slice so an analyst sees the
	// bad bytes (preserved on Envelope.Raw) alongside a structured tag.
	// Both the gRPC and gRPC-Web Layers also add at most one
	// AnomalyGRPCDuplicateControlHeader for a duplicated control header
	// (USK-1463).
	// Stream-terminating problems (oversize LPM cap, gzip-bomb cap)
	// surface as *layer.StreamError instead and never reach this slice.
	Anomalies []Anomaly
}

// Protocol returns ProtocolGRPC.
func (m *GRPCStartMessage) Protocol() Protocol { return ProtocolGRPC }

// CloneMessage returns a deep copy of the GRPCStartMessage.
func (m *GRPCStartMessage) CloneMessage() Message {
	return &GRPCStartMessage{
		Service:           m.Service,
		Method:            m.Method,
		Authority:         m.Authority,
		Scheme:            m.Scheme,
		Path:              m.Path,
		RawQuery:          m.RawQuery,
		HTTPMethod:        m.HTTPMethod,
		HTTPStatus:        m.HTTPStatus,
		HTTPStatusReason:  m.HTTPStatusReason,
		Metadata:          cloneKeyValues(m.Metadata),
		Timeout:           m.Timeout,
		ContentType:       m.ContentType,
		Encoding:          m.Encoding,
		AcceptEncoding:    cloneStrings(m.AcceptEncoding),
		RawTimeout:        m.RawTimeout,
		RawAcceptEncoding: m.RawAcceptEncoding,
		Anomalies:         cloneAnomalies(m.Anomalies),

		RawTimeoutPresent:        m.RawTimeoutPresent,
		RawAcceptEncodingPresent: m.RawAcceptEncodingPresent,
	}
}

// grpcTimeoutMaxValue is the largest TimeoutValue the gRPC over HTTP/2
// spec allows: at most 8 ASCII digits.
const grpcTimeoutMaxValue = 99999999

// grpcTimeoutUnit is one grpc-timeout TimeoutUnit.
type grpcTimeoutUnit struct {
	d    time.Duration
	name string
}

// grpcTimeoutUnitsFineToCoarse lists the units the formatters coarsen
// into, finest first. Nanoseconds is absent: every unit coarser than it is
// tried only after the exact rendering did not fit.
var grpcTimeoutUnitsFineToCoarse = []grpcTimeoutUnit{
	{time.Microsecond, "u"},
	{time.Millisecond, "m"},
	{time.Second, "S"},
	{time.Minute, "M"},
	{time.Hour, "H"},
}

// formatGRPCTimeoutCeil renders d (> 0) in the finest of units whose
// rounded-up value fits in 8 digits. Rounding up never shortens the
// deadline. time.Duration tops out near 2,562,048 hours, so the hour unit
// always fits.
func formatGRPCTimeoutCeil(d time.Duration, units []grpcTimeoutUnit) string {
	for _, u := range units {
		v := int64(d / u.d)
		if d%u.d != 0 {
			v++
		}
		if v <= grpcTimeoutMaxValue {
			return strconv.FormatInt(v, 10) + u.name
		}
	}
	// Unreachable for the unit lists above: d/time.Hour < 2,562,048.
	return strconv.FormatInt(int64(d/time.Hour)+1, 10) + "H"
}

// FormatGRPCTimeoutLargestUnit renders d as a grpc-timeout value in the
// largest unit that divides it exactly ("1S", "1500m", "250u", ...), the
// form the native gRPC Layer sends for an edited or synthetic Timeout.
// A value longer than 8 digits is coarsened (rounded up) to stay within
// the spec's 8 digits, in the finest unit whose rounded-up value fits ("123456789n" becomes "123457u"). Returns "" for
// d <= 0. USK-1452, USK-1464.
func FormatGRPCTimeoutLargestUnit(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	var v int64
	var unit string
	switch {
	case d%time.Hour == 0:
		v, unit = int64(d/time.Hour), "H"
	case d%time.Minute == 0:
		v, unit = int64(d/time.Minute), "M"
	case d%time.Second == 0:
		v, unit = int64(d/time.Second), "S"
	case d%time.Millisecond == 0:
		v, unit = int64(d/time.Millisecond), "m"
	case d%time.Microsecond == 0:
		v, unit = int64(d/time.Microsecond), "u"
	default:
		v, unit = int64(d), "n"
	}
	if v <= grpcTimeoutMaxValue {
		return strconv.FormatInt(v, 10) + unit
	}
	return formatGRPCTimeoutCeil(d, grpcTimeoutUnitsFineToCoarse)
}

// FormatGRPCTimeoutMillis renders d as a grpc-timeout value in whole
// milliseconds ("1000m"; sub-millisecond rounds up to "1m"), the form the
// gRPC-Web Layer sends for an edited or synthetic Timeout. A sub-ms
// remainder above 1ms is truncated. A millisecond count longer than 8
// digits is coarsened (rounded up) to stay within the spec's 8 digits, in
// the finest of seconds, minutes, hours whose rounded-up value fits ("100000000m" becomes "100000S"). Note the
// asymmetry: the millisecond form truncates, the coarser forms round up.
// Returns "" for d <= 0. USK-1452, USK-1464.
func FormatGRPCTimeoutMillis(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	ms := d.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	if ms <= grpcTimeoutMaxValue {
		return strconv.FormatInt(ms, 10) + "m"
	}
	return formatGRPCTimeoutCeil(d, grpcTimeoutUnitsFineToCoarse[2:])
}

// GRPCDataMessage carries one length-prefixed gRPC message (LPM),
// reassembled from the underlying HTTP/2 DATA event stream. LPM boundaries
// are independent of DATA frame boundaries. See RFC-001 section 3.2.3.
//
// Envelope.Raw for a GRPCDataMessage envelope contains the exact wire
// bytes (5-byte LPM prefix + compressed payload, if compression is in
// use). Payload on this type is always the decompressed bytes for
// inspection convenience.
type GRPCDataMessage struct {
	// Service is denormalized from the associated GRPCStartMessage.
	// Read-only; changes must be made on GRPCStartMessage.
	Service string

	// Method is denormalized from the associated GRPCStartMessage.
	// Read-only; changes must be made on GRPCStartMessage.
	Method string

	// Compressed reflects the first byte of the 5-byte LPM prefix.
	Compressed bool

	// WireLength is the uint32 length field of the 5-byte LPM prefix
	// (the compressed-payload length in bytes).
	WireLength uint32

	// Payload is always the decompressed bytes, regardless of Compressed.
	// To inject malformed compressed bytes, write Envelope.Raw directly.
	Payload []byte

	// EndStream mirrors the wire-level END_STREAM flag carried by the H2
	// DATA frame that produced this LPM. Because gRPC clients do not emit
	// trailer headers, the request-side terminator is the END_STREAM bit on
	// the last DATA frame; without this field the proxy cannot round-trip
	// the request-side termination signal. See RFC-001 §3.2.3 / §9.2.
	EndStream bool

	// Anomalies records LPM framing deviations (USK-1254). It is populated
	// only on the wire_level=grpc-lpm-frame overlay envelope that records
	// an LPM the reassembler could not complete (AnomalyGRPCLPMTooLarge /
	// AnomalyGRPCLPMTruncated); such an envelope never reaches the
	// semantic path and is never forwarded. Variant-recording comparisons
	// must NOT inspect this field — it is parser-derived state.
	Anomalies []Anomaly
}

// Protocol returns ProtocolGRPC.
func (m *GRPCDataMessage) Protocol() Protocol { return ProtocolGRPC }

// CloneMessage returns a deep copy of the GRPCDataMessage.
func (m *GRPCDataMessage) CloneMessage() Message {
	return &GRPCDataMessage{
		Service:    m.Service,
		Method:     m.Method,
		Compressed: m.Compressed,
		WireLength: m.WireLength,
		Payload:    cloneBytes(m.Payload),
		EndStream:  m.EndStream,
		Anomalies:  cloneAnomalies(m.Anomalies),
	}
}

// GRPCEndMessage carries the trailer HEADERS frame (with END_STREAM) that
// terminates a gRPC RPC. Direction=Receive in the well-formed case;
// Direction=Send only when a request body unexpectedly carries an embedded
// trailer (recorded via AnomalyUnexpectedGRPCWebRequestTrailer). See
// RFC-001 §3.2.3.
type GRPCEndMessage struct {
	// Status is the parsed grpc-status code (codes.OK, codes.Canceled, ...
	// per the gRPC status code registry).
	Status uint32

	// Message is the parsed grpc-message value (percent-decoded).
	Message string

	// StatusDetails carries the raw protobuf bytes of the
	// grpc-status-details-bin trailer, if present. Decoding is schema-
	// dependent; left as bytes. The native gRPC and gRPC-Web Layers decode
	// the header from standard or URL-alphabet base64, padded or not; a
	// value none of those decodes leaves StatusDetails nil, and the
	// observed value is still relayed on the wire (USK-1447, USK-1460).
	StatusDetails []byte

	// Trailers holds the remaining trailer metadata after removing
	// grpc-status, grpc-message, and grpc-status-details-bin. Order and
	// casing are preserved as observed on the wire.
	Trailers []KeyValue

	// Anomalies records parser-detected deviations associated with this
	// End event. Two cases are produced today by the gRPC-Web Layer:
	// (1) a synthetic End synthesized to mark a Receive-direction body
	// that parsed but lacked a terminating trailer LPM, and (2) a real
	// End attached to a Send-direction request body whose presence of a
	// trailer LPM is itself anomalous. The native gRPC Layer stamps
	// AnomalyGRPCMissingStatus on a response End without any grpc-status —
	// the placeholder End it synthesizes for a response HEADERS frame that
	// carried END_STREAM without grpc-status (USK-1251), or the End of a
	// response trailer block without one (USK-1459) — and
	// AnomalyGRPCInvalidStatus on an End whose grpc-status is not a
	// decimal uint32 (USK-1459); the gRPC-Web Layer stamps the latter too,
	// for a trailer frame or trailers-only headers (USK-1460). With either,
	// Status 0 means "no valid
	// status on the wire", not OK. Variant-recording comparisons
	// must NOT inspect this field — parser-derived state is wire-derived,
	// not user-mutated.
	Anomalies []Anomaly
}

// Protocol returns ProtocolGRPC.
func (m *GRPCEndMessage) Protocol() Protocol { return ProtocolGRPC }

// CloneMessage returns a deep copy of the GRPCEndMessage.
func (m *GRPCEndMessage) CloneMessage() Message {
	return &GRPCEndMessage{
		Status:        m.Status,
		Message:       m.Message,
		StatusDetails: cloneBytes(m.StatusDetails),
		Trailers:      cloneKeyValues(m.Trailers),
		Anomalies:     cloneAnomalies(m.Anomalies),
	}
}

// cloneStrings returns a deep copy of a []string, preserving a nil input.
func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	c := make([]string, len(s))
	copy(c, s)
	return c
}
