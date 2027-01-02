package parser

import (
	"io"
	"strings"

	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
)

// hasConnectionToken reports whether any Connection header value contains the
// given token as an exact, case-insensitive, comma-separated token.
func hasConnectionToken(headers RawHeaders, want string) bool {
	for _, val := range headers.Values("Connection") {
		for _, token := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(token), want) {
				return true
			}
		}
	}
	return false
}

// AnomalyType classifies the kind of HTTP anomaly detected during parsing.
type AnomalyType string

const (
	// AnomalyCLTE indicates both Content-Length and Transfer-Encoding are present.
	AnomalyCLTE AnomalyType = "CLTE"
	// AnomalyDuplicateCL indicates multiple Content-Length headers with different values.
	AnomalyDuplicateCL AnomalyType = "DuplicateCL"
	// AnomalyInvalidTE indicates a non-standard Transfer-Encoding value.
	AnomalyInvalidTE AnomalyType = "InvalidTE"
	// AnomalyHeaderInjection indicates suspected HTTP header injection or malformed
	// header syntax (for example, embedded CR/LF characters or illegal whitespace
	// around the header name/colon).
	AnomalyHeaderInjection AnomalyType = "HeaderInjection"
	// AnomalyAmbiguousTE indicates obfuscated Transfer-Encoding (e.g., trailing whitespace).
	AnomalyAmbiguousTE AnomalyType = "AmbiguousTE"
	// AnomalyObsFold indicates an obsolete line folding (RFC 7230 Section 3.2.4).
	AnomalyObsFold AnomalyType = "ObsFold"
	// AnomalyTrailerPseudoHeader indicates a pseudo-header name (":"-prefix) in
	// a chunked trailer. HTTP/1.x has no pseudo-header concept, so its appearance
	// in a trailer is a smuggling/injection indicator. The header is preserved
	// in Trailers for wire fidelity.
	AnomalyTrailerPseudoHeader AnomalyType = "TrailerPseudoHeader"
	// AnomalyTrailerForbidden indicates a framing/routing header appeared in a
	// chunked trailer, which RFC 7230 §4.1.2 prohibits (Transfer-Encoding,
	// Content-Length, Host, Trailer). The header is preserved in Trailers for
	// wire fidelity.
	AnomalyTrailerForbidden AnomalyType = "TrailerForbidden"
	// AnomalyTrailersInPassthrough indicates that a chunked body exceeded the
	// passthrough threshold before trailers could be captured on the Envelope.
	// Trailer values are drained by the downstream writer but are not surfaced
	// on HTTPMessage.Trailers. Parallels H2TrailersAfterPassthrough for HTTP/2.
	AnomalyTrailersInPassthrough AnomalyType = "TrailersInPassthrough"
	// AnomalyRawBodyTruncated indicates that the on-wire raw body bytes
	// exceeded MaxRawCaptureSize and the captured RawBody is a prefix only.
	// The semantic body (Body / BodyBuffer) is unaffected and capped by the
	// independent body-spill / MaxBodySize policies.
	AnomalyRawBodyTruncated AnomalyType = "RawBodyTruncated"
	// AnomalyTruncatedBody indicates that the connection ended before the
	// body framed by the message's own headers was complete: fewer bytes
	// than Content-Length declared, or a chunked body cut before its
	// terminal zero-size chunk (USK-1229). The captured body and RawBody
	// hold exactly the bytes received.
	AnomalyTruncatedBody AnomalyType = "TruncatedBody"
	// AnomalyRawHeaderTruncated indicates that the header section (start
	// line + headers + terminating blank line) exceeded the raw-capture cap
	// (ParseOptions.MaxRawCapture, default MaxRawCaptureSize), so RawBytes —
	// the record copy — is a prefix only. The message is still forwarded
	// from the complete WireHead; only the record is capped.
	AnomalyRawHeaderTruncated AnomalyType = "RawHeaderTruncated"
	// AnomalyLeadingEmptyLines indicates that CR / LF bytes preceded the
	// request line. RFC 9112 §2.2 lets a server ignore at least one empty
	// line received before the request line; the parser skips them and
	// reads the next line as the request line. The skipped bytes stay in
	// WireHead / RawBytes (RawRequest.StartLineOffset gives their length)
	// and are forwarded as received. Detail is "N CR/LF bytes before the
	// request line".
	AnomalyLeadingEmptyLines AnomalyType = "LeadingEmptyLines"
	// AnomalyRequestLineWhitespace indicates that the request line was not
	// three parts joined by single SP bytes: it began or ended with
	// whitespace, had further words after the version, or a separator was
	// HTAB, VT, FF, a bare CR or a run of several such bytes.
	// RFC 9112 §3 lets a recipient split the request line on any of them,
	// and lenient servers do; the parser reads the line the same way, so
	// Method / RequestURI / Proto are the parts such a server acts on. The
	// line is kept verbatim in WireHead / RawBytes and forwarded as
	// received unless an edit rebuilds it. Detail names what was seen
	// (e.g. "HTAB separator", "leading whitespace", "repeated separator",
	// "trailing whitespace", "extra words after version").
	AnomalyRequestLineWhitespace AnomalyType = "RequestLineWhitespace"
)

// TrailerProvider is implemented by body readers that parse chunked trailers
// after the terminal chunk. Callers may type-assert a RawRequest.Body or
// RawResponse.Body to TrailerProvider after the body has been fully drained
// (io.EOF) to retrieve parsed trailers. Before full drain the methods return
// empty results.
type TrailerProvider interface {
	// Trailers returns the parsed chunked trailers in wire order, preserving
	// original header name case and OWS (same rules as parseHeaders).
	Trailers() RawHeaders
	// TrailerAnomalies returns anomalies detected during trailer parsing
	// (pseudo-header, forbidden header, obs-fold, header injection).
	TrailerAnomalies() []Anomaly
}

// RawBodyProvider is implemented by body readers that capture the on-wire
// body bytes verbatim (chunk framing for chunked Transfer-Encoding, raw
// content bytes for Content-Length / EOF-delimited bodies). Callers may
// type-assert a RawRequest.Body or RawResponse.Body to RawBodyProvider after
// the body has been fully drained to retrieve the captured bytes.
//
// RawBody preserves chunk-size hex, chunk extensions, optional trailers, and
// the terminating "0\r\n\r\n" exactly as observed on the wire — opaque
// pass-through send paths re-emit these bytes verbatim, satisfying
// RFC-001 §3.1 (wire-observed raw bytes must not be destroyed or modified).
//
// Memory vs disk-backed (USK-772): the body capture sink supports two
// storage modes. Below the configured spill threshold, RawBody returns the
// captured bytes from memory and RawBodyBuffer returns nil. Above the
// threshold the sink promotes to a disk-backed bodybuf.BodyBuffer; RawBody
// then returns nil and RawBodyBuffer returns the populated buffer. Callers
// check both. Truncation at the absolute cap (MaxRawCaptureSize for memory,
// the configured maxSize for spill) is signalled via RawBodyTruncated().
type RawBodyProvider interface {
	// RawBody returns the on-wire body bytes captured during parsing when the
	// body fit in memory. Nil when capture spilled to disk (consult
	// RawBodyBuffer instead) or for messages with no body.
	RawBody() []byte
	// RawBodyBuffer returns the disk-backed bodybuf when the captured body
	// crossed the spill threshold. Nil when capture stayed in memory. The
	// returned buffer carries one outstanding Retain; the caller assumes
	// ownership and must arrange for a matching Release.
	RawBodyBuffer() *bodybuf.BodyBuffer
	// RawBodyTruncated reports whether RawBody / RawBodyBuffer was capped at
	// the absolute byte cap and is a prefix of the actual on-wire bytes. The
	// semantic body (Body / BodyBuffer) is unaffected by this cap.
	RawBodyTruncated() bool
}

// BodyTruncationProvider is implemented by the parser's body readers. After
// the body has been drained, BodyTruncated reports whether the connection
// ended before the body framed by the message's own headers was complete
// (USK-1229): a Content-Length body that received fewer bytes than
// declared, or a chunked body whose stream ended before the terminal
// zero-size chunk. detail describes the shortfall for the
// AnomalyTruncatedBody anomaly. EOF-delimited bodies (HTTP/1.0 /
// Connection: close without Content-Length) are complete by definition and
// never report truncation. A cut is the connection ending (FIN) or being
// reset (ECONNRESET; USK-1412) — not a read deadline, a conn the proxy
// closed, or a framing error. The reader still returns the read error
// (io.EOF, or the reset) unchanged at the cut so existing drain loops are
// unchanged; callers that care consult this.
type BodyTruncationProvider interface {
	BodyTruncated() (truncated bool, detail string)
}

// ChunkRecordSetter is implemented by body readers that decode chunked
// Transfer-Encoding and support per-chunk record callbacks (USK-895).
// Today only *dechunkedReader satisfies this — non-chunked readers
// (identity / EOF-delimited) have no chunk concept and the type assertion
// fails. Callers wire the callback via SetChunkRecordCallback before
// reading; passing a nil cb is a no-op.
//
// Contract:
//   - cb MUST NOT block. The callback fires synchronously on the consumer's
//     read goroutine inside dechunkedReader.readChunkData /
//     dechunkedReader.nextChunk. Any block here stalls the streaming body
//     relay.
//   - cb receives the full on-wire chunk bytes (chunk-size line +
//     chunk-extension + chunk-data + trailing CRLF). For the terminal
//     "0\r\n…\r\n" chunk the bytes include any trailer section. The slice
//     is a fresh defensive copy; the callback may stash it on an envelope
//     without coordinating with the parser.
//   - maxBytes caps the wire bytes captured for a single chunk. Zero
//     means the package default (MaxRawCaptureSize). Over-cap chunks are
//     skipped (no callback) — Principle #5 / USK-893 fitness check
//     defence against malicious oversized chunks. Subsequent under-cap
//     chunks still fire normally.
type ChunkRecordSetter interface {
	SetChunkRecordCallback(cb func(chunkRaw []byte), maxBytes int64)
}

// RawTapSetter is implemented by the parser's body readers (chunked and
// identity). SetRawTap installs fn as a synchronous raw tap (USK-1409): from
// then on every wire byte the reader consumes for the body — chunk-size
// lines with their extensions, chunk data, CRLFs, the terminal chunk and the
// trailer section, or the identity bytes — is passed to fn in wire order,
// on the reading goroutine, before Read returns. The reader stops
// accumulating its RawBody capture once a tap is installed; bytes captured
// before the call stay available through RawBodyProvider.
//
// fn must not retain the slice. Unlike SetChunkRecordCallback the tap does
// not buffer whole chunks, so it can forward a chunk before it ends.
type RawTapSetter interface {
	SetRawTap(fn func([]byte))
}

// Anomaly records a single protocol-level anomaly found during parsing.
type Anomaly struct {
	Type   AnomalyType
	Detail string
}

// RawHeader represents a single HTTP header with original case preserved.
type RawHeader struct {
	Name     string // original case preserved
	Value    string // OWS-trimmed value
	RawValue string // value before OWS trimming (empty if same as Value)
}

// RawHeaders is an ordered list of HTTP headers preserving wire order and case.
type RawHeaders []RawHeader

// Get returns the value of the first header matching name (case-insensitive).
// Returns empty string if not found.
func (h RawHeaders) Get(name string) string {
	for _, hdr := range h {
		if strings.EqualFold(hdr.Name, name) {
			return hdr.Value
		}
	}
	return ""
}

// Values returns all values for headers matching name (case-insensitive).
func (h RawHeaders) Values(name string) []string {
	var vals []string
	for _, hdr := range h {
		if strings.EqualFold(hdr.Name, name) {
			vals = append(vals, hdr.Value)
		}
	}
	return vals
}

// Set sets the first header matching name to value, or appends if not found.
// Matching is case-insensitive but the original or provided name case is preserved.
func (h *RawHeaders) Set(name, value string) {
	for i, hdr := range *h {
		if strings.EqualFold(hdr.Name, name) {
			(*h)[i].Value = value
			(*h)[i].RawValue = ""
			return
		}
	}
	*h = append(*h, RawHeader{Name: name, Value: value})
}

// Del removes all headers matching name (case-insensitive).
func (h *RawHeaders) Del(name string) {
	n := 0
	for _, hdr := range *h {
		if !strings.EqualFold(hdr.Name, name) {
			(*h)[n] = hdr
			n++
		}
	}
	// Clear removed entries to avoid dangling references.
	for i := n; i < len(*h); i++ {
		(*h)[i] = RawHeader{}
	}
	*h = (*h)[:n]
}

// Clone returns a deep copy of the headers.
func (h RawHeaders) Clone() RawHeaders {
	if h == nil {
		return nil
	}
	out := make(RawHeaders, len(h))
	copy(out, h)
	return out
}

// RawRequest represents a parsed HTTP/1.x request.
type RawRequest struct {
	Method     string
	RequestURI string
	Proto      string // "HTTP/1.0" or "HTTP/1.1"
	Headers    RawHeaders
	Body       io.Reader
	RawBytes   []byte // complete raw bytes of the header section (request-line + headers + CRLF CRLF)
	// RawBody is the on-wire body bytes captured during parsing. For chunked
	// Transfer-Encoding it preserves the chunk framing (chunk-size hex,
	// extensions, trailing CRLF after each chunk, the terminal zero-size chunk, and
	// any trailer headers + final CRLF). For Content-Length / EOF-delimited
	// bodies it is identical to the dechunked semantic body. Empty for
	// bodyless messages (HEAD / 204 / 304 / no body).
	//
	// RawBody is populated by the consumer of Body after the io.Reader has
	// been fully drained, by type-asserting Body to RawBodyProvider. The
	// parser itself returns RawBody == nil; the field is filled in by
	// internal/layer/http1/channel.go after readBodyWithThreshold.
	//
	// USK-772: RawBody is nil when the captured body crossed the spill
	// threshold; in that case RawBodyBuffer holds the disk-backed bytes.
	RawBody []byte
	// RawBodyBuffer is the disk-backed body capture buffer populated when the
	// on-wire body crossed the spill threshold. Nil when capture stayed in
	// memory (use RawBody instead). The buffer carries one outstanding Retain
	// — the channel layer transfers ownership to Envelope.RawBuffer; the
	// terminal Release is the session bodyBufRegistry's responsibility.
	//
	// USK-772: introduced so multi-MiB chunked bodies can be re-emitted
	// byte-for-byte through the opaque passthrough send path without
	// hitting the MaxRawCaptureSize memory cap.
	RawBodyBuffer *bodybuf.BodyBuffer
	// RawBodyTruncated is true when RawBody / RawBodyBuffer was capped at
	// the absolute byte cap (MaxRawCaptureSize for memory mode, MaxBodySize
	// for spill mode).
	RawBodyTruncated bool
	Anomalies        []Anomaly
	Close            bool // true if Connection: close or HTTP/1.0 default

	// Truncated is true when RawBytes was capped at MaxRawCaptureSize.
	Truncated bool

	// WireHead is the complete header section as read from the wire,
	// bounded only by the parser limits and never capped at the raw-capture
	// cap. It is the send source for an unmodified head; RawBytes is the
	// capped record copy and always a prefix of WireHead.
	WireHead []byte

	// StartLineOffset is the number of CR / LF bytes before the request
	// line (RFC 9112 §2.2 empty lines) that the parser skipped. They are
	// the first StartLineOffset bytes of WireHead and RawBytes; the
	// request line starts at WireHead[StartLineOffset:]. Zero when the
	// request line was the first byte read.
	StartLineOffset int
}

// RawResponse represents a parsed HTTP/1.x response.
type RawResponse struct {
	Proto      string
	StatusCode int
	Status     string // e.g. "200 OK"
	Headers    RawHeaders
	Body       io.Reader
	RawBytes   []byte
	// RawBody is the on-wire body bytes captured during parsing. See
	// RawRequest.RawBody for semantics.
	RawBody []byte
	// RawBodyBuffer is the disk-backed body capture buffer (USK-772). See
	// RawRequest.RawBodyBuffer for semantics.
	RawBodyBuffer *bodybuf.BodyBuffer
	// RawBodyTruncated is true when RawBody / RawBodyBuffer was capped at
	// the absolute byte cap.
	RawBodyTruncated bool
	Anomalies        []Anomaly
	// Close is true when the response makes the connection non-reusable:
	// a Connection header carrying the close token (any casing, any of the
	// Connection headers, anywhere in a token list), or HTTP/1.0 without
	// keep-alive. The same rule as RawRequest.Close.
	Close bool

	// Truncated is true when RawBytes was capped at MaxRawCaptureSize.
	Truncated bool

	// WireHead is the complete header section as read from the wire,
	// bounded only by the parser limits and never capped at the raw-capture
	// cap. It is the send source for an unmodified head; RawBytes is the
	// capped record copy and always a prefix of WireHead.
	WireHead []byte
}

// RawBodyLenProvider is implemented by the parser's body readers (chunked
// and identity). RawBodyLen reports how many wire bytes of the body the raw
// capture holds so far, in memory or spilled (USK-1495). Once a raw tap is
// installed (RawTapSetter) it stops changing.
type RawBodyLenProvider interface {
	RawBodyLen() int64
}

// MaxChunkFramingPerRead bounds the chunk framing one Read of a chunked
// body reader adds to the raw capture: a Read(p) adds at most
// len(p)+MaxChunkFramingPerRead raw bytes (one chunk-size line of at most
// maxChunkSizeLineLen bytes including its CRLF, plus the chunk's trailing
// CRLF). The one exception is the terminal zero-size chunk ("0", or "00"
// and the like — RFC 9112 §7.1), whose trailer section may add up to
// maxHeaderSize bytes; the body ends there.
const MaxChunkFramingPerRead = maxChunkSizeLineLen + 2
