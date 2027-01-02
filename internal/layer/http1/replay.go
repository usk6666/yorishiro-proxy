package http1

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
)

// Recorded-request replay (USK-1430).
//
// resend_http with only flow_id sends the recorded HTTP/1.x request again.
// BuildReplaySendEnvelope re-parses the recorded send Flow's RawBytes with
// the Layer's own parser and returns a Send envelope whose Opaque is the
// one a client-facing plain-HTTP forward-proxy Layer would have attached
// to that request. The Channel's opaque renderer (opaqueRequestHead) then
// writes the recorded header section byte-for-byte — names, casing, order
// and OWS — in origin-form without Proxy-Connection / Proxy-Authorization,
// and EncodeWireBytes records exactly those bytes. Edits to the Message
// (method, path, query, body) are applied by the same renderer as a plugin
// edit on the live forward path: only the changed part is rebuilt.
//
// The recording itself is never modified: Raw is copied by the parser.

// ReplayRequest is a recorded HTTP/1.x request to send again (USK-1430).
type ReplayRequest struct {
	// Raw is the recorded send Flow's RawBytes: the header section as
	// read from the wire, followed by the on-wire body bytes (possibly
	// cut at the record cap).
	Raw []byte
	// Scheme is the resend's resolved scheme (HTTPMessage.Scheme).
	Scheme string
	// Body is the recorded decoded body (Flow.Body). It is sent when the
	// recorded raw body is incomplete.
	Body []byte
	// RawBodyCut reports that the recording marked the raw body as cut
	// (metadata http_anomaly_raw_body_truncated).
	RawBodyCut bool
	// RawHeadCut reports that the recording marked the head as capped
	// (metadata http_anomaly_raw_header_truncated): Raw is then the capped
	// head followed by the body, and is not replayed.
	RawHeadCut bool
}

// bodyTruncationReporter is implemented by the parser's body readers: a
// body that hit EOF before its declared end.
type bodyTruncationReporter interface {
	BodyTruncated() (bool, string)
}

// BuildReplaySendEnvelope parses req.Raw as an HTTP/1.x request and returns
// a Send envelope that, sent through an upstream-facing http1 Channel,
// replays the recorded header section (see the package section comment).
//
// The returned Message carries the request line from the parse, the
// recorded version (HTTP/1.0 stays HTTP/1.0), Scheme, the headers in wire
// order without the forward-proxy headers, and the body. When the recorded
// raw body is complete it is the parsed body and its wire framing (chunk
// sizes and extensions) is re-emitted verbatim. When it is not (cut at the
// record cap, or shorter than its declared length), the body is req.Body
// and the head is re-framed with Content-Length (Transfer-Encoding
// dropped), as the forward path does for a capped chunked body.
//
// Bytes after the parsed body are ignored. A head that does not parse
// (empty, or cut before its blank line) or that the recording marked as
// capped (req.RawHeadCut: body bytes follow the cut and could parse as
// header lines) is an error: the caller falls back to a synthetic send.
func BuildReplaySendEnvelope(req ReplayRequest) (*envelope.Envelope, error) {
	if len(req.Raw) == 0 {
		return nil, errors.New("http1: replay: no recorded request bytes")
	}
	if req.RawHeadCut {
		return nil, errors.New("http1: replay: recorded header section was capped")
	}
	br := bufio.NewReader(bytes.NewReader(req.Raw))
	rawReq, err := parser.ParseRequestWithOptions(br, parser.ParseOptions{MaxRawCapture: int64(len(req.Raw)) + 1})
	if err != nil {
		return nil, fmt.Errorf("http1: replay: parse recorded request: %w", err)
	}
	if !bytes.HasSuffix(rawReq.WireHead, []byte("\n")) {
		return nil, errors.New("http1: replay: recorded header section is incomplete")
	}

	body, incomplete := drainReplayBody(rawReq)
	if req.RawBodyCut {
		incomplete = true
	}
	if incomplete {
		body = cloneBytes(req.Body)
		rawReq.RawBody, rawReq.RawBodyBuffer = nil, nil
	}

	path, rawQuery, authority := parseRequestURI(rawReq.RequestURI, rawReq.Headers)
	var headers []envelope.KeyValue
	for _, h := range rawReq.Headers {
		if isForwardProxyHeader(h.Name) {
			continue
		}
		headers = append(headers, envelope.KeyValue{Name: h.Name, Value: h.Value})
	}
	msg := &envelope.HTTPMessage{
		Method:      rawReq.Method,
		Scheme:      req.Scheme,
		Authority:   authority,
		Path:        path,
		RawQuery:    rawQuery,
		HTTPVersion: envelope.HTTPVersionFromProto(rawReq.Proto),
		Headers:     headers,
		Body:        body,
	}
	// rawReq.Headers keeps the Proxy-* entries: with them present
	// setForwardOriginForm marks the request forwardRewrite, so the
	// renderer never takes the zero-copy branch that would re-emit them.
	opaque := &opaqueHTTP1{
		rawReq:         rawReq,
		origKV:         cloneKV(headers),
		origBody:       cloneBytes(body),
		replayReframed: incomplete,
	}
	opaque.snapshotRequestLine(msg)
	opaque.setForwardOriginForm(true)

	return &envelope.Envelope{
		StreamID:  uuid.New().String(),
		FlowID:    uuid.New().String(),
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message:   msg,
		Opaque:    opaque,
	}, nil
}

// drainReplayBody reads the parsed body to its end and reports whether the
// recorded raw body is incomplete: the read failed, the body ended before
// its declared length or terminal chunk, or the raw capture was capped.
// On a complete body rawReq.RawBody holds its wire bytes.
func drainReplayBody(rawReq *parser.RawRequest) (body []byte, incomplete bool) {
	if rawReq.Body == nil {
		return nil, false
	}
	body, err := io.ReadAll(rawReq.Body)
	if err != nil {
		incomplete = true
	}
	if tr, ok := rawReq.Body.(bodyTruncationReporter); ok {
		if cut, _ := tr.BodyTruncated(); cut {
			incomplete = true
		}
	}
	rawBody, rawBuf, rawCut := extractRawBody(rawReq.Body)
	rawReq.RawBody, rawReq.RawBodyBuffer, rawReq.RawBodyTruncated = rawBody, rawBuf, rawCut
	if rawCut {
		incomplete = true
	}
	if len(body) == 0 {
		body = nil
	}
	return body, incomplete
}

// SentAbsoluteFormAuthority returns the URI authority (verbatim, userinfo
// included) of the request-target an upstream-facing http1 Channel writes
// for env, when that target is absolute-form, or "" otherwise. For a
// replay envelope (BuildReplaySendEnvelope) it reads the target the opaque
// renderer emits — a Host-less absolute-form recording keeps its target,
// so its authority reaches the wire even when only the path was edited.
// For any other envelope it is SyntheticAbsoluteFormAuthority. MCP resend
// scope checks judge this authority (USK-1274, USK-1430).
//
// When the start line is unchanged the renderer may write it verbatim from
// WireHead, which can carry an absolute target the parser did not put in
// RequestURI (the line is split into three parts on runs of RFC 9112 §3
// whitespace, so an absolute target in a later word stays out of
// RequestURI). The first absolute-form token of that line is then judged
// instead (fail closed); the line sent is not touched.
func SentAbsoluteFormAuthority(env *envelope.Envelope) string {
	if env == nil {
		return ""
	}
	msg, _ := env.Message.(*envelope.HTTPMessage)
	if msg == nil {
		return ""
	}
	if opaque, ok := env.Opaque.(*opaqueHTTP1); ok && opaque != nil && opaque.rawReq != nil {
		_, target, changed := opaque.requestLine(msg)
		if a := absoluteFormAuthority(target); a != "" || changed {
			return a
		}
		_, startHead := splitLeadingEmptyLines(opaque.rawReq)
		return wireStartLineAbsoluteFormAuthority(startHead)
	}
	return SyntheticAbsoluteFormAuthority(msg)
}

// wireStartLineAbsoluteFormAuthority returns the authority of the first
// whitespace-separated token of head's start line that is an absolute-form
// request-target, or "" when there is none.
func wireStartLineAbsoluteFormAuthority(head []byte) string {
	line := head
	if i := bytes.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	for _, tok := range strings.Fields(string(line)) {
		if a := absoluteFormAuthority(tok); a != "" {
			return a
		}
	}
	return ""
}

// IsForwardProxyHeader reports whether a header name, exactly as parsed
// (no trimming, any casing), is one the plain-HTTP forward proxy removes
// before sending upstream: Proxy-Connection or Proxy-Authorization.
func IsForwardProxyHeader(name string) bool { return isForwardProxyHeader(name) }
