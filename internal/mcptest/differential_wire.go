package mcptest

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// differentialTransform is one allowed difference between what a client
// sends to the proxy and what the upstream receives.
type differentialTransform struct {
	Name  string
	Apply func(req []byte) []byte
}

// http1ForwardRequestTransforms is the complete allowed-transform table
// for the plain-HTTP forward proxy (USK-1117, RFC-001). The direct leg
// sends Spec.Request with these applied; the proxied and recorded bytes
// are never edited. Keep this table minimal and explicit: every entry
// weakens invariant (i). The response side has no entries.
//
// The entries are implemented here independently of the proxy's own
// internal/layer/http1 forward_form.go, so a bug there shows up as a
// mismatch instead of being mirrored.
var http1ForwardRequestTransforms = []differentialTransform{
	{Name: "absolute-form request-target to origin-form", Apply: differentialOriginForm},
	{Name: "drop Proxy-Connection and Proxy-Authorization", Apply: differentialDropProxyHeaders},
}

// applyForwardTransforms derives the direct leg's request from the
// proxy-form request.
func applyForwardTransforms(req []byte) []byte {
	out := req
	for _, tr := range http1ForwardRequestTransforms {
		out = tr.Apply(out)
	}
	return out
}

// differentialOriginForm rewrites "METHOD http://authority[rest] VERSION"
// to "METHOD rest VERSION": an empty rest is "/" ("*" for OPTIONS) and a
// bare query gets "/" in front. Other request lines are returned as is.
func differentialOriginForm(req []byte) []byte {
	eol := bytes.Index(req, []byte("\r\n"))
	if eol < 0 {
		return req
	}
	parts := strings.SplitN(string(req[:eol]), " ", 3)
	if len(parts) != 3 {
		return req
	}
	method, target := parts[0], parts[1]
	lower := strings.ToLower(target)
	var afterScheme string
	switch {
	case strings.HasPrefix(lower, "http://"):
		afterScheme = target[len("http://"):]
	case strings.HasPrefix(lower, "https://"):
		afterScheme = target[len("https://"):]
	default:
		return req
	}
	rest := ""
	if i := strings.IndexAny(afterScheme, "/?"); i >= 0 {
		rest = afterScheme[i:]
	}
	switch {
	case rest == "" && method == "OPTIONS":
		rest = "*"
	case rest == "":
		rest = "/"
	case rest[0] == '?':
		rest = "/" + rest
	}
	out := []byte(method + " " + rest + " " + parts[2])
	return append(out, req[eol:]...)
}

// differentialDropProxyHeaders removes header lines named
// Proxy-Connection or Proxy-Authorization (any casing). Specs may carry
// obs-fold on other headers, but never a continuation of a Proxy-* header
// (validateDifferentialHTTP1Spec), so a Proxy-* header is one line and the
// continuation lines of other headers are kept.
func differentialDropProxyHeaders(req []byte) []byte {
	end := bytes.Index(req, []byte("\r\n\r\n"))
	if end < 0 {
		return req
	}
	lines := bytes.SplitAfter(req[:end+2], []byte("\r\n"))
	out := make([]byte, 0, len(req))
	for i, line := range lines {
		name, _, _ := bytes.Cut(line, []byte(":"))
		if i > 0 && (strings.EqualFold(string(name), "Proxy-Connection") ||
			strings.EqualFold(string(name), "Proxy-Authorization")) {
			continue
		}
		out = append(out, line...)
	}
	return append(out, req[end+2:]...)
}

// http1Message is a request or response split for validation.
type http1Message struct {
	StartLine string
	Headers   [][2]string // name, value as on the wire (value OWS-trimmed)
	ObsFold   bool
	// FoldedNames are the names of the header fields the obs-fold lines
	// continue, one per continuation line ("" when a continuation directly
	// follows the start line).
	FoldedNames []string
	Body        []byte
}

func (m http1Message) header(name string) []string {
	var vals []string
	for _, h := range m.Headers {
		if strings.EqualFold(h[0], name) {
			vals = append(vals, h[1])
		}
	}
	return vals
}

func splitHTTP1Message(b []byte) (http1Message, error) {
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		return http1Message{}, errors.New("no CRLF CRLF ending the header section")
	}
	lines := strings.Split(string(b[:end]), "\r\n")
	m := http1Message{StartLine: lines[0], Body: b[end+4:]}
	for _, l := range lines[1:] {
		if strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t") {
			m.ObsFold = true
			name := ""
			if len(m.Headers) > 0 {
				name = m.Headers[len(m.Headers)-1][0]
			}
			m.FoldedNames = append(m.FoldedNames, name)
			continue
		}
		name, val, _ := strings.Cut(l, ":")
		m.Headers = append(m.Headers, [2]string{name, strings.Trim(val, " \t")})
	}
	return m, nil
}

// declaredLength returns the Content-Length of m (0 when absent). Several
// Content-Length fields carrying the identical value (in any name casing)
// declare that one length; differing values are not covered.
func (m http1Message) declaredLength() (int, error) {
	cl := m.header("Content-Length")
	if len(cl) == 0 {
		return 0, nil
	}
	for _, v := range cl[1:] {
		if v != cl[0] {
			return 0, fmt.Errorf("Content-Length headers with differing values %q are %s", cl, notCovered)
		}
	}
	n, err := strconv.Atoi(cl[0])
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid Content-Length %q", cl[0])
	}
	return n, nil
}

// differentialRequestMethod returns the method token of req's request
// line.
func differentialRequestMethod(req []byte) string {
	method, _, _ := bytes.Cut(req, []byte(" "))
	return string(method)
}

// singleChunked reports whether te is exactly one "chunked" coding.
func singleChunked(te []string) bool {
	return len(te) == 1 && strings.EqualFold(te[0], "chunked")
}

// foldedFramingOrProxyHeader returns the first obs-fold continuation of a
// header the oracle edits or frames by (Proxy-Connection,
// Proxy-Authorization, Content-Length, Transfer-Encoding) or of the start
// line. The transforms and readers treat those as one line, so such folds
// are not covered; folds of any other header are.
func foldedFramingOrProxyHeader(m http1Message) (string, bool) {
	for _, n := range m.FoldedNames {
		switch {
		case n == "",
			strings.EqualFold(n, "Proxy-Connection"),
			strings.EqualFold(n, "Proxy-Authorization"),
			strings.EqualFold(n, "Content-Length"),
			strings.EqualFold(n, "Transfer-Encoding"):
			return n, true
		}
	}
	return "", false
}

// validateDifferentialHTTP1Spec rejects inputs the HTTP/1.1 oracle does
// not frame or compare, rather than widening the allowed-transform table.
func validateDifferentialHTTP1Spec(req, resp []byte) error {
	if err := validateDifferentialRequest(req); err != nil {
		return err
	}
	return validateDifferentialResponse(resp, differentialRequestMethod(req))
}

// validateDifferentialRequest accepts an absolute-form request with Host,
// framed by Content-Length (one, or several with the identical value) or
// by Transfer-Encoding: chunked as the only coding (a Content-Length
// beside it is ignored, RFC 9112 §6.3), with obs-fold allowed on headers
// other than those foldedFramingOrProxyHeader names.
func validateDifferentialRequest(req []byte) error {
	rq, err := splitHTTP1Message(req)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	parts := strings.SplitN(rq.StartLine, " ", 3)
	if len(parts) != 3 {
		return fmt.Errorf("request line %q is not METHOD SP target SP version", rq.StartLine)
	}
	switch {
	case !strings.HasPrefix(strings.ToLower(parts[1]), "http://"):
		return fmt.Errorf("request-target %q is not absolute-form http://; other forms and paths are owned by USK-1028", parts[1])
	case len(rq.header("Host")) == 0:
		return errors.New("a request without Host (the forward proxy then keeps absolute-form) is " + notCovered)
	}
	if name, ok := foldedFramingOrProxyHeader(rq); ok {
		return fmt.Errorf("a request with an obs-fold continuing %q is %s", name, notCovered)
	}
	if te := rq.header("Transfer-Encoding"); len(te) > 0 {
		if !singleChunked(te) {
			return fmt.Errorf("request Transfer-Encoding %q other than one chunked is %s", te, notCovered)
		}
		return checkChunkedBody("request", rq.Body)
	}
	return checkBodyLength("request", rq)
}

// validateDifferentialResponse accepts zero or more 1xx interim responses
// (not 101) followed by a final response to a request with method that is
// framed by Content-Length (one, or several with the identical value), by
// Transfer-Encoding: chunked as the only coding (a Content-Length beside
// it is ignored, RFC 9112 §6.3; the body must parse completely with
// nothing left over), by the end of the connection (neither header), or is
// bodyless: a 204 / 304 (Content-Length allowed on 304 only) or the
// response to HEAD (framing headers allowed, not compared against the
// empty body).
func validateDifferentialResponse(resp []byte, method string) error {
	interims, final, err := splitHTTP1Interims(resp)
	if err != nil {
		return fmt.Errorf("response: %w", err)
	}
	for _, im := range interims {
		m, err := splitHTTP1Message(im)
		if err != nil {
			return fmt.Errorf("interim response: %w", err)
		}
		if name, ok := foldedFramingOrProxyHeader(m); ok {
			return fmt.Errorf("an interim response with an obs-fold continuing %q is %s", name, notCovered)
		}
	}
	rs, err := splitHTTP1Message(final)
	if err != nil {
		return fmt.Errorf("response: %w", err)
	}
	status := strings.SplitN(rs.StartLine, " ", 3)
	if len(status) < 2 {
		return fmt.Errorf("status line %q is malformed", rs.StartLine)
	}
	if name, ok := foldedFramingOrProxyHeader(rs); ok {
		return fmt.Errorf("a response with an obs-fold continuing %q is %s", name, notCovered)
	}
	return validateFinalResponseBody(rs, status[1], method)
}

// validateFinalResponseBody checks the final response's body against its
// framing (RFC 9112 §6.3), given its status code and the request method.
func validateFinalResponseBody(rs http1Message, code, method string) error {
	te, cl := rs.header("Transfer-Encoding"), rs.header("Content-Length")
	switch {
	case code == "204" || code == "304":
		return validateBodylessResponse(code, rs)
	case method == "HEAD":
		if _, err := rs.declaredLength(); err != nil {
			return fmt.Errorf("response: %w", err)
		}
		if len(rs.Body) != 0 {
			return fmt.Errorf("a response to HEAD must have an empty body, got %d body bytes", len(rs.Body))
		}
		return nil
	case len(te) > 0:
		if !singleChunked(te) {
			return fmt.Errorf("response Transfer-Encoding %q other than one chunked is %s", te, notCovered)
		}
		return checkChunkedBody("response", rs.Body)
	case len(cl) == 0:
		// Close-delimited (RFC 9112 §6.3 item 8): every byte after the
		// head is body.
		return nil
	}
	return checkBodyLength("response", rs)
}

// splitHTTP1Interims splits a response byte stream into its leading 1xx
// interim responses (each a head without body, RFC 9110 §15.2) and the
// final response. 101 Switching Protocols is not covered.
func splitHTTP1Interims(resp []byte) (interims [][]byte, final []byte, err error) {
	rest := resp
	for {
		end := bytes.Index(rest, []byte("\r\n\r\n"))
		if end < 0 {
			return interims, rest, nil
		}
		line, _, _ := bytes.Cut(rest[:end], []byte("\r\n"))
		fields := strings.SplitN(string(line), " ", 3)
		if len(fields) < 2 || len(fields[1]) != 3 || fields[1][0] != '1' {
			return interims, rest, nil
		}
		if fields[1] == "101" {
			return nil, nil, errors.New("101 Switching Protocols is " + notCovered)
		}
		interims = append(interims, rest[:end+4])
		rest = rest[end+4:]
	}
}

// validateBodylessResponse checks a 204 / 304 response: no
// Transfer-Encoding, no Content-Length on 204 (RFC 9110 §8.6), one
// declared length on 304, and an empty body.
func validateBodylessResponse(code string, rs http1Message) error {
	cl := rs.header("Content-Length")
	if _, err := rs.declaredLength(); err != nil {
		return fmt.Errorf("response: %w", err)
	}
	switch {
	case len(rs.header("Transfer-Encoding")) > 0:
		return fmt.Errorf("status %s with Transfer-Encoding is %s", code, notCovered)
	case code == "204" && len(cl) > 0:
		return fmt.Errorf("status 204 with Content-Length is %s", notCovered)
	case len(rs.Body) != 0:
		return fmt.Errorf("status %s must have an empty body, got %d body bytes", code, len(rs.Body))
	}
	return nil
}

// checkChunkedBody requires body to be one complete chunked body with
// nothing after it.
func checkChunkedBody(side string, body []byte) error {
	var got bytes.Buffer
	if err := readChunkedBody(bufio.NewReader(bytes.NewReader(body)), &got); err != nil {
		return fmt.Errorf("%s: %w", side, err)
	}
	if extra := len(body) - got.Len(); extra != 0 {
		return fmt.Errorf("%s has %d bytes after the end of its chunked body", side, extra)
	}
	return nil
}

func checkBodyLength(side string, m http1Message) error {
	n, err := m.declaredLength()
	if err != nil {
		return fmt.Errorf("%s: %w", side, err)
	}
	if n != len(m.Body) {
		return fmt.Errorf("%s body is %d bytes but Content-Length is %d", side, len(m.Body), n)
	}
	return nil
}
