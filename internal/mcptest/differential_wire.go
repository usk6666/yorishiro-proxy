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
// Proxy-Connection or Proxy-Authorization (any casing). Specs never carry
// obs-fold (validateDifferentialHTTP1Spec), so a header is one line.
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
	Body      []byte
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
			continue
		}
		name, val, _ := strings.Cut(l, ":")
		m.Headers = append(m.Headers, [2]string{name, strings.Trim(val, " \t")})
	}
	return m, nil
}

// declaredLength returns the single Content-Length of m (0 when absent).
func (m http1Message) declaredLength() (int, error) {
	cl := m.header("Content-Length")
	if len(cl) == 0 {
		return 0, nil
	}
	if len(cl) > 1 {
		return 0, errors.New("multiple Content-Length headers are " + notCovered)
	}
	n, err := strconv.Atoi(cl[0])
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid Content-Length %q", cl[0])
	}
	return n, nil
}

// validateDifferentialHTTP1Spec rejects inputs the HTTP/1.1 oracle does
// not frame or compare, rather than widening the allowed-transform table.
func validateDifferentialHTTP1Spec(req, resp []byte) error {
	if err := validateDifferentialRequest(req); err != nil {
		return err
	}
	return validateDifferentialResponse(resp)
}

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
	case rq.ObsFold:
		return errors.New("a request with an obs-fold header line is " + notCovered)
	case len(rq.header("Transfer-Encoding")) > 0:
		return errors.New("a request with Transfer-Encoding is " + notCovered)
	case parts[0] == "HEAD":
		return errors.New("HEAD (bodyless response despite its framing headers) is " + notCovered)
	}
	return checkBodyLength("request", rq)
}

// validateDifferentialResponse accepts a response framed by one
// Content-Length, by Transfer-Encoding: chunked alone (the body must parse
// completely with nothing left over), or a bodyless 204 / 304 (Content-Length
// allowed on 304 only, not compared against the empty body).
func validateDifferentialResponse(resp []byte) error {
	rs, err := splitHTTP1Message(resp)
	if err != nil {
		return fmt.Errorf("response: %w", err)
	}
	status := strings.SplitN(rs.StartLine, " ", 3)
	if len(status) < 2 {
		return fmt.Errorf("status line %q is malformed", rs.StartLine)
	}
	te, cl := rs.header("Transfer-Encoding"), rs.header("Content-Length")
	switch code := status[1]; {
	case strings.HasPrefix(code, "1"):
		return fmt.Errorf("1xx interim response %s is %s", code, notCovered)
	case rs.ObsFold:
		return errors.New("a response with an obs-fold header line is " + notCovered)
	case code == "204" || code == "304":
		return validateBodylessResponse(code, rs)
	case len(te) > 0:
		got, err := readHTTP1Response(bufio.NewReader(bytes.NewReader(resp)))
		if err != nil {
			return fmt.Errorf("response: %w", err)
		}
		if extra := len(resp) - len(got); extra != 0 {
			return fmt.Errorf("response has %d bytes after the end of its chunked body", extra)
		}
		return nil
	case len(cl) == 0:
		return errors.New("a response without Content-Length (EOF-delimited body) is " + notCovered)
	}
	return checkBodyLength("response", rs)
}

// validateBodylessResponse checks a 204 / 304 response: no
// Transfer-Encoding, no Content-Length on 204 (RFC 9110 §8.6), at most one
// on 304, and an empty body.
func validateBodylessResponse(code string, rs http1Message) error {
	cl := rs.header("Content-Length")
	switch {
	case len(rs.header("Transfer-Encoding")) > 0:
		return fmt.Errorf("status %s with Transfer-Encoding is %s", code, notCovered)
	case code == "204" && len(cl) > 0:
		return fmt.Errorf("status 204 with Content-Length is %s", notCovered)
	case len(cl) > 1:
		return errors.New("multiple Content-Length headers are " + notCovered)
	case len(rs.Body) != 0:
		return fmt.Errorf("status %s must have an empty body, got %d body bytes", code, len(rs.Body))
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
