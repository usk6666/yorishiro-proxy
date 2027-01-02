package parser

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"syscall"

	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
)

// Limits to prevent resource exhaustion.
const (
	// MaxRawCaptureSize is the package-default cap on bytes captured in
	// RawBytes (header section) and memory-mode RawBody (USK-769). Callers
	// that wire ParseOptions.MaxRawCapture override this value per-parse;
	// when ParseOptions.MaxRawCapture is zero, this default applies. The
	// constant remains exported so sibling packages (legacy callers, tests)
	// can reference the default directly.
	//
	// USK-800: kept as a const to preserve the public surface; the runtime
	// override knob is config.MaxRawCaptureSize → http1.WithMaxRawCaptureSize
	// → ParseOptions.MaxRawCapture.
	MaxRawCaptureSize = 2 << 20 // 2 MiB

	// maxRequestLineSize limits the request/status line length. It is
	// enforced by readLine before each append, so at most this many bytes
	// are buffered per line.
	//
	// 4 MiB — the same budget as maxHeaderSize — is set for browser parity
	// (USK-1137): browsers send request targets far beyond the old 8 KiB
	// cap, up to Chromium url/url_constants.h kMaxURLChars = 2 * 1024 * 1024
	// and Firefox network.standard-url.max-length = 1048576, both reachable
	// in absolute-form through a forward proxy. A line above
	// MaxRawCaptureSize still parses; RawBytes is then truncated with
	// Truncated=true. The status line shares the limit; that is harmless
	// because real status lines are tiny.
	maxRequestLineSize = 4 << 20 // 4 MiB

	// maxHeaderSize limits the total header section size (including all lines).
	// Set above MaxRawCaptureSize so raw bytes truncation is tested before
	// header parsing fails outright.
	maxHeaderSize = 4 << 20 // 4 MiB

	// maxHeaderCount limits the number of individual header lines.
	maxHeaderCount = 10000
)

// ErrRequestLineTooLong is returned (wrapped) by ParseRequest and
// ParseRequestWithOptions when the request line exceeds the request-line
// limit. The client-facing HTTP/1 Layer answers it with 414 URI Too Long
// (RFC 9110 §15.5.15). An over-long status line on the response side does
// not wrap it: that is an upstream fault, not a client one.
var ErrRequestLineTooLong = errors.New("request line too long")

// errLineTooLong is the unexported cause readLine wraps when a line exceeds
// its maxLen.
var errLineTooLong = errors.New("line exceeds maximum length")

// ErrHeaderSectionTooLarge is returned (wrapped) by ParseRequest and
// ParseRequestWithOptions when the request header section exceeds a parser
// limit: more than maxHeaderCount lines, a single line over maxHeaderSize,
// or a total size over maxHeaderSize. The client-facing HTTP/1 Layer
// answers it with 431 Request Header Fields Too Large (RFC 6585 §5).
var ErrHeaderSectionTooLarge = errors.New("request header section too large")

// errHeaderLimit is the unexported cause parseHeaderLines wraps when the
// header count or total size limit trips.
var errHeaderLimit = errors.New("header section limit exceeded")

// PartialRequestError is the error ParseRequestWithOptions returns when it
// fails after reading some of the request head. It carries the wire bytes
// consumed so far so callers can record what the client actually sent
// (USK-1181). The parsed fields are best-effort overlays; Raw is
// authoritative.
//
// errors.Is / errors.As see through it to Err (ErrRequestLineTooLong,
// ErrHeaderSectionTooLarge, os.ErrDeadlineExceeded, io.EOF, ...).
type PartialRequestError struct {
	// Err is the underlying parse error.
	Err error
	// Raw holds the request-head bytes read before the failure, capped at
	// ParseOptions.MaxRawCapture. Nil when no byte was read.
	Raw []byte
	// Truncated reports that Raw was cut at the capture cap.
	Truncated bool
	// RequestLineComplete reports that the request line, including its
	// terminator, was read. Method / RequestURI / Proto are set only then.
	RequestLineComplete bool
	// Method, RequestURI and Proto are the request-line fields as observed
	// on the wire.
	Method     string
	RequestURI string
	Proto      string
	// Headers holds the header lines fully read before the failure, in
	// wire order. A trailing fragment cut by the failure is not included.
	Headers RawHeaders
}

// Error returns the underlying error's message.
func (e *PartialRequestError) Error() string {
	if e == nil || e.Err == nil {
		return "partial request"
	}
	return e.Err.Error()
}

// Unwrap returns the underlying error.
func (e *PartialRequestError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ParseOptions carries per-parse knobs that the channel layer threads through
// to bound header / body raw-bytes capture in memory mode. The zero value
// means "use the package defaults" — equivalent to calling ParseRequest /
// ParseResponse without options.
type ParseOptions struct {
	// MaxRawCapture caps RawBytes (header section) and the memory-mode
	// RawBody (USK-769) at this byte count. Zero means use the
	// MaxRawCaptureSize package default. Spill-enabled body capture
	// (USK-772) honors the spill MaxSize instead — this knob does not
	// reach it.
	MaxRawCapture int64

	// RequestMethod reports the method of the request a parsed response
	// answers. Only ParseResponseWithOptions consults it, once, after the
	// response's header section has been read — so a caller whose parse
	// starts before its request is written still sees the method. A
	// response to HEAD has no body whatever its Content-Length /
	// Transfer-Encoding declare (RFC 9112 §6.3 rule 1), and neither has a
	// 2xx response to CONNECT (rule 2), so such a body is read as empty
	// and the bytes that follow are left unread. Nil, or an empty result,
	// means unknown and keeps the header-framed body rules (see
	// ResponseFraming).
	RequestMethod func() string
}

// rawSink is the minimal write/truncation interface used by readLine and
// parseHeaderLines. Two implementations satisfy it:
//
//   - *captureWriter for header-section capture (WireHead, with the
//     RawBytes record view capped at MaxRawCaptureSize); memory-only
//     (header sections never spill) and bounded by the parser limits.
//   - *bodyCaptureSink for body capture (RawBody), where USK-772 added a
//     memory-then-disk-spill mode bounded by MaxBodySize.
//
// A nil rawSink is permitted (treated as a no-op writer) so that
// downstream parser internals can share the same code regardless of whether
// the caller wants capture.
type rawSink interface {
	write(p []byte)
}

// captureWriter records every header-section byte written to it. The
// buffer is bounded by the parser limits (maxRequestLineSize /
// maxHeaderSize), not by cap: the complete head is the send source
// (WireHead, USK-1320). cap is the per-parse raw-capture cap injected via
// ParseOptions.MaxRawCapture (zero means MaxRawCaptureSize) and applies
// only to the record view (RawBytes / PartialRequestError.Raw).
type captureWriter struct {
	buf bytes.Buffer
	cap int
}

// effectiveCap returns the active byte cap, falling back to the package
// default when cw.cap is zero.
func (cw *captureWriter) effectiveCap() int {
	if cw.cap > 0 {
		return cw.cap
	}
	return MaxRawCaptureSize
}

func (cw *captureWriter) write(p []byte) {
	if cw == nil {
		return
	}
	cw.buf.Write(p)
}

// truncated reports whether the captured head exceeds the record cap.
func (cw *captureWriter) truncated() bool {
	return cw.buf.Len() > cw.effectiveCap()
}

// cappedCopy returns a fresh copy of the record view: the first
// effectiveCap bytes of the capture. Nil when nothing was captured. Used on
// the error path so the PartialRequestError does not pin the full buffer.
func (cw *captureWriter) cappedCopy() []byte {
	if cw.buf.Len() == 0 {
		return nil
	}
	return bytes.Clone(cw.buf.Bytes()[:min(cw.buf.Len(), cw.effectiveCap())])
}

// finalize copies the complete capture once and returns it as wireHead,
// together with the record view rawBytes — a prefix of wireHead capped at
// effectiveCap, sharing its backing array with a capacity limit so an
// append on either cannot clobber the other — and whether the record view
// was capped.
func (cw *captureWriter) finalize() (wireHead, rawBytes []byte, truncated bool) {
	if cw.buf.Len() == 0 {
		return nil, nil, false
	}
	wireHead = bytes.Clone(cw.buf.Bytes())
	n := min(len(wireHead), cw.effectiveCap())
	return wireHead, wireHead[:n:n], len(wireHead) > n
}

// rawHeaderTruncatedAnomaly describes a header section whose record view
// was capped. Envelope.Raw for such a message is the capped head followed
// by the captured body, not a contiguous wire prefix.
func rawHeaderTruncatedAnomaly(recorded, total int) Anomaly {
	return Anomaly{
		Type: AnomalyRawHeaderTruncated,
		Detail: fmt.Sprintf("RawBytes capped at %d of %d header bytes (max_raw_capture_size); "+
			"the complete header section is kept for the wire; the record keeps the capped head followed by the body", recorded, total),
	}
}

// ParseRequest reads and parses an HTTP/1.x request from r using the
// package-default capture cap (MaxRawCaptureSize). Equivalent to
// ParseRequestWithOptions(r, ParseOptions{}).
func ParseRequest(r *bufio.Reader) (*RawRequest, error) {
	return ParseRequestWithOptions(r, ParseOptions{})
}

// ParseRequestWithOptions reads and parses an HTTP/1.x request from r with
// per-parse knobs. opts.MaxRawCapture caps RawBytes (header) and the
// memory-mode RawBody; zero falls back to MaxRawCaptureSize.
//
// Returns the parsed request including anomaly information. Invalid or
// malformed requests are parsed on a best-effort basis with anomalies
// recorded rather than returning errors. Errors are returned only for
// unrecoverable I/O failures or when no meaningful request can be extracted
// at all (e.g., connection closed).
//
// Every error is a *PartialRequestError carrying the request-head bytes
// read before the failure (USK-1181). A header section over a parser limit
// wraps ErrHeaderSectionTooLarge.
func ParseRequestWithOptions(r *bufio.Reader, opts ParseOptions) (*RawRequest, error) {
	cw := &captureWriter{cap: capInt(opts.MaxRawCapture)}

	// Parse request line.
	method, requestURI, proto, skipped, lineTerminated, wsDetail, err := parseRequestLineTerm(r, cw)
	if err != nil {
		return nil, &PartialRequestError{
			Err:       fmt.Errorf("parse request line: %w", err),
			Raw:       cw.cappedCopy(),
			Truncated: cw.truncated(),
		}
	}

	req := &RawRequest{
		Method:     method,
		RequestURI: requestURI,
		Proto:      proto,
	}

	// Parse headers.
	headers, anomalies, err := parseHeaders(r, cw)
	if err != nil {
		if errors.Is(err, errHeaderLimit) || errors.Is(err, errLineTooLong) {
			err = fmt.Errorf("%w: %w", ErrHeaderSectionTooLarge, err)
		}
		perr := &PartialRequestError{
			Err:                 fmt.Errorf("parse headers: %w", err),
			Raw:                 cw.cappedCopy(),
			Truncated:           cw.truncated(),
			RequestLineComplete: lineTerminated,
			Headers:             headers,
		}
		if lineTerminated {
			perr.Method, perr.RequestURI, perr.Proto = method, requestURI, proto
		}
		return nil, perr
	}
	req.Headers = headers
	req.Anomalies = anomalies
	req.StartLineOffset = skipped
	if skipped > 0 {
		req.Anomalies = append(req.Anomalies, Anomaly{
			Type:   AnomalyLeadingEmptyLines,
			Detail: fmt.Sprintf("%d CR/LF bytes before the request line", skipped),
		})
	}
	if wsDetail != "" {
		req.Anomalies = append(req.Anomalies, Anomaly{
			Type:   AnomalyRequestLineWhitespace,
			Detail: wsDetail,
		})
	}

	// Detect smuggling anomalies from headers.
	detectSmugglingAnomalies(req.Headers, &req.Anomalies)

	// Determine body reader. The body sink inherits the same memory cap so
	// header and body capture share the operator-tunable budget.
	req.Body = resolveRequestBody(r, req.Headers, req.Proto, opts.MaxRawCapture)

	// Set connection close semantics.
	req.Close = shouldClose(req.Headers, req.Proto)

	// Finalize raw bytes capture: WireHead is the send source, RawBytes
	// the capped record copy (USK-1320).
	req.WireHead, req.RawBytes, req.Truncated = cw.finalize()
	if req.Truncated {
		req.Anomalies = append(req.Anomalies, rawHeaderTruncatedAnomaly(len(req.RawBytes), len(req.WireHead)))
	}

	return req, nil
}

// ParseResponse reads and parses an HTTP/1.x response from r using the
// package-default capture cap. Equivalent to
// ParseResponseWithOptions(r, ParseOptions{}).
func ParseResponse(r *bufio.Reader) (*RawResponse, error) {
	return ParseResponseWithOptions(r, ParseOptions{})
}

// ParseResponseWithOptions reads and parses an HTTP/1.x response from r with
// per-parse knobs. See ParseRequestWithOptions for the option semantics.
// Like ParseRequest, malformed responses are parsed on a best-effort basis
// with anomalies recorded.
func ParseResponseWithOptions(r *bufio.Reader, opts ParseOptions) (*RawResponse, error) {
	cw := &captureWriter{cap: capInt(opts.MaxRawCapture)}

	// Parse status line.
	proto, statusCode, status, err := parseStatusLine(r, cw)
	if err != nil {
		return nil, fmt.Errorf("parse status line: %w", err)
	}

	resp := &RawResponse{
		Proto:      proto,
		StatusCode: statusCode,
		Status:     status,
	}

	// Parse headers.
	headers, anomalies, err := parseHeaders(r, cw)
	if err != nil {
		return nil, fmt.Errorf("parse headers: %w", err)
	}
	resp.Headers = headers
	resp.Anomalies = anomalies
	resp.Close = shouldClose(resp.Headers, resp.Proto)

	// Detect smuggling anomalies.
	detectSmugglingAnomalies(resp.Headers, &resp.Anomalies)

	// Determine body reader (RFC 9112 §6.3).
	var method string
	if opts.RequestMethod != nil {
		method = opts.RequestMethod()
	}
	resp.Body = resolveResponseBody(r, ResponseFraming(resp.Headers, resp.Proto, resp.StatusCode, method), opts.MaxRawCapture)

	// Finalize raw bytes capture (see ParseRequestWithOptions).
	resp.WireHead, resp.RawBytes, resp.Truncated = cw.finalize()
	if resp.Truncated {
		resp.Anomalies = append(resp.Anomalies, rawHeaderTruncatedAnomaly(len(resp.RawBytes), len(resp.WireHead)))
	}

	return resp, nil
}

// capInt narrows an int64 cap into the int field used by captureWriter.
// Negative or zero values become zero (treated as "use MaxRawCaptureSize"
// downstream); values above MaxInt clamp to MaxInt to avoid overflow on
// 32-bit hosts. The latter never occurs at our deployment scale but the
// guard keeps the conversion total.
func capInt(n int64) int {
	if n <= 0 {
		return 0
	}
	const maxInt = int64(int(^uint(0) >> 1))
	if n > maxInt {
		return int(maxInt)
	}
	return int(n)
}

// ParseRequestLine reads only the request line from r and splits it into
// method, request-target, and HTTP-version exactly as observed on the wire.
// No headers are read. It shares the line reader and splitting rules with
// ParseRequest, including the request-line length limit and best-effort
// handling of a partial line (EOF or deadline before the terminator).
//
// Callers that must bound the read more tightly than the request-line limit
// (e.g. the connector's capacity-rejection path) wrap r around an
// io.LimitReader.
func ParseRequestLine(r *bufio.Reader) (method, requestTarget, proto string, err error) {
	return parseRequestLine(r, nil)
}

// parseRequestLine reads the request line (e.g., "GET /path HTTP/1.1\r\n").
func parseRequestLine(r *bufio.Reader, cw rawSink) (method, requestURI, proto string, err error) {
	method, requestURI, proto, _, _, _, err = parseRequestLineTerm(r, cw)
	return method, requestURI, proto, err
}

// parseRequestLineTerm is parseRequestLine that also reports how many CR /
// LF bytes preceded the request line (skipped), whether the line ended
// with its terminator (false for a partial line cut by EOF or a read
// error), and, when the line was not split on single SP bytes, the
// RequestLineWhitespace anomaly detail (wsDetail; see splitRequestLine).
//
// RFC 9112 §2.2: a server SHOULD ignore at least one empty line received
// before the request line. Every CR / LF byte there is skipped — not only
// whole CRLF lines — as nginx, haproxy and http_parser do, so the line
// read here is the one such an upstream acts on. The skipped bytes go to
// cw (they are part of the head as read, sent and recorded verbatim) and
// share the request-line budget: skipped + request line must fit
// maxRequestLineSize, or the read fails with ErrRequestLineTooLong.
func parseRequestLineTerm(r *bufio.Reader, cw rawSink) (method, requestURI, proto string, skipped int, terminated bool, wsDetail string, err error) {
	skipped, err = skipLeadingEmptyLines(r, cw, maxRequestLineSize)
	if err != nil {
		if errors.Is(err, errLineTooLong) {
			return "", "", "", skipped, false, "", fmt.Errorf("read request line: %w: %w", ErrRequestLineTooLong, err)
		}
		return "", "", "", skipped, false, "", fmt.Errorf("read request line: %w", err)
	}

	line, terminated, err := readLineTerm(r, cw, maxRequestLineSize-skipped)
	if err != nil {
		if errors.Is(err, errLineTooLong) {
			return "", "", "", skipped, false, "", fmt.Errorf("read request line: %w: %w", ErrRequestLineTooLong, err)
		}
		return "", "", "", skipped, false, "", fmt.Errorf("read request line: %w", err)
	}

	method, requestURI, proto, wsDetail = splitRequestLine(line)
	return method, requestURI, proto, skipped, terminated, wsDetail, nil
}

// splitRequestLine splits a request line (terminator already removed)
// into METHOD, request-target and the rest (the HTTP version).
//
// RFC 9112 §3 lets a recipient split on whitespace-delimited word
// boundaries, treating any run of SP, HTAB, VT (0x0B), FF (0x0C) or bare
// CR as the separator and ignoring preceding whitespace. Lenient servers
// do, so the line is read that way: leading whitespace is skipped and each
// separator is a run of those bytes. Only those ASCII bytes count — a
// multi-byte UTF-8 sequence in the target (U+00A0, U+0085) never splits.
// The line holds no LF, so every CR in it is a bare CR. Everything after
// the second separator is the version as read.
//
// A line that is not exactly "METHOD SP target SP version" (leading or
// trailing whitespace, a separator other than one SP, further words after
// the version) yields wsDetail naming what was seen, comma-separated; a
// clean line yields "". Trailing whitespace and further words stay in the
// version as read; only the anomaly records them. With fewer than
// three parts the version defaults to HTTP/1.1 (best effort).
func splitRequestLine(line string) (method, requestURI, proto, wsDetail string) {
	var notes wsNotes
	i := skipRequestLineSpace(line, 0)
	if i > 0 {
		notes.add("leading whitespace")
	}
	end := requestLineWordEnd(line, i)
	method = line[i:end]
	proto = "HTTP/1.1"
	if end < len(line) {
		i = notes.separator(line, end)
		end = requestLineWordEnd(line, i)
		requestURI = line[i:end]
		if end < len(line) {
			i = notes.separator(line, end)
			proto = line[i:]
			if j := requestLineWordEnd(line, i); skipRequestLineSpace(line, j) < len(line) {
				notes.add("extra words after version")
			}
		}
	}
	if n := len(line); n > 0 && isRequestLineSpace(line[n-1]) {
		notes.add("trailing whitespace")
	}
	return method, requestURI, proto, strings.Join(notes, ", ")
}

// wsNotes collects, once each and in order, what splitRequestLine saw
// besides single SP separators.
type wsNotes []string

func (n *wsNotes) add(what string) {
	for _, s := range *n {
		if s == what {
			return
		}
	}
	*n = append(*n, what)
}

// separator returns the end of the whitespace run in line starting at i,
// noting every byte other than SP and a run longer than one byte.
func (n *wsNotes) separator(line string, i int) int {
	j := skipRequestLineSpace(line, i)
	for _, c := range []byte(line[i:j]) {
		switch c {
		case '\t':
			n.add("HTAB separator")
		case '\v':
			n.add("VT separator")
		case '\f':
			n.add("FF separator")
		case '\r':
			n.add("bare CR separator")
		}
	}
	if j-i > 1 {
		n.add("repeated separator")
	}
	return j
}

// skipRequestLineSpace returns the end of the whitespace run in line
// starting at i.
func skipRequestLineSpace(line string, i int) int {
	for i < len(line) && isRequestLineSpace(line[i]) {
		i++
	}
	return i
}

// requestLineWordEnd returns the end of the non-whitespace run in line
// starting at i.
func requestLineWordEnd(line string, i int) int {
	for i < len(line) && !isRequestLineSpace(line[i]) {
		i++
	}
	return i
}

// isRequestLineSpace reports whether c is request-line whitespace per
// RFC 9112 §3: SP, HTAB, VT, FF or CR (a CR inside a read line is never
// followed by LF, i.e. it is a bare CR).
func isRequestLineSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\v', '\f', '\r':
		return true
	}
	return false
}

// skipLeadingEmptyLines consumes the CR (0x0D) and LF (0x0A) bytes at the
// front of r, writing them to cw, and returns how many it consumed. It
// reads in buffered chunks (Peek / Discard), not a byte per read. When
// more than limit such bytes are present it consumes limit of them and
// returns errLineTooLong. A read error (EOF included) that ends the run
// is returned as is; the caller's next read reports it again if no byte
// follows.
func skipLeadingEmptyLines(r *bufio.Reader, cw rawSink, limit int) (int, error) {
	n := 0
	for {
		if _, err := r.Peek(1); err != nil {
			if n > 0 && errors.Is(err, io.EOF) {
				// The request line read that follows reports the EOF.
				return n, nil
			}
			return n, err
		}
		buf, _ := r.Peek(r.Buffered())
		k := 0
		for k < len(buf) && (buf[k] == '\r' || buf[k] == '\n') {
			k++
		}
		if n+k > limit {
			k = limit - n
			if cw != nil {
				cw.write(buf[:k])
			}
			_, _ = r.Discard(k)
			return limit, fmt.Errorf("%w %d", errLineTooLong, limit)
		}
		if k > 0 {
			if cw != nil {
				cw.write(buf[:k])
			}
			_, _ = r.Discard(k)
			n += k
		}
		if k < len(buf) {
			return n, nil
		}
	}
}

// parseStatusLine reads the status line (e.g., "HTTP/1.1 200 OK\r\n").
func parseStatusLine(r *bufio.Reader, cw rawSink) (proto string, statusCode int, status string, err error) {
	line, err := readLine(r, cw, maxRequestLineSize)
	if err != nil {
		return "", 0, "", fmt.Errorf("read status line: %w", err)
	}

	// HTTP-VERSION SP STATUS-CODE SP REASON-PHRASE
	// At minimum we need "HTTP/x.y NNN"
	spIdx := strings.IndexByte(line, ' ')
	if spIdx < 0 {
		return line, 0, "", nil
	}
	proto = line[:spIdx]
	rest := line[spIdx+1:]

	// Extract status code.
	codeStr := rest
	var reason string
	if spIdx2 := strings.IndexByte(rest, ' '); spIdx2 >= 0 {
		codeStr = rest[:spIdx2]
		reason = rest[spIdx2+1:]
	}

	code, parseErr := strconv.Atoi(codeStr)
	if parseErr != nil {
		// Non-numeric status code — record as-is, code stays 0.
		return proto, 0, rest, nil
	}

	// Status includes the code and reason: "200 OK"
	status = strings.TrimSpace(codeStr + " " + reason)
	return proto, code, status, nil
}

// readLine reads a CRLF- or LF-terminated line from r, capturing bytes.
// Returns the line content without the terminator.
// Returns an error if the line exceeds maxLen.
func readLine(r *bufio.Reader, cw rawSink, maxLen int) (string, error) {
	line, _, err := readLineTerm(r, cw, maxLen)
	return line, err
}

// readLineTerm is readLine that also reports whether the returned line
// ended with its LF terminator. A partial line returned on EOF or a read
// error reports false.
func readLineTerm(r *bufio.Reader, cw rawSink, maxLen int) (string, bool, error) {
	var line []byte
	terminated := false
	for {
		segment, err := r.ReadSlice('\n')

		// Check maxLen BEFORE appending to prevent large allocations.
		if len(line)+len(segment) > maxLen {
			remaining := maxLen - len(line)
			if remaining > 0 && cw != nil {
				cw.write(segment[:remaining])
			}
			return "", false, fmt.Errorf("%w %d", errLineTooLong, maxLen)
		}

		line = append(line, segment...)
		if cw != nil {
			cw.write(segment)
		}

		if err == nil {
			terminated = true
			break
		}
		if err == bufio.ErrBufferFull {
			// Line is longer than bufio buffer; keep reading.
			continue
		}
		// I/O error or EOF.
		if len(line) > 0 {
			// Return what we have on EOF (partial line).
			break
		}
		return "", false, err
	}

	// Strip exactly one trailing CRLF or LF terminator, preserving any other
	// trailing CR/LF characters so that embedded CR anomaly detection works.
	if n := len(line); n > 0 {
		if line[n-1] == '\n' {
			n--
			if n > 0 && line[n-1] == '\r' {
				n--
			}
		}
		line = line[:n]
	}
	return string(line), terminated, nil
}

// parseHeaders parses HTTP headers until the blank line terminator.
// It handles obs-fold (continuation lines starting with SP or HT).
func parseHeaders(r *bufio.Reader, cw *captureWriter) (RawHeaders, []Anomaly, error) {
	return parseHeaderLines(r, cw, maxHeaderSize)
}

// ParseHeaderSection parses section — the header lines after a start line,
// through the empty line that ends them — with the same loop ParseRequest
// runs (obs-fold, OWS trimming, name taken as the bytes before the first
// colon, header limits). Anomalies are discarded. A connector that peeks a
// request head before the Layer parses it uses this so both readers agree
// on every header (USK-1410).
func ParseHeaderSection(section []byte) (RawHeaders, error) {
	headers, _, err := parseHeaderLines(bufio.NewReader(bytes.NewReader(section)), nil, maxHeaderSize)
	return headers, err
}

// parseHeaderLines implements the shared line-by-line header/trailer parser.
// Used by parseHeaders for initial header sections (with cw capturing RawBytes)
// and by dechunkedReader.consumeTrailers for chunked trailer sections (with
// the body capture sink). Honors obs-fold, OWS preservation, embedded-CR
// detection, space-before-colon detection, and colon-less line fallback.
//
// cw may be nil — in that case bytes are not captured. Both *captureWriter
// (header capture) and *bodyCaptureSink (body capture; USK-772) satisfy the
// rawSink interface.
//
// maxSize caps the total line bytes (including approximated CRLF overhead).
// Header count is capped at maxHeaderCount.
func parseHeaderLines(r *bufio.Reader, cw rawSink, maxSize int) (RawHeaders, []Anomaly, error) {
	var headers RawHeaders
	var anomalies []Anomaly
	var totalSize int
	// lastIsFragment reports that headers[len(headers)-1] came from a line
	// cut short by EOF / a read error. On a later read error it is dropped
	// from the returned (partial) headers so callers never see a fragment
	// as a complete header (USK-1181).
	lastIsFragment := false

	for {
		if len(headers) >= maxHeaderCount {
			return headers, anomalies, fmt.Errorf("%w: header count exceeds limit %d", errHeaderLimit, maxHeaderCount)
		}

		line, terminated, err := readLineTerm(r, cw, maxSize)
		if err != nil {
			if lastIsFragment {
				headers = headers[:len(headers)-1]
			}
			return headers, anomalies, fmt.Errorf("read header line: %w", err)
		}

		totalSize += len(line) + 2 // approximate +2 for CRLF
		if totalSize > maxSize {
			return headers, anomalies, fmt.Errorf("%w: header section exceeds maximum size %d", errHeaderLimit, maxSize)
		}
		lastIsFragment = false

		// Empty line = end of headers.
		if line == "" {
			break
		}

		// Check for obs-fold (continuation line starting with SP or HT).
		if line[0] == ' ' || line[0] == '\t' {
			if len(headers) > 0 {
				// Append to previous header value.
				headers[len(headers)-1].Value += " " + strings.TrimLeft(line, " \t")
				anomalies = append(anomalies, Anomaly{
					Type:   AnomalyObsFold,
					Detail: "obsolete line folding detected in header",
				})
			} else {
				// Orphan continuation line with no preceding header.
				anomalies = append(anomalies, Anomaly{
					Type:   AnomalyObsFold,
					Detail: "obsolete line folding with no preceding header",
				})
			}
			continue
		}

		headers = append(headers, parseHeaderField(line, &anomalies))
		lastIsFragment = !terminated
	}

	return headers, anomalies, nil
}

// parseHeaderField parses one "Name: Value" header line, appending any
// anomalies it detects. A line without a colon is kept best-effort as a
// header with that name and an empty value.
func parseHeaderField(line string, anomalies *[]Anomaly) RawHeader {
	colonIdx := strings.IndexByte(line, ':')
	if colonIdx < 0 {
		// No colon — malformed header; record as best-effort with empty value.
		return RawHeader{Name: line, Value: ""}
	}

	name := line[:colonIdx]
	value := line[colonIdx+1:]

	// Check for space before colon (header injection / obfuscation).
	if strings.HasSuffix(name, " ") || strings.HasSuffix(name, "\t") {
		*anomalies = append(*anomalies, Anomaly{
			Type:   AnomalyHeaderInjection,
			Detail: fmt.Sprintf("whitespace before colon in header name: %q", name),
		})
	}

	// Check for embedded CR in header name or value (bare \r not part of line terminator).
	if strings.ContainsRune(name, '\r') || strings.ContainsRune(value, '\r') {
		*anomalies = append(*anomalies, Anomaly{
			Type:   AnomalyHeaderInjection,
			Detail: fmt.Sprintf("embedded CR in header: %q", name),
		})
	}

	// Preserve raw value before OWS trimming for anomaly detection.
	rawValue := value
	// Trim optional leading whitespace from value (OWS per RFC 7230).
	value = strings.TrimLeft(value, " \t")
	// Trim trailing OWS.
	value = strings.TrimRight(value, " \t")

	hdr := RawHeader{Name: name, Value: value}
	if rawValue != value {
		hdr.RawValue = rawValue
	}
	return hdr
}

// detectSmugglingAnomalies inspects headers for HTTP request smuggling patterns.
func detectSmugglingAnomalies(headers RawHeaders, anomalies *[]Anomaly) {
	clValues := headers.Values("Content-Length")
	teValues := headers.Values("Transfer-Encoding")

	hasCL := len(clValues) > 0
	hasTE := len(teValues) > 0

	// CL/TE conflict.
	if hasCL && hasTE {
		*anomalies = append(*anomalies, Anomaly{
			Type:   AnomalyCLTE,
			Detail: "both Content-Length and Transfer-Encoding headers present",
		})
	}

	// Duplicate Content-Length with different values.
	if len(clValues) > 1 {
		unique := make(map[string]struct{})
		for _, v := range clValues {
			unique[strings.TrimSpace(v)] = struct{}{}
		}
		if len(unique) > 1 {
			*anomalies = append(*anomalies, Anomaly{
				Type:   AnomalyDuplicateCL,
				Detail: fmt.Sprintf("multiple Content-Length headers with different values: %v", clValues),
			})
		}
	}

	// Check Transfer-Encoding values — validate each token in comma-separated
	// lists per RFC 7230. Standard tokens: chunked, compress, deflate, gzip, identity.
	for _, te := range teValues {
		for _, rawToken := range strings.Split(te, ",") {
			token := strings.ToLower(strings.TrimSpace(rawToken))
			if token == "" {
				continue
			}
			if token != "chunked" && token != "identity" && token != "gzip" && token != "compress" && token != "deflate" {
				*anomalies = append(*anomalies, Anomaly{
					Type:   AnomalyInvalidTE,
					Detail: fmt.Sprintf("non-standard Transfer-Encoding token %q in header value %q", token, te),
				})
			}
		}
	}

	// Check for TE obfuscation using raw (pre-OWS-trim) values.
	detectTEObfuscation(headers, anomalies)

	// Multiple Transfer-Encoding headers.
	if len(teValues) > 1 {
		*anomalies = append(*anomalies, Anomaly{
			Type:   AnomalyAmbiguousTE,
			Detail: fmt.Sprintf("multiple Transfer-Encoding headers: %v", teValues),
		})
	}
}

// detectTEObfuscation checks Transfer-Encoding headers for suspicious whitespace.
// Only flags trailing OWS after the value or tab characters — the standard single
// leading space after the colon (normal OWS) is NOT flagged.
func detectTEObfuscation(headers RawHeaders, anomalies *[]Anomaly) {
	for _, hdr := range headers {
		if !strings.EqualFold(hdr.Name, "transfer-encoding") {
			continue
		}
		if hdr.RawValue == "" {
			continue
		}
		raw := hdr.RawValue
		trimmedRight := strings.TrimRight(raw, " \t")
		if len(trimmedRight) != len(raw) || strings.ContainsRune(raw, '\t') {
			*anomalies = append(*anomalies, Anomaly{
				Type:   AnomalyAmbiguousTE,
				Detail: fmt.Sprintf("Transfer-Encoding value has suspicious whitespace: %q", raw),
			})
		}
	}
}

// hasChunkedTE reports whether the Transfer-Encoding header value contains
// an exact "chunked" token. It splits by comma, trims whitespace, and performs
// case-insensitive comparison to avoid matching invalid values like "xchunked".
func hasChunkedTE(te string) bool {
	for _, token := range strings.Split(te, ",") {
		if strings.EqualFold(strings.TrimSpace(token), "chunked") {
			return true
		}
	}
	return false
}

// shouldClose determines if the connection should be closed after this message.
func shouldClose(headers RawHeaders, proto string) bool {
	if hasConnectionToken(headers, "close") {
		return true
	}

	// HTTP/1.0 defaults to close unless Connection: keep-alive.
	if proto == "HTTP/1.0" {
		return !hasConnectionToken(headers, "keep-alive")
	}

	// HTTP/1.1 defaults to keep-alive.
	return false
}

// resolveRequestBody creates an appropriate body reader for a request.
// Chunked encoding is decoded (chunk markers stripped) so the caller receives
// plain body data ready for forwarding. Raw bytes for recording are captured
// separately via the captureWriter in ParseRequest.
//
// memoryCap caps the memory-mode RawBody capture. Zero means use the package
// default (MaxRawCaptureSize); spill-mode capture honors the spill MaxSize
// instead (USK-769 / USK-772).
func resolveRequestBody(r *bufio.Reader, headers RawHeaders, proto string, memoryCap int64) io.Reader {
	f := RequestFraming(headers, proto)
	switch {
	case f.Chunked:
		// Decode the chunked body to plain data.
		return newDechunkedReaderWithCap(r, memoryCap)
	case f.ContentLength >= 0:
		// Content-Length present: read exactly that many bytes.
		return newContentLengthBodyReaderWithCap(r, f.ContentLength, memoryCap)
	default:
		// Invalid Content-Length, or neither Content-Length nor chunked TE:
		// for requests no body is assumed (unlike responses, which use EOF).
		return newIdentityBodyReaderWithCap(io.LimitReader(r, 0), memoryCap)
	}
}

// BodyFraming is how a message frames its body on the wire (RFC 9112
// §6.3), as resolveRequestBody / resolveResponseBody read it. A framing
// with none of Chunked, CloseDelimited or a non-negative ContentLength
// frames an empty body.
type BodyFraming struct {
	// Chunked reports a Transfer-Encoding header carrying the chunked
	// token (any TE header; never on HTTP/1.0).
	Chunked bool
	// ContentLength is the parsed Content-Length when not chunked, or -1
	// when the header is absent or does not parse (an invalid
	// Content-Length frames an empty body).
	ContentLength int64
	// CloseDelimited reports a response body that ends when the
	// connection closes (RFC 9112 §6.3 rule 8). Never set for a request.
	CloseDelimited bool
}

// HasBody reports whether the framing can carry body bytes: chunked, a
// valid Content-Length greater than zero, or close-delimited.
func (f BodyFraming) HasBody() bool {
	return f.Chunked || f.ContentLength > 0 || f.CloseDelimited
}

// RequestFraming returns how a request with headers and proto frames its
// body. It is the decision resolveRequestBody makes, exported so a caller
// that must know whether a request carries a body (USK-1414 request body
// streaming) reads the same rule instead of re-deriving it from headers.
func RequestFraming(headers RawHeaders, proto string) BodyFraming {
	// HTTP/1.0 does not use chunked TE. Check ALL TE header values to
	// avoid smuggling via multiple TE headers.
	if proto != "HTTP/1.0" {
		for _, te := range headers.Values("Transfer-Encoding") {
			if hasChunkedTE(te) {
				return BodyFraming{Chunked: true, ContentLength: -1}
			}
		}
	}
	cl := headers.Get("Content-Length")
	if cl == "" {
		return BodyFraming{ContentLength: -1}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(cl), 10, 64)
	if err != nil || n < 0 {
		return BodyFraming{ContentLength: -1}
	}
	return BodyFraming{ContentLength: n}
}

// ResponseFraming returns how a response with headers, proto and status,
// answering a request with method, frames its body (RFC 9112 §6.3). It is
// the decision resolveResponseBody makes, exported so the Layer reads the
// same rule when it decides whether a response can carry a body and
// whether writing it ends the connection. method is compared exactly (RFC
// 9110 §9.1); "" means unknown and applies only the header and status
// rules.
//
//   - rule 1: a response to HEAD, and any 1xx / 204 / 304, has no body;
//   - rule 2: a 2xx response to CONNECT has no body (the connection
//     becomes a tunnel after the header section);
//   - chunked Transfer-Encoding (not on HTTP/1.0), then Content-Length (an
//     invalid one frames an empty body);
//   - rule 8: otherwise the body is delimited by the connection close.
//
// Deviation: §6.3 rule 4 is not implemented. A response whose
// Transfer-Encoding does not end in chunked (e.g. "gzip") should be
// close-delimited, and Transfer-Encoding should override Content-Length;
// here such a response is framed by Content-Length when one is present,
// and "chunked" is matched at any position in the coding list
// (hasChunkedTE), not only as the final coding.
func ResponseFraming(headers RawHeaders, proto string, statusCode int, method string) BodyFraming {
	none := BodyFraming{ContentLength: -1}
	switch {
	case method == "HEAD":
		return none
	case method == "CONNECT" && statusCode >= 200 && statusCode < 300:
		return none
	case (statusCode >= 100 && statusCode < 200) || statusCode == 204 || statusCode == 304:
		return none
	}
	f := RequestFraming(headers, proto)
	if f.Chunked || f.ContentLength >= 0 {
		return f
	}
	if headers.Get("Content-Length") != "" {
		// Present but invalid: an empty body, as for a request.
		return none
	}
	return BodyFraming{ContentLength: -1, CloseDelimited: true}
}

// ShouldClose reports whether a message with headers and proto ends its
// connection: a Connection: close token, or HTTP/1.0 without keep-alive.
func ShouldClose(headers RawHeaders, proto string) bool {
	return shouldClose(headers, proto)
}

// resolveResponseBody creates the body reader for a response framed as f.
// Chunked encoding is decoded (chunk markers stripped) so the caller
// receives plain body data ready for forwarding.
//
// memoryCap mirrors resolveRequestBody.
func resolveResponseBody(r *bufio.Reader, f BodyFraming, memoryCap int64) io.Reader {
	switch {
	case f.Chunked:
		return newDechunkedReaderWithCap(r, memoryCap)
	case f.ContentLength >= 0:
		return newContentLengthBodyReaderWithCap(r, f.ContentLength, memoryCap)
	case f.CloseDelimited:
		// Body ends at EOF (the connection close).
		return newIdentityBodyReaderWithCap(r, memoryCap)
	default:
		return newIdentityBodyReaderWithCap(io.LimitReader(r, 0), memoryCap)
	}
}

// identityBodyReader wraps a body io.Reader and tees the bytes it produces
// into a bodyCaptureSink so the consumer can retrieve the on-wire body bytes
// after the body has been fully drained. Used for Content-Length and
// close-delimited (RFC 9112 §6.3 rule 8) bodies.
//
// For identity bodies the dechunked semantic body and the on-wire RawBody are
// identical, but the tee preserves the property that RawBody is always
// available — uniformly across chunked and identity paths — so opaque
// send paths can always re-emit RawBody.
//
// USK-772: the sink supports memory-then-disk-spill so multi-MiB bodies can be
// captured without losing wire fidelity to the MaxRawCaptureSize cap. Spill is
// configured by the channel layer via EnableRawBodySpill before drain.
type identityBodyReader struct {
	r          io.Reader
	rawCapture *bodyCaptureSink

	// expected is the declared Content-Length, or -1 when the body is not
	// length-framed (EOF-delimited, or a forced-empty body). read counts
	// the bytes delivered; truncated is set when the underlying reader hit
	// EOF (USK-1229) or a connection reset (USK-1412, reset set) before
	// expected bytes arrived.
	expected  int64
	read      int64
	truncated bool
	reset     bool
}

// newIdentityBodyReaderWithCap constructs an identityBodyReader whose body
// capture sink is bounded by memoryCap. Zero memoryCap falls back to
// MaxRawCaptureSize at write time. The body is not length-framed, so it
// never reports truncation.
func newIdentityBodyReaderWithCap(r io.Reader, memoryCap int64) *identityBodyReader {
	return &identityBodyReader{r: r, rawCapture: newBodyCaptureSinkWithCap(memoryCap), expected: -1}
}

// newContentLengthBodyReaderWithCap constructs an identityBodyReader for a
// body framed by Content-Length n. It reads at most n bytes from r and
// reports truncation (BodyTruncated) when r ends before n bytes arrived.
func newContentLengthBodyReaderWithCap(r io.Reader, n, memoryCap int64) *identityBodyReader {
	return &identityBodyReader{r: io.LimitReader(r, n), rawCapture: newBodyCaptureSinkWithCap(memoryCap), expected: n}
}

// EnableRawBodySpill installs the disk-spill knobs on the body capture sink.
// Call before the first Read to allow large bodies to spill to disk above
// threshold while preserving the RawBody wire-fidelity contract.
func (ir *identityBodyReader) EnableRawBodySpill(dir, prefix string, threshold, maxSize int64) {
	if ir == nil || ir.rawCapture == nil {
		return
	}
	ir.rawCapture.enableSpill(rawBodySpillConfig{
		dir:       dir,
		prefix:    prefix,
		threshold: threshold,
		maxSize:   maxSize,
	})
}

// SetRawTap implements RawTapSetter (USK-1409).
func (ir *identityBodyReader) SetRawTap(fn func([]byte)) {
	if ir == nil {
		return
	}
	ir.rawCapture.setTap(fn)
}

// Read implements io.Reader.
func (ir *identityBodyReader) Read(p []byte) (int, error) {
	n, err := ir.r.Read(p)
	if n > 0 {
		ir.rawCapture.write(p[:n])
		ir.read += int64(n)
	}
	if err != nil && ir.expected >= 0 && ir.read < ir.expected && !ir.truncated {
		ir.truncated, ir.reset = classifyBodyCut(err)
	}
	return n, err
}

// BodyTruncated implements BodyTruncationProvider (USK-1229).
func (ir *identityBodyReader) BodyTruncated() (bool, string) {
	if !ir.truncated {
		return false, ""
	}
	return true, fmt.Sprintf("connection %s after %d of %d Content-Length body bytes", cutVerb(ir.reset), ir.read, ir.expected)
}

// classifyBodyCut reports whether err, ending a body read before the body
// framed by the message's own headers was complete, means the peer cut
// the connection: a FIN (io.EOF / io.ErrUnexpectedEOF; USK-1229) or a TCP
// reset (ECONNRESET, seen through *net.OpError and tls.Conn; USK-1412,
// reset true). A read deadline, a conn the proxy closed (net.ErrClosed)
// and a framing error are proxy-initiated aborts or protocol errors, not
// cuts. The error itself is returned to the caller unchanged.
func classifyBodyCut(err error) (cut, reset bool) {
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return true, false
	case errors.Is(err, syscall.ECONNRESET):
		return true, true
	}
	return false, false
}

// cutVerb words a cut for the BodyTruncated detail.
func cutVerb(reset bool) string {
	if reset {
		return "reset"
	}
	return "closed"
}

// RawBody returns the on-wire body bytes captured during reads when the body
// fit in memory. Returns nil when the sink spilled to disk (use
// RawBodyBuffer for the disk-backed path). Call after the body has been
// fully drained.
func (ir *identityBodyReader) RawBody() []byte {
	if ir.rawCapture == nil {
		return nil
	}
	return ir.rawCapture.bytes()
}

// RawBodyBuffer returns the disk-backed bodybuf when the body crossed the
// spill threshold during capture. Returns nil otherwise (use RawBody for the
// memory path). The bodybuf carries one outstanding Retain at this point;
// the caller assumes ownership.
func (ir *identityBodyReader) RawBodyBuffer() *bodybuf.BodyBuffer {
	if ir.rawCapture == nil {
		return nil
	}
	return ir.rawCapture.buffer()
}

// RawBodyTruncated reports whether captured RawBody was capped (at
// MaxRawCaptureSize for memory mode, or maxSize for spill mode).
func (ir *identityBodyReader) RawBodyTruncated() bool {
	if ir.rawCapture == nil {
		return false
	}
	return ir.rawCapture.isTruncated()
}

// RawBodyLen implements RawBodyLenProvider (USK-1495).
func (ir *identityBodyReader) RawBodyLen() int64 {
	if ir == nil {
		return 0
	}
	return ir.rawCapture.length()
}
