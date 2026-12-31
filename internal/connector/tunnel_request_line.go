package connector

import (
	"bytes"
	"strings"
	"time"
)

// Routing of request lines inside tunnels (USK-1535).
//
// The plaintext stream of a CONNECT / SOCKS5 tunnel or a tcp_forwards
// "auto" entry, and the decrypted stream of a CONNECT / SOCKS5 TLS MITM
// whose client negotiated no ALPN, are routed to the HTTP/1.x Layer by one
// rule (classifyTunnelRequestStart), so every request the HTTP/1.x parser
// would read passes the HTTP pipeline:
//
//  1. A leading run of CR / LF bytes is skipped, as the parser does
//     (RFC 9112 §2.2).
//  2. One of httpMethodsWithSpace is HTTP/1.x at once.
//  3. Any other RFC 9110 token followed by SP is HTTP/1.x when the first
//     line contains "HTTP/" after a SP or HTAB; a first line that ends
//     without it is not.
//  4. While the first line is unfinished, the router waits up to
//     requestLineWait; then the byte after the SP decides: a request
//     target starting with one of requestTargetStarts is HTTP/1.x,
//     anything else is not. Bytes that are still a strict prefix of a
//     listed method (rule 2) are HTTP/1.x.
//  5. When requestLinePeekWindow bytes are held undecided, the stream is
//     HTTP/1.x and the parser's limits apply.
//
// "token SP" alone does not decide: SSH identification strings, memcached,
// Redis inline commands and IRC start the same way. The direct listener's
// detection (DetectKind) and the transparent listener's
// (classifyTransparentBytes) are separate and unchanged.

// peekEnd tells a tunnel routing classifier whether more client bytes can
// still arrive.
type peekEnd int

const (
	// peekMore: more bytes may arrive; the classifier may stay undecided.
	peekMore peekEnd = iota
	// peekTimedOut: no more bytes will be waited for (deadline, EOF or
	// read error). The classifier must decide.
	peekTimedOut
	// peekWindowFull: requestLinePeekWindow bytes are held. The classifier
	// must decide.
	peekWindowFull
)

// requestTargetStarts are the request-target beginnings (ASCII
// case-insensitive) that make an unfinished first line HTTP/1.x: origin-form,
// asterisk-form and an http / https absolute-form (RFC 9112 §3.2).
var requestTargetStarts = []string{"/", "*", "http"}

// requestLinePeekWindow bounds how many client bytes the tunnel router
// peeks. It stays below bufio's default 4096-byte buffer, so Peek never
// fails with bufio.ErrBufferFull.
const requestLinePeekWindow = peekHeaderSize

// requestLineWait is how long the tunnel router waits for the rest of an
// unfinished first line once the client sent a byte.
const requestLineWait = innerClientFirstWait

// classifyTunnelRequestStart applies the tunnel request-line rule to the
// client's first bytes b. decided is false only when end is peekMore and b
// cannot be decided yet. Bytes still undecided when the window is full
// route to HTTP/1.x so the parser's limits apply.
func classifyTunnelRequestStart(b []byte, end peekEnd) (http1, decided bool) {
	rest := bytes.TrimLeft(b, "\r\n")
	for _, m := range httpMethodsWithSpace {
		if bytes.HasPrefix(rest, m) {
			return true, true
		}
	}
	tok := 0
	for tok < len(rest) && isMethodTokenChar(rest[tok]) {
		tok++
	}
	if tok == len(rest) {
		// Only CR / LF and a (possibly empty) token so far.
		return classifyBareToken(rest, end)
	}
	if tok == 0 || rest[tok] != ' ' {
		return false, true
	}
	return classifyRequestLineAfterToken(rest, tok, end)
}

// classifyBareToken decides bytes holding only CR / LF and token
// characters, rest being the part after the CR / LF run: undecided while
// more may come, HTTP/1.x when the window is full (the parser then applies
// its own limits), and when the client stopped HTTP/1.x only if rest is a
// non-empty strict prefix of a listed method.
func classifyBareToken(rest []byte, end peekEnd) (http1, decided bool) {
	switch end {
	case peekMore:
		return false, false
	case peekWindowFull:
		return true, true
	default:
		return isListedMethodPrefix(rest), true
	}
}

// isListedMethodPrefix reports whether tok is a non-empty strict prefix of
// one of httpMethodsWithSpace.
func isListedMethodPrefix(tok []byte) bool {
	if len(tok) == 0 {
		return false
	}
	for _, m := range httpMethodsWithSpace {
		if len(tok) < len(m) && bytes.HasPrefix(m, tok) {
			return true
		}
	}
	return false
}

// classifyRequestLineAfterToken decides a first line rest that starts with
// an unlisted token of length tok followed by a space. A line still
// unfinished when the window is full is HTTP/1.x (fail closed).
func classifyRequestLineAfterToken(rest []byte, tok int, end peekEnd) (http1, decided bool) {
	line, lineEnded := rest, false
	if lf := bytes.IndexByte(rest, '\n'); lf >= 0 {
		line, lineEnded = rest[:lf], true
	}
	if bytes.Contains(line, []byte(" HTTP/")) || bytes.Contains(line, []byte("\tHTTP/")) {
		return true, true
	}
	switch {
	case lineEnded:
		return false, true
	case end == peekMore:
		return false, false
	case end == peekWindowFull:
		return true, true
	default:
		return startsRequestTarget(rest[tok+1:]), true
	}
}

// startsRequestTarget reports whether target begins with one of
// requestTargetStarts, ASCII case-insensitively.
func startsRequestTarget(target []byte) bool {
	for _, s := range requestTargetStarts {
		if len(target) >= len(s) && strings.EqualFold(string(target[:len(s)]), s) {
			return true
		}
	}
	return false
}

// classifyInnerBytes classifies the client's first plaintext bytes in a
// CONNECT / SOCKS5 tunnel or a tcp_forwards "auto" entry. A TLS record and
// the HTTP/2 preface are checked first, at offset 0 only; everything else
// follows classifyTunnelRequestStart. A CONNECT request line inside a
// tunnel is HTTP/1.x (relayed CONNECT, target-scoped by the HTTP/1.x path);
// a SOCKS5 greeting is raw. decided is false (kind InnerUnknown) while
// more bytes are needed.
func classifyInnerBytes(b []byte, end peekEnd) (InnerProtocolKind, bool) {
	if len(b) > 0 && b[0] == tlsContentTypeHandshake {
		return InnerTLS, true
	}
	if len(b) >= 8 && bytes.Equal(b[:8], http2Preface[:8]) {
		return InnerH2C, true
	}
	if end == peekMore && len(b) > 0 && len(b) < 8 && bytes.HasPrefix(http2Preface, b) {
		return InnerUnknown, false
	}
	http1, decided := classifyTunnelRequestStart(b, end)
	switch {
	case !decided:
		return InnerUnknown, false
	case http1:
		return InnerHTTP1, true
	default:
		return InnerBytechunk, true
	}
}

// peekUntilDecided classifies pc's buffered bytes with classify, reading
// more until classify decides, the window is full, the client stops (EOF
// or error), or the deadline passes. The deadline is requestLineWait from
// now, or the caller's deadline when that is earlier (zero: none). The
// caller must already hold at least one byte. No byte is consumed and the
// read deadline is cleared before returning.
func peekUntilDecided[T any](pc *PeekConn, deadline time.Time, classify func([]byte, peekEnd) (T, bool)) T {
	if wait := time.Now().Add(requestLineWait); deadline.IsZero() || wait.Before(deadline) {
		deadline = wait
	}
	_ = pc.SetReadDeadline(deadline)
	defer func() { _ = pc.SetReadDeadline(time.Time{}) }()
	for {
		n := min(pc.Buffered(), requestLinePeekWindow)
		if n > 0 {
			b, _ := pc.Peek(n)
			end := peekMore
			if n == requestLinePeekWindow {
				end = peekWindowFull
			}
			if v, ok := classify(b, end); ok {
				return v
			}
		}
		if _, err := pc.Peek(n + 1); err != nil {
			b, _ := pc.Peek(min(pc.Buffered(), requestLinePeekWindow))
			v, _ := classify(b, peekTimedOut)
			return v
		}
	}
}

// peekInnerKind classifies a plaintext tunnel's first client bytes with
// classifyInnerBytes (see peekUntilDecided for deadline and window).
func peekInnerKind(pc *PeekConn, deadline time.Time) InnerProtocolKind {
	return peekUntilDecided(pc, deadline, classifyInnerBytes)
}
