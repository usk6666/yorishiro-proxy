package connector

import (
	"bufio"
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
)

// Routing of request lines inside tunnels (USK-1535): one rule for the
// plaintext CONNECT / SOCKS5 / tcp_forwards auto streams and the no-ALPN
// TLS stream. Fixtures are the first bytes real clients send: request
// lines per RFC 9112 §3, optionally behind CR / LF (§2.2), and the first
// lines of SSH (RFC 4253 §4.2), memcached, Redis (inline and RESP) and
// IRC (RFC 2812) clients.

func TestClassifyTunnelRequestStart(t *testing.T) {
	window := peekHeaderSize
	tests := []struct {
		name        string
		in          string
		end         peekEnd
		wantHTTP1   bool
		wantDecided bool
	}{
		// Listed methods decide as soon as METHOD SP is seen.
		{"listed method", "GET ", peekMore, true, true},
		{"listed method behind CRLF", "\r\nPOST / HTTP/1.1\r\n", peekMore, true, true},
		{"listed method behind mixed CR/LF", "\n\r\n\rGET /", peekMore, true, true},
		// Other tokens need " HTTP/" on the first line.
		{"other token with version", "PROPFIND /dav/ HTTP/1.1\r\n", peekMore, true, true},
		{"other token with version, no line end yet", "PROPFIND /dav/ HTTP/1.1", peekMore, true, true},
		{"lower-case token with version", "get / HTTP/1.1\r\n", peekMore, true, true},
		{"CONNECT with version", "CONNECT h:443 HTTP/1.1\r\n", peekMore, true, true},
		{"40-char token with version", strings.Repeat("M", 40) + " / HTTP/1.1\r\n", peekMore, true, true},
		{"other token, tab before version", "PROPFIND /dav/\tHTTP/1.1\r\n", peekMore, true, true},
		{"other token, line without version", "PROPFIND /\r\n", peekMore, false, true},
		{"version case-sensitive", "PROPFIND / http/1.1\r\n", peekMore, false, true},
		{"other token, line unfinished", "PROPFIND /dav/", peekMore, false, false},
		{"token prefix", "PROP", peekMore, false, false},
		{"empty", "", peekMore, false, false},
		{"only CRLF", "\r\n", peekMore, false, false},
		// Non-HTTP line protocols and binary.
		{"ssh identification", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", peekMore, false, true},
		{"ssh identification unfinished", "SSH-2.0-OpenSSH_9.6p1", peekMore, false, false},
		{"memcached get", "get foo\r\n", peekMore, false, true},
		{"memcached set", "set k 0 0 5\r\n", peekMore, false, true},
		{"redis inline", "SET k v\r\n", peekMore, false, true},
		{"redis resp", "*1\r\n$4\r\nPING\r\n", peekMore, false, true},
		{"irc nick", "NICK x\r\n", peekMore, false, true},
		{"irc cap", "CAP LS 302\r\n", peekMore, false, true},
		{"binary", "\x00\x01", peekMore, false, true},
		{"high byte", "\x80abc", peekMore, false, true},
		{"socks5 byte", "\x05\x01\x00", peekMore, false, true},
		// RFC 9112 §3 whitespace (SP, HTAB, VT, FF, bare CR) separates
		// the parts, and whitespace before the method is skipped, as the
		// parser reads the line (USK-1544).
		{"leading space", " GET /", peekMore, true, true},
		{"leading space, unlisted method", " POST /x HTTP/1.1", peekMore, true, true},
		{"leading HTAB", "\tGET /", peekMore, true, true},
		{"CRLF then leading HTAB", "\r\n\tGET /", peekMore, true, true},
		{"HTAB after listed method", "GET\t/admin HTTP/1.1", peekMore, true, true},
		{"HTAB after listed method, no version", "GET\t/admin\r\n", peekMore, true, true},
		{"VT after listed method", "GET\v/admin", peekMore, true, true},
		{"FF after listed method", "POST\f/admin", peekMore, true, true},
		{"HTAB separators, unlisted method", "PROPFIND\t/x\tHTTP/1.1", peekMore, true, true},
		{"bare CR after method", "GET\r/x HTTP/1.1", peekMore, true, true},
		{"CR after method, next byte unknown", "GET\r", peekMore, false, false},
		{"CRLF after method", "GET\r\n", peekMore, false, true},
		{"only leading whitespace", " \t", peekMore, false, false},
		{"whitespace-only line behind CRLF", "\r\n \r\nGET / HTTP/1.1\r\n", peekMore, false, true},
		{"redis inline with HTAB", "SET\tk\tv\r\n", peekMore, false, true},
		{"memcached get with HTAB", "get\tfoo\r\n", peekMore, false, true},
		{"timeout, HTAB origin-form", "PROPFIND\t/x", peekTimedOut, true, true},
		{"timeout, SP HTAB origin-form", "PROPFIND \t/x", peekTimedOut, true, true},
		{"timeout, listed method SP HTAB", "GET \t/x", peekTimedOut, true, true},
		{"timeout, HTAB other target", "PROPFIND\tx", peekTimedOut, false, true},
		{"timeout, trailing CR", "PROPFIND\r", peekTimedOut, false, true},
		{"timeout, only whitespace", " ", peekTimedOut, false, true},
		{"token then CRLF", "GE\r\n", peekMore, false, true},
		// The wait ended with the first line unfinished: the request
		// target decides.
		{"timeout, origin-form", "PROPFIND /", peekTimedOut, true, true},
		{"timeout, asterisk-form", "PROPFIND *", peekTimedOut, true, true},
		{"timeout, absolute-form", "PROPFIND http://x/", peekTimedOut, true, true},
		{"timeout, absolute-form upper case", "PROPFIND HTTPS://x", peekTimedOut, true, true},
		{"timeout, other target", "PROPFIND x", peekTimedOut, false, true},
		{"timeout, partial scheme", "PROPFIND ht", peekTimedOut, false, true},
		{"timeout, nothing after SP", "PROPFIND ", peekTimedOut, false, true},
		{"timeout, token only", "PROPFIND", peekTimedOut, false, true},
		{"timeout, listed method without SP", "GET", peekTimedOut, true, true},
		{"timeout, listed method prefix", "G", peekTimedOut, true, true},
		{"timeout, listed method prefix behind CRLF", "\r\nPOS", peekTimedOut, true, true},
		{"timeout, unlisted token prefix", "PROPF", peekTimedOut, false, true},
		{"timeout, only CRLF", "\r\n", peekTimedOut, false, true},
		{"timeout, empty", "", peekTimedOut, false, true},
		// The window filled up while undecided.
		{"window full of CR/LF", strings.Repeat("\r\n", window/2), peekWindowFull, true, true},
		{"window full of token", strings.Repeat("A", window), peekWindowFull, true, true},
		{"window full, token SP and unfinished line", "SET k " + strings.Repeat("v", window-6), peekWindowFull, true, true},
		{"window full, two spaces before target", "PROPFIND  /" + strings.Repeat("a", window-11), peekWindowFull, true, true},
		{"window full, other scheme", "PROPFIND ftp://" + strings.Repeat("a", window-15), peekWindowFull, true, true},
		{"window full, origin-form", "PROPFIND /" + strings.Repeat("a", window-10), peekWindowFull, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			http1, decided := classifyTunnelRequestStart([]byte(tt.in), tt.end)
			if http1 != tt.wantHTTP1 || decided != tt.wantDecided {
				t.Errorf("classifyTunnelRequestStart(%.40q, %v) = (%v, %v), want (%v, %v)",
					tt.in, tt.end, http1, decided, tt.wantHTTP1, tt.wantDecided)
			}
		})
	}
}

func TestClassifyInnerBytes_RequestLineRouting(t *testing.T) {
	tests := []struct {
		name        string
		in          string
		end         peekEnd
		want        InnerProtocolKind
		wantDecided bool
	}{
		{"tls record", "\x16\x03\x01", peekMore, InnerTLS, true},
		{"h2c preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", peekMore, InnerH2C, true},
		{"h2c preface 8 bytes", "PRI * HT", peekMore, InnerH2C, true},
		{"h2c preface prefix", "PRI", peekMore, InnerUnknown, false},
		{"h2c preface prefix with SP", "PRI * ", peekMore, InnerUnknown, false},
		{"listed method", "GET / HTTP/1.1\r\n", peekMore, InnerHTTP1, true},
		{"other method", "PROPFIND / HTTP/1.1\r\n", peekMore, InnerHTTP1, true},
		{"behind CRLF", "\r\nPOST / HTTP/1.1\r\n", peekMore, InnerHTTP1, true},
		{"inner CONNECT", "CONNECT h:443 HTTP/1.1\r\n", peekMore, InnerHTTP1, true},
		{"unfinished line", "PROPFIND /x", peekMore, InnerUnknown, false},
		{"ssh identification", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", peekMore, InnerBytechunk, true},
		{"memcached", "get foo\r\n", peekMore, InnerBytechunk, true},
		{"redis resp", "*1\r\n$4\r\nPING\r\n", peekMore, InnerBytechunk, true},
		{"irc", "CAP LS 302\r\n", peekMore, InnerBytechunk, true},
		{"socks5 byte", "\x05\x01\x00", peekMore, InnerBytechunk, true},
		{"tls only at offset 0", "\r\n\x16\x03\x01", peekMore, InnerBytechunk, true},
		{"timeout, origin-form", "PROPFIND /", peekTimedOut, InnerHTTP1, true},
		{"timeout, other target", "PROPFIND x", peekTimedOut, InnerBytechunk, true},
		{"window full of CR/LF", strings.Repeat("\n", peekHeaderSize), peekWindowFull, InnerHTTP1, true},
		{"HTAB after method", "GET\t/admin HTTP/1.1\r\n", peekMore, InnerHTTP1, true},
		{"leading SP", " GET /admin HTTP/1.1\r\n", peekMore, InnerHTTP1, true},
		{"leading HTAB", "\tGET /admin HTTP/1.1\r\n", peekMore, InnerHTTP1, true},
		{"redis inline with HTAB", "SET\tk\tv\r\n", peekMore, InnerBytechunk, true},
		{"memcached with HTAB", "get\tfoo\r\n", peekMore, InnerBytechunk, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, decided := classifyInnerBytes([]byte(tt.in), tt.end)
			if got != tt.want || decided != tt.wantDecided {
				t.Errorf("classifyInnerBytes(%.40q, %v) = (%v, %v), want (%v, %v)",
					tt.in, tt.end, got, decided, tt.want, tt.wantDecided)
			}
		})
	}
}

// TestDetectKind_ListenerKeepsMethodList guards the direct listener: its
// detection is not the tunnel rule.
func TestDetectKind_ListenerKeepsMethodList(t *testing.T) {
	for _, in := range []string{"PROPFIND / HTTP/1.1\r\n", "\r\nGET / HTTP/1.1\r\n"} {
		if got := DetectKind([]byte(in)); got != ProtocolTCP {
			t.Errorf("DetectKind(%q) = %v, want %v", in, got, ProtocolTCP)
		}
	}
}

// writeChunks writes each chunk on c with gap between them, in the
// background. Errors are ignored: the reader may close first.
func writeChunks(c net.Conn, gap time.Duration, chunks ...string) {
	go func() {
		for i, ch := range chunks {
			if i > 0 {
				time.Sleep(gap)
			}
			if _, err := c.Write([]byte(ch)); err != nil {
				return
			}
		}
	}()
}

// splitFirstLineCases are first lines delivered in two writes less than
// the routing wait apart.
var splitFirstLineCases = []struct {
	name      string
	chunks    []string
	wantHTTP1 bool
}{
	{"method split", []string{"PROP", "FIND /x HTTP/1.1\r\n"}, true},
	{"CRLF then request line", []string{"\r\n", "POST / HTTP/1.1\r\n"}, true},
	{"CR then LF and request line", []string{"\r", "\nPOST / HTTP/1.1\r\n"}, true},
	{"ssh identification split", []string{"SSH-2.0-OpenSSH_9.6p1", " Ubuntu-3\r\n"}, false},
	{"listed method then HTAB", []string{"GET", "\t/x HTTP/1.1\r\n"}, true},
	{"method then bare CR", []string{"GET\r", "/x HTTP/1.1\r\n"}, true},
}

func TestPeekInnerProtocol_RequestLineSplitWrites(t *testing.T) {
	for _, tc := range splitFirstLineCases {
		t.Run(tc.name, func(t *testing.T) {
			far, near := net.Pipe()
			defer far.Close()
			defer near.Close()
			writeChunks(far, 50*time.Millisecond, tc.chunks...)

			kind, _ := peekInnerProtocol(NewPeekConn(near), 5*time.Second)
			want := InnerBytechunk
			if tc.wantHTTP1 {
				want = InnerHTTP1
			}
			if kind != want {
				t.Errorf("peekInnerProtocol = %v, want %v", kind, want)
			}
		})
	}
}

func TestPeekInnerClientFirst_RequestLineSplitWrites(t *testing.T) {
	for _, tc := range splitFirstLineCases {
		t.Run(tc.name, func(t *testing.T) {
			far, near := net.Pipe()
			defer far.Close()
			defer near.Close()
			writeChunks(far, 50*time.Millisecond, tc.chunks...)

			kind, _, err := peekInnerClientFirst(NewPeekConn(near), innerClientFirstWait)
			if err != nil {
				t.Fatalf("peekInnerClientFirst error: %v", err)
			}
			want := InnerBytechunk
			if tc.wantHTTP1 {
				want = InnerHTTP1
			}
			if kind != want {
				t.Errorf("peekInnerClientFirst = %v, want %v", kind, want)
			}
		})
	}
}

func TestPeekClientRouteUntil_RequestLineSplitWrites(t *testing.T) {
	for _, tc := range splitFirstLineCases {
		t.Run(tc.name, func(t *testing.T) {
			far, near := net.Pipe()
			defer far.Close()
			defer near.Close()
			writeChunks(far, 50*time.Millisecond, tc.chunks...)

			pc := NewPeekConn(near)
			if _, err := pc.Peek(1); err != nil {
				t.Fatalf("first byte: %v", err)
			}
			route := peekClientRouteUntil(pc, time.Now().Add(5*time.Second))
			want := TransparentRouteOpaque
			if tc.wantHTTP1 {
				want = TransparentRouteHTTP
			}
			if route != want {
				t.Errorf("peekClientRouteUntil = %q, want %q", route, want)
			}
		})
	}
}

// TestPeekTunnelRequestLine_ListedMethodSplitPastWait: a listed method
// whose first bytes arrive before the routing wait ends and the rest after
// it is routed to HTTP/1.x on both tunnel routes.
func TestPeekTunnelRequestLine_ListedMethodSplitPastWait(t *testing.T) {
	chunks := []string{"G", "ET / HTTP/1.1\r\n"}
	gap := requestLineWait + 200*time.Millisecond
	t.Run("plaintext", func(t *testing.T) {
		far, near := net.Pipe()
		defer far.Close()
		defer near.Close()
		writeChunks(far, gap, chunks...)

		kind, _, err := peekInnerClientFirst(NewPeekConn(near), innerClientFirstWait)
		if err != nil {
			t.Fatalf("peekInnerClientFirst error: %v", err)
		}
		if kind != InnerHTTP1 {
			t.Errorf("peekInnerClientFirst = %v, want %v", kind, InnerHTTP1)
		}
	})
	t.Run("no-ALPN", func(t *testing.T) {
		far, near := net.Pipe()
		defer far.Close()
		defer near.Close()
		writeChunks(far, gap, chunks...)

		pc := NewPeekConn(near)
		if _, err := pc.Peek(1); err != nil {
			t.Fatalf("first byte: %v", err)
		}
		if route := peekClientRouteUntil(pc, time.Now().Add(5*time.Second)); route != TransparentRouteHTTP {
			t.Errorf("peekClientRouteUntil = %q, want %q", route, TransparentRouteHTTP)
		}
	})
}

// TestPeekTunnelRequestLine_UnfinishedLineAfterWait: a first line that
// stops before its end is decided by its request target once the routing
// wait ends, well before the outer timeout, and also when no outer
// deadline is armed.
func TestPeekTunnelRequestLine_UnfinishedLineAfterWait(t *testing.T) {
	tests := []struct {
		in        string
		wantHTTP1 bool
	}{
		{"PROPFIND /", true},
		{"PROPFIND *", true},
		{"PROPFIND x", false},
		{"PROPFIND ", false},
		{"PROPFIND", false},
		{"PROPF", false},
		{"G", true},
		{"\r\nPOS", true},
		{"\r\n", false},
	}
	for _, tt := range tests {
		t.Run("plaintext/"+tt.in, func(t *testing.T) {
			far, near := net.Pipe()
			defer far.Close()
			defer near.Close()
			writeChunks(far, 0, tt.in)

			start := time.Now()
			kind, _ := peekInnerProtocol(NewPeekConn(near), 5*time.Second)
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("decided after %v, want the routing wait", d)
			}
			want := InnerBytechunk
			if tt.wantHTTP1 {
				want = InnerHTTP1
			}
			if kind != want {
				t.Errorf("peekInnerProtocol(%q) = %v, want %v", tt.in, kind, want)
			}
		})
		t.Run("no-ALPN/"+tt.in, func(t *testing.T) {
			far, near := net.Pipe()
			defer far.Close()
			defer near.Close()
			writeChunks(far, 0, tt.in)

			pc := NewPeekConn(near)
			if _, err := pc.Peek(1); err != nil {
				t.Fatalf("first byte: %v", err)
			}
			done := make(chan TransparentRoute, 1)
			// No outer deadline (request_timeout_ms: 0).
			go func() { done <- peekClientRouteUntil(pc, time.Time{}) }()
			var route TransparentRoute
			select {
			case route = <-done:
			case <-time.After(3 * time.Second):
				_ = near.Close()
				<-done
				t.Fatalf("peekClientRouteUntil(%q) did not decide within 3s", tt.in)
			}
			want := TransparentRouteOpaque
			if tt.wantHTTP1 {
				want = TransparentRouteHTTP
			}
			if route != want {
				t.Errorf("peekClientRouteUntil(%q) = %q, want %q", tt.in, route, want)
			}
		})
	}
}

// TestPeekInnerProtocol_WindowFull: more bytes than the peek window,
// still undecided, are decided without blocking on a full buffer.
func TestPeekInnerProtocol_WindowFull(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want InnerProtocolKind
	}{
		{"CR/LF run", strings.Repeat("\n", 5000), InnerHTTP1},
		{"long token", strings.Repeat("A", 5000), InnerHTTP1},
		{"token SP and long line", "SET k " + strings.Repeat("v", 5000), InnerHTTP1},
		{"origin-form, long target", "PROPFIND /" + strings.Repeat("a", 5000), InnerHTTP1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			far, near := net.Pipe()
			defer far.Close()
			defer near.Close()
			writeChunks(far, 0, tt.in)

			start := time.Now()
			kind, _ := peekInnerProtocol(NewPeekConn(near), 5*time.Second)
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("decided after %v, want at once", d)
			}
			if kind != tt.want {
				t.Errorf("peekInnerProtocol = %v, want %v", kind, tt.want)
			}
		})
	}
}

// FuzzClassifyTunnelRequestStart: the classifier never panics, always
// decides when no more bytes come, and a complete first line it routes
// to HTTP/1.x is read by the HTTP/1.x parser with the same method token
// behind the same CR / LF run.
func FuzzClassifyTunnelRequestStart(f *testing.F) {
	for _, s := range []string{
		"GET / HTTP/1.1\r\n", "\r\nPOST / HTTP/1.1\r\n", "PROPFIND /x HTTP/1.1\r\n",
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", "*1\r\n$4\r\nPING\r\n", "PROPFIND /",
		"\r\n\r\n", "", "\x16\x03\x01", "M-SEARCH * HTTP/1.1\r\n",
		"GET\t/x HTTP/1.1\r\n", " POST /x HTTP/1.1\r\n", "\r\n\tGET /\r\n", "SET\tk\tv\r\n",
		"GET\r/x HTTP/1.1\r\n", "PROPFIND \t/x\vHTTP/1.1\r\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > peekHeaderSize {
			b = b[:peekHeaderSize]
		}
		_, _ = classifyTunnelRequestStart(b, peekMore)
		for _, end := range []peekEnd{peekTimedOut, peekWindowFull} {
			http1, decided := classifyTunnelRequestStart(b, end)
			if !decided {
				t.Fatalf("classifyTunnelRequestStart(%q, %v) undecided", b, end)
			}
			if !http1 {
				continue
			}
			skip := 0
			for skip < len(b) && (b[skip] == '\r' || b[skip] == '\n') {
				skip++
			}
			lf := bytes.IndexByte(b[skip:], '\n')
			if lf < 0 {
				continue
			}
			line := b[skip : skip+lf+1]
			in := append(append(append([]byte(nil), b[:skip]...), line...), "\r\n"...)
			req, err := parser.ParseRequest(bufio.NewReader(bytes.NewReader(in)))
			if err != nil {
				continue
			}
			wantMethod := firstRequestLineWord(line)
			if req.Method != wantMethod {
				t.Errorf("parser method = %q, routed token %q (input %q)", req.Method, wantMethod, b)
			}
			if req.StartLineOffset != skip {
				t.Errorf("parser StartLineOffset = %d, skipped %d (input %q)", req.StartLineOffset, skip, b)
			}
		}
	})
}

// firstRequestLineWord is the fuzz oracle's reading of the method in line
// (the request line with its LF): RFC 9112 §3 whitespace — SP, HTAB, VT,
// FF and a CR not ending the line — before it is skipped and ends it.
func firstRequestLineWord(line []byte) string {
	s := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
	isSpace := func(c byte) bool { return c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == '\r' }
	i := 0
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	j := i
	for j < len(s) && !isSpace(s[j]) {
		j++
	}
	return s[i:j]
}
