package mcptest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strconv"
	"strings"
	"testing"
)

// diffCorpusRequiredNames are the cases the Issue asks for; the first four
// families (gzip, chunked, multi Set-Cookie, redirect) must stay green in
// the differential integration test.
var diffCorpusRequiredNames = []string{
	"gzip", "deflate",
	"chunked", "chunked-extension", "chunked-trailers",
	"set-cookie-casing", "header-variance",
	"redirect-301-absolute", "redirect-302-relative", "redirect-307-relative-query", "redirect-308-absolute",
	"status-404", "status-503", "status-204", "status-304",
	// Framing shapes (USK-1453).
	"interim-100-continue", "interim-103-early-hints", "eof-delimited", "eof-delimited-connection-close",
	"obs-fold", "duplicate-content-length", "te-and-cl",
	"request-head", "request-chunked", "request-obs-fold",
	"request-duplicate-content-length", "request-te-and-cl",
	// Last chunk with leading zeros (USK-1508).
	"chunked-last-00", "chunked-last-0000-trailers", "chunked-last-00-extension",
	"request-chunked-last-00-trailers",
	// Chunk data ending in line bytes, still followed by CRLF (USK-1509).
	"chunked-data-line-bytes", "request-chunked-data-line-bytes",
	// Chunk-size line at the parser's maximum length (USK-1550).
	"chunked-size-line-4096", "request-chunked-size-line-4096",
}

func TestDifferentialHTTP1Corpus_HasRequiredCases(t *testing.T) {
	byName := map[string]bool{}
	for _, c := range DifferentialHTTP1Corpus() {
		if byName[c.Name] {
			t.Errorf("duplicate case name %q", c.Name)
		}
		byName[c.Name] = true
	}
	for _, n := range diffCorpusRequiredNames {
		if !byName[n] {
			t.Errorf("corpus has no %q case", n)
		}
	}
}

func TestDifferentialHTTP1Corpus_CasesAreSelfConsistent(t *testing.T) {
	for _, c := range DifferentialHTTP1Corpus() {
		t.Run(c.Name, func(t *testing.T) {
			spec := c.Spec()
			if spec.Request == nil {
				t.Fatalf("Spec().Request is nil")
			}
			const up = "127.0.0.1:1"
			req := spec.Request(up)
			if err := validateDifferentialHTTP1Spec(req, c.Response); err != nil {
				t.Errorf("validateDifferentialHTTP1Spec: %v", err)
			}
			got, err := readHTTP1Response(bufio.NewReader(bytes.NewReader(c.Response)), differentialRequestMethod(req))
			if err != nil || len(got) != len(c.Response) {
				t.Errorf("readHTTP1Response consumed %d of %d bytes (err %v)", len(got), len(c.Response), err)
			}
			if !bytes.Contains(req, []byte(" http://"+up+"/differential/"+c.Name+" HTTP/1.1\r\n")) {
				t.Errorf("Spec().Request %q does not target /differential/%s", req, c.Name)
			}
			if c.Request == nil {
				wantReq := "GET http://" + up + "/differential/" + c.Name + " HTTP/1.1\r\nHost: " + up + "\r\n\r\n"
				if string(req) != wantReq {
					t.Errorf("Spec().Request = %q, want %q", req, wantReq)
				}
			}
			if !bytes.Equal(spec.Response, c.Response) || spec.SkipResend != c.SkipResend {
				t.Errorf("Spec() does not carry the case's Response / SkipResend")
			}
		})
	}
}

// TestDifferentialHTTP1Corpus_SkipsNameTheirIssue keeps every Skip and
// SkipResend in the "not yet implemented: <Issue>" form the project
// requires for known gaps.
func TestDifferentialHTTP1Corpus_SkipsNameTheirIssue(t *testing.T) {
	for _, c := range DifferentialHTTP1Corpus() {
		for field, msg := range map[string]string{"Skip": c.Skip, "SkipResend": c.SkipResend} {
			if msg != "" && !strings.HasPrefix(msg, "not yet implemented: ") {
				t.Errorf("case %q: %s %q must start with \"not yet implemented: \"", c.Name, field, msg)
			}
		}
	}
}

// TestDifferentialHTTP1Corpus_CasesHaveTheirProperty guards against a
// vacuous corpus: each case really has the wire property its name claims.
func TestDifferentialHTTP1Corpus_CasesHaveTheirProperty(t *testing.T) {
	for _, c := range DifferentialHTTP1Corpus() {
		t.Run(c.Name, func(t *testing.T) {
			m, err := splitHTTP1Message(c.Response)
			if err != nil {
				t.Fatalf("split: %v", err)
			}
			code := strings.SplitN(m.StartLine, " ", 3)[1]
			lines := diffHeadLines(c.Response)
			switch {
			case c.Name == "gzip":
				zr, err := gzip.NewReader(bytes.NewReader(m.Body))
				diffWantDecompressed(t, m, "gzip", zr, err)
			case c.Name == "deflate":
				zr, err := zlib.NewReader(bytes.NewReader(m.Body))
				diffWantDecompressed(t, m, "deflate", zr, err)
			case c.Name == "chunked-data-line-bytes":
				diffWantChunked(t, c.Name, m)
				diffWantChunkDataLineBytes(t, m.Body)
			case c.Name == "chunked-size-line-4096" || c.Name == "request-chunked-size-line-4096":
				wm := m
				if strings.HasPrefix(c.Name, "request-") {
					rq, err := splitHTTP1Message(c.Spec().Request("127.0.0.1:1"))
					if err != nil {
						t.Fatalf("split request: %v", err)
					}
					wm = rq
				}
				if !singleChunked(wm.header("Transfer-Encoding")) {
					t.Errorf("want Transfer-Encoding: chunked; headers %q", wm.Headers)
				}
				diffWantLongestChunkSizeLine(t, wm.Body, 4096)
			case strings.HasPrefix(c.Name, "chunked-last-"):
				diffWantChunked(t, c.Name, m)
				diffWantLeadingZeroLastChunk(t, m.Body)
			case strings.HasPrefix(c.Name, "chunked"):
				diffWantChunked(t, c.Name, m)
			case c.Name == "set-cookie-casing":
				first, second := diffLineIndex(lines, "Set-Cookie:"), diffLineIndex(lines, "set-cookie:")
				if first < 0 || second < 0 || second-first < 2 {
					t.Errorf("want Set-Cookie then set-cookie with another header between; head lines %q", lines)
				}
			case c.Name == "header-variance":
				cl, date := diffLineIndex(lines, "Content-Length:"), diffLineIndex(lines, "Date:")
				if cl < 0 || date < 0 || cl > date {
					t.Errorf("want Content-Length before Date; head lines %q", lines)
				}
				if diffLineIndex(lines, "X-Pad:  v \t") < 0 {
					t.Errorf("want an OWS-padded X-Pad value; head lines %q", lines)
				}
				if diffLineIndex(lines, "X-Dup:") < 0 || diffLineIndex(lines, "x-dup:") < 0 {
					t.Errorf("want X-Dup and x-dup; head lines %q", lines)
				}
			case strings.HasPrefix(c.Name, "redirect-"):
				if want := strings.Split(c.Name, "-")[1]; code != want {
					t.Errorf("status = %s, want %s", code, want)
				}
				loc := m.header("Location")
				if len(loc) != 1 {
					t.Fatalf("Location headers = %q, want one", loc)
				}
				if abs := strings.HasPrefix(loc[0], "http://"); abs != strings.Contains(c.Name, "absolute") {
					t.Errorf("Location %q: absolute = %v, case name %q", loc[0], abs, c.Name)
				}
				if strings.Contains(c.Name, "query") && !strings.Contains(loc[0], "?") {
					t.Errorf("Location %q has no query", loc[0])
				}
			case strings.HasPrefix(c.Name, "status-"):
				diffWantStatus(t, strings.TrimPrefix(c.Name, "status-"), code, m)
			case diffWantFramingProperty(t, c):
			default:
				t.Errorf("no property check for case %q; add one", c.Name)
			}
		})
	}
}

func diffHeadLines(resp []byte) []string {
	end := bytes.Index(resp, []byte("\r\n\r\n"))
	return strings.Split(string(resp[:end]), "\r\n")[1:]
}

func diffLineIndex(lines []string, prefix string) int {
	for i, l := range lines {
		if strings.HasPrefix(l, prefix) {
			return i
		}
	}
	return -1
}

func diffWantDecompressed(t *testing.T, m http1Message, coding string, zr io.Reader, err error) {
	t.Helper()
	if ce := m.header("Content-Encoding"); len(ce) != 1 || ce[0] != coding {
		t.Errorf("Content-Encoding = %q, want %q", ce, coding)
	}
	if err != nil {
		t.Fatalf("%s reader: %v", coding, err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil || len(plain) == 0 || bytes.Equal(plain, m.Body) {
		t.Errorf("%s body decompresses to %d bytes (err %v), want a non-empty different plaintext", coding, len(plain), err)
	}
}

func diffWantChunked(t *testing.T, name string, m http1Message) {
	t.Helper()
	sizes, exts, trailers := diffDecodeChunks(t, m.Body)
	if len(sizes) < 2 {
		t.Errorf("%d non-terminal chunks, want at least 2", len(sizes))
	}
	wantTrailers := strings.Contains(name, "trailers")
	if got := len(trailers) > 0; got != wantTrailers {
		t.Errorf("trailer fields %q, want present = %v", trailers, wantTrailers)
	}
	if wantTrailers {
		if len(m.header("Trailer")) == 0 || len(trailers) < 2 ||
			trailers[0] == strings.ToLower(trailers[0]) || trailers[1] != strings.ToLower(trailers[1]) {
			t.Errorf("want a Trailer header and two trailer fields, mixed-case then lower-case; got %q", trailers)
		}
	}
	if strings.Contains(name, "extension") != (exts > 0) {
		t.Errorf("%d chunk extensions for case %q", exts, name)
	}
}

// diffDecodeChunks splits a chunked body into its non-terminal chunk sizes,
// the number of size lines carrying an extension and the trailer lines.
func diffDecodeChunks(t *testing.T, body []byte) (sizes []int, exts int, trailers []string) {
	t.Helper()
	rest := string(body)
	for {
		line, after, ok := strings.Cut(rest, "\r\n")
		if !ok {
			t.Fatalf("unterminated chunk size line in %q", rest)
		}
		sizeStr, _, hasExt := strings.Cut(line, ";")
		if hasExt {
			exts++
		}
		n, err := strconv.ParseUint(strings.TrimSpace(sizeStr), 16, 31)
		if err != nil {
			t.Fatalf("chunk size %q: %v", line, err)
		}
		if n == 0 {
			for _, l := range strings.Split(after, "\r\n") {
				if l != "" {
					trailers = append(trailers, l)
				}
			}
			return sizes, exts, trailers
		}
		sizes = append(sizes, int(n))
		rest = after[n+2:]
	}
}

// diffWantLongestChunkSizeLine checks that the longest chunk-size line of
// body, CRLF included, is want bytes (USK-1550).
func diffWantLongestChunkSizeLine(t *testing.T, body []byte, want int) {
	t.Helper()
	longest := 0
	rest := string(body)
	for {
		line, after, ok := strings.Cut(rest, "\r\n")
		if !ok {
			t.Fatalf("unterminated chunk size line in %.64q", rest)
		}
		longest = max(longest, len(line)+2)
		sizeStr, _, _ := strings.Cut(line, ";")
		n, err := strconv.ParseUint(strings.TrimSpace(sizeStr), 16, 31)
		if err != nil {
			t.Fatalf("chunk size %.64q: %v", line, err)
		}
		if n == 0 {
			break
		}
		rest = after[n+2:]
	}
	if longest != want {
		t.Errorf("longest chunk-size line = %d bytes including CRLF, want %d", longest, want)
	}
}

// diffWantLeadingZeroLastChunk checks that body's last chunk is written
// with more than one "0" (RFC 9112 §7.1 last-chunk = 1*("0"); USK-1508).
func diffWantLeadingZeroLastChunk(t *testing.T, body []byte) {
	t.Helper()
	rest := string(body)
	for {
		line, after, ok := strings.Cut(rest, "\r\n")
		if !ok {
			t.Fatalf("unterminated chunk size line in %q", rest)
		}
		sizeStr, _, _ := strings.Cut(line, ";")
		sizeStr = strings.TrimSpace(sizeStr)
		n, err := strconv.ParseUint(sizeStr, 16, 31)
		if err != nil {
			t.Fatalf("chunk size %q: %v", line, err)
		}
		if n == 0 {
			if len(sizeStr) < 2 || strings.Trim(sizeStr, "0") != "" {
				t.Errorf("last chunk size %q, want two or more zeros", sizeStr)
			}
			return
		}
		rest = after[n+2:]
	}
}

// diffWantChunkDataLineBytes checks that body has a chunk whose data ends
// in a bare LF, one whose data ends in a bare CR and one whose data is
// exactly CRLF (USK-1509).
func diffWantChunkDataLineBytes(t *testing.T, body []byte) {
	t.Helper()
	var lf, cr, crlf bool
	rest := string(body)
	for {
		line, after, ok := strings.Cut(rest, "\r\n")
		if !ok {
			t.Fatalf("unterminated chunk size line in %q", rest)
		}
		n, err := strconv.ParseUint(strings.TrimSpace(line), 16, 31)
		if err != nil {
			t.Fatalf("chunk size %q: %v", line, err)
		}
		if n == 0 {
			break
		}
		if after[n:n+2] != "\r\n" {
			t.Fatalf("chunk data %q is not followed by CRLF", after[:n])
		}
		data := after[:n]
		switch {
		case data == "\r\n":
			crlf = true
		case strings.HasSuffix(data, "\n") && !strings.HasSuffix(data, "\r\n"):
			lf = true
		case strings.HasSuffix(data, "\r"):
			cr = true
		}
		rest = after[n+2:]
	}
	if !lf || !cr || !crlf {
		t.Errorf("chunk data ending in LF %v, in CR %v, exactly CRLF %v; want all three", lf, cr, crlf)
	}
}

func diffWantStatus(t *testing.T, want, code string, m http1Message) {
	t.Helper()
	if code != want {
		t.Errorf("status = %s, want %s", code, want)
	}
	switch want {
	case "204", "304":
		if len(m.Body) != 0 {
			t.Errorf("status %s carries %d body bytes", want, len(m.Body))
		}
		if want == "304" && len(m.header("Content-Length")) != 1 {
			t.Errorf("the 304 case should declare a Content-Length it does not send")
		}
	case "503":
		if len(m.header("Retry-After")) != 1 {
			t.Errorf("503 without Retry-After")
		}
	}
	if want != "204" && want != "304" && len(m.Body) == 0 {
		t.Errorf("status %s has an empty body", want)
	}
}
