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
			if err := validateDifferentialResponse(c.Response); err != nil {
				t.Errorf("validateDifferentialResponse: %v", err)
			}
			got, err := readHTTP1Response(bufio.NewReader(bytes.NewReader(c.Response)))
			if err != nil || len(got) != len(c.Response) {
				t.Errorf("readHTTP1Response consumed %d of %d bytes (err %v)", len(got), len(c.Response), err)
			}
			spec := c.Spec()
			if spec.Request == nil {
				t.Fatalf("Spec().Request is nil")
			}
			const up = "127.0.0.1:1"
			wantReq := "GET http://" + up + "/differential/" + c.Name + " HTTP/1.1\r\nHost: " + up + "\r\n\r\n"
			if got := string(spec.Request(up)); got != wantReq {
				t.Errorf("Spec().Request = %q, want %q", got, wantReq)
			}
			if !bytes.Equal(spec.Response, c.Response) || spec.SkipResend != c.SkipResend {
				t.Errorf("Spec() does not carry the case's Response / SkipResend")
			}
		})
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
