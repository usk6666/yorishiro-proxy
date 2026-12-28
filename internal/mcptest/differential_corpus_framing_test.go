package mcptest

import (
	"bufio"
	"bytes"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// diffWantFramingProperty checks the wire property of a framing case
// (diffCorpusFramingCases) and reports whether c is one; the property
// test's switch falls through to "no property check" otherwise.
func diffWantFramingProperty(t *testing.T, c DifferentialHTTP1Case) bool {
	t.Helper()
	req := c.Spec().Request("127.0.0.1:1")
	rq, err := splitHTTP1Message(req)
	if err != nil {
		t.Fatalf("split request: %v", err)
	}
	interims, final, err := splitHTTP1Interims(c.Response)
	if err != nil {
		t.Fatalf("split interims: %v", err)
	}
	rs, err := splitHTTP1Message(final)
	if err != nil {
		t.Fatalf("split final response: %v", err)
	}
	switch c.Name {
	case "interim-100-continue":
		diffWantInterims(t, interims, "100", 0)
		if len(rq.header("Expect")) != 1 || rq.header("Expect")[0] != "100-continue" || len(rq.Body) == 0 {
			t.Errorf("want a request with Expect: 100-continue and a body; got %q", req)
		}
	case "interim-103-early-hints":
		diffWantInterims(t, interims, "103", 2)
	case "eof-delimited":
		if len(rs.header("Content-Length"))+len(rs.header("Transfer-Encoding"))+len(rs.header("Connection")) != 0 ||
			len(rs.Body) == 0 {
			t.Errorf("want a body without Content-Length, Transfer-Encoding or Connection; got %q", final)
		}
		if !differentialUpstreamCloses(req, c.Response) {
			t.Errorf("the upstream would not close after this response, so its body would never end")
		}
	case "eof-delimited-connection-close":
		if len(rs.header("Content-Length"))+len(rs.header("Transfer-Encoding")) != 0 ||
			!slices.Equal(rs.header("Connection"), []string{"close"}) || len(rs.Body) == 0 {
			t.Errorf("want a body with Connection: close and no Content-Length or Transfer-Encoding; got %q", final)
		}
		if !differentialUpstreamCloses(req, c.Response) {
			t.Errorf("the upstream would not close after this response, so its body would never end")
		}
	case "obs-fold", "request-obs-fold":
		m, raw := rs, final
		if c.Name == "request-obs-fold" {
			m, raw = rq, req
		}
		if !slices.Equal(m.FoldedNames, []string{"X-Folded"}) {
			t.Errorf("folded header names = %q, want [X-Folded]; message %q", m.FoldedNames, raw)
		}
	case "duplicate-content-length", "request-duplicate-content-length":
		m, raw := rs, final
		if c.Name == "request-duplicate-content-length" {
			m, raw = rq, req
		}
		lines := diffHeadLines(raw)
		cl := m.header("Content-Length")
		if diffLineIndex(lines, "Content-Length:") < 0 || diffLineIndex(lines, "content-length:") < 0 ||
			len(cl) != 2 || cl[0] != cl[1] || cl[0] != strconv.Itoa(len(m.Body)) {
			t.Errorf("want Content-Length and content-length with the body's length; head lines %q", lines)
		}
	case "te-and-cl", "request-te-and-cl":
		m := rs
		if c.Name == "request-te-and-cl" {
			m = rq
		}
		diffWantTEAndCL(t, m)
	case "request-head":
		if differentialRequestMethod(req) != "HEAD" || len(rs.Body) != 0 {
			t.Errorf("want HEAD and a bodyless response; got %q / %q", req, final)
		}
		if n, err := rs.declaredLength(); err != nil || n == 0 {
			t.Errorf("want the HEAD response to declare a non-zero Content-Length it does not send (%d, %v)", n, err)
		}
	case "request-chunked":
		if !singleChunked(rq.header("Transfer-Encoding")) || len(rq.header("Content-Length")) != 0 {
			t.Errorf("want Transfer-Encoding: chunked without Content-Length; got %q", req)
		}
		sizes, exts, trailers := diffDecodeChunks(t, rq.Body)
		if len(sizes) < 2 || exts == 0 || len(trailers) == 0 {
			t.Errorf("want 2+ chunks, an extension and a trailer; got sizes %v, %d extensions, trailers %q", sizes, exts, trailers)
		}
	case "request-chunked-last-00-trailers":
		if !singleChunked(rq.header("Transfer-Encoding")) || len(rq.header("Content-Length")) != 0 {
			t.Errorf("want Transfer-Encoding: chunked without Content-Length; got %q", req)
		}
		sizes, _, trailers := diffDecodeChunks(t, rq.Body)
		if len(sizes) < 2 || len(trailers) == 0 {
			t.Errorf("want 2+ chunks and a trailer; got sizes %v, trailers %q", sizes, trailers)
		}
		diffWantLeadingZeroLastChunk(t, rq.Body)
	case "request-chunked-data-line-bytes":
		if !singleChunked(rq.header("Transfer-Encoding")) || len(rq.header("Content-Length")) != 0 {
			t.Errorf("want Transfer-Encoding: chunked without Content-Length; got %q", req)
		}
		diffWantChunkDataLineBytes(t, rq.Body)
	default:
		return false
	}
	return true
}

// diffWantInterims wants exactly one interim response with status code,
// carrying links Link fields, followed by a final 200.
func diffWantInterims(t *testing.T, interims [][]byte, code string, links int) {
	t.Helper()
	if len(interims) != 1 {
		t.Fatalf("%d interim responses, want 1", len(interims))
	}
	m, err := splitHTTP1Message(interims[0])
	if err != nil {
		t.Fatalf("split interim: %v", err)
	}
	if got := strings.SplitN(m.StartLine, " ", 3)[1]; got != code || len(m.Body) != 0 {
		t.Errorf("interim %q, want a bodyless %s", interims[0], code)
	}
	if got := len(m.header("Link")); got != links {
		t.Errorf("interim has %d Link fields, want %d", got, links)
	}
}

// diffWantTEAndCL wants Transfer-Encoding: chunked beside a Content-Length
// that disagrees with the chunked body, so framing by Content-Length would
// cut the message at a different place.
func diffWantTEAndCL(t *testing.T, m http1Message) {
	t.Helper()
	if !singleChunked(m.header("Transfer-Encoding")) {
		t.Fatalf("want Transfer-Encoding: chunked; headers %q", m.Headers)
	}
	n, err := m.declaredLength()
	if err != nil || len(m.header("Content-Length")) != 1 {
		t.Fatalf("want one Content-Length (%v); headers %q", err, m.Headers)
	}
	var framed bytes.Buffer
	if err := readChunkedBody(bufio.NewReader(bytes.NewReader(m.Body)), &framed); err != nil {
		t.Fatalf("chunked body: %v", err)
	}
	sizes, _, _ := diffDecodeChunks(t, m.Body)
	data := 0
	for _, s := range sizes {
		data += s
	}
	if n == len(m.Body) || n == data {
		t.Errorf("Content-Length %d agrees with the chunked body (%d wire bytes, %d data bytes)", n, len(m.Body), data)
	}
}
