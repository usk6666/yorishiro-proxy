package mcptest

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"strconv"
	"strings"
)

// Diverse upstream corpus for the differential oracle (USK-1023, M49 P1).
//
// A clean echo upstream never exercises the response shapes that break a
// MITM proxy's normal path, so the corpus carries httpbin-like responses
// that real targets send: compressed bodies, chunked framing with
// extensions and trailers, Set-Cookie in two casings, header order /
// duplicate / OWS variance, redirects with absolute and relative
// Location, 4xx/5xx and bodyless 204/304. Every response is literal wire
// bytes, written verbatim by the capture upstream, so invariant (ii)
// compares against exactly what a real server put on the wire.

// DifferentialHTTP1Case is one upstream response of the diverse corpus.
type DifferentialHTTP1Case struct {
	// Name identifies the case; it is also the request path segment.
	Name string
	// Request, when non-nil, is the case's own request (see
	// DifferentialHTTP1Spec.Request); nil uses the default bodyless GET
	// (see Spec).
	Request func(upstreamAddr string) []byte
	// Response is the upstream's exact wire response.
	Response []byte
	// SkipResend is passed through to DifferentialHTTP1Spec.SkipResend.
	SkipResend string
	// Skip, when non-empty, is the t.Skip message for the whole case: a
	// proxy gap the case exposes. It must start with
	// "not yet implemented: " and name the tracking Issue.
	Skip string
}

// Spec returns the differential spec for c. A case without its own
// Request uses the same bodyless request, so only the response varies:
//
//	GET http://<upstream>/differential/<Name> HTTP/1.1
//	Host: <upstream>
func (c DifferentialHTTP1Case) Spec() DifferentialHTTP1Spec {
	req := c.Request
	if req == nil {
		req = func(up string) []byte {
			return []byte("GET http://" + up + "/differential/" + c.Name + " HTTP/1.1\r\n" +
				"Host: " + up + "\r\n" +
				"\r\n")
		}
	}
	return DifferentialHTTP1Spec{
		Request:    req,
		Response:   append([]byte(nil), c.Response...),
		SkipResend: c.SkipResend,
	}
}

// diffCorpusRedirectTarget is the absolute Location of the 301 / 308
// cases; .invalid (RFC 6761) never resolves, and the oracle's client does
// not follow redirects anyway.
const diffCorpusRedirectTarget = "http://redirect-target.invalid/landing"

const diffCorpusDate = "Date: Tue, 01 Dec 2026 00:00:00 GMT\r\n"

// DifferentialHTTP1Corpus returns the diverse upstream response corpus.
// Each call returns fresh slices.
func DifferentialHTTP1Corpus() []DifferentialHTTP1Case {
	const plain = `{"slideshow":{"author":"Yours Truly","title":"Sample Slide Show",` +
		`"slides":[{"title":"Wake up to WonderWidgets!","type":"all"},` +
		`{"title":"Overview","type":"all","items":["Why WonderWidgets are great","Who buys WonderWidgets"]}]}}`
	cases := []DifferentialHTTP1Case{
		{Name: "gzip", Response: diffCLResponse("200 OK",
			"Content-Type: application/json\r\nContent-Encoding: gzip\r\nVary: Accept-Encoding\r\n",
			diffCompress(true, plain))},
		{Name: "deflate", Response: diffCLResponse("200 OK",
			"Content-Type: application/json\r\nContent-Encoding: deflate\r\n",
			diffCompress(false, plain))},

		{Name: "chunked", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"\r\n" +
			"1\r\na\r\n" +
			"A\r\n0123456789\r\n" +
			"10\r\n0123456789abcdef\r\n" +
			"0\r\n\r\n")},
		{Name: "chunked-extension", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"transfer-encoding: chunked\r\n" +
			"\r\n" +
			"5;name=value\r\nhello\r\n" +
			"7;ext\r\n, world\r\n" +
			"1\r\n!\r\n" +
			"0\r\n\r\n")},
		{Name: "chunked-trailers", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Trailer: X-Checksum, x-trailer-note\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"\r\n" +
			"4\r\nabcd\r\n" +
			"a\r\n0123456789\r\n" +
			"3\r\nxyz\r\n" +
			"0\r\n" +
			"X-Checksum: 5d41402a\r\n" +
			"x-trailer-note:  done \r\n" +
			"\r\n")},
		// RFC 9112 §7.1: last-chunk = 1*("0") [ chunk-ext ] CRLF, so a last
		// chunk written with leading zeros ends the body (USK-1508).
		{Name: "chunked-last-00", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"\r\n" +
			"5\r\nhello\r\n" +
			"6\r\n world\r\n" +
			"00\r\n\r\n")},
		{Name: "chunked-last-0000-trailers", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Trailer: X-Checksum, x-trailer-note\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"\r\n" +
			"4\r\nabcd\r\n" +
			"3\r\nxyz\r\n" +
			"0000\r\n" +
			"X-Checksum: 5d41402a\r\n" +
			"x-trailer-note: done\r\n" +
			"\r\n")},
		{Name: "chunked-last-00-extension", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"\r\n" +
			"3\r\nxyz\r\n" +
			"2\r\n!!\r\n" +
			"00;name=value\r\n\r\n")},
		// RFC 9112 §7.1: chunk data is followed by CRLF. Data whose own last
		// bytes are LF, CR or CRLF is still followed by the CRLF (USK-1509).
		{Name: "chunked-data-line-bytes", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"\r\n" +
			diffCorpusChunkDataLineBytes)},
		// A chunk-size line of exactly 4096 bytes including CRLF, the
		// parser's maximum chunk-size line length (USK-1550).
		{Name: "chunked-size-line-4096", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"\r\n" +
			diffCorpusChunkSizeLine4096Body)},

		{Name: "set-cookie-casing", Response: diffCLResponse("200 OK",
			"Set-Cookie: a=1; Path=/; HttpOnly\r\n"+
				"Content-Type: text/plain\r\n"+
				"set-cookie: b=2; Path=/differential; Max-Age=60; SameSite=Lax\r\n"+
				"Set-Cookie: c=3; Secure\r\n",
			[]byte("cookies"))},
		{Name: "header-variance", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Length: 5\r\n" +
			diffCorpusDate +
			"X-Pad:  v \t\r\n" +
			"X-Dup: one\r\n" +
			"Server: fixture\r\n" +
			"x-dup: two\r\n" +
			"X-DUP: three\r\n" +
			"content-type: text/plain\r\n" +
			"\r\n" +
			"hello")},

		{Name: "redirect-301-absolute", Response: diffRedirect("301 Moved Permanently", diffCorpusRedirectTarget)},
		{Name: "redirect-302-relative", Response: diffRedirect("302 Found", "/differential/landing")},
		{Name: "redirect-307-relative-query", Response: diffRedirect("307 Temporary Redirect", "../landing?from=307&next=%2Fa%20b")},
		{Name: "redirect-308-absolute", Response: diffRedirect("308 Permanent Redirect", diffCorpusRedirectTarget+"?from=308")},

		{Name: "status-404", Response: diffCLResponse("404 NOT FOUND",
			"Content-Type: text/html; charset=utf-8\r\n", []byte("<h1>Not Found</h1>"))},
		{Name: "status-503", Response: diffCLResponse("503 Service Unavailable",
			"Retry-After: 120\r\nContent-Type: text/plain\r\n", []byte("try again later"))},
		{Name: "status-204", Response: []byte("HTTP/1.1 204 No Content\r\n" +
			diffCorpusDate +
			"Access-Control-Allow-Origin: *\r\n" +
			"\r\n")},
		{Name: "status-304", Response: []byte("HTTP/1.1 304 Not Modified\r\n" +
			diffCorpusDate +
			"ETag: \"5d41402a\"\r\n" +
			"Content-Length: 1234\r\n" +
			"\r\n")},
	}
	return append(cases, diffCorpusFramingCases()...)
}

// diffCorpusFramingCases are the framing shapes added after the first
// corpus: 1xx interim responses, a close-delimited body, obs-fold,
// identical duplicate Content-Length and Transfer-Encoding beside
// Content-Length on either side, a HEAD exchange and a chunked request.
// Responses to the request-side cases are a plain Content-Length "ok".
func diffCorpusFramingCases() []DifferentialHTTP1Case {
	ok := diffCLResponse("200 OK", "Content-Type: text/plain\r\n", []byte("ok"))
	return []DifferentialHTTP1Case{
		{Name: "interim-100-continue",
			Request: diffCorpusPOST("interim-100-continue",
				"Expect: 100-continue\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n", "hello"),
			Response: append([]byte("HTTP/1.1 100 Continue\r\n\r\n"), ok...)},
		{Name: "interim-103-early-hints", Response: append([]byte("HTTP/1.1 103 Early Hints\r\n"+
			"Link: </style.css>; rel=preload; as=style\r\n"+
			"Link: </script.js>; rel=preload; as=script\r\n"+
			"\r\n"), diffCLResponse("200 OK", "Content-Type: text/html\r\n", []byte("<p>hints</p>"))...)},
		// RFC 9112 §6.3 rule 8: an HTTP/1.1 response with neither
		// Transfer-Encoding nor Content-Length is delimited by the close,
		// with or without Connection: close.
		{Name: "eof-delimited", Response: []byte("HTTP/1.1 200 OK\r\n" +
			diffCorpusDate +
			"Content-Type: text/plain\r\n" +
			"\r\n" +
			"body delimited by the end of the connection\r\n")},
		{Name: "eof-delimited-connection-close", Response: []byte("HTTP/1.1 200 OK\r\n" +
			diffCorpusDate +
			"Content-Type: text/plain\r\n" +
			"Connection: close\r\n" +
			"\r\n" +
			"body delimited by the end of the connection\r\n")},
		{Name: "obs-fold", Response: diffCLResponse("200 OK",
			"X-Folded: first\r\n\tsecond\r\nContent-Type: text/plain\r\n", []byte("folded"))},
		{Name: "duplicate-content-length", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Length: 5\r\n" +
			"Content-Type: text/plain\r\n" +
			"content-length: 5\r\n" +
			"\r\n" +
			"hello")},
		{Name: "te-and-cl", Response: []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"Content-Length: 4\r\n" +
			"\r\n" +
			"5\r\nhello\r\n0\r\n\r\n")},

		{Name: "request-head", Request: func(up string) []byte {
			return []byte("HEAD http://" + up + "/differential/request-head HTTP/1.1\r\n" +
				"Host: " + up + "\r\n" +
				"\r\n")
		}, Response: []byte("HTTP/1.1 200 OK\r\n" +
			diffCorpusDate +
			"Content-Type: text/plain\r\n" +
			"Content-Length: 1234\r\n" +
			"\r\n")},
		{Name: "request-chunked", Request: diffCorpusPOST("request-chunked",
			"Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\n",
			"5;ext=1\r\nhello\r\n7\r\n, world\r\n0\r\nX-Trailer: t\r\n\r\n"), Response: ok},
		{Name: "request-chunked-last-00-trailers", Request: diffCorpusPOST("request-chunked-last-00-trailers",
			"Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\n",
			"5\r\nhello\r\n7\r\n, world\r\n00\r\nX-Trailer: t\r\n\r\n"), Response: ok},
		{Name: "request-chunked-data-line-bytes", Request: diffCorpusPOST("request-chunked-data-line-bytes",
			"Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\n",
			diffCorpusChunkDataLineBytes), Response: ok},
		{Name: "request-chunked-size-line-4096", Request: diffCorpusPOST("request-chunked-size-line-4096",
			"Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\n",
			diffCorpusChunkSizeLine4096Body), Response: ok},
		{Name: "request-obs-fold", Request: func(up string) []byte {
			return []byte("GET http://" + up + "/differential/request-obs-fold HTTP/1.1\r\n" +
				"Host: " + up + "\r\n" +
				"X-Folded: a\r\n b\r\n" +
				"Accept: */*\r\n" +
				"\r\n")
		}, Response: ok},
		{Name: "request-duplicate-content-length", Request: diffCorpusPOST("request-duplicate-content-length",
			"Content-Length: 5\r\nContent-Type: text/plain\r\ncontent-length: 5\r\n", "hello"), Response: ok},
		{Name: "request-te-and-cl", Request: diffCorpusPOST("request-te-and-cl",
			"Transfer-Encoding: chunked\r\nContent-Length: 4\r\n", "5\r\nhello\r\n0\r\n\r\n"), Response: ok},
	}
}

// diffCorpusChunkDataLineBytes is a chunked body whose chunk data ends in
// LF, ends in CR, and is exactly CRLF, each chunk followed by the CRLF that
// RFC 9112 §7.1 requires (USK-1509).
const diffCorpusChunkDataLineBytes = "3\r\nab\n\r\n" +
	"3\r\ncd\r\r\n" +
	"2\r\n\r\n\r\n" +
	"0\r\n\r\n"

// diffCorpusChunkSizeLine4096Body is a chunked body whose first chunk-size
// line is exactly 4096 bytes including CRLF: the hex size, then a chunk
// extension padding the line (RFC 9112 §7.1.1; USK-1550).
var diffCorpusChunkSizeLine4096Body = "5;" + strings.Repeat("e", 4096-4) + "\r\nhello\r\n" +
	"6\r\n world\r\n" +
	"0\r\n\r\n"

// diffCorpusPOST returns a Request func for an absolute-form POST to
// /differential/<name> with Host first, then headers (CRLF-terminated
// lines), then body.
func diffCorpusPOST(name, headers, body string) func(up string) []byte {
	return func(up string) []byte {
		return []byte("POST http://" + up + "/differential/" + name + " HTTP/1.1\r\n" +
			"Host: " + up + "\r\n" + headers + "\r\n" + body)
	}
}

// DifferentialHTTP1LargeBodySpec returns a POST whose request body and
// response body are both n bytes, Content-Length framed. The bodies are
// different printable patterns so a shifted or swapped byte shows up. It
// is kept out of DifferentialHTTP1Corpus: callers size n against the
// running proxy's body_spill_threshold.
func DifferentialHTTP1LargeBodySpec(n int) DifferentialHTTP1Spec {
	reqBody := diffPatternBody(n, "request-body-0123456789-")
	respBody := diffPatternBody(n, "RESPONSE-BODY-abcdefghij-")
	return DifferentialHTTP1Spec{
		Request: func(up string) []byte {
			head := "POST http://" + up + "/differential/large-body HTTP/1.1\r\n" +
				"Host: " + up + "\r\n" +
				"Content-Type: application/octet-stream\r\n" +
				"Content-Length: " + strconv.Itoa(n) + "\r\n" +
				"\r\n"
			return append([]byte(head), reqBody...)
		},
		Response: diffCLResponse("200 OK", "Content-Type: application/octet-stream\r\n", respBody),
	}
}

// diffPatternBody repeats pattern, prefixed by each repetition's index,
// up to n bytes.
func diffPatternBody(n int, pattern string) []byte {
	b := make([]byte, 0, n+len(pattern)+16)
	for i := 0; len(b) < n; i++ {
		b = strconv.AppendInt(b, int64(i), 10)
		b = append(b, pattern...)
	}
	return b[:n]
}

// diffCLResponse builds a Content-Length framed response; Content-Length
// is the last header.
func diffCLResponse(status, headers string, body []byte) []byte {
	head := "HTTP/1.1 " + status + "\r\n" + diffCorpusDate + headers +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	return append([]byte(head), body...)
}

func diffRedirect(status, location string) []byte {
	return diffCLResponse(status, "Location: "+location+"\r\nContent-Type: text/html\r\n",
		[]byte(`<a href="`+location+`">redirect</a>`))
}

// diffCompress returns plain as a gzip stream or, for Content-Encoding
// deflate, a zlib stream (RFC 9110 §8.4.1.2). Writing to a bytes.Buffer
// cannot fail.
func diffCompress(useGzip bool, plain string) []byte {
	var b bytes.Buffer
	var err error
	if useGzip {
		w := gzip.NewWriter(&b)
		if _, err = w.Write([]byte(plain)); err == nil {
			err = w.Close()
		}
	} else {
		w := zlib.NewWriter(&b)
		if _, err = w.Write([]byte(plain)); err == nil {
			err = w.Close()
		}
	}
	if err != nil {
		panic("mcptest: compress corpus body: " + err.Error())
	}
	return b.Bytes()
}
