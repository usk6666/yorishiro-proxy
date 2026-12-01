package mcptest

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"strconv"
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
	// Response is the upstream's exact wire response.
	Response []byte
	// SkipResend is passed through to DifferentialHTTP1Spec.SkipResend.
	SkipResend string
}

// Spec returns the differential spec for c. Every case uses the same
// bodyless request, so only the response varies:
//
//	GET http://<upstream>/differential/<Name> HTTP/1.1
//	Host: <upstream>
func (c DifferentialHTTP1Case) Spec() DifferentialHTTP1Spec {
	return DifferentialHTTP1Spec{
		Request: func(up string) []byte {
			return []byte("GET http://" + up + "/differential/" + c.Name + " HTTP/1.1\r\n" +
				"Host: " + up + "\r\n" +
				"\r\n")
		},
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
	return cases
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
