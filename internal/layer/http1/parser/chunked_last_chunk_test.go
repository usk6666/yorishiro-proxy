package parser

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

// USK-1508: RFC 9112 §7.1 writes the last chunk as
//
//	last-chunk = 1*("0") [ chunk-ext ] CRLF
//
// so "00", "0000" and "00;ext" end a chunked body exactly as "0" does.
// These tests drive the real ParseRequest / ParseResponse entry points and
// read the next message from the same bufio.Reader, the way the HTTP/1.x
// Layer reads a keep-alive connection.

// lastChunkCases are the last-chunk spellings under test, each with and
// without a trailer section. The trailer line shape is the one the
// "chunked-trailers" differential corpus case uses.
var lastChunkCases = []struct {
	name      string
	lastChunk string // the last-chunk line, CRLF included
	trailers  string // trailer field lines, CRLF included; "" for none
	wantTrail RawHeaders
}{
	{name: "0 no trailers", lastChunk: "0\r\n"},
	{name: "0 trailers", lastChunk: "0\r\n", trailers: "X-T: v\r\n", wantTrail: RawHeaders{{Name: "X-T", Value: "v"}}},
	{name: "00 no trailers", lastChunk: "00\r\n"},
	{name: "00 trailers", lastChunk: "00\r\n", trailers: "X-T: v\r\nx-u: w\r\n", wantTrail: RawHeaders{{Name: "X-T", Value: "v"}, {Name: "x-u", Value: "w"}}},
	{name: "0000 no trailers", lastChunk: "0000\r\n"},
	{name: "0000 trailers", lastChunk: "0000\r\n", trailers: "X-T: v\r\n", wantTrail: RawHeaders{{Name: "X-T", Value: "v"}}},
	{name: "00;ext no trailers", lastChunk: "00;ext\r\n"},
	{name: "000;a=b trailers", lastChunk: "000;a=b\r\n", trailers: "X-T: v\r\n", wantTrail: RawHeaders{{Name: "X-T", Value: "v"}}},
	{name: "00 ;a=b no trailers", lastChunk: "00 ;a=b\r\n"},
}

// chunkedBodyWire returns the chunked body wire bytes for a case.
func chunkedBodyWire(lastChunk, trailers string) string {
	return "5\r\nhello\r\n6;n=v\r\n world\r\n" + lastChunk + trailers + "\r\n"
}

// assertChunkedEnd drains body and checks the decoded payload, the trailers
// and the captured raw body.
func assertChunkedEnd(t *testing.T, body io.Reader, wantRaw string, wantTrail RawHeaders) {
	t.Helper()
	got, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("ReadAll(body): %v (decoded so far %q)", err, got)
	}
	if string(got) != "hello world" {
		t.Errorf("decoded body = %q, want %q", got, "hello world")
	}
	tp, ok := body.(TrailerProvider)
	if !ok {
		t.Fatalf("body %T does not implement TrailerProvider", body)
	}
	trail := tp.Trailers()
	if len(trail) != len(wantTrail) {
		t.Fatalf("Trailers() = %+v, want %+v", trail, wantTrail)
	}
	for i := range wantTrail {
		if trail[i].Name != wantTrail[i].Name || trail[i].Value != wantTrail[i].Value {
			t.Errorf("Trailers()[%d] = %+v, want %+v", i, trail[i], wantTrail[i])
		}
	}
	rp, ok := body.(RawBodyProvider)
	if !ok {
		t.Fatalf("body %T does not implement RawBodyProvider", body)
	}
	if raw := string(rp.RawBody()); raw != wantRaw {
		t.Errorf("RawBody() = %q, want %q", raw, wantRaw)
	}
}

func TestParseRequest_ChunkedLastChunkLeadingZeros(t *testing.T) {
	for _, tc := range lastChunkCases {
		t.Run(tc.name, func(t *testing.T) {
			bodyWire := chunkedBodyWire(tc.lastChunk, tc.trailers)
			wire := "POST /a HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n" + bodyWire +
				"GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n"
			br := bufio.NewReader(strings.NewReader(wire))

			req, err := ParseRequest(br)
			if err != nil {
				t.Fatalf("ParseRequest #1: %v", err)
			}
			assertChunkedEnd(t, req.Body, bodyWire, tc.wantTrail)

			next, err := ParseRequest(br)
			if err != nil {
				t.Fatalf("ParseRequest #2: %v", err)
			}
			if next.Method != "GET" || next.RequestURI != "/next" {
				t.Errorf("next request = %s %s, want GET /next", next.Method, next.RequestURI)
			}
		})
	}
}

func TestParseResponse_ChunkedLastChunkLeadingZeros(t *testing.T) {
	for _, tc := range lastChunkCases {
		t.Run(tc.name, func(t *testing.T) {
			bodyWire := chunkedBodyWire(tc.lastChunk, tc.trailers)
			wire := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + bodyWire +
				"HTTP/1.1 204 No Content\r\n\r\n"
			br := bufio.NewReader(strings.NewReader(wire))

			resp, err := ParseResponse(br)
			if err != nil {
				t.Fatalf("ParseResponse #1: %v", err)
			}
			assertChunkedEnd(t, resp.Body, bodyWire, tc.wantTrail)

			next, err := ParseResponse(br)
			if err != nil {
				t.Fatalf("ParseResponse #2: %v", err)
			}
			if next.StatusCode != 204 {
				t.Errorf("next response status = %d, want 204", next.StatusCode)
			}
		})
	}
}

// The terminal chunk record (SSE-over-h1 wire_level h1-chunk) is emitted
// for a "00" last chunk, carrying the last-chunk line and trailer section
// verbatim.
func TestDechunkedReader_ChunkRecordCallback_LeadingZeroLastChunk(t *testing.T) {
	body := "5\r\nhello\r\n00\r\nX-T: v\r\n\r\n"
	dr := newDechunkedReader(bufio.NewReader(strings.NewReader(body)))
	var calls []string
	dr.SetChunkRecordCallback(func(chunkRaw []byte) { calls = append(calls, string(chunkRaw)) }, 0)

	got, err := io.ReadAll(dr)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "hello" {
		t.Errorf("decoded body = %q, want %q", got, "hello")
	}
	want := []string{"5\r\nhello\r\n", "00\r\nX-T: v\r\n\r\n"}
	if len(calls) != len(want) {
		t.Fatalf("chunk records = %q, want %q", calls, want)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Errorf("chunk record %d = %q, want %q", i, calls[i], want[i])
		}
	}
}

// The scope-bypass shape from the Issue: a hex-looking line after "00" is a
// trailer field line (as nginx reads it), not a chunk size, so the bytes
// after the trailer section are the next request rather than chunk data of
// the first one.
func TestParseRequest_ChunkedLeadingZeroLastChunk_HiddenRequestIsNextMessage(t *testing.T) {
	hidden := "GET /smuggled HTTP/1.1\r\nHost: denied.example\r\n\r\n"
	// A reader that takes "00" for a mid-body chunk reads the next line as
	// a chunk size: hexLen covers the CRLF plus the hidden request, so that
	// reader swallows them as chunk data and ends at the final "0".
	hexLen := fmt.Sprintf("%x", len("\r\n"+hidden))
	bodyWire := "1\r\nA\r\n00\r\n" + hexLen + "\r\n\r\n"
	wire := "POST /a HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n" +
		bodyWire + hidden + "\r\n0\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(wire))

	req, err := ParseRequest(br)
	if err != nil {
		t.Fatalf("ParseRequest #1: %v", err)
	}
	got, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("ReadAll(body): %v (decoded so far %q)", err, got)
	}
	if string(got) != "A" {
		t.Errorf("decoded body = %q, want %q", got, "A")
	}
	if bytes.Contains(got, []byte("smuggled")) {
		t.Errorf("decoded body holds the hidden request: %q", got)
	}
	if raw := string(req.Body.(RawBodyProvider).RawBody()); raw != bodyWire {
		t.Errorf("RawBody() = %q, want %q", raw, bodyWire)
	}
	trail := req.Body.(TrailerProvider).Trailers()
	if len(trail) != 1 || trail[0].Name != hexLen {
		t.Errorf("Trailers() = %+v, want one field named %q", trail, hexLen)
	}

	next, err := ParseRequest(br)
	if err != nil {
		t.Fatalf("ParseRequest #2: %v", err)
	}
	if next.Method != "GET" || next.RequestURI != "/smuggled" || next.Headers.Get("Host") != "denied.example" {
		t.Errorf("next request = %s %s Host=%q, want GET /smuggled Host=denied.example",
			next.Method, next.RequestURI, next.Headers.Get("Host"))
	}
}

// A non-hex size such as "0x0" is still a malformed chunk-size line.
func TestDechunkedReader_NonHexZeroSizeStillErrors(t *testing.T) {
	dr := newDechunkedReader(bufio.NewReader(strings.NewReader("0x0\r\n\r\n")))
	if _, err := io.ReadAll(dr); err == nil || !strings.Contains(err.Error(), "invalid chunk size") {
		t.Errorf("ReadAll err = %v, want invalid chunk size", err)
	}
}
