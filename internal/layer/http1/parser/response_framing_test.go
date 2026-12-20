package parser

import (
	"io"
	"testing"
)

// USK-1470: RFC 9112 §6.3 response body framing.

// TestParseResponse_NoLength_CloseDelimited covers rule 8: an HTTP/1.1
// response with neither Transfer-Encoding nor Content-Length (and no
// Connection: close) is delimited by the end of the connection, so its body
// is every byte up to EOF, recorded byte-identical and never truncated.
func TestParseResponse_NoLength_CloseDelimited(t *testing.T) {
	const body = "body delimited by the end of the connection\r\n"
	resp, err := ParseResponse(newReader("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body))
	if err != nil {
		t.Fatalf("ParseResponse() error: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll() error: %v", err)
	}
	if string(got) != body {
		t.Fatalf("body = %q, want %q (rule 8: read until the connection closes)", got, body)
	}
	rp, ok := resp.Body.(RawBodyProvider)
	if !ok {
		t.Fatalf("Body %T does not provide RawBody", resp.Body)
	}
	if string(rp.RawBody()) != body {
		t.Errorf("RawBody = %q, want %q", rp.RawBody(), body)
	}
	if trunc, _ := resp.Body.(interface{ BodyTruncated() (bool, string) }).BodyTruncated(); trunc {
		t.Error("close-delimited body reported truncated; its end is the close")
	}
}

// TestParseResponse_BodylessByMethodAndStatus covers rules 1 and 2 and the
// bodyless statuses: the body is empty and the bytes after the head are
// left unread. A non-2xx response to CONNECT keeps the normal rules (here
// rule 8, close-delimited).
func TestParseResponse_BodylessByMethodAndStatus(t *testing.T) {
	const trailing = "TUNNEL-OR-NEXT-BYTES"
	tests := []struct {
		name     string
		method   string
		head     string
		wantBody string
		wantRest string
	}{
		{name: "2xx to CONNECT is bodyless", method: "CONNECT",
			head: "HTTP/1.1 200 Connection established\r\n\r\n", wantRest: trailing},
		{name: "2xx to CONNECT with Content-Length is bodyless", method: "CONNECT",
			head: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", wantRest: trailing},
		{name: "407 to CONNECT without length is close-delimited", method: "CONNECT",
			head: "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n", wantBody: trailing},
		{name: "lower-case connect is not CONNECT", method: "connect",
			head: "HTTP/1.1 200 OK\r\n\r\n", wantBody: trailing},
		{name: "response to HEAD", method: "HEAD",
			head: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", wantRest: trailing},
		{name: "100 Continue", method: "GET",
			head: "HTTP/1.1 100 Continue\r\n\r\n", wantRest: trailing},
		{name: "204", method: "GET",
			head: "HTTP/1.1 204 No Content\r\n\r\n", wantRest: trailing},
		{name: "304", method: "GET",
			head: "HTTP/1.1 304 Not Modified\r\n\r\n", wantRest: trailing},
		{name: "invalid Content-Length stays empty", method: "GET",
			head: "HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n", wantRest: trailing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newReader(tt.head + trailing)
			method := tt.method
			resp, err := ParseResponseWithOptions(r, ParseOptions{RequestMethod: func() string { return method }})
			if err != nil {
				t.Fatalf("ParseResponseWithOptions() error: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("ReadAll(body) error: %v", err)
			}
			if string(body) != tt.wantBody {
				t.Errorf("body = %q, want %q", body, tt.wantBody)
			}
			rest, _ := io.ReadAll(r)
			if string(rest) != tt.wantRest {
				t.Errorf("bytes left after the response = %q, want %q", rest, tt.wantRest)
			}
		})
	}
}
