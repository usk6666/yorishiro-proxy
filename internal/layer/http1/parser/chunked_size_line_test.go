package parser

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
)

// USK-1550: an over-long chunk-size line is rejected; the raw capture and
// the raw tap carry the wire's first maxChunkSizeLineLen bytes of the line,
// and nothing after them. A chunk-size line longer than the bufio buffer
// but within maxChunkSizeLineLen parses as received.

// overlongSizeLineBody returns a chunked body whose first chunk-size line
// is longer than maxChunkSizeLineLen: its first maxChunkSizeLineLen bytes
// are "1;" and extension padding, and the bytes after them start with a
// different byte.
func overlongSizeLineBody() string {
	return "1;" + strings.Repeat("e", maxChunkSizeLineLen-2) +
		"ZZZZ\r\nA\r\n0\r\n\r\n" +
		"GET /after-limit HTTP/1.1\r\nHost: example.test\r\n\r\n"
}

func TestChunked_OverlongSizeLine_RawIsWirePrefix(t *testing.T) {
	body := overlongSizeLineBody()
	want := body[:maxChunkSizeLineLen]
	heads := map[string]string{
		"request":  "POST /a HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n",
		"response": "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
	}
	for _, side := range []string{"request", "response"} {
		for _, tap := range []bool{false, true} {
			name := side + "/capture"
			if tap {
				name = side + "/tap"
			}
			t.Run(name, func(t *testing.T) {
				// The production bufio size (http1 Layer).
				r := bufio.NewReaderSize(strings.NewReader(heads[side]+body), 4096)
				var b io.Reader
				if side == "request" {
					req, err := ParseRequestWithOptions(r, ParseOptions{})
					if err != nil {
						t.Fatalf("ParseRequestWithOptions: %v", err)
					}
					b = req.Body
				} else {
					resp, err := ParseResponseWithOptions(r, ParseOptions{})
					if err != nil {
						t.Fatalf("ParseResponseWithOptions: %v", err)
					}
					b = resp.Body
				}
				var tapped bytes.Buffer
				if tap {
					b.(RawTapSetter).SetRawTap(func(p []byte) { tapped.Write(p) })
				}
				got, err := io.ReadAll(b)
				if err == nil || !strings.Contains(err.Error(), "exceeds maximum length 4096") {
					t.Fatalf("ReadAll(body) = %q, err %v; want the chunk-size line length error", got, err)
				}
				if len(got) != 0 {
					t.Errorf("decoded body = %q, want none", got)
				}
				raw := b.(RawBodyProvider).RawBody()
				if tap {
					if len(raw) != 0 {
						t.Errorf("RawBody() = %d bytes with a tap installed, want none", len(raw))
					}
					raw = tapped.Bytes()
				}
				if string(raw) != want {
					t.Errorf("raw body = %d bytes starting %.16q, want the wire's first %d bytes starting %.16q",
						len(raw), raw, len(want), want)
				}
			})
		}
	}
}

func TestChunked_SizeLineLongerThanBufio_Parses(t *testing.T) {
	// A 200-byte chunk-size line (extension padding, CRLF included) read
	// through a 64-byte bufio buffer.
	line := "5;" + strings.Repeat("x", 200-4) + "\r\n"
	body := line + "hello\r\n0\r\n\r\n"
	wire := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + body
	resp, err := ParseResponse(bufio.NewReaderSize(strings.NewReader(wire), 64))
	if err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll(body): %v", err)
	}
	if string(got) != "hello" {
		t.Errorf("decoded body = %q, want %q", got, "hello")
	}
	if raw := string(resp.Body.(RawBodyProvider).RawBody()); raw != body {
		t.Errorf("RawBody() = %q, want the wire body %q", raw, body)
	}
}
