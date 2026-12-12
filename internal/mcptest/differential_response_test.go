package mcptest

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

// The response shapes follow RFC 9112 §6.3 (message body length) and §7.1
// (chunked transfer coding); the chunk-extension and trailer forms are the
// ABNF's chunk-ext and trailer-section.
func TestReadHTTP1Response_ReturnsExactMessageBytes(t *testing.T) {
	const next = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext"
	tests := []struct {
		name string
		msg  string
	}{
		{"content-length body", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"},
		{"content-length zero", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"},
		{"mixed-case content-length name", "HTTP/1.1 404 Not Found\r\ncontent-length: 2\r\n\r\nno"},
		{"chunked multi-chunk without trailer",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nA\r\n0123456789\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n"},
		{"chunked with extensions", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;name=value\r\nhello\r\n2 ; ext\r\n!!\r\n0;last\r\n\r\n"},
		{"chunked with trailers",
			"HTTP/1.1 200 OK\r\nTrailer: X-Checksum\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Checksum: 1\r\nx-note:  done \r\n\r\n"},
		{"chunked body containing CRLF", "HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n4\r\n\r\n\r\n\r\n0\r\n\r\n"},
		{"204 no body", "HTTP/1.1 204 No Content\r\nDate: Tue, 01 Dec 2026 00:00:00 GMT\r\n\r\n"},
		{"304 with content-length is bodyless", "HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\nContent-Length: 1234\r\n\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			br := bufio.NewReader(strings.NewReader(tt.msg + next))
			got, err := readHTTP1Response(br)
			if err != nil {
				t.Fatalf("readHTTP1Response: %v", err)
			}
			if string(got) != tt.msg {
				t.Errorf("readHTTP1Response:\n got %q\nwant %q", got, tt.msg)
			}
			rest, _ := io.ReadAll(br)
			if string(rest) != next {
				t.Errorf("bytes left after the message = %q, want the next message %q", rest, next)
			}
		})
	}
}

func TestReadHTTP1Response_RejectsUncoveredOrMalformed(t *testing.T) {
	tests := []struct {
		name    string
		msg     string
		wantErr string
	}{
		{"1xx interim", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "not covered"},
		{"EOF-delimited", "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody", "not covered"},
		{"gzip transfer-coding", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", "not covered"},
		{"two transfer-encoding lines", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "not covered"},
		{"chunked plus content-length", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", "not covered"},
		{"non-hex chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "chunk size"},
		{"empty chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n;x\r\n", "chunk size"},
		{"chunk data not followed by CRLF", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n", "CRLF"},
		{"size line with bare LF", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\nab\r\n0\r\n\r\n", "CRLF"},
		{"truncated chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc", "chunk"},
		{"missing terminal chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n", "chunk"},
		{"truncated content-length body", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", "body"},
		{"truncated head", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", "head"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readHTTP1Response(bufio.NewReader(strings.NewReader(tt.msg)))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("readHTTP1Response = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}
