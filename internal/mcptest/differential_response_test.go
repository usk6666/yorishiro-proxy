package mcptest

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

// The response shapes follow RFC 9112 §6.3 (message body length) and §7.1
// (chunked transfer coding); the chunk-extension and trailer forms are the
// ABNF's chunk-ext and trailer-section. 1xx interim responses are RFC 9110
// §15.2.
func TestReadHTTP1Response_ReturnsExactMessageBytes(t *testing.T) {
	const next = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext"
	tests := []struct {
		name   string
		method string // "" = GET
		msg    string
	}{
		{"content-length body", "", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"},
		{"content-length zero", "", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"},
		{"mixed-case content-length name", "", "HTTP/1.1 404 Not Found\r\ncontent-length: 2\r\n\r\nno"},
		{"chunked multi-chunk without trailer", "",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nA\r\n0123456789\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n"},
		{"chunked with extensions", "", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;name=value\r\nhello\r\n2 ; ext\r\n!!\r\n0;last\r\n\r\n"},
		{"chunked with trailers", "",
			"HTTP/1.1 200 OK\r\nTrailer: X-Checksum\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Checksum: 1\r\nx-note:  done \r\n\r\n"},
		{"chunked body containing CRLF", "", "HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n4\r\n\r\n\r\n\r\n0\r\n\r\n"},
		{"204 no body", "", "HTTP/1.1 204 No Content\r\nDate: Tue, 01 Dec 2026 00:00:00 GMT\r\n\r\n"},
		{"304 with content-length is bodyless", "", "HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\nContent-Length: 1234\r\n\r\n"},
		// Moved from the reject table (USK-1453): these shapes are now
		// framed.
		{"100 continue then final", "POST", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
		{"103 early hints then final", "",
			"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\nLink: </b.js>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
		{"two interims then chunked final", "",
			"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"},
		{"chunked plus content-length is framed by chunked", "",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
		{"identical duplicate content-length", "", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\ncontent-length: 5\r\n\r\nhello"},
		{"HEAD response with content-length is bodyless", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n"},
		{"HEAD response with chunked is bodyless", "HEAD", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"obs-fold header", "", "HTTP/1.1 200 OK\r\nX-Folded: first\r\n\tsecond\r\nContent-Length: 2\r\n\r\nok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method := tt.method
			if method == "" {
				method = "GET"
			}
			br := bufio.NewReader(strings.NewReader(tt.msg + next))
			got, err := readHTTP1Response(br, method)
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

// TestReadHTTP1Response_CloseDelimitedBodyRunsToEOF: with neither
// Content-Length nor Transfer-Encoding the body ends when the connection
// does (RFC 9112 §6.3 item 8), including after an interim response.
func TestReadHTTP1Response_CloseDelimitedBodyRunsToEOF(t *testing.T) {
	for _, msg := range []string{
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\nHTTP/1.1 200 OK\r\n\r\nstill body",
		"HTTP/1.1 200 OK\r\n\r\n",
		"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n\r\nrest",
	} {
		got, err := readHTTP1Response(bufio.NewReader(strings.NewReader(msg)), "GET")
		if err != nil || string(got) != msg {
			t.Errorf("readHTTP1Response(%q) = %q, %v; want the whole input", msg, got, err)
		}
	}
}

func TestReadHTTP1Response_RejectsUncoveredOrMalformed(t *testing.T) {
	tests := []struct {
		name    string
		msg     string
		wantErr string
	}{
		{"101 switching protocols", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", "not covered"},
		{"101 after an interim", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n\r\n", "not covered"},
		{"differing duplicate content-length", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\ncontent-length: 3\r\n\r\nok", "not covered"},
		{"gzip transfer-coding", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", "not covered"},
		{"two transfer-encoding lines", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "not covered"},
		{"non-hex chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "chunk size"},
		{"empty chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n;x\r\n", "chunk size"},
		{"chunk data not followed by CRLF", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n", "CRLF"},
		{"size line with bare LF", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\nab\r\n0\r\n\r\n", "CRLF"},
		{"truncated chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc", "chunk"},
		{"missing terminal chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n", "chunk"},
		{"truncated content-length body", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", "body"},
		{"truncated head", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", "head"},
		{"interim without a final response", "HTTP/1.1 100 Continue\r\n\r\n", "head"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readHTTP1Response(bufio.NewReader(strings.NewReader(tt.msg)), "GET")
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("readHTTP1Response = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}
