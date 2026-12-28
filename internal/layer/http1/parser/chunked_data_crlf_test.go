package parser

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// USK-1509: RFC 9112 §7.1 ends chunk data with CRLF:
//
//	chunk = chunk-size [ chunk-ext ] CRLF chunk-data CRLF
//
// The two bytes after chunk data must be exactly "\r\n". Anything else ends
// the body with an error: an LF-tolerant peer reads "\nX..." as a line end
// followed by the next chunk-size line, so reading the two bytes past would
// take a different next chunk size than that peer.

// badChunkTerminators are two-byte sequences after chunk data that are not
// CRLF. "\nX" is the shape where an LF-tolerant peer reads "X" as the first
// digit of the next chunk size.
var badChunkTerminators = []string{"\nX", "\rX", "XY", "\n\r"}

// assertChunkDataCRLFError drains body and checks the error and raw capture.
func assertChunkDataCRLFError(t *testing.T, body io.Reader, bad, wantRaw string) {
	t.Helper()
	got, err := io.ReadAll(body)
	if err == nil {
		t.Fatalf("ReadAll(body) = %q, nil error; want an error for %q after chunk data", got, bad)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadAll(body) err = %v, must not be io.EOF / io.ErrUnexpectedEOF (a clean or cut end)", err)
	}
	if q := fmt.Sprintf("%q", bad); !strings.Contains(err.Error(), q) {
		t.Errorf("ReadAll(body) err = %q, want it to quote the bytes %s", err, q)
	}
	if string(got) != "abc" {
		t.Errorf("decoded body = %q, want %q", got, "abc")
	}
	if tp, ok := body.(BodyTruncationProvider); ok {
		if tr, _ := tp.BodyTruncated(); tr {
			t.Errorf("BodyTruncated() = true, want false (the stream was not cut)")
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

func TestParseRequest_ChunkDataNotFollowedByCRLF(t *testing.T) {
	for _, bad := range badChunkTerminators {
		t.Run(fmt.Sprintf("%q", bad), func(t *testing.T) {
			wire := "POST /a HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n" +
				"3\r\nabc" + bad + "1\r\nZ\r\n0\r\n\r\n"
			req, err := ParseRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatalf("ParseRequest: %v", err)
			}
			assertChunkDataCRLFError(t, req.Body, bad, "3\r\nabc"+bad)
		})
	}
}

func TestParseResponse_ChunkDataNotFollowedByCRLF(t *testing.T) {
	for _, bad := range badChunkTerminators {
		t.Run(fmt.Sprintf("%q", bad), func(t *testing.T) {
			wire := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
				"3\r\nabc" + bad + "1\r\nZ\r\n0\r\n\r\n"
			resp, err := ParseResponse(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatalf("ParseResponse: %v", err)
			}
			assertChunkDataCRLFError(t, resp.Body, bad, "3\r\nabc"+bad)
		})
	}
}

// The failed chunk is not emitted as an h1-chunk record.
func TestDechunkedReader_ChunkRecordCallback_NoRecordForBadTerminator(t *testing.T) {
	dr := newDechunkedReader(bufio.NewReader(strings.NewReader("1\r\nA\r\n3\r\nabc\nX1\r\nZ\r\n0\r\n\r\n")))
	var calls []string
	dr.SetChunkRecordCallback(func(chunkRaw []byte) { calls = append(calls, string(chunkRaw)) }, 0)
	if _, err := io.ReadAll(dr); err == nil {
		t.Fatal("ReadAll: nil error, want an error")
	}
	if len(calls) != 1 || calls[0] != "1\r\nA\r\n" {
		t.Errorf("chunk records = %q, want only the first chunk", calls)
	}
}

// Characterization: chunk data whose own last bytes are "\n", "\r" or
// "\r\n", followed by a proper CRLF, still decodes unchanged.
func TestParseRequest_ChunkDataEndingInLineBytes_CRLFTerminated(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{name: "data ends in LF", body: "3\r\nab\n\r\n0\r\n\r\n", want: "ab\n"},
		{name: "data ends in CR", body: "3\r\nab\r\r\n0\r\n\r\n", want: "ab\r"},
		{name: "data is CRLF", body: "2\r\n\r\n\r\n0\r\n\r\n", want: "\r\n"},
		{name: "two chunks with trailer", body: "1\r\n\n\r\n1\r\n\r\r\n0\r\nX-T: v\r\n\r\n", want: "\n\r"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire := "POST /a HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n" + tc.body +
				"GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n"
			br := bufio.NewReader(strings.NewReader(wire))
			req, err := ParseRequest(br)
			if err != nil {
				t.Fatalf("ParseRequest #1: %v", err)
			}
			got, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatalf("ReadAll(body): %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("decoded body = %q, want %q", got, tc.want)
			}
			if raw := string(req.Body.(RawBodyProvider).RawBody()); raw != tc.body {
				t.Errorf("RawBody() = %q, want %q", raw, tc.body)
			}
			next, err := ParseRequest(br)
			if err != nil {
				t.Fatalf("ParseRequest #2: %v", err)
			}
			if next.RequestURI != "/next" {
				t.Errorf("next request URI = %q, want /next", next.RequestURI)
			}
		})
	}
}
