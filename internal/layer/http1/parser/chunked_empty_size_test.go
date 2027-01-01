package parser

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// USK-1516: RFC 9112 §7.1 requires a chunk-size line to start with at least
// one hex digit:
//
//	chunk      = chunk-size [ chunk-ext ] CRLF chunk-data CRLF
//	chunk-size = 1*HEXDIG
//
// A line terminated by LF whose size part is empty (after the ';' extension
// split and OWS trim) is a framing error. It must not be reported as
// io.EOF / io.ErrUnexpectedEOF, which consumers read as the end of the body
// or a cut connection.

// emptySizeLines are LF-terminated chunk-size lines with no chunk size.
var emptySizeLines = []string{"\r\n", "\n", " \t\r\n", ";ext\r\n"}

// assertEmptySizeLineError drains body and checks the error and raw capture.
func assertEmptySizeLineError(t *testing.T, body io.Reader, line, wantDecoded, wantRaw string) {
	t.Helper()
	got, err := io.ReadAll(body)
	if err == nil {
		t.Fatalf("ReadAll(body) = %q, nil error; want an error for the chunk-size line %q", got, line)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadAll(body) err = %v, must not be io.EOF / io.ErrUnexpectedEOF (a clean or cut end)", err)
	}
	if q := fmt.Sprintf("%q", line); !strings.Contains(err.Error(), q) {
		t.Errorf("ReadAll(body) err = %q, want it to quote the line %s", err, q)
	}
	if string(got) != wantDecoded {
		t.Errorf("decoded body = %q, want %q", got, wantDecoded)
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

// emptySizeCases places each empty line after a chunk and as the first line.
func emptySizeCases() []struct {
	name, body, decoded, raw, line string
} {
	const rest = "1\r\nZ\r\n0\r\n\r\n"
	var cases []struct {
		name, body, decoded, raw, line string
	}
	for _, line := range emptySizeLines {
		cases = append(cases,
			struct{ name, body, decoded, raw, line string }{
				name: fmt.Sprintf("after a chunk %q", line), body: "3\r\nabc\r\n" + line + rest,
				decoded: "abc", raw: "3\r\nabc\r\n" + line, line: line,
			},
			struct{ name, body, decoded, raw, line string }{
				name: fmt.Sprintf("first line %q", line), body: line + rest,
				decoded: "", raw: line, line: line,
			},
		)
	}
	return cases
}

func TestParseRequest_ChunkSizeLineEmpty(t *testing.T) {
	for _, tc := range emptySizeCases() {
		t.Run(tc.name, func(t *testing.T) {
			wire := "POST /a HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n" + tc.body
			req, err := ParseRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatalf("ParseRequest: %v", err)
			}
			assertEmptySizeLineError(t, req.Body, tc.line, tc.decoded, tc.raw)
		})
	}
}

func TestParseResponse_ChunkSizeLineEmpty(t *testing.T) {
	for _, tc := range emptySizeCases() {
		t.Run(tc.name, func(t *testing.T) {
			wire := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + tc.body
			resp, err := ParseResponse(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatalf("ParseResponse: %v", err)
			}
			assertEmptySizeLineError(t, resp.Body, tc.line, tc.decoded, tc.raw)
		})
	}
}

// A body whose stream ends before the terminal chunk stays a cut: the error
// is an EOF sentinel and BodyTruncated is true. The 4096-byte case fills the
// Layer-sized bufio buffer (4096 bytes, the chunk-size line cap) with no LF
// before the stream ends.
func TestParseRequest_ChunkSizeLineCutStaysTruncated(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "EOF at a line boundary", body: "3\r\nabc\r\n"},
		{name: "unterminated partial line", body: "3\r\nabc\r\n1"},
		{name: "4096 OWS bytes without LF", body: "3\r\nabc\r\n" + strings.Repeat(" ", maxChunkSizeLineLen)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire := "POST /a HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n" + tc.body
			req, err := ParseRequest(bufio.NewReaderSize(strings.NewReader(wire), 4096))
			if err != nil {
				t.Fatalf("ParseRequest: %v", err)
			}
			got, err := readUntilErr(req.Body)
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("ReadAll(body) err = %v, want an EOF sentinel (a cut)", err)
			}
			if string(got) != "abc" {
				t.Errorf("decoded body = %q, want %q", got, "abc")
			}
			tp, ok := req.Body.(BodyTruncationProvider)
			if !ok {
				t.Fatalf("body %T does not implement BodyTruncationProvider", req.Body)
			}
			if tr, _ := tp.BodyTruncated(); !tr {
				t.Errorf("BodyTruncated() = false, want true (the stream ended before the terminal chunk)")
			}
			if raw := string(req.Body.(RawBodyProvider).RawBody()); raw != tc.body {
				t.Errorf("RawBody() = %q, want %q", raw, tc.body)
			}
		})
	}
}

// readUntilErr reads r until it returns an error and returns that error
// unchanged (io.ReadAll maps io.EOF to nil).
func readUntilErr(r io.Reader) ([]byte, error) {
	var out []byte
	buf := make([]byte, 512)
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			return out, err
		}
	}
}

// The failed chunk-size line is not emitted as an h1-chunk record.
func TestDechunkedReader_ChunkRecordCallback_NoRecordForEmptySizeLine(t *testing.T) {
	dr := newDechunkedReader(bufio.NewReader(strings.NewReader("1\r\nA\r\n\r\n1\r\nZ\r\n0\r\n\r\n")))
	var calls []string
	dr.SetChunkRecordCallback(func(chunkRaw []byte) { calls = append(calls, string(chunkRaw)) }, 0)
	if _, err := io.ReadAll(dr); err == nil {
		t.Fatal("ReadAll: nil error, want an error")
	}
	if len(calls) != 1 || calls[0] != "1\r\nA\r\n" {
		t.Errorf("chunk records = %q, want only the first chunk", calls)
	}
}
