package parser

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"syscall"
	"testing"
)

// USK-1412: a read that fails with a connection reset before the body
// framed by the message's own headers is complete is a cut body, like the
// FIN cut of USK-1229. Other read errors (a deadline, a closed conn, a
// framing error) are not.

// failAfterReader yields data, then fails every further Read with err.
type failAfterReader struct {
	data string
	err  error
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if r.data == "" {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// resetErr is the shape a TCP reset takes on a Linux read: a *net.OpError
// around an *os.SyscallError around ECONNRESET.
func resetErr() error {
	return &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}
}

// drainTruncation reads body to its end and returns the final read error
// and the BodyTruncated report.
func drainTruncation(t *testing.T, body io.Reader) (error, bool, string) {
	t.Helper()
	_, err := io.ReadAll(body)
	tp, ok := body.(BodyTruncationProvider)
	if !ok {
		t.Fatalf("body %T does not implement BodyTruncationProvider", body)
	}
	trunc, detail := tp.BodyTruncated()
	return err, trunc, detail
}

func parseBodyOf(t *testing.T, request bool, head, body string, err error) io.Reader {
	t.Helper()
	br := bufio.NewReader(&failAfterReader{data: head + body, err: err})
	if request {
		req, perr := ParseRequest(br)
		if perr != nil {
			t.Fatalf("ParseRequest: %v", perr)
		}
		return req.Body
	}
	resp, perr := ParseResponse(br)
	if perr != nil {
		t.Fatalf("ParseResponse: %v", perr)
	}
	return resp.Body
}

// TestBodyTruncated_ContentLengthReset covers Test Plan #1: a Content-Length
// body whose read fails with ECONNRESET before the declared length is
// truncated, the detail names the reset and the byte counts, and the read
// error still is the reset.
func TestBodyTruncated_ContentLengthReset(t *testing.T) {
	cases := []struct {
		name    string
		request bool
		head    string
	}{
		{name: "response", head: "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"},
		{name: "request", request: true, head: "POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := parseBodyOf(t, tc.request, tc.head, "0123456789", resetErr())
			err, trunc, detail := drainTruncation(t, body)
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("read error = %v, want it to still be ECONNRESET", err)
			}
			if !trunc {
				t.Fatal("BodyTruncated = false after a reset 10 bytes into a 100-byte body, want true")
			}
			want := "connection reset after 10 of 100 Content-Length body bytes"
			if detail != want {
				t.Errorf("detail = %q, want %q", detail, want)
			}
		})
	}
}

// TestBodyTruncated_ChunkedReset covers Test Plan #2: a chunked body whose
// read fails with ECONNRESET before the terminal chunk is truncated,
// whichever part of the chunk framing the reset lands in.
func TestBodyTruncated_ChunkedReset(t *testing.T) {
	const head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	cases := []struct {
		name    string
		body    string
		decoded int
	}{
		{name: "mid chunk data", body: "5\r\nhello\r\na\r\nabc", decoded: 8},
		{name: "in chunk-size line", body: "5\r\nhello\r\n1", decoded: 5},
		{name: "at the CRLF after a chunk", body: "5\r\nhello", decoded: 5},
		{name: "before the next chunk-size line", body: "5\r\nhello\r\n", decoded: 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := parseBodyOf(t, false, head, tc.body, resetErr())
			err, trunc, detail := drainTruncation(t, body)
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("read error = %v, want it to still be ECONNRESET", err)
			}
			if !trunc {
				t.Fatal("BodyTruncated = false after a reset before the terminal chunk, want true")
			}
			want := "connection reset before the terminal chunk after " + strconv.Itoa(tc.decoded) + " decoded body bytes"
			if detail != want {
				t.Errorf("detail = %q, want %q", detail, want)
			}
		})
	}
}

// TestBodyTruncated_NotACut covers Test Plan #3: errors that are not the
// peer cutting the connection — a read deadline, a conn the proxy closed,
// a malformed chunk-size line — do not mark the body truncated, and a FIN
// cut keeps its "connection closed" wording.
func TestBodyTruncated_NotACut(t *testing.T) {
	const clHead = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
	const chunkedHead = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	deadline := &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
	closed := &net.OpError{Op: "read", Net: "tcp", Err: net.ErrClosed}
	cases := []struct {
		name string
		head string
		body string
		err  error
	}{
		{name: "content-length deadline", head: clHead, body: "0123456789", err: deadline},
		{name: "content-length closed conn", head: clHead, body: "0123456789", err: closed},
		{name: "chunked deadline", head: chunkedHead, body: "5\r\nhello\r\na\r\nabc", err: deadline},
		{name: "chunked closed conn", head: chunkedHead, body: "5\r\nhello\r\n", err: closed},
		{name: "malformed chunk-size mid-body", head: chunkedHead, body: "5\r\nhello\r\nZZ\r\n", err: resetErr()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := parseBodyOf(t, false, tc.head, tc.body, tc.err)
			err, trunc, detail := drainTruncation(t, body)
			if err == nil {
				t.Fatal("drain succeeded, want the read error")
			}
			if trunc {
				t.Errorf("BodyTruncated = true (%q) for %v, want false (not a peer cut)", detail, err)
			}
		})
	}

	finCases := []struct {
		name, head, body, want string
	}{
		{name: "content-length FIN", head: clHead, body: "0123456789",
			want: "connection closed after 10 of 100 Content-Length body bytes"},
		{name: "chunked FIN", head: chunkedHead, body: "5\r\nhello\r\n",
			want: "connection closed before the terminal chunk after 5 decoded body bytes"},
	}
	for _, tc := range finCases {
		t.Run(tc.name, func(t *testing.T) {
			body := parseBodyOf(t, false, tc.head, tc.body, io.EOF)
			_, trunc, detail := drainTruncation(t, body)
			if !trunc || detail != tc.want {
				t.Errorf("BodyTruncated = %v, %q; want true, %q", trunc, detail, tc.want)
			}
		})
	}
}
