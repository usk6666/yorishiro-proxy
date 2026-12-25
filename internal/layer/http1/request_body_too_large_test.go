package http1

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
)

// USK-1422: a request whose body must be buffered whole and exceeds
// max_body_size is refused with 413 Content Too Large, and Next returns a
// *RequestHeadError carrying the head and the leading max_body_size body
// bytes so the consumer can record it. Every case drives a real
// client-facing Layer over a loopback TCP pair; the wire shapes are plain
// RFC 9112 requests (Content-Length identity bodies, and chunked bodies of
// one-byte chunks as in TestBodyStream_BufferUpToProbe_LimitOverMaxBodyStreams).

const tooLargeMax = 64 << 10

// tooLargeBody returns n deterministic body bytes.
func tooLargeBody(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}

// bufferAll is a request body-mode predicate that buffers every body.
func bufferAll(*envelope.Envelope, *envelope.HTTPMessage) layer.BodyMode { return layer.Buffer() }

// bytesOf returns the bytes held in memory or in bb.
func bytesOf(t *testing.T, mem []byte, bb *bodybuf.BodyBuffer) []byte {
	t.Helper()
	if bb == nil {
		return mem
	}
	if mem != nil {
		t.Errorf("both the in-memory bytes (%d) and a BodyBuffer are set; want at most one", len(mem))
	}
	b, err := bb.Bytes(context.Background())
	if err != nil {
		t.Fatalf("BodyBuffer.Bytes: %v", err)
	}
	return b
}

// dirFiles lists the files in dir.
func dirFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func findAnomaly(as []envelope.Anomaly, typ envelope.AnomalyType) (envelope.Anomaly, bool) {
	for _, a := range as {
		if a.Type == typ {
			return a, true
		}
	}
	return envelope.Anomaly{}, false
}

// sendAndRead writes payload from the client in the background, half-closes,
// and returns everything the proxy sent before closing.
func sendAndRead(t *testing.T, client net.Conn, payload []byte) []byte {
	t.Helper()
	go func() {
		_, _ = client.Write(payload)
		_ = client.(*net.TCPConn).CloseWrite()
	}()
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(client)
	if err != nil {
		t.Errorf("reading the response: %v (want the response then a clean EOF)", err)
	}
	return got
}

// assert413 checks the bytes the client read are one 413 with Connection: close.
func assert413(t *testing.T, got []byte) {
	t.Helper()
	if !strings.HasPrefix(string(got), "HTTP/1.1 413 Content Too Large\r\n") {
		t.Fatalf("client read %q, want HTTP/1.1 413 Content Too Large", truncateForLog(got))
	}
	rr, err := parser.ParseResponse(bufio.NewReader(bytes.NewReader(got)))
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if c := rr.Headers.Get("Connection"); !strings.EqualFold(c, "close") {
		t.Errorf("Connection = %q, want close", c)
	}
	body, _ := io.ReadAll(rr.Body)
	cl, _ := strconv.Atoi(rr.Headers.Get("Content-Length"))
	if cl != len(body) || len(body) == 0 {
		t.Errorf("413 body = %q with Content-Length %d; want a non-empty framed body", body, cl)
	}
}

func TestChannelNext_RequestBodyTooLarge_Answers413AndReturnsError(t *testing.T) {
	SetRejectLingerTimeoutForTest(t, 200*time.Millisecond)
	cases := []struct {
		name  string
		spill int64
	}{
		{name: "file branch (spill threshold below max)", spill: 16 << 10},
		{name: "memory branch (spill threshold equals max)", spill: tooLargeMax},
		// Spill threshold above max with a body between the two: the
		// body ends before the in-memory read fills (review F-1).
		{name: "memory branch (spill threshold above max)", spill: 4 * tooLargeMax},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			client, server := testConn(t)
			defer client.Close()
			defer server.Close()
			l := New(server, "s", envelope.Send,
				WithRequestBodyMode(bufferAll),
				WithMaxBodySize(tooLargeMax),
				WithBodySpillThreshold(tc.spill),
				WithBodySpillDir(dir))
			defer l.Close()

			body := tooLargeBody(2 * tooLargeMax)
			head := "POST /upload?q=1 HTTP/1.1\r\nHost: example.test\r\nX-Case: Kept\r\nContent-Length: " +
				strconv.Itoa(len(body)) + "\r\n\r\n"
			payload := append([]byte(head), body...)

			res := make(chan nextResult, 1)
			go func() { res <- nextOnRequestN(t, l, 1) }()
			got := sendAndRead(t, client, payload)
			assert413(t, got)

			var r nextResult
			select {
			case r = <-res:
			case <-time.After(5 * time.Second):
				t.Fatal("Next did not return")
			}
			rhe := asRequestHeadError(t, r.err)
			if rhe.Reason != RequestBodyTooLarge {
				t.Errorf("Reason = %q, want %q", rhe.Reason, RequestBodyTooLarge)
			}
			if rhe.Phase != RequestHeadPhaseBody {
				t.Errorf("Phase = %q, want %q", rhe.Phase, RequestHeadPhaseBody)
			}
			if rhe.Status != 413 || !rhe.ResponseWritten {
				t.Errorf("Status = %d ResponseWritten = %v, want 413 / true", rhe.Status, rhe.ResponseWritten)
			}
			if string(rhe.Response) != string(got) {
				t.Errorf("Response = %q, want the bytes the client read %q", truncateForLog(rhe.Response), truncateForLog(got))
			}
			if string(rhe.Raw) != head {
				t.Errorf("Raw = %q, want the header section %q", truncateForLog(rhe.Raw), head)
			}
			if rhe.Method != "POST" || rhe.Path != "/upload" || rhe.RawQuery != "q=1" || rhe.Authority != "example.test" {
				t.Errorf("request line = %q %q ? %q @ %q, want POST /upload ? q=1 @ example.test",
					rhe.Method, rhe.Path, rhe.RawQuery, rhe.Authority)
			}
			if v := rhe.Headers.Get("X-Case"); v != "Kept" {
				t.Errorf("Headers X-Case = %q, want Kept", v)
			}
			if sem := bytesOf(t, rhe.Body, rhe.BodyBuffer); !bytes.Equal(sem, body[:tooLargeMax]) {
				t.Errorf("body = %d bytes, want the leading %d body bytes", len(sem), tooLargeMax)
			}
			if raw := bytesOf(t, rhe.RawBody, rhe.RawBodyBuffer); !bytes.Equal(raw, body[:tooLargeMax]) {
				t.Errorf("raw body = %d bytes, want the leading %d wire bytes", len(raw), tooLargeMax)
			}
			a, ok := findAnomaly(rhe.Anomalies, envelope.AnomalyBodyTooLarge)
			if !ok {
				t.Errorf("Anomalies = %+v, want %s", rhe.Anomalies, envelope.AnomalyBodyTooLarge)
			} else if want := fmt.Sprintf("max_body_size=%d", tooLargeMax); a.Detail != want {
				t.Errorf("BodyTooLarge Detail = %q, want %q", a.Detail, want)
			}
			if _, ok := findAnomaly(rhe.Anomalies, envelope.AnomalyRawBodyTruncated); !ok {
				t.Errorf("Anomalies = %+v, want %s", rhe.Anomalies, envelope.AnomalyRawBodyTruncated)
			}

			rhe.Release()
			rhe.Release() // idempotent
			if files := dirFiles(t, dir); len(files) != 0 {
				t.Errorf("spill dir holds %v after Release; want empty", files)
			}
		})
	}
}

// Probe fallback: a BufferUpTo probe whose raw capture was cut (heavy chunk
// framing) falls back to buffering; over max_body_size it is refused too.
func TestChannelNext_RequestBodyTooLarge_AfterProbeFallback(t *testing.T) {
	SetRejectLingerTimeoutForTest(t, 200*time.Millisecond)
	const (
		maxBody = 4096
		limit   = 2000
	)
	cases := []struct {
		name  string
		spill int64
	}{
		{name: "spilled probe", spill: 512},
		{name: "in-memory probe", spill: maxBody},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			client, server := testConn(t)
			defer client.Close()
			defer server.Close()
			mode := func(*envelope.Envelope, *envelope.HTTPMessage) layer.BodyMode { return layer.BufferUpTo(limit) }
			l := New(server, "s", envelope.Send,
				WithRequestBodyMode(mode),
				WithMaxBodySize(maxBody),
				WithBodySpillThreshold(tc.spill),
				WithBodySpillDir(dir))
			defer l.Close()

			sem := tooLargeBody(3 * maxBody)
			var wire bytes.Buffer
			for _, c := range sem {
				fmt.Fprintf(&wire, "1\r\n%c\r\n", c)
			}
			wire.WriteString("0\r\n\r\n")
			head := "POST /p HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n"
			payload := append([]byte(head), wire.Bytes()...)

			res := make(chan nextResult, 1)
			go func() { res <- nextOnRequestN(t, l, 1) }()
			got := sendAndRead(t, client, payload)
			assert413(t, got)

			var r nextResult
			select {
			case r = <-res:
			case <-time.After(5 * time.Second):
				t.Fatal("Next did not return")
			}
			rhe := asRequestHeadError(t, r.err)
			defer rhe.Release()
			if rhe.Reason != RequestBodyTooLarge {
				t.Fatalf("Reason = %q, want %q", rhe.Reason, RequestBodyTooLarge)
			}
			if got := bytesOf(t, rhe.Body, rhe.BodyBuffer); !bytes.Equal(got, sem[:maxBody]) {
				t.Errorf("body = %d bytes, want the leading %d decoded bytes", len(got), maxBody)
			}
			raw := bytesOf(t, rhe.RawBody, rhe.RawBodyBuffer)
			if len(raw) == 0 || !bytes.HasPrefix(wire.Bytes(), raw) {
				t.Errorf("raw body = %d bytes, want a non-empty prefix of the chunked wire bytes", len(raw))
			}
			if _, ok := findAnomaly(rhe.Anomalies, envelope.AnomalyRawBodyTruncated); !ok {
				t.Errorf("Anomalies = %+v, want %s", rhe.Anomalies, envelope.AnomalyRawBodyTruncated)
			}
		})
	}
}

// Characterization (green before and after USK-1422): a body of exactly
// max_body_size is buffered whole and emitted, not refused.
func TestChannelNext_RequestBodyExactlyMax_Emitted(t *testing.T) {
	for _, spill := range []int64{16 << 10, tooLargeMax} {
		t.Run("spill "+strconv.FormatInt(spill, 10), func(t *testing.T) {
			dir := t.TempDir()
			client, server := testConn(t)
			defer client.Close()
			defer server.Close()
			l := New(server, "s", envelope.Send,
				WithRequestBodyMode(bufferAll),
				WithMaxBodySize(tooLargeMax),
				WithBodySpillThreshold(spill),
				WithBodySpillDir(dir))
			defer l.Close()

			body := tooLargeBody(tooLargeMax)
			payload := "POST /p HTTP/1.1\r\nHost: example.test\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + string(body)
			go func() { _, _ = client.Write([]byte(payload)) }()

			ch := recvChannel(t, l, 5*time.Second)
			var r nextResult
			select {
			case r = <-nextAsync(ch):
			case <-time.After(5 * time.Second):
				t.Fatal("Next did not return")
			}
			if r.err != nil {
				t.Fatalf("Next = %v; want the request emitted", r.err)
			}
			msg := r.env.Message.(*envelope.HTTPMessage)
			if got := bytesOf(t, msg.Body, msg.BodyBuffer); !bytes.Equal(got, body) {
				t.Errorf("body = %d bytes, want all %d", len(got), len(body))
			}
			if msg.BodyBuffer != nil {
				_ = msg.BodyBuffer.Release()
			}
			if r.env.RawBuffer != nil {
				_ = r.env.RawBuffer.Release()
			}
		})
	}
}

// A Channel yielded with a queued over-limit error that is Closed without
// Next must not leak the error's spill files.
func TestChannelClose_QueuedRequestBodyTooLarge_Releases(t *testing.T) {
	SetRejectLingerTimeoutForTest(t, 200*time.Millisecond)
	dir := t.TempDir()
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()
	l := New(server, "s", envelope.Send,
		WithRequestBodyMode(bufferAll),
		WithMaxBodySize(tooLargeMax),
		WithBodySpillThreshold(16<<10),
		WithBodySpillDir(dir))
	defer l.Close()

	body := tooLargeBody(2 * tooLargeMax)
	payload := usk1181KeepAliveReq1 + "POST /p HTTP/1.1\r\nHost: example.test\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\n\r\n" + string(body)
	go func() {
		_, _ = client.Write([]byte(payload))
		_ = client.(*net.TCPConn).CloseWrite()
	}()
	go func() { _, _ = io.Copy(io.Discard, client) }()

	first := recvChannel(t, l, 5*time.Second)
	if r := <-nextAsync(first); r.err != nil {
		t.Fatalf("request 1: %v", r.err)
	}
	answerOK(t, first)
	_ = first.Close()

	// The spawn loop yields the second Channel only after its parse ended.
	second := recvChannel(t, l, 5*time.Second)
	var queued *RequestHeadError
	if !errors.As(second.Err(), &queued) || queued.Reason != RequestBodyTooLarge {
		t.Fatalf("second Channel Err = %v; want a %s *RequestHeadError", second.Err(), RequestBodyTooLarge)
	}
	_ = second.Close()
	if files := dirFiles(t, dir); len(files) != 0 {
		t.Errorf("spill dir holds %v after Close; want empty", files)
	}
	// Next after Close must not hand out the released buffers.
	if _, err := second.Next(context.Background()); err != nil {
		var rhe *RequestHeadError
		if errors.As(err, &rhe) && (rhe.BodyBuffer != nil || rhe.RawBodyBuffer != nil) {
			t.Error("Next after Close returned an error still holding body buffers")
		}
	}
}

// TestChannelNext_BufferedResponseBodyTooLarge_StreamError: the round-1
// clamp of the in-memory read to max_body_size is shared with the response
// path, so a buffered response body between max_body_size and a larger
// spill threshold now fails like any other over-cap buffered response (an
// internal *layer.StreamError, no Envelope, no spill file left behind)
// instead of being delivered whole (USK-1422 review F-3).
func TestChannelNext_BufferedResponseBodyTooLarge_StreamError(t *testing.T) {
	cases := []struct {
		name  string
		spill int64
	}{
		{name: "file branch (spill threshold below max)", spill: 16 << 10},
		{name: "memory branch (spill threshold equals max)", spill: tooLargeMax},
		{name: "memory branch (spill threshold above max)", spill: 4 * tooLargeMax},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			peer, server := testConn(t)
			l := New(server, "too-large-up", envelope.Receive,
				WithMaxBodySize(tooLargeMax),
				WithBodySpillThreshold(tc.spill),
				WithBodySpillDir(dir))
			t.Cleanup(func() {
				_ = l.Close()
				_ = peer.Close()
			})
			go func() { _, _ = io.Copy(io.Discard, peer) }()

			ch := sendExchange(t, l, "GET", "/toobig")
			body := tooLargeBody(2 * tooLargeMax)
			go func() {
				_, _ = peer.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " +
					strconv.Itoa(len(body)) + "\r\n\r\n"))
				_, _ = peer.Write(body)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			env, err := ch.Next(ctx)
			if err == nil {
				msg, _ := env.Message.(*envelope.HTTPMessage)
				n := 0
				if msg != nil {
					n = len(bytesOf(t, msg.Body, msg.BodyBuffer))
				}
				t.Fatalf("Next delivered a %d-byte response body over max_body_size %d; want an error", n, tooLargeMax)
			}
			var se *layer.StreamError
			if !errors.As(err, &se) || se.Code != layer.ErrorInternalError {
				t.Errorf("err = %v; want an internal *layer.StreamError", err)
			}
			var rhe *RequestHeadError
			if errors.As(err, &rhe) {
				t.Errorf("err = %v is a *RequestHeadError; the response path must not refuse with 413", err)
			}
			if files := dirFiles(t, dir); len(files) != 0 {
				t.Errorf("spill dir holds %v after the error, want none", files)
			}
		})
	}
}
