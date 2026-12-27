package http1

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// USK-1495: a BufferUpTo probe (plugin http hook) whose raw capture would
// reach probeRawCaptureCap (2 × max_body_size) — a body framed with many
// chunk delimiters or long chunk extensions — switches to streaming before
// the cap instead of falling back to full buffering, so the body is
// delivered in full and its wire bytes are forwarded verbatim. The wire
// shapes are plain RFC 9112 §7.1 chunked bodies.

// rawCapBody returns n deterministic body bytes.
func rawCapBody(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}

// chunkedWire frames sem as chunks of chunkLen bytes; each chunk-size line
// is padded with a chunk extension to lineLen bytes including its CRLF
// (0 = no extension).
func chunkedWire(sem []byte, chunkLen, lineLen int) []byte {
	var w bytes.Buffer
	for i := 0; i < len(sem); i += chunkLen {
		c := sem[i:min(i+chunkLen, len(sem))]
		line := fmt.Sprintf("%x", len(c))
		if lineLen > 0 {
			line += ";" + strings.Repeat("e", lineLen-len(line)-3)
		}
		w.WriteString(line + "\r\n")
		w.Write(c)
		w.WriteString("\r\n")
	}
	w.WriteString("0\r\n\r\n")
	return w.Bytes()
}

// rawCapCase is one heavily framed body.
type rawCapCase struct {
	name      string
	maxBody   int64 // max_body_size and the BufferUpTo limit
	threshold int64 // body_spill_threshold
	sem       []byte
	wire      []byte
}

// rawCapCases returns the heavily framed bodies. oneByteMax is
// max_body_size for the one-byte-chunk case, whose body is twice that.
func rawCapCases(oneByteMax int64) []rawCapCase {
	oneByte := rawCapBody(int(2 * oneByteMax))
	ext := rawCapBody(128 << 10)
	return []rawCapCase{
		{
			name:      "one-byte chunks",
			maxBody:   oneByteMax,
			threshold: min(64<<10, oneByteMax),
			sem:       oneByte,
			wire:      chunkedWire(oneByte, 1, 0),
		},
		{
			name:      "long chunk extensions",
			maxBody:   64 << 10,
			threshold: 16 << 10,
			sem:       ext,
			// The chunk-size line is exactly 4096 bytes including CRLF,
			// the parser's maximum (maxChunkSizeLineLen).
			wire: chunkedWire(ext, 64, 4096),
		},
	}
}

// TestBodyStream_BufferUpToProbe_RawCapStreams (Test Plan 1 and 3,
// response): the probe stops before its raw capture reaches the cap and the
// body streams — semantic body intact, raw bytes equal to the wire.
func TestBodyStream_BufferUpToProbe_RawCapStreams(t *testing.T) {
	t.Parallel()
	for _, tc := range rawCapCases(1 << 20) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mode := func(*envelope.Envelope, *envelope.HTTPMessage) layer.BodyMode {
				return layer.BufferUpTo(tc.maxBody)
			}
			l, peer := newStreamingUpstream(t, mode,
				WithBodySpillDir(t.TempDir()),
				WithBodySpillThreshold(tc.threshold),
				WithMaxBodySize(tc.maxBody))
			ch := sendExchange(t, l, "GET", "/")
			head := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
			go func() { _, _ = peer.Write(append([]byte(head), tc.wire...)) }()

			env := nextWithin(t, ch, 30*time.Second)
			msg := streamedMsg(t, env)
			var raw bytes.Buffer
			msg.BodyStream.Observe(nil, func(p []byte) { raw.Write(p) })
			got, err := io.ReadAll(msg.BodyStream)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, tc.sem) {
				t.Errorf("semantic body = %d bytes, want %d", len(got), len(tc.sem))
			}
			if !bytes.Equal(raw.Bytes(), tc.wire) {
				t.Errorf("raw body = %d bytes, want the %d wire bytes", raw.Len(), len(tc.wire))
			}
			res, ok := msg.BodyStream.Result()
			if !ok || res.Err != nil || res.Truncated {
				t.Errorf("BodyStream result = %+v (ended %v), want a clean end", res, ok)
			}
			if hasAnomalyType(msg.Anomalies, envelope.AnomalyRawBodyTruncated) || hasAnomalyType(res.Anomalies, envelope.AnomalyRawBodyTruncated) {
				t.Errorf("anomalies = %+v / %+v, want no %s", msg.Anomalies, res.Anomalies, envelope.AnomalyRawBodyTruncated)
			}
		})
	}
}

// TestRequestStream_BufferUpToProbe_RawCapStreams (Test Plan 2 and 3,
// request): the client's heavily framed body is forwarded upstream in
// full, byte-identical, and is not refused with 413. The one-byte-chunk
// body is scaled down to max_body_size = 64 KiB: the request path flushes
// every one-byte Read to the upstream, which at the response test's 1 MiB
// scale costs half a minute under -race for the same code path.
func TestRequestStream_BufferUpToProbe_RawCapStreams(t *testing.T) {
	t.Parallel()
	for _, tc := range rawCapCases(64 << 10) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			peer, server := testConn(t)
			mode := func(*envelope.Envelope, *envelope.HTTPMessage) layer.BodyMode {
				return layer.BufferUpTo(tc.maxBody)
			}
			cl := New(server, "stream-client", envelope.Send,
				WithRequestBodyMode(mode),
				WithMaxBodySize(tc.maxBody),
				WithBodySpillThreshold(tc.threshold),
				WithBodySpillDir(t.TempDir()))
			t.Cleanup(func() {
				_ = cl.Close()
				_ = peer.Close()
			})
			up, wire := newCapturingUpstream(t)
			head := "POST /up HTTP/1.1\r\nHost: up.test\r\nTransfer-Encoding: chunked\r\n\r\n"
			go func() { _, _ = peer.Write(append([]byte(head), tc.wire...)) }()

			ch := nextChannelWithin(t, cl)
			env := nextRequestWithin(t, ch, 30*time.Second)
			msg := streamedMsg(t, env)
			var raw bytes.Buffer
			msg.BodyStream.Observe(nil, func(p []byte) { raw.Write(p) })
			if err := waitErrWithin(t, sendAsync(up.OpenExchange(), env), 60*time.Second); err != nil {
				t.Fatalf("upstream Send: %v", err)
			}
			want := append([]byte(head), tc.wire...)
			if got := wire.waitLen(t, len(want)); !bytes.Equal(got, want) {
				t.Errorf("upstream wire = %d bytes, want the %d bytes the client sent", len(got), len(want))
			}
			if !bytes.Equal(raw.Bytes(), tc.wire) {
				t.Errorf("observed raw body = %d bytes, want the %d wire bytes", raw.Len(), len(tc.wire))
			}
			res, ok := msg.BodyStream.Result()
			if !ok || res.Err != nil || res.Truncated {
				t.Errorf("BodyStream result = %+v (ended %v), want a clean end", res, ok)
			}
		})
	}
}

// waitErrWithin is waitErr with a caller-chosen bound.
func waitErrWithin(t *testing.T, done <-chan error, d time.Duration) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("Send did not return within %v", d)
		return nil
	}
}

// TestBodyStream_BufferUpToProbe_WithinRawCapBuffered (Test Plan 4,
// characterization): a heavily framed body whose raw capture stays within
// the cap still ends inside the probe and is buffered whole for the hook,
// with its raw bytes equal to the wire.
func TestBodyStream_BufferUpToProbe_WithinRawCapBuffered(t *testing.T) {
	const maxBody = 1 << 20
	sem := rawCapBody(100 << 10)
	wireBody := chunkedWire(sem, 1, 0) // ~600 KiB raw, under 2 MiB
	mode := func(*envelope.Envelope, *envelope.HTTPMessage) layer.BodyMode {
		return layer.BufferUpTo(maxBody)
	}
	l, peer := newStreamingUpstream(t, mode,
		WithBodySpillDir(t.TempDir()),
		WithBodySpillThreshold(64<<10),
		WithMaxBodySize(maxBody))
	ch := sendExchange(t, l, "GET", "/")
	head := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	go func() { _, _ = peer.Write(append([]byte(head), wireBody...)) }()

	env := nextWithin(t, ch, 30*time.Second)
	msg, ok := env.Message.(*envelope.HTTPMessage)
	if !ok {
		t.Fatalf("Message = %T, want *HTTPMessage", env.Message)
	}
	if msg.BodyStream != nil {
		t.Fatal("BodyStream is set; want the body buffered whole (it fits the probe)")
	}
	body := msg.Body
	if msg.BodyBuffer != nil {
		b, err := msg.BodyBuffer.Bytes(context.Background())
		if err != nil {
			t.Fatalf("BodyBuffer.Bytes: %v", err)
		}
		body = b
	}
	if !bytes.Equal(body, sem) {
		t.Errorf("body = %d bytes, want %d", len(body), len(sem))
	}
	wb, err := env.WireBytes(context.Background())
	if err != nil {
		t.Fatalf("WireBytes: %v", err)
	}
	if want := append([]byte(head), wireBody...); !bytes.Equal(wb, want) {
		t.Errorf("wire bytes = %d bytes, want the %d bytes received", len(wb), len(want))
	}
}
