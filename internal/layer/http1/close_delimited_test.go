package http1

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// USK-1470: an HTTP/1.1 response with neither Content-Length nor
// Transfer-Encoding is delimited by the end of the connection (RFC 9112
// §6.3 rule 8), and a 2xx response to CONNECT has no body (rule 2).

const closeDelimitedBody = "body delimited by the end of the connection\r\n"

const closeDelimitedHead = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"

// TestStreamMode_CloseDelimited: a close-delimited body is streamed when
// the predicate asks for it; the stream ends cleanly at the upstream close
// and the Layer carries no further exchange.
func TestStreamMode_CloseDelimited(t *testing.T) {
	l, peer := newStreamingUpstream(t, streamAll)
	ch := sendExchange(t, l, "GET", "/close-delimited")
	peerWrite(t, peer, closeDelimitedHead+"first part, ")
	env := nextWithin(t, ch, 3*time.Second)
	msg := streamedMsg(t, env)
	if got := readExactlyWithin(t, msg.BodyStream, len("first part, ")); string(got) != "first part, " {
		t.Fatalf("first body bytes = %q", got)
	}
	peerWrite(t, peer, closeDelimitedBody)
	_ = peer.(interface{ CloseWrite() error }).CloseWrite()
	rest, err := io.ReadAll(msg.BodyStream)
	if err != nil {
		t.Fatalf("ReadAll(rest): %v", err)
	}
	if string(rest) != closeDelimitedBody {
		t.Fatalf("rest of body = %q, want %q", rest, closeDelimitedBody)
	}
	res, _ := msg.BodyStream.Result()
	if res.Err != nil || res.Truncated {
		t.Errorf("Result = {Err: %v, Truncated: %v}, want a clean end", res.Err, res.Truncated)
	}
	waitRetired(t, l)
}

// TestBufferedUpstream_CloseDelimited: with no body-mode predicate the
// close-delimited body is buffered whole; the Envelope carries the whole
// body and the whole wire response, is not truncated, and the Layer is
// retired once the response is delivered.
func TestBufferedUpstream_CloseDelimited(t *testing.T) {
	peer, server := testConn(t)
	l := New(server, "buffered-up", envelope.Receive)
	t.Cleanup(func() {
		_ = l.Close()
		_ = peer.Close()
	})
	go func() { _, _ = io.Copy(io.Discard, peer) }()

	ch := sendExchange(t, l, "GET", "/close-delimited")
	peerWrite(t, peer, closeDelimitedHead+closeDelimitedBody)
	_ = peer.(interface{ CloseWrite() error }).CloseWrite()

	env := nextWithin(t, ch, 3*time.Second)
	msg := env.Message.(*envelope.HTTPMessage)
	if string(msg.Body) != closeDelimitedBody {
		t.Fatalf("Body = %q, want %q", msg.Body, closeDelimitedBody)
	}
	wire, err := env.WireBytes(context.Background())
	if err != nil {
		t.Fatalf("WireBytes: %v", err)
	}
	if string(wire) != closeDelimitedHead+closeDelimitedBody {
		t.Errorf("Envelope wire bytes = %q, want the whole response", wire)
	}
	if hasAnomalyType(msg.Anomalies, envelope.AnomalyTruncatedBody) {
		t.Error("close-delimited body recorded as truncated")
	}
	if !l.Retired() {
		t.Error("Layer not retired after a close-delimited response; the connection is gone")
	}
}

// waitRetired fails unless l reports Retired within a short bound.
func waitRetired(t *testing.T, l *Layer) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !l.Retired() {
		if time.Now().After(deadline) {
			t.Fatal("Layer not retired after the close-delimited body ended")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestReceive_ConnectSuccess_Bodyless: a 2xx response to CONNECT ends at
// its head even when it declares no length and the upstream keeps the
// connection open (rule 2); bytes after it are tunnel bytes, not body.
func TestReceive_ConnectSuccess_Bodyless(t *testing.T) {
	for _, mode := range []struct {
		name string
		fn   layer.BodyModeFunc
	}{{"buffered", nil}, {"stream predicate", streamAll}} {
		t.Run(mode.name, func(t *testing.T) {
			l, peer := newStreamingUpstream(t, mode.fn)
			ch := sendExchange(t, l, "CONNECT", "upstream.test:443")
			peerWrite(t, peer, "HTTP/1.1 200 Connection established\r\n\r\ntunnel-bytes")
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			env, err := ch.Next(ctx)
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("Next did not return: the 2xx response to CONNECT was read as having a body")
				}
				t.Fatalf("Next: %v", err)
			}
			msg := env.Message.(*envelope.HTTPMessage)
			if msg.BodyStream != nil || len(msg.Body) != 0 {
				t.Errorf("2xx to CONNECT carries a body (Body=%q, BodyStream=%v)", msg.Body, msg.BodyStream != nil)
			}
		})
	}
}
