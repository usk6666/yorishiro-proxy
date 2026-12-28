package http1

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// USK-1508: a chunked body whose last chunk is written with leading zeros
// ("00", RFC 9112 §7.1 last-chunk = 1*("0")) ends there, on both the
// client-facing and the upstream-facing Layer, streamed or buffered, and
// the next message on the same connection is parsed as its own message.

const (
	lastChunk00BodyWire = "5\r\nhello\r\n00;e=1\r\nX-T: v\r\n\r\n"
	lastChunk00Request  = "POST /a HTTP/1.1\r\nHost: up.test\r\nTransfer-Encoding: chunked\r\n\r\n" + lastChunk00BodyWire
	lastChunk00Next     = "GET /b HTTP/1.1\r\nHost: up.test\r\n\r\n"
)

func TestClientLayer_ChunkedLastChunk00_NextRequestParsed(t *testing.T) {
	modes := []struct {
		name   string
		mode   layer.BodyModeFunc
		stream bool
	}{
		{name: "streamed", mode: streamAll, stream: true},
		{name: "buffered", mode: bufferAll},
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			cl, peer := newStreamingClient(t, m.mode)
			up, wire := newCapturingUpstream(t)
			peerWrite(t, peer, lastChunk00Request+lastChunk00Next)

			ch1 := nextChannelWithin(t, cl)
			env1 := nextRequestWithin(t, ch1, 2*time.Second)
			msg1 := env1.Message.(*envelope.HTTPMessage)
			if m.stream {
				streamedMsg(t, env1)
			} else {
				if msg1.BodyStream != nil {
					t.Fatal("buffered mode produced a streamed body")
				}
				if string(msg1.Body) != "hello" {
					t.Errorf("buffered body = %q, want %q", msg1.Body, "hello")
				}
				if string(env1.Raw) != lastChunk00Request {
					t.Errorf("Envelope.Raw = %q, want the request as received %q", env1.Raw, lastChunk00Request)
				}
				if len(msg1.Trailers) != 1 || msg1.Trailers[0].Name != "X-T" || msg1.Trailers[0].Value != "v" {
					t.Errorf("Trailers = %+v, want [X-T: v]", msg1.Trailers)
				}
			}
			if err := waitErr(t, sendAsync(up.OpenExchange(), env1)); err != nil {
				t.Fatalf("upstream Send request 1: %v", err)
			}
			if m.stream {
				res, ok := msg1.BodyStream.Result()
				if !ok || res.Err != nil || res.Truncated {
					t.Errorf("BodyStream result = %+v (ended %v), want a clean end", res, ok)
				}
			}
			answerExchange(t, ch1)
			_ = ch1.Close()

			ch2 := nextChannelWithin(t, cl)
			env2 := nextRequestWithin(t, ch2, 2*time.Second)
			if p := env2.Message.(*envelope.HTTPMessage).Path; p != "/b" {
				t.Fatalf("second request path = %q, want /b", p)
			}
			if err := waitErr(t, sendAsync(up.OpenExchange(), env2)); err != nil {
				t.Fatalf("upstream Send request 2: %v", err)
			}
			want := lastChunk00Request + lastChunk00Next
			if got := string(wire.waitLen(t, len(want))); got != want {
				t.Errorf("upstream wire = %q, want %q", got, want)
			}
		})
	}
}

func TestUpstreamLayer_ChunkedLastChunk00_NextResponseParsed(t *testing.T) {
	const resp1 = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + lastChunk00BodyWire
	const resp2 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	modes := []struct {
		name   string
		mode   layer.BodyModeFunc
		stream bool
	}{
		{name: "streamed", mode: streamAll, stream: true},
		{name: "buffered", mode: bufferAll},
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			l, peer := newStreamingUpstream(t, m.mode)
			ch1 := sendExchange(t, l, "GET", "/1")
			ch2 := sendExchange(t, l, "GET", "/2")
			peerWrite(t, peer, resp1+resp2)

			env1 := nextWithin(t, ch1, 3*time.Second)
			msg1 := env1.Message.(*envelope.HTTPMessage)
			if m.stream {
				streamedMsg(t, env1)
				b, err := io.ReadAll(msg1.BodyStream)
				if err != nil || string(b) != "hello" {
					t.Fatalf("streamed body = %q, %v; want %q", b, err, "hello")
				}
				res, ok := msg1.BodyStream.Result()
				if !ok || res.Err != nil || res.Truncated {
					t.Errorf("BodyStream result = %+v (ended %v), want a clean end", res, ok)
				}
			} else {
				if string(msg1.Body) != "hello" {
					t.Errorf("buffered body = %q, want %q", msg1.Body, "hello")
				}
				if string(env1.Raw) != resp1 {
					t.Errorf("Envelope.Raw = %q, want the response as received %q", env1.Raw, resp1)
				}
			}
			_ = ch1.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			env2, err := ch2.Next(ctx)
			if err != nil {
				t.Fatalf("second Next: %v", err)
			}
			msg2 := env2.Message.(*envelope.HTTPMessage)
			body2 := msg2.Body
			if msg2.BodyStream != nil {
				if body2, err = io.ReadAll(msg2.BodyStream); err != nil {
					t.Fatalf("second body: %v", err)
				}
			}
			if string(body2) != "ok" {
				t.Errorf("second body = %q, want %q", body2, "ok")
			}
		})
	}
}
