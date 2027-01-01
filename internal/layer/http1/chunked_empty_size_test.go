package http1

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// USK-1516: a chunk-size line with no chunk size (RFC 9112 §7.1:
// chunk-size = 1*HEXDIG) is a framing error on both the client-facing and
// the upstream-facing Layer, streamed, buffered or probed. It is not the
// end of the body, so nothing after it on the connection is parsed as a
// message and nothing is forwarded for a body read before it is sent.

const (
	emptySizeHead = "POST /a HTTP/1.1\r\nHost: up.test\r\nTransfer-Encoding: chunked\r\n\r\n"
	// emptySizeBodyPrefix is what the decoder reads up to the failure: the
	// first chunk and the empty chunk-size line after it.
	emptySizeBodyPrefix = "5\r\nhello\r\n\r\n"
	emptySizeBodyRest   = "1\r\nZ\r\n0\r\n\r\n"
	emptySizeNext       = "GET /b HTTP/1.1\r\nHost: up.test\r\n\r\n"
)

func probeUpTo(limit int64) layer.BodyModeFunc {
	return func(*envelope.Envelope, *envelope.HTTPMessage) layer.BodyMode { return layer.BufferUpTo(limit) }
}

func TestClientLayer_ChunkSizeLineEmpty_BufferedAndProbe(t *testing.T) {
	modes := []struct {
		name string
		mode layer.BodyModeFunc
	}{
		{name: "buffered", mode: bufferAll},
		{name: "probe", mode: probeUpTo(1 << 20)},
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			cl, peer := newStreamingClient(t, m.mode)
			_, wire := newCapturingUpstream(t)
			peerWrite(t, peer, emptySizeHead+emptySizeBodyPrefix+emptySizeBodyRest+emptySizeNext)

			ch := nextChannelWithin(t, cl)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			env, err := ch.Next(ctx)
			if err == nil {
				t.Fatalf("Next = %+v, nil error; want no request for a body with an empty chunk-size line", env.Message)
			}
			_ = ch.Close()
			assertChannelsEnd(t, cl)
			if got := wire.bytes(); len(got) != 0 {
				t.Errorf("upstream wire = %q, want nothing", got)
			}
		})
	}
}

func TestClientLayer_ChunkSizeLineEmpty_Streamed(t *testing.T) {
	cl, peer := newStreamingClient(t, streamAll)
	up, wire := newCapturingUpstream(t)
	peerWrite(t, peer, emptySizeHead+emptySizeBodyPrefix+emptySizeBodyRest+emptySizeNext)

	ch := nextChannelWithin(t, cl)
	env := nextRequestWithin(t, ch, 2*time.Second)
	msg := streamedMsg(t, env)

	err := waitErr(t, sendAsync(up.OpenExchange(), env))
	if err == nil {
		t.Fatal("upstream Send of a body with an empty chunk-size line = nil, want an error")
	}
	res, ok := msg.BodyStream.Result()
	if !ok {
		t.Fatal("BodyStream did not end")
	}
	if res.Truncated {
		t.Errorf("result = %+v, want a protocol error, not a truncation", res)
	}
	var se *layer.StreamError
	if !errors.As(res.Err, &se) || se.Code != layer.ErrorProtocol {
		t.Errorf("result err = %v, want a protocol StreamError", res.Err)
	}
	if !up.Retired() {
		t.Error("upstream Layer not retired after a body-stage framing error")
	}
	if got := string(wire.bytes()); !strings.HasPrefix(emptySizeHead+emptySizeBodyPrefix, got) {
		t.Errorf("upstream wire = %q, want at most %q (nothing past the empty chunk-size line)", got, emptySizeHead+emptySizeBodyPrefix)
	}
	_ = ch.Close()
	assertChannelsEnd(t, cl)
}

func TestUpstreamLayer_ChunkSizeLineEmpty(t *testing.T) {
	const resp1 = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + emptySizeBodyPrefix + emptySizeBodyRest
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

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if m.stream {
				env1 := nextWithin(t, ch1, 3*time.Second)
				msg1 := streamedMsg(t, env1)
				b, err := io.ReadAll(msg1.BodyStream)
				if err == nil {
					t.Fatalf("streamed body = %q, nil error; want an error", b)
				}
				res, ok := msg1.BodyStream.Result()
				if !ok || res.Truncated {
					t.Errorf("BodyStream result = %+v (ended %v), want a protocol error, not a truncation", res, ok)
				}
				var se *layer.StreamError
				if !errors.As(res.Err, &se) || se.Code != layer.ErrorProtocol {
					t.Errorf("result err = %v, want a protocol StreamError", res.Err)
				}
				if _, err := ch1.Next(ctx); err == nil || errors.Is(err, io.EOF) {
					t.Errorf("Next after the framing error = %v, want a stream error", err)
				}
			} else {
				if env1, err := ch1.Next(ctx); err == nil {
					t.Fatalf("Next = %+v, nil error; want an error", env1.Message)
				}
			}
			_ = ch1.Close()

			if env2, err := ch2.Next(ctx); err == nil {
				t.Errorf("second Next = %+v, nil error; the response after the framing error must not be parsed", env2.Message)
			}
			if !l.Retired() {
				t.Error("Layer not retired after a response framing error")
			}
		})
	}
}
