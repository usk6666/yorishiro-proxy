package httpaggregator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// USK-1486: a buffered HTTP/2 response (no body-mode predicate) whose DATA
// takes the body over MaxBodySize. The upstream-side (RoleClient)
// aggregator still resets the upstream stream with INTERNAL_ERROR, and now
// emits the response with the leading MaxBodySize body bytes, the whole
// raw DATA received and AnomalyBodyTooLarge, so the session records the
// Receive Flow; its next Next returns the internal StreamError. Each test
// drives a real ClientRole http2.Layer against a frame-level origin
// (framePeer), as buffered_midbody_end_test.go does.

const overMaxCap = 1000

// overMaxPayloads returns two DATA payloads whose sum exceeds overMaxCap:
// the second one trips the gate.
func overMaxPayloads() (first, second []byte) {
	first = bytes.Repeat([]byte("a"), 600)
	second = bytes.Repeat([]byte("b"), 600)
	return first, second
}

// nextUpstreamRST returns the code of the first RST_STREAM the origin reads
// on stream id, skipping the request frames.
func nextUpstreamRST(t *testing.T, p *framePeer, id uint32) xhttp2.ErrCode {
	t.Helper()
	for {
		ev := p.next(t, id)
		if ev.kind == "rst" {
			return ev.code
		}
	}
}

func TestBufferedResponse_OverMaxBodySizeEmitsPartial(t *testing.T) {
	cases := []struct {
		name  string
		spill int64 // 0: default threshold (memory)
	}{
		{name: "memory"},
		{name: "spilled", spill: 256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			up := newClientSide(t)
			ch, _ := up.l.OpenStream(context.Background())
			agg := Wrap(ch, RoleClient, nil, WrapOptions{
				MaxBodySize:        overMaxCap,
				BodySpillDir:       dir,
				BodySpillThreshold: tc.spill,
			})
			sendRequest(t, agg, "GET", "/toobig", "", nil)
			first, second := overMaxPayloads()
			up.peer.headers(t, 1, false, st200, ctBin)
			up.peer.data(t, 1, false, first)
			up.peer.data(t, 1, false, second)

			env, err := nextWithin(t, agg, 5*time.Second)
			if err != nil || env == nil {
				t.Fatalf("Next = (%v, %v), want the response with the leading %d body bytes", env, err, overMaxCap)
			}
			msg := httpMsg(t, env)
			if msg.Status != 200 || msg.BodyStream != nil {
				t.Errorf("response = status %d streamed=%v, want 200 buffered", msg.Status, msg.BodyStream != nil)
			}
			want := append(append([]byte(nil), first...), second...)
			body := msg.Body
			if msg.BodyBuffer != nil {
				b, berr := msg.BodyBuffer.Bytes(context.Background())
				if berr != nil {
					t.Fatalf("BodyBuffer.Bytes: %v", berr)
				}
				body = b
			}
			if !bytes.Equal(body, want[:overMaxCap]) {
				t.Errorf("body = %d bytes, want the leading %d bytes (tripping frame split)", len(body), overMaxCap)
			}
			var found bool
			for _, a := range msg.Anomalies {
				if a.Type == envelope.AnomalyBodyTooLarge {
					found = true
					if wantD := fmt.Sprintf("max_body_size=%d", overMaxCap); a.Detail != wantD {
						t.Errorf("BodyTooLarge Detail = %q, want %q", a.Detail, wantD)
					}
				}
			}
			if !found {
				t.Errorf("Anomalies = %+v, want %s", msg.Anomalies, envelope.AnomalyBodyTooLarge)
			}
			if env.RawBuffer == nil {
				t.Error("RawBuffer = nil, want both DATA payloads as received")
			} else if raw, rerr := env.RawBuffer.Bytes(context.Background()); rerr != nil || !bytes.Equal(raw, want) {
				t.Errorf("raw = %d bytes (%v), want the whole %d DATA bytes received", len(raw), rerr, len(want))
			}

			if code := nextUpstreamRST(t, up.peer, 1); code != xhttp2.ErrCodeInternal {
				t.Errorf("upstream RST_STREAM code = %v, want INTERNAL_ERROR", code)
			}

			_, nerr := nextWithin(t, agg, 2*time.Second)
			var se *layer.StreamError
			if !errors.As(nerr, &se) || se.Code != layer.ErrorInternalError {
				t.Errorf("Next after the partial response = %v, want an internal *layer.StreamError", nerr)
			}

			env.ReleaseBuffers()
			_ = agg.Close()
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Errorf("spill dir holds %d files after release, want none", len(entries))
			}
		})
	}
}

// TestBufferedResponse_ExactlyMaxBodySizeEmittedWhole (guard): a body of
// exactly MaxBodySize is delivered whole with no BodyTooLarge anomaly.
func TestBufferedResponse_ExactlyMaxBodySizeEmittedWhole(t *testing.T) {
	up := newClientSide(t)
	ch, _ := up.l.OpenStream(context.Background())
	agg := Wrap(ch, RoleClient, nil, WrapOptions{MaxBodySize: overMaxCap})
	sendRequest(t, agg, "GET", "/exact", "", nil)
	first := bytes.Repeat([]byte("a"), 600)
	rest := bytes.Repeat([]byte("b"), overMaxCap-600)
	up.peer.headers(t, 1, false, st200, ctBin)
	up.peer.data(t, 1, false, first)
	up.peer.data(t, 1, true, rest)

	env, err := nextWithin(t, agg, 5*time.Second)
	if err != nil || env == nil {
		t.Fatalf("Next = (%v, %v), want the whole response", env, err)
	}
	msg := httpMsg(t, env)
	if want := append(append([]byte(nil), first...), rest...); !bytes.Equal(msg.Body, want) {
		t.Errorf("body = %d bytes, want all %d", len(msg.Body), len(want))
	}
	for _, a := range msg.Anomalies {
		if a.Type == envelope.AnomalyBodyTooLarge {
			t.Errorf("Anomalies = %+v, want no %s", msg.Anomalies, envelope.AnomalyBodyTooLarge)
		}
	}
	env.ReleaseBuffers()
}

// TestBufferedResponse_OverMaxSendWritesNothing: the client-facing
// (RoleServer) aggregator withholds a buffered response carrying
// AnomalyBodyTooLarge — no HEADERS, no DATA — and returns nil, so the
// session's teardown resets the client stream.
func TestBufferedResponse_OverMaxSendWritesNothing(t *testing.T) {
	srv := newServerSide(t)
	srv.peer.headers(t, 1, true, hpack.HeaderField{Name: ":method", Value: "GET"},
		hpack.HeaderField{Name: ":scheme", Value: "https"}, hpack.HeaderField{Name: ":authority", Value: "client.test"},
		hpack.HeaderField{Name: ":path", Value: "/toobig"})
	agg := Wrap(acceptStream(t, srv.l), RoleServer, nil, WrapOptions{})
	if _, err := nextWithin(t, agg, 5*time.Second); err != nil {
		t.Fatalf("Next request: %v", err)
	}

	resp := &envelope.Envelope{Direction: envelope.Receive, Protocol: envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{Status: 200, Body: []byte("leading"), Anomalies: []envelope.Anomaly{
			{Type: envelope.AnomalyBodyTooLarge, Detail: "max_body_size=7"},
		}}}
	if err := agg.Send(context.Background(), resp); err != nil {
		t.Fatalf("Send over-max response = %v, want nil", err)
	}
	if err := agg.(interface{ CloseWithCode(uint32) error }).CloseWithCode(uint32(xhttp2.ErrCodeCancel)); err != nil {
		t.Fatalf("CloseWithCode: %v", err)
	}
	ev := srv.peer.next(t, 1)
	if ev.kind != "rst" || ev.code != xhttp2.ErrCodeCancel {
		t.Errorf("client's first frame = %+v, want RST_STREAM(CANCEL) and no HEADERS/DATA", ev)
	}
}
