package httpaggregator

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// USK-1424: a buffered HTTP/2 response (no body-mode predicate, so the
// aggregator folds every DATA into one message) whose upstream ends the
// stream before END_STREAM. The aggregator emits the partial response with
// AnomalyTruncatedBody — as the streamed path does — and the next Next
// returns the terminal StreamError, so the session records an error Stream
// and resets the client. Each test drives a real ClientRole http2.Layer
// against a frame-level origin (framePeer), the shape the streamed-path
// tests above use.

// truncationDetail returns the Detail of msg's AnomalyTruncatedBody.
func truncationDetail(msg *envelope.HTTPMessage) (string, bool) {
	for _, a := range msg.Anomalies {
		if a.Type == envelope.AnomalyTruncatedBody {
			return a.Detail, true
		}
	}
	return "", false
}

// TestBufferedResponse_MidBodyEndEmitsTruncated covers the three upstream
// ends before END_STREAM: RST_STREAM(NO_ERROR), a dropped connection, and a
// reset with another code.
func TestBufferedResponse_MidBodyEndEmitsTruncated(t *testing.T) {
	cases := []struct {
		name       string
		end        func(t *testing.T, up *h2Side)
		wantDetail string
		// wantPeerCode: the terminal StreamError carries the upstream's
		// wire code (non-NO_ERROR reset); else it is ErrorAborted without
		// one.
		wantPeerCode uint32
		hasPeerCode  bool
	}{
		{
			name:       "rst_no_error",
			end:        func(t *testing.T, up *h2Side) { up.peer.rst(t, 1, xhttp2.ErrCodeNo) },
			wantDetail: "stream closed before END_STREAM",
		},
		{
			name:       "connection_drop",
			end:        func(_ *testing.T, up *h2Side) { _ = up.peer.conn.Close() },
			wantDetail: "stream closed before END_STREAM",
		},
		{
			name:         "rst_other_code",
			end:          func(t *testing.T, up *h2Side) { up.peer.rst(t, 1, xhttp2.ErrCode(0x1234)) },
			wantDetail:   "stream reset before END_STREAM (",
			wantPeerCode: 0x1234,
			hasPeerCode:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := newClientSide(t)
			ch, _ := up.l.OpenStream(context.Background())
			agg := Wrap(ch, RoleClient, nil, WrapOptions{})
			sendRequest(t, agg, "GET", "/cut", "", nil)
			up.peer.headers(t, 1, false, st200, ctBin)
			up.peer.data(t, 1, false, []byte("partial"))
			up.peer.sync(t)
			tc.end(t, up)

			env, err := nextWithin(t, agg, 5*time.Second)
			if err != nil || env == nil {
				t.Fatalf("Next = (%v, %v), want the partial response", env, err)
			}
			msg := httpMsg(t, env)
			if msg.Status != 200 || string(msg.Body) != "partial" || msg.BodyStream != nil {
				t.Errorf("response = status %d body %q streamed=%v, want 200 %q buffered", msg.Status, msg.Body, msg.BodyStream != nil, "partial")
			}
			if d, ok := truncationDetail(msg); !ok || !strings.HasPrefix(d, tc.wantDetail) {
				t.Errorf("AnomalyTruncatedBody = %q (present=%v), want detail starting %q", d, ok, tc.wantDetail)
			}
			if env.RawBuffer == nil {
				t.Errorf("RawBuffer = nil, want the DATA payload %q", "partial")
			} else if b, rerr := env.RawBuffer.Bytes(context.Background()); rerr != nil || string(b) != "partial" {
				t.Errorf("RawBuffer = %q (%v), want %q", b, rerr, "partial")
			}
			env.ReleaseBuffers()

			_, nerr := nextWithin(t, agg, 2*time.Second)
			var se *layer.StreamError
			if !errors.As(nerr, &se) {
				t.Fatalf("Next after the truncated response = %v, want a *layer.StreamError", nerr)
			}
			if tc.hasPeerCode {
				if !se.HasPeerWireCode || se.PeerWireCode != tc.wantPeerCode {
					t.Errorf("StreamError = %+v, want peer wire code %#x", se, tc.wantPeerCode)
				}
			} else if se.Code != layer.ErrorAborted || se.HasPeerWireCode {
				t.Errorf("StreamError = %+v, want ErrorAborted without a peer wire code", se)
			}
		})
	}
}

// TestBufferedResponse_TruncatedSendWritesNothing: the client-facing
// (RoleServer) aggregator withholds a buffered truncated response — no
// HEADERS, no DATA — and returns nil, so the session's teardown resets the
// client with the upstream's code instead of delivering a body that looks
// complete.
func TestBufferedResponse_TruncatedSendWritesNothing(t *testing.T) {
	srv := newServerSide(t)
	srv.peer.headers(t, 1, true, hpack.HeaderField{Name: ":method", Value: "GET"},
		hpack.HeaderField{Name: ":scheme", Value: "https"}, hpack.HeaderField{Name: ":authority", Value: "client.test"},
		hpack.HeaderField{Name: ":path", Value: "/cut"})
	agg := Wrap(acceptStream(t, srv.l), RoleServer, nil, WrapOptions{})
	if _, err := nextWithin(t, agg, 5*time.Second); err != nil {
		t.Fatalf("Next request: %v", err)
	}

	resp := &envelope.Envelope{Direction: envelope.Receive, Protocol: envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{Status: 200, Body: []byte("partial"), Anomalies: []envelope.Anomaly{
			{Type: envelope.AnomalyTruncatedBody, Detail: "stream reset before END_STREAM (x)"},
		}}}
	if err := agg.Send(context.Background(), resp); err != nil {
		t.Fatalf("Send truncated response = %v, want nil", err)
	}
	if err := agg.(interface{ CloseWithCode(uint32) error }).CloseWithCode(0x1234); err != nil {
		t.Fatalf("CloseWithCode: %v", err)
	}
	ev := srv.peer.next(t, 1)
	if ev.kind != "rst" || ev.code != xhttp2.ErrCode(0x1234) {
		t.Errorf("client's first frame = %+v, want RST_STREAM(0x1234) and no HEADERS/DATA", ev)
	}
}

// TestBufferedBody_LocalEndIsNotTruncation (guards): an end of the body the
// proxy caused itself — the Next context cancelled, the aggregator closed —
// emits nothing, and the request side (RoleServer) keeps io.EOF.
func TestBufferedBody_LocalEndIsNotTruncation(t *testing.T) {
	t.Run("ctx_cancel", func(t *testing.T) {
		up := newClientSide(t)
		ch, _ := up.l.OpenStream(context.Background())
		agg := Wrap(ch, RoleClient, nil, WrapOptions{})
		sendRequest(t, agg, "GET", "/c", "", nil)
		up.peer.headers(t, 1, false, st200, ctBin)
		up.peer.data(t, 1, false, []byte("partial"))
		up.peer.sync(t)
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(50 * time.Millisecond); cancel() }()
		env, err := nextWithCtx(ctx, agg)
		if env != nil || !errors.Is(err, context.Canceled) {
			t.Errorf("Next = (%v, %v), want (nil, context.Canceled)", env, err)
		}
	})
	t.Run("aggregator_close", func(t *testing.T) {
		up := newClientSide(t)
		ch, _ := up.l.OpenStream(context.Background())
		agg := Wrap(ch, RoleClient, nil, WrapOptions{})
		sendRequest(t, agg, "GET", "/c", "", nil)
		up.peer.headers(t, 1, false, st200, ctBin)
		up.peer.data(t, 1, false, []byte("partial"))
		up.peer.sync(t)
		go func() { time.Sleep(50 * time.Millisecond); _ = agg.Close() }()
		env, err := nextWithCtx(context.Background(), agg)
		if env != nil || err == nil {
			t.Errorf("Next = (%v, %v), want no envelope and an error", env, err)
		}
	})
	t.Run("request_side_eof", func(t *testing.T) {
		inner := newFakeChannel()
		inner.queue(&envelope.Envelope{Direction: envelope.Send, Protocol: envelope.ProtocolHTTP,
			Message: &http2.H2HeadersEvent{Method: "POST", Scheme: "https", Authority: "x", Path: "/"}})
		inner.queue(&envelope.Envelope{Direction: envelope.Send, Protocol: envelope.ProtocolHTTP,
			Message: &http2.H2DataEvent{Payload: []byte("part")}})
		agg := Wrap(inner, RoleServer, nil, WrapOptions{})
		defer agg.Close()
		env, err := agg.Next(context.Background())
		if env != nil || !errors.Is(err, io.EOF) {
			t.Errorf("Next = (%v, %v), want (nil, io.EOF) on the request side", env, err)
		}
	})
}
