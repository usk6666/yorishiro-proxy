package httpaggregator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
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

// USK-1485: a buffered HTTP/2 request (no body-mode predicate) whose DATA
// takes the body over MaxBodySize. The client-facing (RoleServer)
// aggregator answers 413 itself, hands the refused request (head, leading
// MaxBodySize body bytes, every DATA byte received, AnomalyBodyTooLarge)
// and the 413 to the refused-request callback, and Next returns a
// *RequestBodyTooLargeError; Close then resets the request half with
// RST_STREAM(NO_ERROR) (RFC 9113 §8.1). Each test drives a real ServerRole
// http2.Layer against a frame-level client (framePeer).

// refusedCapture copies what the refused-request callback was handed: the
// buffers are released right after the callback returns.
type refusedCapture struct {
	calls     int
	req, resp *envelope.Envelope
	reqBody   []byte
	reqRaw    []byte
}

func (c *refusedCapture) cb(t *testing.T) func(req, resp *envelope.Envelope) {
	return func(req, resp *envelope.Envelope) {
		c.calls++
		c.req, c.resp = req, resp
		if req == nil {
			return
		}
		if m, ok := req.Message.(*envelope.HTTPMessage); ok {
			c.reqBody = append([]byte(nil), m.Body...)
			if m.BodyBuffer != nil {
				b, err := m.BodyBuffer.Bytes(context.Background())
				if err != nil {
					t.Errorf("refused request BodyBuffer.Bytes: %v", err)
				}
				c.reqBody = b
			}
		}
		if req.RawBuffer != nil {
			b, err := req.RawBuffer.Bytes(context.Background())
			if err != nil {
				t.Errorf("refused request RawBuffer.Bytes: %v", err)
			}
			c.reqRaw = b
		}
	}
}

func headerValue(fields []hpack.HeaderField, name string) string {
	for _, f := range fields {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

func TestBufferedRequest_OverMaxBodySizeRefusedWith413(t *testing.T) {
	cases := []struct {
		name  string
		spill int64
	}{
		{name: "memory"},
		{name: "spilled", spill: 256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			srv := newServerSide(t)
			srv.peer.headers(t, 1, false, postFields(ctBin)...)
			var got refusedCapture
			agg := Wrap(acceptStream(t, srv.l), RoleServer, nil, WrapOptions{
				MaxBodySize:        overMaxCap,
				BodySpillDir:       dir,
				BodySpillThreshold: tc.spill,
			}, WithRefusedRequestRecordCallback(got.cb(t)))
			first, second := overMaxPayloads()
			srv.peer.data(t, 1, false, first)
			srv.peer.data(t, 1, false, second)

			_, err := nextWithin(t, agg, 10*time.Second)
			var tl *RequestBodyTooLargeError
			if !errors.As(err, &tl) {
				t.Fatalf("Next = %v (%T), want a *RequestBodyTooLargeError", err, err)
			}
			if tl.Max != overMaxCap || !tl.ResponseWritten {
				t.Errorf("RequestBodyTooLargeError = %+v, want Max=%d ResponseWritten=true", *tl, overMaxCap)
			}
			if tl.FailureReason() != RequestBodyTooLargeReason {
				t.Errorf("FailureReason = %q, want %q", tl.FailureReason(), RequestBodyTooLargeReason)
			}
			var se *layer.StreamError
			if !errors.As(err, &se) || se.Code != layer.ErrorInternalError {
				t.Errorf("errors.As(*layer.StreamError) = %v, want internal_error", se)
			}
			if n := spillFiles(t, dir); n != 0 {
				t.Errorf("%d spill files remain when Next returned the refusal, want 0", n)
			}

			// Recording seam: the refused request and the 413.
			if got.calls != 1 || got.req == nil || got.resp == nil {
				t.Fatalf("callback calls = %d req=%v resp=%v, want one call with both envelopes", got.calls, got.req != nil, got.resp != nil)
			}
			want := append(append([]byte(nil), first...), second...)
			req := httpMsg(t, got.req)
			if got.req.Direction != envelope.Send || req.Method != "POST" || req.Path != "/u" || req.Authority != "client.test" {
				t.Errorf("refused request = dir %v %s %s%s, want send POST client.test/u", got.req.Direction, req.Method, req.Authority, req.Path)
			}
			if !bytes.Equal(got.reqBody, want[:overMaxCap]) {
				t.Errorf("refused request body = %d bytes, want the leading %d", len(got.reqBody), overMaxCap)
			}
			if !bytes.Equal(got.reqRaw, want) {
				t.Errorf("refused request raw = %d bytes, want all %d DATA bytes received", len(got.reqRaw), len(want))
			}
			var found bool
			for _, a := range req.Anomalies {
				if a.Type == envelope.AnomalyBodyTooLarge && a.Detail == fmt.Sprintf("max_body_size=%d", overMaxCap) {
					found = true
				}
			}
			if !found {
				t.Errorf("refused request anomalies = %+v, want %s max_body_size=%d", req.Anomalies, envelope.AnomalyBodyTooLarge, overMaxCap)
			}
			resp := httpMsg(t, got.resp)
			if got.resp.Direction != envelope.Receive || resp.Status != 413 || !got.resp.Context.Synthetic {
				t.Errorf("413 envelope = dir %v status %d synthetic %v, want receive 413 synthetic", got.resp.Direction, resp.Status, got.resp.Context.Synthetic)
			}
			if got.resp.FlowID != got.req.FlowID || got.resp.Sequence != got.req.Sequence+1 || got.resp.StreamID != got.req.StreamID {
				t.Errorf("413 identity = (%s %s %d), want the request's stream/flow with sequence %d",
					got.resp.StreamID, got.resp.FlowID, got.resp.Sequence, got.req.Sequence+1)
			}
			if string(resp.Body) != "request body too large\r\n" {
				t.Errorf("413 body = %q", resp.Body)
			}

			// Client wire: HEADERS 413, DATA END_STREAM, then (Close) RST_STREAM(NO_ERROR).
			hev := srv.peer.next(t, 1)
			if hev.kind != "headers" || headerValue(hev.fields, ":status") != "413" || hev.end {
				t.Fatalf("client's first frame = %+v, want HEADERS :status 413 without END_STREAM", hev)
			}
			if ct, sv := headerValue(hev.fields, "content-type"), headerValue(hev.fields, "server"); ct != "text/plain; charset=utf-8" || sv != "yorishiro-proxy" {
				t.Errorf("413 headers = %v, want content-type text/plain; charset=utf-8 and server yorishiro-proxy", hev.fields)
			}
			dev := srv.peer.next(t, 1)
			if dev.kind != "data" || !dev.end || string(dev.data) != "request body too large\r\n" {
				t.Errorf("client's second frame = %+v, want DATA END_STREAM with the 413 body", dev)
			}
			_ = agg.Close()
			if rev := srv.peer.next(t, 1); rev.kind != "rst" || rev.code != xhttp2.ErrCodeNo {
				t.Errorf("client's frame after Close = %+v, want RST_STREAM(NO_ERROR)", rev)
			}
		})
	}
}

// TestBufferedRequest_OverMaxWithoutCallbackStillAnswers413: no recording
// callback installed (MCP resend / tests): the client still gets the 413
// and Next the typed error.
func TestBufferedRequest_OverMaxWithoutCallbackStillAnswers413(t *testing.T) {
	srv := newServerSide(t)
	srv.peer.headers(t, 1, false, postFields()...)
	agg := Wrap(acceptStream(t, srv.l), RoleServer, nil, WrapOptions{MaxBodySize: overMaxCap})
	first, second := overMaxPayloads()
	srv.peer.data(t, 1, false, first)
	srv.peer.data(t, 1, false, second)
	_, err := nextWithin(t, agg, 10*time.Second)
	var tl *RequestBodyTooLargeError
	if !errors.As(err, &tl) || !tl.ResponseWritten {
		t.Fatalf("Next = %v, want a *RequestBodyTooLargeError with ResponseWritten", err)
	}
	if hev := srv.peer.next(t, 1); hev.kind != "headers" || headerValue(hev.fields, ":status") != "413" {
		t.Errorf("client's first frame = %+v, want HEADERS :status 413", hev)
	}
}

// TestBufferedRequest_ExactlyMaxBodySizeEmittedWhole (guard): a buffered
// request body of exactly MaxBodySize is emitted whole, not refused.
func TestBufferedRequest_ExactlyMaxBodySizeEmittedWhole(t *testing.T) {
	srv := newServerSide(t)
	srv.peer.headers(t, 1, false, postFields()...)
	var got refusedCapture
	agg := Wrap(acceptStream(t, srv.l), RoleServer, nil, WrapOptions{MaxBodySize: overMaxCap}, WithRefusedRequestRecordCallback(got.cb(t)))
	first := bytes.Repeat([]byte("a"), 600)
	rest := bytes.Repeat([]byte("b"), overMaxCap-600)
	srv.peer.data(t, 1, false, first)
	srv.peer.data(t, 1, true, rest)
	env, err := nextWithin(t, agg, 5*time.Second)
	if err != nil || env == nil {
		t.Fatalf("Next = (%v, %v), want the whole request", env, err)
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
	if got.calls != 0 {
		t.Errorf("refused-request callback calls = %d, want 0", got.calls)
	}
	env.ReleaseBuffers()
}

// TestStreamedRequest_OverMaxBodySizeNotRefused (guard): max_body_size
// bounds buffered bodies only; a streamed request body larger than it — or
// a BufferUpTo probe that outgrows it — streams whole.
func TestStreamedRequest_OverMaxBodySizeNotRefused(t *testing.T) {
	modes := []struct {
		name string
		fn   layer.BodyModeFunc
	}{
		{name: "stream", fn: streamAll},
		{name: "buffer_up_to_probe", fn: func(*envelope.Envelope, *envelope.HTTPMessage) layer.BodyMode {
			return layer.BufferUpTo(2 * overMaxCap)
		}},
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			srv := newServerSide(t)
			srv.peer.headers(t, 1, false, postFields()...)
			var got refusedCapture
			agg := Wrap(acceptStream(t, srv.l), RoleServer, nil, WrapOptions{MaxBodySize: overMaxCap, BodyMode: m.fn},
				WithRefusedRequestRecordCallback(got.cb(t)))
			first, second := overMaxPayloads()
			srv.peer.data(t, 1, false, first)
			srv.peer.data(t, 1, true, second)
			env, err := nextWithin(t, agg, 5*time.Second)
			if err != nil || env == nil {
				t.Fatalf("Next = (%v, %v), want a streamed head", env, err)
			}
			bs := httpMsg(t, env).BodyStream
			if bs == nil {
				t.Fatal("body not streamed")
			}
			b, rerr := readAllWithin(t, bs, 5*time.Second)
			if rerr != nil || len(b) != len(first)+len(second) {
				t.Errorf("streamed body = %d bytes (%v), want all %d", len(b), rerr, len(first)+len(second))
			}
			if got.calls != 0 {
				t.Errorf("refused-request callback calls = %d, want 0", got.calls)
			}
		})
	}
}

// newServerSideZeroWindow is newServerSide with a client that advertises
// SETTINGS_INITIAL_WINDOW_SIZE=0, so no DATA the proxy writes can leave.
func newServerSideZeroWindow(t *testing.T) *h2Side {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	peer := newFramePeer(cliConn)
	go func() {
		_, _ = cliConn.Write([]byte(xhttp2.ClientPreface))
		peer.wmu.Lock()
		_ = peer.fr.WriteSettings(xhttp2.Setting{ID: xhttp2.SettingInitialWindowSize, Val: 0})
		peer.wmu.Unlock()
	}()
	go peer.readLoop()
	l, err := http2.New(srvConn, "agg-test-server-zero-window", http2.ServerRole)
	if err != nil {
		t.Fatalf("http2.New(server): %v", err)
	}
	s := &h2Side{l: l, peer: peer}
	t.Cleanup(s.close)
	return s
}

// TestBufferedRequest_OverMax413WriteBounded: a client that never opens
// its flow-control window cannot receive the 413 body. The write is bounded
// (refusalWriteTimeout); Next then returns with ResponseWritten=false, the
// stream is reset with INTERNAL_ERROR as before, and no 413 is handed to
// the recording callback (the request still is).
func TestBufferedRequest_OverMax413WriteBounded(t *testing.T) {
	old := refusalWriteTimeout
	refusalWriteTimeout = 300 * time.Millisecond
	t.Cleanup(func() { refusalWriteTimeout = old })

	srv := newServerSideZeroWindow(t)
	srv.peer.headers(t, 1, false, postFields()...)
	var got refusedCapture
	agg := Wrap(acceptStream(t, srv.l), RoleServer, nil, WrapOptions{MaxBodySize: overMaxCap}, WithRefusedRequestRecordCallback(got.cb(t)))
	first, second := overMaxPayloads()
	srv.peer.data(t, 1, false, first)
	srv.peer.data(t, 1, false, second)

	start := time.Now()
	_, err := nextWithin(t, agg, 5*time.Second)
	var tl *RequestBodyTooLargeError
	if !errors.As(err, &tl) {
		t.Fatalf("Next = %v, want a *RequestBodyTooLargeError", err)
	}
	if tl.ResponseWritten {
		t.Error("ResponseWritten = true, want false (the 413 body could not be written)")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Next took %v, want it bounded by refusalWriteTimeout", d)
	}
	if got.calls != 1 || got.req == nil || got.resp != nil {
		t.Errorf("callback calls=%d req=%v resp=%v, want the request and no 413", got.calls, got.req != nil, got.resp != nil)
	}
	for {
		ev := srv.peer.next(t, 1)
		if ev.kind == "data" {
			t.Errorf("client got DATA %+v, want none", ev)
		}
		if ev.kind == "rst" {
			if ev.code != xhttp2.ErrCodeInternal {
				t.Errorf("RST_STREAM code = %v, want INTERNAL_ERROR", ev.code)
			}
			break
		}
	}
}
