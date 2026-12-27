package httpaggregator

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// USK-1423: an upstream that answers a streamed upload early (a 413 with
// END_STREAM) and then resets the request half with RST_STREAM(NO_ERROR)
// (RFC 9113 §8.1) no longer wants the rest of the body. The upstream-side
// aggregator's Send stops forwarding and reports
// layer.ErrUpstreamStoppedReadingBody, so the session ends only the request
// direction; the client then gets the 413 and RST_STREAM(NO_ERROR).
//
// Both legs are real internal/layer/http2 Layers driven by frame-level
// peers (the harness in body_stream_test.go); the origin's frames follow
// what Go's net/http2 server writes after a handler answers without
// draining the request body (HEADERS END_STREAM, then RST_STREAM NO_ERROR).

var st413 = hpack.HeaderField{Name: ":status", Value: "413"}

// earlyUpload starts a streamed POST from the client peer, wraps both legs
// and starts the upstream Send of the request in a goroutine. The origin
// has read the request HEADERS and the first DATA ("part1") on return.
func earlyUpload(t *testing.T) (srv, up *h2Side, cliAgg, upAgg layer.Channel, bs *envelope.BodyStream, sendErr <-chan error) {
	t.Helper()
	srv = newServerSide(t)
	up = newClientSide(t)
	srv.peer.headers(t, 1, false, postFields()...)
	srv.peer.data(t, 1, false, []byte("part1"))
	cliAgg = Wrap(acceptStream(t, srv.l), RoleServer, nil, WrapOptions{BodyMode: streamAll})
	env, err := nextWithin(t, cliAgg, 5*time.Second)
	if err != nil || httpMsg(t, env).BodyStream == nil {
		t.Fatalf("Next: %v (want a streamed request head)", err)
	}
	bs = httpMsg(t, env).BodyStream
	ch, err := up.l.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	upAgg = Wrap(ch, RoleClient, nil, WrapOptions{BodyMode: streamAll})
	errc := make(chan error, 1)
	go func() { errc <- upAgg.Send(context.Background(), env) }()
	if ev := up.peer.next(t, 1); ev.kind != "headers" {
		t.Fatalf("origin got %v, want the request HEADERS", ev)
	}
	if ev := up.peer.next(t, 1); ev.kind != "data" || string(ev.data) != "part1" {
		t.Fatalf("origin got %v, want DATA part1", ev)
	}
	return srv, up, cliAgg, upAgg, bs, errc
}

// TestStreamedUpload_UpstreamEarlyResponseNoErrorReset (T1).
func TestStreamedUpload_UpstreamEarlyResponseNoErrorReset(t *testing.T) {
	srv, up, cliAgg, upAgg, bs, sendErr := earlyUpload(t)

	up.peer.headers(t, 1, true, st413)
	up.peer.rst(t, 1, xhttp2.ErrCodeNo)
	up.peer.sync(t) // the upstream Layer has handled the reset

	srv.peer.data(t, 1, false, []byte("part2"))
	select {
	case err := <-sendErr:
		if !errors.Is(err, layer.ErrUpstreamStoppedReadingBody) {
			t.Fatalf("upstream Send = %v, want layer.ErrUpstreamStoppedReadingBody", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream Send still forwarding the upload 5s after the upstream reset it with NO_ERROR")
	}
	select {
	case ev := <-up.peer.stream(1):
		if ev.kind == "data" {
			t.Errorf("origin got DATA %q after its RST_STREAM(NO_ERROR)", ev.data)
		}
	case <-time.After(200 * time.Millisecond):
	}
	if res, ok := bs.Result(); !ok || !errors.Is(res.Err, envelope.ErrBodyStreamClosed) {
		t.Errorf("request body result = %+v (done=%v), want ErrBodyStreamClosed", res, ok)
	}

	resp, err := nextWithin(t, upAgg, 5*time.Second)
	if err != nil {
		t.Fatalf("upstream Next: %v (want the 413)", err)
	}
	if st := httpMsg(t, resp).Status; st != 413 {
		t.Fatalf("upstream response status = %d, want 413", st)
	}
	resp.Direction = envelope.Receive
	if err := cliAgg.Send(context.Background(), resp); err != nil {
		t.Fatalf("client Send 413: %v", err)
	}
	if ev := srv.peer.next(t, 1); ev.kind != "headers" || !ev.end {
		t.Fatalf("client got %v, want the 413 HEADERS with END_STREAM", ev)
	}
	_ = cliAgg.Close()
	if ev := srv.peer.next(t, 1); ev.kind != "rst" || ev.code != xhttp2.ErrCodeNo {
		t.Errorf("after Close the client got %v, want RST_STREAM(NO_ERROR)", ev)
	}
}

// TestStreamedUpload_EarlyResponseWithoutResetKeepsForwarding (T2): an
// early 413 with END_STREAM but no reset leaves the request half open, so
// the rest of the upload, END_STREAM included, is still forwarded.
func TestStreamedUpload_EarlyResponseWithoutResetKeepsForwarding(t *testing.T) {
	srv, up, _, _, _, sendErr := earlyUpload(t)

	up.peer.headers(t, 1, true, st413)
	up.peer.sync(t)
	srv.peer.data(t, 1, false, []byte("part2"))
	srv.peer.data(t, 1, true, []byte("part3"))
	select {
	case err := <-sendErr:
		if err != nil {
			t.Fatalf("upstream Send = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream Send did not finish the upload")
	}
	if ev := up.peer.next(t, 1); ev.kind != "data" || string(ev.data) != "part2" || ev.end {
		t.Errorf("origin got %v, want DATA part2", ev)
	}
	if ev := up.peer.next(t, 1); ev.kind != "data" || string(ev.data) != "part3" || !ev.end {
		t.Errorf("origin got %v, want DATA part3 with END_STREAM", ev)
	}
}

// TestBufferedUpload_UpstreamNoErrorResetSendNil (T3): a buffered request
// body keeps the existing contract — the upstream's RST_STREAM(NO_ERROR)
// mid-write completes the Send with nil.
func TestBufferedUpload_UpstreamNoErrorResetSendNil(t *testing.T) {
	up := newClientSide(t)
	ch, err := up.l.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	agg := Wrap(ch, RoleClient, nil, WrapOptions{})
	body := bytes.Repeat([]byte("b"), 1<<20)
	env := &envelope.Envelope{Direction: envelope.Send, Protocol: envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{Method: "POST", Scheme: "https", Authority: "origin.test", Path: "/big", Body: body}}
	errc := make(chan error, 1)
	go func() { errc <- agg.Send(context.Background(), env) }()
	if ev := up.peer.next(t, 1); ev.kind != "headers" {
		t.Fatalf("origin got %v, want the request HEADERS", ev)
	}
	if ev := up.peer.next(t, 1); ev.kind != "data" {
		t.Fatalf("origin got %v, want the first DATA", ev)
	}
	up.peer.headers(t, 1, true, st413)
	up.peer.rst(t, 1, xhttp2.ErrCodeNo)
	select {
	case err := <-errc:
		if err != nil {
			t.Errorf("buffered Send after RST_STREAM(NO_ERROR) = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("buffered Send did not return after RST_STREAM(NO_ERROR)")
	}
}
