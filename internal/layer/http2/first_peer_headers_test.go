package http2

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// startFirstHeadersLayer starts a ServerRole Layer, completes the SETTINGS
// exchange, and then drains every frame the Layer writes so the
// synchronous net.Pipe never blocks the Layer's writer.
func startFirstHeadersLayer(t *testing.T, opts ...Option) (*Layer, *h2Peer) {
	t.Helper()
	l, peer, cleanup := startServerLayer(t, opts...)
	t.Cleanup(cleanup)
	peer.consumePeerSettings(t)
	peer.sendInitialSettings(t)
	go func() {
		for {
			if _, err := peer.rd.ReadFrame(); err != nil {
				return
			}
		}
	}()
	return l, peer
}

func writeRequestHeaders(t *testing.T, peer *h2Peer, streamID uint32, authority string, endStream bool) {
	t.Helper()
	block := peer.encoder.Encode([]hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "http"},
		{Name: ":path", Value: "/p"},
		{Name: ":authority", Value: authority},
	})
	if err := peer.wr.WriteHeaders(streamID, endStream, true, block); err != nil {
		t.Fatalf("write HEADERS(%d): %v", streamID, err)
	}
}

func firstHdrChannel(t *testing.T, l *Layer) layer.Channel {
	t.Helper()
	select {
	case ch := <-l.Channels():
		return ch
	case <-time.After(2 * time.Second):
		t.Fatal("no Channel within 2s")
		return nil
	}
}

func firstHdrNext(t *testing.T, ch layer.Channel) *envelope.Envelope {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	env, err := ch.Next(ctx)
	if err != nil {
		t.Fatalf("Channel.Next: %v", err)
	}
	return env
}

// TestLayer_FirstPeerHeaders_DoesNotConsume: the first HEADERS is returned
// as a clone and still reaches the stream's Channel unchanged.
func TestLayer_FirstPeerHeaders_DoesNotConsume(t *testing.T) {
	l, peer := startFirstHeadersLayer(t)
	writeRequestHeaders(t, peer, 1, "first.example:8080", true)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := l.FirstPeerHeaders(ctx)
	if err != nil {
		t.Fatalf("FirstPeerHeaders: %v", err)
	}
	evt, ok := got.Message.(*H2HeadersEvent)
	if !ok {
		t.Fatalf("FirstPeerHeaders message = %T, want *H2HeadersEvent", got.Message)
	}
	if evt.Authority != "first.example:8080" || evt.Scheme != "http" || evt.Method != "POST" {
		t.Fatalf("FirstPeerHeaders event = %+v", evt)
	}
	// A second call returns the same headers.
	again, err := l.FirstPeerHeaders(ctx)
	if err != nil {
		t.Fatalf("FirstPeerHeaders (again): %v", err)
	}
	if again.Message.(*H2HeadersEvent).Authority != "first.example:8080" {
		t.Fatalf("second FirstPeerHeaders authority = %q", again.Message.(*H2HeadersEvent).Authority)
	}
	// Mutating the returned clone must not reach the queued envelope.
	evt.Authority = "mutated.example"

	ch := firstHdrChannel(t, l)
	env := firstHdrNext(t, ch)
	queued, ok := env.Message.(*H2HeadersEvent)
	if !ok {
		t.Fatalf("Channel message = %T, want *H2HeadersEvent", env.Message)
	}
	if queued.Authority != "first.example:8080" {
		t.Fatalf("queued authority = %q, want first.example:8080 (FirstPeerHeaders must return a clone)", queued.Authority)
	}
	if got.StreamID != env.StreamID || got.FlowID != env.FlowID {
		t.Fatalf("clone identity (%q, %q) != queued (%q, %q)", got.StreamID, got.FlowID, env.StreamID, env.FlowID)
	}
}

// TestLayer_FirstPeerHeaders_CtxCancel: with no HEADERS the call returns
// the context's error.
func TestLayer_FirstPeerHeaders_CtxCancel(t *testing.T) {
	l, _ := startFirstHeadersLayer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	env, err := l.FirstPeerHeaders(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("FirstPeerHeaders err = %v (env %v), want context.DeadlineExceeded", err, env)
	}
}

// TestLayer_FirstPeerHeaders_LayerClosed: Close before any HEADERS unblocks
// the call with ErrShutdownBeforeFirstPeerHeaders.
func TestLayer_FirstPeerHeaders_LayerClosed(t *testing.T) {
	l, _ := startFirstHeadersLayer(t)
	done := make(chan error, 1)
	go func() {
		_, err := l.FirstPeerHeaders(context.Background())
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	_ = l.Close()
	select {
	case err := <-done:
		if !errors.Is(err, ErrShutdownBeforeFirstPeerHeaders) {
			t.Fatalf("FirstPeerHeaders err = %v, want ErrShutdownBeforeFirstPeerHeaders", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FirstPeerHeaders did not return after Close")
	}
}

// TestLayer_SetTargetHost_StampsQueuedAndFuture: SetTargetHost applies to
// envelopes already queued on a Channel when it is called, to envelopes
// decoded later, and to the EnvelopeContextTemplate.
func TestLayer_SetTargetHost_StampsQueuedAndFuture(t *testing.T) {
	l, peer := startFirstHeadersLayer(t, WithEnvelopeContext(envelope.EnvelopeContext{ConnID: "c1"}))
	writeRequestHeaders(t, peer, 1, "first.example", false)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := l.FirstPeerHeaders(ctx); err != nil {
		t.Fatalf("FirstPeerHeaders: %v", err)
	}
	// The stream-1 HEADERS envelope is queued; nobody has consumed it.
	l.SetTargetHost("pinned.example:80")

	if got := l.EnvelopeContextTemplate().TargetHost; got != "pinned.example:80" {
		t.Errorf("EnvelopeContextTemplate().TargetHost = %q, want pinned.example:80", got)
	}
	if got := l.EnvelopeContextTemplate().ConnID; got != "c1" {
		t.Errorf("EnvelopeContextTemplate().ConnID = %q, want c1", got)
	}

	if err := peer.wr.WriteData(1, true, []byte("body")); err != nil {
		t.Fatalf("write DATA: %v", err)
	}
	writeRequestHeaders(t, peer, 3, "other.example", true)

	ch1 := firstHdrChannel(t, l)
	for i, want := range []string{"headers", "data"} {
		env := firstHdrNext(t, ch1)
		if env.Context.TargetHost != "pinned.example:80" {
			t.Errorf("stream 1 %s envelope TargetHost = %q, want pinned.example:80", want, env.Context.TargetHost)
		}
		if env.Context.ConnID != "c1" {
			t.Errorf("stream 1 envelope %d ConnID = %q, want c1", i, env.Context.ConnID)
		}
	}
	ch3 := firstHdrChannel(t, l)
	env := firstHdrNext(t, ch3)
	if env.Context.TargetHost != "pinned.example:80" {
		t.Errorf("stream 3 envelope TargetHost = %q, want pinned.example:80", env.Context.TargetHost)
	}
	if evt := env.Message.(*H2HeadersEvent); evt.Authority != "other.example" {
		t.Errorf("stream 3 authority = %q, want other.example (kept verbatim)", evt.Authority)
	}
}

// TestLayer_SetTargetHost_ConcurrentWithReader exercises SetTargetHost
// while the reader is delivering envelopes; run under -race.
func TestLayer_SetTargetHost_ConcurrentWithReader(t *testing.T) {
	l, peer := startFirstHeadersLayer(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			l.SetTargetHost("pinned.example:80")
			_ = l.EnvelopeContextTemplate()
		}
	}()
	for id := uint32(1); id <= 7; id += 2 {
		writeRequestHeaders(t, peer, id, "a.example", true)
	}
	<-done
	for i := 0; i < 4; i++ {
		ch := firstHdrChannel(t, l)
		env := firstHdrNext(t, ch)
		if env.Context.TargetHost != "pinned.example:80" {
			t.Errorf("envelope %d TargetHost = %q, want pinned.example:80", i, env.Context.TargetHost)
		}
	}
}
