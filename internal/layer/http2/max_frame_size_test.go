package http2

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
)

// USK-1426: RFC 9113 §4.2 — the largest frame an endpoint accepts is the
// SETTINGS_MAX_FRAME_SIZE it advertised itself (every production Layer
// advertises 16384), not the value the peer advertised. A larger frame is
// a connection error of type FRAME_SIZE_ERROR. In the other direction the
// send cap follows every peer SETTINGS, not only the one seen before the
// next HEADERS.

// peerSettingsMaxFrameSize makes the peer advertise SETTINGS_MAX_FRAME_SIZE
// = size and waits for the Layer's ACK.
func peerSettingsMaxFrameSize(t *testing.T, p *wfPeer, size uint32) {
	t.Helper()
	p.write(t, func(wr *frame.Writer) error {
		return wr.WriteSettings([]frame.Setting{{ID: frame.SettingMaxFrameSize, Value: size}})
	})
	p.until(t, func(f wfFrame) bool {
		return f.typ == frame.TypeSettings && f.flags.Has(frame.FlagAck)
	})
}

// oversizePing is the PING the oversize writes send after the oversized
// frame: a Layer that (wrongly) accepted the frame reads on and ACKs it, so
// the red state fails fast instead of waiting for a GOAWAY that never comes.
var oversizePing = [8]byte{'o', 'v', 'e', 'r', 's', 'i', 'z', 'e'}

// writeOversizedData has the peer send a DATA frame of n payload bytes on
// streamID (its own writer cap raised so it will), followed by a PING. A
// Layer that rejects the frame reads only its header, so the write stays
// blocked until cleanup closes the pipe; its result is never awaited.
func writeOversizedData(p *wfPeer, streamID uint32, n int) {
	p.writeAsync(func(wr *frame.Writer) error {
		if err := wr.SetMaxFrameSize(frame.MaxAllowedFrameSize); err != nil {
			return err
		}
		if err := wr.WriteData(streamID, false, make([]byte, n)); err != nil {
			return err
		}
		return wr.WritePing(false, oversizePing)
	})
}

// expectFrameSizeGoAway waits for the Layer's reaction to an oversized frame
// and requires it to be GOAWAY(lastStreamID, FRAME_SIZE_ERROR).
func expectFrameSizeGoAway(t *testing.T, p *wfPeer, lastStreamID uint32) {
	t.Helper()
	got := p.until(t, func(f wfFrame) bool {
		return f.typ == frame.TypeGoAway ||
			(f.typ == frame.TypePing && f.flags.Has(frame.FlagAck) && f.ping == oversizePing)
	})
	last := got[len(got)-1]
	if last.typ != frame.TypeGoAway {
		t.Fatalf("frames %v: the oversized frame was accepted, want GOAWAY(FRAME_SIZE_ERROR)", summarize(got))
	}
	if last.code != ErrCodeFrameSize {
		t.Fatalf("GOAWAY code = %s, want FRAME_SIZE_ERROR", ErrCodeString(last.code))
	}
	if last.last != lastStreamID {
		t.Errorf("GOAWAY last_stream_id = %d, want %d", last.last, lastStreamID)
	}
}

// openClientStreamWithResponseHead opens a stream on a ClientRole Layer,
// sends a GET, has the peer answer with a 200 HEADERS without END_STREAM
// and returns the Channel after Next delivered that HEADERS.
func openClientStreamWithResponseHead(t *testing.T, l *Layer, p *wfPeer) layer.Channel {
	t.Helper()
	ch, err := l.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), wfTimeout)
	defer cancel()
	if err := ch.Send(ctx, getHeadersEnvelope()); err != nil {
		t.Fatalf("Send HEADERS: %v", err)
	}
	p.until(t, func(f wfFrame) bool { return f.typ == frame.TypeHeaders && f.streamID == 1 })
	status := p.statusHeaders()
	p.write(t, func(wr *frame.Writer) error { return wr.WriteHeaders(1, false, true, status) })
	env, err := nextWithin(ch, wfTimeout)
	if err != nil {
		t.Fatalf("Next (response HEADERS): %v", err)
	}
	if _, ok := env.Message.(*H2HeadersEvent); !ok {
		t.Fatalf("first event = %T, want *H2HeadersEvent", env.Message)
	}
	return ch
}

// TestLayer_RecvMaxFrameSize_ServerRoleIgnoresPeerSetting (test plan 1): the
// client advertises 32768, then sends a 16385-byte DATA frame. The Layer
// advertised 16384, so the frame is a FRAME_SIZE_ERROR.
func TestLayer_RecvMaxFrameSize_ServerRoleIgnoresPeerSetting(t *testing.T) {
	l, p := startWindowPeer(t, startServerLayer)
	peerSettingsMaxFrameSize(t, p, 32768)
	hdr := p.requestHeaders("/up")
	p.write(t, func(wr *frame.Writer) error { return wr.WriteHeaders(1, false, true, hdr) })
	_ = acceptChannel(t, l)

	writeOversizedData(p, 1, int(frame.DefaultMaxFrameSize)+1)
	expectFrameSizeGoAway(t, p, 1)
}

// TestLayer_RecvMaxFrameSize_ClientRoleIgnoresPeerSetting (test plan 2): the
// same on the upstream leg — the origin advertises 32768 and sends an
// oversized response DATA frame.
func TestLayer_RecvMaxFrameSize_ClientRoleIgnoresPeerSetting(t *testing.T) {
	l, p := startWindowPeer(t, startClientLayer)
	peerSettingsMaxFrameSize(t, p, 32768)
	_ = openClientStreamWithResponseHead(t, l, p)

	writeOversizedData(p, 1, int(frame.DefaultMaxFrameSize)+1)
	// A ClientRole Layer has processed no peer-initiated stream.
	expectFrameSizeGoAway(t, p, 0)
}

// TestLayer_RecvMaxFrameSize_DefaultSettingsGoAway (test plan 3): with no
// raised SETTINGS at all, an oversized frame ends the connection with a
// GOAWAY(FRAME_SIZE_ERROR) rather than a silent stop.
func TestLayer_RecvMaxFrameSize_DefaultSettingsGoAway(t *testing.T) {
	l, p := startWindowPeer(t, startServerLayer)
	hdr := p.requestHeaders("/up")
	p.write(t, func(wr *frame.Writer) error { return wr.WriteHeaders(1, false, true, hdr) })
	_ = acceptChannel(t, l)

	writeOversizedData(p, 1, int(frame.DefaultMaxFrameSize)+1)
	expectFrameSizeGoAway(t, p, 1)
}

// TestLayer_RecvMaxFrameSize_OpenStreamEndsWithStreamError (test plan 4): a
// stream in flight when the oversized frame arrives ends with a
// *layer.StreamError naming FRAME_SIZE_ERROR, from Next and from Err, not
// with a plain io.EOF. Repeated, with Next both parked before the frame
// arrives and called after the GOAWAY, to cover the race against the
// connection shutdown.
func TestLayer_RecvMaxFrameSize_OpenStreamEndsWithStreamError(t *testing.T) {
	for _, mode := range []string{"next-parked", "next-after-goaway"} {
		t.Run(mode, func(t *testing.T) {
			for i := 0; i < 20; i++ {
				l, p := startWindowPeer(t, startClientLayer)
				ch := openClientStreamWithResponseHead(t, l, p)

				type res struct {
					env *envelope.Envelope
					err error
				}
				done := make(chan res, 1)
				next := func() {
					env, err := nextWithin(ch, wfTimeout)
					done <- res{env, err}
				}
				if mode == "next-parked" {
					go next()
				}
				writeOversizedData(p, 1, int(frame.DefaultMaxFrameSize)+1)
				if mode == "next-after-goaway" {
					expectFrameSizeGoAway(t, p, 0)
					go next()
				}
				r := <-done
				var se *layer.StreamError
				if !errors.As(r.err, &se) {
					t.Fatalf("iteration %d: Next = (%v, %v), want *layer.StreamError", i, r.env, r.err)
				}
				if se.Code != layer.ErrorProtocol || !strings.Contains(se.Reason, "FRAME_SIZE_ERROR") {
					t.Fatalf("iteration %d: StreamError = %v, want ErrorProtocol naming FRAME_SIZE_ERROR", i, se)
				}
				var errSE *layer.StreamError
				if !errors.As(ch.Err(), &errSE) || errSE.Code != layer.ErrorProtocol {
					t.Fatalf("iteration %d: Err() = %v, want the FRAME_SIZE_ERROR StreamError", i, ch.Err())
				}
			}
		})
	}
}

// sendDataAsync sends one DATA event of n bytes with END_STREAM on ch.
func sendDataAsync(ch layer.Channel, n int) <-chan error {
	errc := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), wfTimeout)
		defer cancel()
		errc <- ch.Send(ctx, &envelope.Envelope{
			Direction: envelope.Send,
			Message:   &H2DataEvent{Payload: make([]byte, n), EndStream: true},
		})
	}()
	return errc
}

// dataLengths collects the payload lengths of the DATA frames on streamID
// until the one carrying END_STREAM.
func dataLengths(t *testing.T, p *wfPeer, streamID uint32) []uint32 {
	t.Helper()
	got := p.until(t, func(f wfFrame) bool {
		return f.typ == frame.TypeData && f.streamID == streamID && f.flags.Has(frame.FlagEndStream)
	})
	var out []uint32
	for _, f := range got {
		if f.typ == frame.TypeData && f.streamID == streamID {
			out = append(out, f.length)
		}
	}
	return out
}

// openClientStreamHeaders opens a stream and sends request HEADERS without
// END_STREAM, waiting until the peer has read them.
func openClientStreamHeaders(t *testing.T, l *Layer, p *wfPeer) layer.Channel {
	t.Helper()
	ch, err := l.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), wfTimeout)
	defer cancel()
	if err := ch.Send(ctx, &envelope.Envelope{
		Direction: envelope.Send,
		Message:   &H2HeadersEvent{Method: "POST", Scheme: "https", Authority: "example.com", Path: "/"},
	}); err != nil {
		t.Fatalf("Send HEADERS: %v", err)
	}
	p.until(t, func(f wfFrame) bool { return f.typ == frame.TypeHeaders && f.streamID == 1 })
	return ch
}

func equalLengths(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestLayer_SendMaxFrameSize_FollowsLoweredPeerSetting (test plan 7): the
// peer advertises 32768, the Layer sends HEADERS, then the peer lowers the
// value to 16384. A later 20000-byte DATA write must respect the new value.
func TestLayer_SendMaxFrameSize_FollowsLoweredPeerSetting(t *testing.T) {
	l, p := startWindowPeer(t, startClientLayer)
	_ = p.rd.SetMaxFrameSize(32768)
	peerSettingsMaxFrameSize(t, p, 32768)
	ch := openClientStreamHeaders(t, l, p)
	peerSettingsMaxFrameSize(t, p, frame.DefaultMaxFrameSize)

	errc := sendDataAsync(ch, 20000)
	got := dataLengths(t, p, 1)
	if err := waitErr(errc); err != nil {
		t.Fatalf("Send DATA: %v", err)
	}
	if want := []uint32{16384, 3616}; !equalLengths(got, want) {
		t.Errorf("DATA frame lengths = %v, want %v (the peer's lowered MAX_FRAME_SIZE)", got, want)
	}
}

// TestLayer_SendMaxFrameSize_RisesWithoutNewHeaders (test plan 8): the peer
// raises MAX_FRAME_SIZE to 32768 after the Layer's HEADERS; a later
// 32768-byte DATA write goes out as one frame without waiting for another
// HEADERS.
func TestLayer_SendMaxFrameSize_RisesWithoutNewHeaders(t *testing.T) {
	l, p := startWindowPeer(t, startClientLayer)
	_ = p.rd.SetMaxFrameSize(32768)
	ch := openClientStreamHeaders(t, l, p)
	peerSettingsMaxFrameSize(t, p, 32768)

	errc := sendDataAsync(ch, 32768)
	got := dataLengths(t, p, 1)
	if err := waitErr(errc); err != nil {
		t.Fatalf("Send DATA: %v", err)
	}
	if want := []uint32{32768}; !equalLengths(got, want) {
		t.Errorf("DATA frame lengths = %v, want %v (the peer's raised MAX_FRAME_SIZE)", got, want)
	}
}

// TestLayer_RecvMaxFrameSize_FinishedSiblingEndsWithEOF: an oversized frame
// fails only the streams whose receive half is still open. Stream 1 has
// received its whole response (HEADERS with END_STREAM) but the consumer
// has not drained it yet; the oversized DATA arrives on stream 3. Stream 1
// must still end with its HEADERS and io.EOF, not the FRAME_SIZE_ERROR of
// its sibling, while stream 3 ends with that StreamError.
func TestLayer_RecvMaxFrameSize_FinishedSiblingEndsWithEOF(t *testing.T) {
	l, p := startWindowPeer(t, startClientLayer)
	ctx, cancel := context.WithTimeout(context.Background(), wfTimeout)
	defer cancel()

	ch1, err := l.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream 1: %v", err)
	}
	if err := ch1.Send(ctx, getHeadersEnvelope()); err != nil {
		t.Fatalf("Send HEADERS 1: %v", err)
	}
	p.until(t, func(f wfFrame) bool { return f.typ == frame.TypeHeaders && f.streamID == 1 })
	status := p.statusHeaders()
	p.write(t, func(wr *frame.Writer) error { return wr.WriteHeaders(1, true, true, status) })

	ch3, err := l.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream 3: %v", err)
	}
	if err := ch3.Send(ctx, getHeadersEnvelope()); err != nil {
		t.Fatalf("Send HEADERS 3: %v", err)
	}
	p.until(t, func(f wfFrame) bool { return f.typ == frame.TypeHeaders && f.streamID == 3 })
	status = p.statusHeaders()
	p.write(t, func(wr *frame.Writer) error { return wr.WriteHeaders(3, false, true, status) })
	// Stream 3's HEADERS reaching Next means the reader has processed
	// stream 1's END_STREAM HEADERS too (frames are read in order).
	if env, err := nextWithin(ch3, wfTimeout); err != nil {
		t.Fatalf("Next 3 (response HEADERS): %v", err)
	} else if _, ok := env.Message.(*H2HeadersEvent); !ok {
		t.Fatalf("stream 3 first event = %T, want *H2HeadersEvent", env.Message)
	}

	writeOversizedData(p, 3, int(frame.DefaultMaxFrameSize)+1)
	expectFrameSizeGoAway(t, p, 0)

	env, err := nextWithin(ch1, wfTimeout)
	if err != nil {
		t.Fatalf("Next 1 (response HEADERS): %v", err)
	}
	if _, ok := env.Message.(*H2HeadersEvent); !ok {
		t.Fatalf("stream 1 first event = %T, want *H2HeadersEvent", env.Message)
	}
	if env, err := nextWithin(ch1, wfTimeout); !errors.Is(err, io.EOF) {
		t.Fatalf("Next 1 after response = (%v, %v), want io.EOF", env, err)
	}
	var se *layer.StreamError
	if errors.As(ch1.Err(), &se) {
		t.Fatalf("stream 1 Err() = %v, want no StreamError for a finished stream", ch1.Err())
	}

	_, err = nextWithin(ch3, wfTimeout)
	if !errors.As(err, &se) || se.Code != layer.ErrorProtocol || !strings.Contains(se.Reason, "FRAME_SIZE_ERROR") {
		t.Fatalf("Next 3 = %v, want ErrorProtocol StreamError naming FRAME_SIZE_ERROR", err)
	}
}

// TestChannel_Next_ShutdownPrefersQueuedStreamError: when the connection
// shuts down with a StreamError already in errCh (the reader fails open
// streams before it closes shutdown), Next must return that error, never a
// plain io.EOF. With both select cases ready, a Next that ignores errCh on
// the shutdown branch returns io.EOF about half the time, so the check
// repeats on fresh channels.
func TestChannel_Next_ShutdownPrefersQueuedStreamError(t *testing.T) {
	l := &Layer{shutdown: make(chan struct{})}
	close(l.shutdown)
	want := &layer.StreamError{Code: layer.ErrorProtocol, Reason: "FRAME_SIZE_ERROR: test"}
	for i := 0; i < 100; i++ {
		c := newChannel(l, 1)
		c.errCh <- want
		_, err := c.Next(context.Background())
		var se *layer.StreamError
		if !errors.As(err, &se) || se != want {
			t.Fatalf("iteration %d: Next = %v, want the queued StreamError", i, err)
		}
		if c.Err() != want {
			t.Fatalf("iteration %d: Err() = %v, want the queued StreamError", i, c.Err())
		}
	}
}
