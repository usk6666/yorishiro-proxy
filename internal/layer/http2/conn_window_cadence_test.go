package http2

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
)

// USK-1417: the connection-level WINDOW_UPDATE is still sent for DATA on
// arrival (RFC-001 §9.1 point 2), but at the cadence of the browser the
// ClientRole fingerprint claims: Firefox once 4 MiB are unacknowledged,
// chrome / edge and the historical default once more than half the connection
// window is unacknowledged or 5 s passed since the last one. ServerRole
// keeps sending one for every arrival. The tests drive a real Layer over
// net.Pipe with the wfPeer collector of stream_window_test.go; the startup
// WINDOW_UPDATE is consumed by startWindowPeer before the SETTINGS ACK, so
// every stream-0 WINDOW_UPDATE counted here is arrival credit.

const (
	// cadenceFrame is the DATA frame size the tests write: the 16384-byte
	// MAX_FRAME_SIZE every fingerprint advertises.
	cadenceFrame = 16384
	// firefoxConnWindow / defaultConnWindow are the connection receive
	// windows after the startup WINDOW_UPDATE.
	firefoxConnWindow = defaultConnectionWindowSize + int(firefoxConnWindowIncrement)
	defaultConnWindow = defaultLargeConnWindow
)

// fakeClock is an injectable clock for withNow.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func withNow(fn func() time.Time) Option {
	return func(o *options) { o.now = fn }
}

// openGETs opens n ClientRole streams, each with a GET request that ends
// the request side.
func openGETs(t *testing.T, l *Layer, n int) []layer.Channel {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wfTimeout)
	defer cancel()
	out := make([]layer.Channel, 0, n)
	for i := 0; i < n; i++ {
		ch, err := l.OpenStream(ctx)
		if err != nil {
			t.Fatalf("OpenStream %d: %v", i, err)
		}
		if err := ch.Send(ctx, &envelope.Envelope{Direction: envelope.Send, Protocol: envelope.ProtocolHTTP,
			Message: &H2HeadersEvent{Method: "GET", Scheme: "https", Authority: "example.com", Path: fmt.Sprintf("/%d", i), EndStream: true}}); err != nil {
			t.Fatalf("Send HEADERS %d: %v", i, err)
		}
		out = append(out, ch)
	}
	return out
}

func chStreamID(ch layer.Channel) uint32 { return ch.(*channel).H2StreamID() }

// writeDataN writes n bytes of DATA on streamID in cadenceFrame-sized frames.
func writeDataN(wr *frame.Writer, streamID uint32, n int, endStream bool) error {
	buf := make([]byte, cadenceFrame)
	for n > 0 {
		k := n
		if k > cadenceFrame {
			k = cadenceFrame
		}
		n -= k
		if err := wr.WriteData(streamID, endStream && n == 0, buf[:k]); err != nil {
			return err
		}
	}
	return nil
}

// respond writes a 200 response HEADERS (no END_STREAM) on each stream.
func (p *wfPeer) respond(t *testing.T, chs []layer.Channel) {
	t.Helper()
	p.write(t, func(wr *frame.Writer) error {
		for _, ch := range chs {
			if err := wr.WriteHeaders(chStreamID(ch), false, true, p.statusHeaders()); err != nil {
				return err
			}
		}
		return nil
	})
}

// spreadData writes total bytes of DATA across chs, filling each stream up
// to perStream bytes (its receive window) before moving to the next, so no
// stream credit is needed.
func (p *wfPeer) spreadData(t *testing.T, chs []layer.Channel, perStream, total int) {
	t.Helper()
	p.write(t, func(wr *frame.Writer) error {
		for _, ch := range chs {
			if total == 0 {
				return nil
			}
			k := perStream
			if k > total {
				k = total
			}
			total -= k
			if err := writeDataN(wr, chStreamID(ch), k, false); err != nil {
				return err
			}
		}
		if total != 0 {
			return fmt.Errorf("spreadData: %d bytes left over", total)
		}
		return nil
	})
}

// connWUs returns the stream-0 WINDOW_UPDATE increments in frames.
func connWUs(frames []wfFrame) []uint32 {
	var out []uint32
	for _, f := range frames {
		if f.typ == frame.TypeWindowUpdate && f.streamID == 0 {
			out = append(out, f.inc)
		}
	}
	return out
}

func assertConnWUs(t *testing.T, step string, frames []wfFrame, want []uint32) {
	t.Helper()
	got := connWUs(frames)
	if len(got) != len(want) {
		t.Fatalf("%s: connection WINDOW_UPDATEs = %v, want %v (frames: %v)", step, got, want, summarize(frames))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("%s: connection WINDOW_UPDATEs = %v, want %v", step, got, want)
		}
	}
	for _, f := range frames {
		if f.typ == frame.TypeGoAway || f.typ == frame.TypeRSTStream {
			t.Fatalf("%s: unexpected %v", step, summarize([]wfFrame{f}))
		}
	}
}

// TestConnWindowCadence_FirefoxBatchesAt4MiB: a Firefox-shaped ClientRole
// Layer withholds connection credit until 4 MiB are unacknowledged, then
// returns exactly the accumulated total in one WINDOW_UPDATE (Firefox 120
// Http2Session kMinimumToAck).
func TestConnWindowCadence_FirefoxBatchesAt4MiB(t *testing.T) {
	l, p := startWindowPeer(t, startClientLayer, WithH2Fingerprint("firefox"))
	chs := openGETs(t, l, 33)
	p.respond(t, chs)
	assertConnWUs(t, "after HEADERS", p.barrier(t, 1), nil)

	// 32 streams x 128 KiB (the Firefox stream window) = 4 MiB.
	p.spreadData(t, chs[:32], int(firefoxInitialWindowSize), firefoxConnCreditBatch-1)
	assertConnWUs(t, "4 MiB - 1 unacknowledged", p.barrier(t, 2), nil)

	p.spreadData(t, chs[32:], int(firefoxInitialWindowSize), 1)
	assertConnWUs(t, "4 MiB unacknowledged", p.barrier(t, 3), []uint32{firefoxConnCreditBatch})

	p.spreadData(t, chs[32:], int(firefoxInitialWindowSize), 10)
	assertConnWUs(t, "10 bytes after the batch", p.barrier(t, 4), nil)
}

// TestConnWindowCadence_DefaultBatchesAboveHalfWindow: the
// Chrome-cadence ClientRole Layer returns connection credit once MORE than
// half the connection window is unacknowledged (Chromium SpdySession
// IncreaseRecvWindowSize compares with '>'). The window is 15 MiB for
// chrome / edge (USK-1565) and 16 MiB for none / unset.
func TestConnWindowCadence_DefaultBatchesAboveHalfWindow(t *testing.T) {
	for _, tc := range []struct {
		name      string
		opts      []Option
		half      int
		perStream int // the advertised stream window
	}{
		// (65535 + 15663105) / 2; the 6 MiB Chromium stream window needs two streams.
		{"chrome", []Option{WithH2Fingerprint("chrome")}, 7864320, 6291456},
		{"edge", []Option{WithH2Fingerprint("edge")}, 7864320, 6291456},
		{"none", []Option{WithH2Fingerprint("none")}, defaultConnWindow / 2, defaultLargeStreamWindow},
		{"unset", nil, defaultConnWindow / 2, defaultLargeStreamWindow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, p := startWindowPeer(t, startClientLayer, tc.opts...)
			chs := openGETs(t, l, 2)
			p.respond(t, chs)

			p.spreadData(t, chs, tc.perStream, tc.half)
			assertConnWUs(t, "exactly half the window", p.barrier(t, 1), nil)

			p.write(t, func(wr *frame.Writer) error { return writeDataN(wr, chStreamID(chs[1]), 1, false) })
			assertConnWUs(t, "half the window + 1", p.barrier(t, 2), []uint32{uint32(tc.half + 1)})
		})
	}
}

// TestConnWindowCadence_DefaultFlushesAfter5s: the default ClientRole
// Layer also returns the accumulated credit when DATA arrives 5 s or more
// after the last connection WINDOW_UPDATE (Chromium
// kDefaultTimeToBufferSmallWindowUpdates). The clock starts at the startup
// WINDOW_UPDATE and is checked only when DATA arrives.
func TestConnWindowCadence_DefaultFlushesAfter5s(t *testing.T) {
	clk := newFakeClock()
	l, p := startWindowPeer(t, startClientLayer, withNow(clk.now))
	chs := openGETs(t, l, 1)
	p.respond(t, chs)
	id := chStreamID(chs[0])

	clk.advance(4 * time.Second)
	p.write(t, func(wr *frame.Writer) error { return writeDataN(wr, id, 10, false) })
	assertConnWUs(t, "4 s after startup", p.barrier(t, 1), nil)

	clk.advance(time.Second)
	assertConnWUs(t, "5 s after startup, no DATA", p.barrier(t, 2), nil)
	p.write(t, func(wr *frame.Writer) error { return writeDataN(wr, id, 10, false) })
	assertConnWUs(t, "5 s after startup", p.barrier(t, 3), []uint32{20})

	clk.advance(4 * time.Second)
	p.write(t, func(wr *frame.Writer) error { return writeDataN(wr, id, 10, false) })
	assertConnWUs(t, "4 s after the last WINDOW_UPDATE", p.barrier(t, 4), nil)
}

// TestConnWindowCadence_FirefoxHasNoTimeRule: Firefox withholds small
// credit however long ago its last connection WINDOW_UPDATE was.
func TestConnWindowCadence_FirefoxHasNoTimeRule(t *testing.T) {
	clk := newFakeClock()
	l, p := startWindowPeer(t, startClientLayer, WithH2Fingerprint("firefox"), withNow(clk.now))
	chs := openGETs(t, l, 1)
	p.respond(t, chs)

	clk.advance(60 * time.Second)
	p.write(t, func(wr *frame.Writer) error { return writeDataN(wr, chStreamID(chs[0]), 10, false) })
	assertConnWUs(t, "60 s after startup", p.barrier(t, 1), nil)
}

// TestConnWindowCadence_ServerRoleEveryArrival: a ServerRole Layer (with
// any fingerprint option) returns connection credit for every DATA frame.
func TestConnWindowCadence_ServerRoleEveryArrival(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []Option
	}{
		{"default", nil},
		{"firefox", []Option{WithH2Fingerprint("firefox")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, p := startWindowPeer(t, startServerLayer, tc.opts...)
			p.write(t, func(wr *frame.Writer) error { return wr.WriteHeaders(1, false, true, p.requestHeaders("/up")) })
			_ = acceptChannel(t, l)
			p.write(t, func(wr *frame.Writer) error {
				for i := 0; i < 3; i++ {
					if err := wr.WriteData(1, false, make([]byte, 100)); err != nil {
						return err
					}
				}
				return nil
			})
			got := windowUpdates(p.barrier(t, 1))
			if got.connCount < 1 || got.connSum != 300 {
				t.Fatalf("connection WINDOW_UPDATE = %d frames / %d bytes, want >= 1 / 300", got.connCount, got.connSum)
			}
		})
	}
}

// TestConnWindowCadence_FirefoxNoStall: a peer that respects the connection
// window and sends more than a whole window (12 MiB) of small responses is
// never starved of credit.
func TestConnWindowCadence_FirefoxNoStall(t *testing.T) {
	const streams = 100 // x 128 KiB = 12.5 MiB > the 12 MiB window
	perStream := int(firefoxInitialWindowSize)
	l, p := startWindowPeer(t, startClientLayer, WithH2Fingerprint("firefox"))

	window := firefoxConnWindow
	buf := make([]byte, cadenceFrame)
	for i := 0; i < streams; i++ {
		ch := openGETs(t, l, 1)[0]
		id := chStreamID(ch)
		p.write(t, func(wr *frame.Writer) error { return wr.WriteHeaders(id, false, true, p.statusHeaders()) })
		for sent := 0; sent < perStream; sent += cadenceFrame {
			deadline := time.After(wfTimeout)
			for window < cadenceFrame {
				select {
				case f, ok := <-p.frames:
					if !ok {
						t.Fatalf("stream %d: connection closed while waiting for credit", i)
					}
					switch {
					case f.typ == frame.TypeWindowUpdate && f.streamID == 0:
						window += int(f.inc)
					case f.typ == frame.TypeGoAway || f.typ == frame.TypeRSTStream:
						t.Fatalf("stream %d: unexpected %v", i, summarize([]wfFrame{f}))
					}
				case <-deadline:
					t.Fatalf("stream %d: stalled with %d bytes of connection window after %d bytes", i, window, i*perStream+sent)
				}
			}
			window -= cadenceFrame
			end := sent+cadenceFrame >= perStream
			p.write(t, func(wr *frame.Writer) error { return wr.WriteData(id, end, buf) })
		}
		if got := expectComplete(t, ch); len(got) != perStream {
			t.Fatalf("stream %d body = %d bytes, want %d", i, len(got), perStream)
		}
	}
}

// TestConnWindowCadence_FirefoxResetStreamDataCounts: DATA on a stream the
// Layer reset still counts toward the Firefox batch, and the crossing
// WINDOW_UPDATE carries the exact total.
func TestConnWindowCadence_FirefoxResetStreamDataCounts(t *testing.T) {
	l, p := startWindowPeer(t, startClientLayer, WithH2Fingerprint("firefox"))
	chs := openGETs(t, l, 2)
	p.respond(t, chs)
	idA := chStreamID(chs[0])
	_ = chs[0].Close()
	if _, ok := rstCode(p.barrier(t, 1), idA); !ok {
		t.Fatalf("no RST_STREAM for the closed stream %d", idA)
	}

	// 100 bytes on a live stream, the rest of 4 MiB - 1 on the reset one
	// (its stream window no longer applies).
	p.write(t, func(wr *frame.Writer) error { return writeDataN(wr, chStreamID(chs[1]), 100, false) })
	p.write(t, func(wr *frame.Writer) error { return writeDataN(wr, idA, firefoxConnCreditBatch-101, false) })
	assertConnWUs(t, "4 MiB - 1 unacknowledged", p.barrier(t, 2), nil)

	p.write(t, func(wr *frame.Writer) error { return writeDataN(wr, idA, 5, false) })
	assertConnWUs(t, "4 MiB + 4 unacknowledged", p.barrier(t, 3), []uint32{firefoxConnCreditBatch + 4})
}

// TestConnWindowCadence_WindowRaisedBeforeWrite: when a batched connection
// WINDOW_UPDATE reaches the socket, the local receive window already
// includes its increment, so the peer may spend it at once.
func TestConnWindowCadence_WindowRaisedBeforeWrite(t *testing.T) {
	var lp atomic.Pointer[Layer]
	var writes atomic.Int32
	var lastWindow atomic.Int32
	hook := withAfterWindowUpdateWrite(func(streamID uint32) {
		if l := lp.Load(); l != nil && streamID == 0 {
			lastWindow.Store(l.conn.RecvWindow())
			writes.Add(1)
		}
	})
	l, p := startWindowPeer(t, startClientLayer, WithH2Fingerprint("firefox"), hook)
	lp.Store(l)
	chs := openGETs(t, l, 32)
	p.respond(t, chs)
	p.spreadData(t, chs, int(firefoxInitialWindowSize), firefoxConnCreditBatch)
	assertConnWUs(t, "4 MiB unacknowledged", p.barrier(t, 1), []uint32{firefoxConnCreditBatch})

	if n := writes.Load(); n != 1 {
		t.Fatalf("afterWindowUpdateWrite ran %d times for connection WINDOW_UPDATEs, want 1", n)
	}
	if w := lastWindow.Load(); w != int32(firefoxConnWindow) {
		t.Fatalf("receive window when the WINDOW_UPDATE was written = %d, want %d", w, firefoxConnWindow)
	}
}
