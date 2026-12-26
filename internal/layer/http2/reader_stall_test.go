package http2

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// USK-1418: the reader goroutine must not be held up by the writer. A peer
// that stops reading leaves the writer stuck in a socket write (net.Pipe has
// no buffer, so the first frame the Layer writes after the peer stops
// reading blocks); everything the reader then needs to send piles up behind
// it. Connection-level WINDOW_UPDATE credit is coalesced and never waits;
// the frames that cannot be coalesced (PING / SETTINGS ACK, RST_STREAM,
// GOAWAY) wait at most readerEnqueueTimeout, after which the connection is
// ended so its streams fail instead of hanging.
//
// In these tests the peer simply never reads after the SETTINGS exchange
// (no probe goroutine), so the writer blocks on its first write and "resume"
// is starting a reader on the peer's side.

// stallBound bounds every wait for a behaviour these tests expect to happen.
const stallBound = 2 * time.Second

// withReaderEnqueueTimeout overrides readerEnqueueTimeout (test seam).
func withReaderEnqueueTimeout(d time.Duration) Option {
	return func(o *options) { o.readerEnqueueTimeout = d }
}

// withReaderParkedSignal installs the beforeReaderEnqueueWait seam and
// returns a channel closed the first time the reader finds the writer queue
// full: the settle predicate for "the reader is parked".
func withReaderParkedSignal() (Option, <-chan struct{}) {
	parked := make(chan struct{})
	var once sync.Once
	return func(o *options) {
		o.beforeReaderEnqueueWait = func() { once.Do(func() { close(parked) }) }
	}, parked
}

// requestHeaderBlock encodes a POST request header block with the peer's
// encoder.
func requestHeaderBlock(peer *h2Peer) []byte {
	return peer.encoder.Encode([]hpack.HeaderField{
		{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.com"}, {Name: ":path", Value: "/"},
	})
}

// handshakeAndOpenStreams completes the SETTINGS exchange on a ServerRole
// Layer, opens client streams 1 and 3 (HEADERS without END_STREAM) and
// accepts both Channels. After it returns the peer reads nothing, so the
// Layer's next write blocks.
func handshakeAndOpenStreams(t *testing.T, l *Layer, peer *h2Peer) (ch1, ch3 layer.Channel) {
	t.Helper()
	peer.consumePeerSettings(t)
	peer.sendInitialSettings(t)
	peer.expectSettingsAck(t)
	accept := func() layer.Channel {
		t.Helper()
		select {
		case ch := <-l.Channels():
			return ch
		case <-time.After(stallBound):
			t.Fatal("precondition: no channel accepted")
		}
		return nil
	}
	for _, id := range []uint32{1, 3} {
		if err := peer.wr.WriteHeaders(id, false, true, requestHeaderBlock(peer)); err != nil {
			t.Fatalf("write HEADERS on stream %d: %v", id, err)
		}
	}
	return accept(), accept()
}

// writePings writes n PING frames whose payload is the frame index, from a
// goroutine. The goroutine ends when all are written or the pipe closes.
func writePings(peer *h2Peer, n int) <-chan error {
	done := make(chan error, 1)
	go func() {
		for i := 0; i < n; i++ {
			var data [8]byte
			binary.BigEndian.PutUint64(data[:], uint64(i))
			if err := peer.wr.WritePing(false, data); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	return done
}

// waitClosed waits for c to close or fails the test with msg.
func waitClosed(t *testing.T, c <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(stallBound):
		t.Fatal(msg)
	}
}

// nextUntilData reads ch until a DATA event arrives and returns its payload.
func nextUntilData(ctx context.Context, ch layer.Channel) ([]byte, error) {
	for {
		env, err := ch.Next(ctx)
		if err != nil {
			return nil, err
		}
		if d, ok := env.Message.(*H2DataEvent); ok {
			return d.Payload, nil
		}
	}
}

// assertStallAborted asserts err is the stream error the stall teardown
// gives every open stream.
func assertStallAborted(t *testing.T, err error) {
	t.Helper()
	var se *layer.StreamError
	if !errors.As(err, &se) {
		t.Fatalf("stream 3 Next: got %v, want *layer.StreamError (ErrorAborted) from the stall teardown", err)
	}
	if se.Code != layer.ErrorAborted || !strings.Contains(se.Reason, "peer stopped reading") {
		t.Errorf("stream 3 Next: got StreamError{Code: %v, Reason: %q}, want ErrorAborted with reason naming \"peer stopped reading\"", se.Code, se.Reason)
	}
}

// Test 1 (repro): a peer that floods DATA on stream 1 while not reading must
// not hold up stream 3, and the connection credit for every byte it sent is
// returned once it reads again.
func TestReaderStall_ConnWindowUpdateDoesNotBlockOtherStreams(t *testing.T) {
	l, peer, cleanup := startServerLayer(t)
	defer cleanup()
	_, ch3 := handshakeAndOpenStreams(t, l, peer)

	const floodFrames, floodSize = 200, 100
	hello := []byte("hello")
	peerDone := make(chan error, 1)
	go func() {
		for i := 0; i < floodFrames; i++ {
			if err := peer.wr.WriteData(1, false, make([]byte, floodSize)); err != nil {
				peerDone <- err
				return
			}
		}
		peerDone <- peer.wr.WriteData(3, false, hello)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := nextUntilData(ctx, ch3)
	if err != nil {
		t.Fatalf("stream 3 DATA never reached its consumer while stream 1 was flooded and the peer was not reading: %v", err)
	}
	if string(got) != string(hello) {
		t.Fatalf("stream 3 DATA = %q, want %q", got, hello)
	}
	if err := <-peerDone; err != nil {
		t.Fatalf("peer write: %v", err)
	}

	// Resume reading: the connection credit returned must add up to every
	// DATA byte the peer sent.
	want := uint64(floodFrames*floodSize + len(hello))
	var sum uint64
	sumDone := make(chan struct{})
	go func() {
		defer close(sumDone)
		for sum < want {
			f, err := peer.rd.ReadFrame()
			if err != nil {
				return
			}
			if f.Header.Type == frame.TypeWindowUpdate && f.Header.StreamID == 0 {
				inc, err := f.WindowUpdateIncrement()
				if err != nil {
					return
				}
				sum += uint64(inc)
			}
		}
	}()
	select {
	case <-sumDone:
	case <-time.After(3 * time.Second):
		_ = peer.conn.Close()
		<-sumDone
	}
	if sum != want {
		t.Errorf("connection WINDOW_UPDATE increments sum to %d, want %d (every DATA byte received)", sum, want)
	}
}

// Test 2: a writer that makes no progress for readerEnqueueTimeout while the
// reader needs to send ends the connection (ServerRole, client leg).
func TestReaderStall_EndsConnection_ServerRole(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	parkedOpt, parked := withReaderParkedSignal()
	l, peer, cleanup := startServerLayer(t, withReaderEnqueueTimeout(200*time.Millisecond), parkedOpt)
	defer cleanup()
	_, ch3 := handshakeAndOpenStreams(t, l, peer)

	pings := writePings(peer, 200)
	waitClosed(t, parked, "precondition: reader never found the writer queue full")

	assertStallAborted(t, nextUntilError(t, ch3))

	if !l.IsShutdown() {
		t.Errorf("IsShutdown() = false after the stall teardown; a pool would keep handing out this connection")
	}
	if err := l.LastReaderError(); !errors.Is(err, errWriterStalled) {
		t.Errorf("LastReaderError() = %v, want errWriterStalled", err)
	}
	select {
	case _, ok := <-l.Channels():
		if ok {
			t.Errorf("Channels() yielded a channel after the stall teardown, want closed")
		}
	case <-time.After(stallBound):
		t.Errorf("Channels() not closed after the stall teardown")
	}

	assertCloseBoundedNoLeak(t, l, peer, ignore)
	<-pings
}

// Test 3: the same teardown on the upstream leg (ClientRole), where a frozen
// pooled Layer would stall every CONNECT sharing it.
func TestReaderStall_EndsConnection_ClientRole(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	parkedOpt, parked := withReaderParkedSignal()
	l, peer, cleanup := startClientLayer(t, withReaderEnqueueTimeout(200*time.Millisecond), parkedOpt)
	defer cleanup()
	peer.consumePeerSettings(t)
	peer.sendInitialSettings(t)
	peer.expectSettingsAck(t)

	var chans []layer.Channel
	for i := 0; i < 2; i++ {
		ch, err := l.OpenStream(context.Background())
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		errc := sendAsyncEnv(ch, &H2HeadersEvent{Method: "GET", Scheme: "https", Authority: "example.com", Path: "/", EndStream: true})
		if _, err := peer.rd.ReadFrame(); err != nil {
			t.Fatalf("peer read HEADERS: %v", err)
		}
		if err := <-errc; err != nil {
			t.Fatalf("send HEADERS: %v", err)
		}
		chans = append(chans, ch)
	}

	pings := writePings(peer, 200)
	waitClosed(t, parked, "precondition: reader never found the writer queue full")

	assertStallAborted(t, nextUntilError(t, chans[1]))
	if !l.IsShutdown() {
		t.Errorf("IsShutdown() = false after the stall teardown; the pool would keep handing out this upstream connection")
	}

	assertCloseBoundedNoLeak(t, l, peer, ignore)
	<-pings
}

// Test 4 (guard): backpressure shorter than readerEnqueueTimeout does not end
// the connection, and no PING ACK is dropped, reordered or altered (RFC 9113
// §6.7).
func TestReaderStall_ShortBackpressureKeepsConnection(t *testing.T) {
	parkedOpt, parked := withReaderParkedSignal()
	l, peer, cleanup := startServerLayer(t, withReaderEnqueueTimeout(5*time.Second), parkedOpt)
	defer cleanup()
	_, ch3 := handshakeAndOpenStreams(t, l, peer)

	const nPings = 100
	hello := []byte("hello")
	peerDone := make(chan error, 1)
	go func() {
		if err := <-writePings(peer, nPings); err != nil {
			peerDone <- err
			return
		}
		peerDone <- peer.wr.WriteData(3, false, hello)
	}()
	waitClosed(t, parked, "precondition: reader never found the writer queue full")

	// Resume reading at once.
	acks := make(chan [8]byte, nPings)
	go func() {
		for {
			f, err := peer.rd.ReadFrame()
			if err != nil {
				return
			}
			if f.Header.Type == frame.TypePing && f.Header.Flags.Has(frame.FlagAck) {
				data, _ := f.PingData()
				acks <- data
			}
		}
	}()
	for i := 0; i < nPings; i++ {
		select {
		case data := <-acks:
			if got := binary.BigEndian.Uint64(data[:]); got != uint64(i) {
				t.Fatalf("PING ACK #%d carries payload %d, want %d (in order, identical payload)", i, got, i)
			}
		case <-time.After(stallBound):
			t.Fatalf("PING ACK #%d never arrived", i)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), stallBound)
	defer cancel()
	got, err := nextUntilData(ctx, ch3)
	if err != nil || string(got) != string(hello) {
		t.Fatalf("stream 3 DATA = %q, %v; want %q", got, err, hello)
	}
	if err := <-peerDone; err != nil {
		t.Fatalf("peer write: %v", err)
	}
	if l.IsShutdown() {
		t.Errorf("IsShutdown() = true after backpressure shorter than the timeout")
	}
}

// Test 5: a connection error read while the writer queue is full must not
// hang in handleReadError's GOAWAY enqueue; the original error is kept.
func TestReaderStall_ConnErrorWithFullQueue(t *testing.T) {
	const timeout = 200 * time.Millisecond
	l, peer, cleanup := startServerLayer(t, withReaderEnqueueTimeout(timeout))
	defer cleanup()
	_, ch3 := handshakeAndOpenStreams(t, l, peer)

	// The writer takes the first PING ACK and blocks writing it; the next
	// cap(writerQueue) ACKs fill the queue exactly, so the reader is not
	// parked when it reads the bad frame.
	if err := waitErr(writePings(peer, cap(l.writerQueue)+1)); err != nil {
		t.Fatalf("precondition: write PINGs: %v", err)
	}
	waitWriterQueueFull(t, l)

	// WINDOW_UPDATE with increment 0 on the connection: PROTOCOL_ERROR
	// (RFC 9113 §6.9).
	wu := make(chan error, 1)
	go func() {
		wu <- peer.wr.WriteFrame(&frame.Frame{
			Header:  frame.Header{Length: 4, Type: frame.TypeWindowUpdate},
			Payload: make([]byte, 4),
		})
	}()

	select {
	case <-l.readerDone:
	case <-time.After(timeout + stallBound):
		t.Fatalf("reader did not exit after a connection error with the writer queue full")
	}
	var ce *ConnError
	if err := l.LastReaderError(); !errors.As(err, &ce) {
		t.Errorf("LastReaderError() = %v, want the *ConnError that ended the connection", err)
	}
	var se *layer.StreamError
	if err := nextUntilError(t, ch3); !errors.As(err, &se) {
		t.Errorf("stream 3 Next: got %v, want *layer.StreamError", err)
	}
	_ = peer.conn.Close()
	<-wu
}

// countingConn counts Close calls.
type countingConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *countingConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

// Test 6 (guard / race): Close racing the stall teardown closes the
// connection exactly once, does not panic, and returns within bound.
func TestReaderStall_CloseRacesTeardown(t *testing.T) {
	for _, timeout := range []time.Duration{time.Millisecond, 10 * time.Millisecond, 50 * time.Millisecond} {
		t.Run(timeout.String(), func(t *testing.T) {
			cliConn, srvConn := net.Pipe()
			cc := &countingConn{Conn: srvConn}
			peer := newH2Peer(cliConn)
			defer peer.conn.Close()

			closeDone := make(chan struct{})
			var lp atomic.Pointer[Layer]
			var once sync.Once
			seam := func(o *options) {
				o.beforeReaderEnqueueWait = func() {
					once.Do(func() {
						go func() {
							_ = lp.Load().Close()
							close(closeDone)
						}()
					})
				}
			}
			type res struct {
				l   *Layer
				err error
			}
			done := make(chan res, 1)
			go func() {
				l, err := New(cc, "test-server", ServerRole, withReaderEnqueueTimeout(timeout), seam)
				done <- res{l, err}
			}()
			if _, err := peer.conn.Write([]byte(ClientPreface)); err != nil {
				t.Fatalf("write preface: %v", err)
			}
			r := <-done
			if r.err != nil {
				t.Fatalf("New: %v", r.err)
			}
			l := r.l
			lp.Store(l)
			handshakeAndOpenStreams(t, l, peer)

			pings := writePings(peer, 200)
			waitClosed(t, closeDone, "Close racing the stall teardown did not return")
			waitClosed(t, l.readerDone, "reader did not exit")
			if n := cc.closes.Load(); n != 1 {
				t.Errorf("net.Conn closed %d times, want exactly 1", n)
			}
			_ = peer.conn.Close()
			<-pings
		})
	}
}

// blockedInEnqueueWrite counts goroutines parked in enqueueWrite.
func blockedInEnqueueWrite() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "http2.(*Layer).enqueueWrite(") {
			count++
		}
	}
	return count
}

// Test 7 (review F-1): the bound is on the writer making no progress, not on
// the reader's wait for a queue slot. Here the peer reads slowly but
// steadily (one frame per paceInterval, well inside the timeout), while
// other senders queued ahead of the reader keep it waiting for a slot far
// longer than the timeout. A writer that keeps making progress must not get
// the connection ended.
func TestReaderStall_SlowProgressKeepsConnection(t *testing.T) {
	const (
		timeout      = 100 * time.Millisecond
		paceInterval = 10 * time.Millisecond
		ahead        = 30 // senders queued ahead of the reader: ~ahead*paceInterval of wait
	)
	parkedOpt, parked := withReaderParkedSignal()
	l, peer, cleanup := startServerLayer(t, withReaderEnqueueTimeout(timeout), parkedOpt)
	defer cleanup()
	_, ch3 := handshakeAndOpenStreams(t, l, peer)

	// The writer takes the first PING ACK and blocks writing it; the next
	// cap(writerQueue) ACKs fill the queue exactly.
	if err := waitErr(writePings(peer, cap(l.writerQueue)+1)); err != nil {
		t.Fatalf("precondition: write PINGs: %v", err)
	}
	waitWriterQueueFull(t, l)

	// Park `ahead` senders on the full queue before the reader needs a slot.
	for i := 0; i < ahead; i++ {
		go l.enqueueWrite(writeRequest{pingAck: &writePingAck{}})
	}
	deadline := time.Now().Add(stallBound)
	for blockedInEnqueueWrite() < ahead {
		if time.Now().After(deadline) {
			t.Fatalf("precondition: only %d of %d senders parked on the full writer queue", blockedInEnqueueWrite(), ahead)
		}
		time.Sleep(time.Millisecond)
	}

	// One more PING: the reader must queue its ACK behind all of them.
	if err := waitErr(writePings(peer, 1)); err != nil {
		t.Fatalf("precondition: write PING: %v", err)
	}
	waitClosed(t, parked, "precondition: reader never found the writer queue full")

	// Resume reading slowly: one frame per paceInterval until every ACK
	// (the queued ones, the parked senders' and the reader's) is read.
	total := cap(l.writerQueue) + 1 + ahead + 1
	readDone := make(chan error, 1)
	go func() {
		for n := 0; n < total; {
			f, err := peer.rd.ReadFrame()
			if err != nil {
				readDone <- err
				return
			}
			if f.Header.Type == frame.TypePing && f.Header.Flags.Has(frame.FlagAck) {
				n++
			}
			time.Sleep(paceInterval)
		}
		readDone <- nil
	}()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("peer read while draining slowly: %v (LastReaderError = %v)", err, l.LastReaderError())
		}
	case <-time.After(time.Duration(total)*paceInterval + 5*time.Second):
		t.Fatalf("peer never read all %d PING ACKs", total)
	}

	if l.IsShutdown() {
		t.Fatalf("IsShutdown() = true (LastReaderError = %v): the connection was ended although the writer kept making progress", l.LastReaderError())
	}

	// The connection still carries traffic: the peer now reads freely.
	go func() {
		for {
			if _, err := peer.rd.ReadFrame(); err != nil {
				return
			}
		}
	}()
	hello := []byte("hello")
	if err := waitErr(func() <-chan error {
		c := make(chan error, 1)
		go func() { c <- peer.wr.WriteData(3, false, hello) }()
		return c
	}()); err != nil {
		t.Fatalf("peer write DATA: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), stallBound)
	defer cancel()
	got, err := nextUntilData(ctx, ch3)
	if err != nil || string(got) != string(hello) {
		t.Fatalf("stream 3 DATA = %q, %v; want %q", got, err, hello)
	}
}
