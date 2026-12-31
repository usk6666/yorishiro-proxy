package http2

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// closingUpstream is a loopback TCP server that accepts one connection,
// reads the 24-byte client preface, and closes the connection once the test
// says so. linger0 makes the close an RST instead of a FIN.
type closingUpstream struct {
	ln      net.Listener
	closeCh chan struct{}
	done    chan struct{}
}

func startClosingUpstream(t *testing.T, linger0 bool) *closingUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	u := &closingUpstream{ln: ln, closeCh: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(u.done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, len(ClientPreface))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		<-u.closeCh
		if tc, ok := conn.(*net.TCPConn); ok && linger0 {
			_ = tc.SetLinger(0)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-u.closeCh:
		default:
			close(u.closeCh)
		}
		<-u.done
	})
	return u
}

// closeNow makes the upstream close its connection.
func (u *closingUpstream) closeNow() { close(u.closeCh) }

// dialClosingUpstream returns a client-role Layer over a TCP connection to
// a fresh closingUpstream.
func dialClosingUpstream(t *testing.T, linger0 bool) (*Layer, *closingUpstream) {
	t.Helper()
	u := startClosingUpstream(t, linger0)
	conn, err := net.Dial("tcp", u.ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	l, err := New(conn, "writer-exit-test", ClientRole)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, u
}

// waitWriterExit waits for the Layer's writer goroutine to return.
func waitWriterExit(t *testing.T, l *Layer) {
	t.Helper()
	select {
	case <-l.writerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("writer goroutine did not exit after the upstream closed")
	}
}

// TestChannel_FirstHeadersAfterWriterExit_ReturnsErrWriterClosed drives the
// first HEADERS of a channel opened before the upstream closed the
// connection, sent only after the Layer's writer goroutine has exited. Send
// must return ErrWriterClosed promptly instead of waiting for a writer that
// will never pick the request up.
func TestChannel_FirstHeadersAfterWriterExit_ReturnsErrWriterClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		linger0 bool
	}{
		{name: "FIN", linger0: false},
		{name: "RST", linger0: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, u := dialClosingUpstream(t, tc.linger0)

			ch, err := l.OpenStream(context.Background())
			if err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			u.closeNow()
			waitWriterExit(t, l)

			sendErr := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				sendErr <- ch.Send(ctx, getHeadersEnvelope())
			}()
			select {
			case err := <-sendErr:
				if !errors.Is(err, ErrWriterClosed) {
					t.Fatalf("Send = %v, want ErrWriterClosed", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Send of the first HEADERS did not return within 1s after the writer exited")
			}
		})
	}
}

// TestChannel_FirstHeadersAfterShutdown_HonoursCtx checks that a first
// HEADERS Send on a Layer whose writer has exited returns no later than its
// ctx deadline.
func TestChannel_FirstHeadersAfterShutdown_HonoursCtx(t *testing.T) {
	l, u := dialClosingUpstream(t, false)

	ch, err := l.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	u.closeNow()
	waitWriterExit(t, l)

	sendErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		sendErr <- ch.Send(ctx, getHeadersEnvelope())
	}()
	select {
	case err := <-sendErr:
		if err == nil {
			t.Fatal("Send = nil on a Layer whose writer exited, want an error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Send of the first HEADERS ignored its 200ms ctx deadline")
	}
}

// runWaitDoneBounded runs fn and fails the test (instead of hanging the
// binary) if it does not return within d.
func runWaitDoneBounded(t *testing.T, d time.Duration, fn func() error) error {
	t.Helper()
	res := make(chan error, 1)
	go func() { res <- fn() }()
	select {
	case err := <-res:
		return err
	case <-time.After(d):
		t.Fatalf("waitDone did not return within %v", d)
		return nil
	}
}

// TestWaitDone_WriterExited covers the post-shutdown wait bound: once the
// writer has exited (writerDone closed) a request it never delivered is
// orphaned, and ctx still ends the wait after shutdown.
func TestWaitDone_WriterExited(t *testing.T) {
	t.Run("writer_exited_empty_done", func(t *testing.T) {
		done := make(chan error, 1)
		shutdown := make(chan struct{})
		writerDone := make(chan struct{})
		close(shutdown)
		close(writerDone)

		err := runWaitDoneBounded(t, time.Second, func() error {
			return waitDone(context.Background(), done, shutdown, writerDone)
		})
		if !errors.Is(err, ErrWriterClosed) {
			t.Fatalf("waitDone = %v, want ErrWriterClosed", err)
		}
	})

	t.Run("writer_exited_after_delivering", func(t *testing.T) {
		done := make(chan error, 1)
		shutdown := make(chan struct{})
		writerDone := make(chan struct{})
		done <- nil
		close(shutdown)
		close(writerDone)

		err := runWaitDoneBounded(t, time.Second, func() error {
			return waitDone(context.Background(), done, shutdown, writerDone)
		})
		if err != nil {
			t.Fatalf("waitDone = %v, want the writer's nil", err)
		}
	})

	t.Run("shutdown_then_ctx_cancelled_empty_done", func(t *testing.T) {
		done := make(chan error, 1)
		shutdown := make(chan struct{})
		writerDone := make(chan struct{}) // writer still draining
		close(shutdown)
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()

		err := runWaitDoneBounded(t, time.Second, func() error {
			return waitDone(ctx, done, shutdown, writerDone)
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waitDone = %v, want context.Canceled", err)
		}
	})
}
