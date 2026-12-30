package mcptest

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// differentialRawStepTimeout bounds each scripted step (and the final
// wait for EOF) on either end, so a dropped byte ends the leg with the
// bytes read so far instead of hanging the test.
const differentialRawStepTimeout = 5 * time.Second

// differentialRawUpstream is a scripted TCP upstream. On the first
// connection it plays the server side of the steps in lockstep: for step
// i it reads until it holds every ClientSends byte up to and including
// step i, then writes UpstreamSends[i]. After the last step it reads to
// EOF and closes. Every byte read is kept, extra ones included. Later
// connections are only counted and closed.
type differentialRawUpstream struct {
	ln          net.Listener
	steps       []DifferentialRawStep
	maxWrite    int
	stepTimeout time.Duration
	// tlsCfg, when non-nil, makes every accepted connection a crypto/tls
	// server connection (differentialRawTLSUpstream).
	tlsCfg *tls.Config

	mu       sync.Mutex
	accepts  int
	received []byte
	err      error
	conns    []net.Conn
	closed   bool
	done     chan struct{}
	wg       sync.WaitGroup
}

// startDifferentialRawUpstream listens on loopback; t.Cleanup closes the
// listener and every connection and joins every goroutine. maxWrite > 0
// splits each UpstreamSends into writes of at most maxWrite bytes.
func startDifferentialRawUpstream(t *testing.T, steps []DifferentialRawStep, maxWrite int, stepTimeout time.Duration) *differentialRawUpstream {
	t.Helper()
	return startDifferentialRawUpstreamTLS(t, steps, maxWrite, stepTimeout, nil)
}

// startDifferentialRawUpstreamTLS is startDifferentialRawUpstream whose
// connections are served over TLS with tlsCfg when it is non-nil; the
// script then plays on the decrypted bytes.
func startDifferentialRawUpstreamTLS(t *testing.T, steps []DifferentialRawStep, maxWrite int, stepTimeout time.Duration, tlsCfg *tls.Config) *differentialRawUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mcptest: differential raw upstream listen: %v", err)
	}
	u := &differentialRawUpstream{
		ln:          ln,
		steps:       steps,
		maxWrite:    maxWrite,
		stepTimeout: stepTimeout,
		tlsCfg:      tlsCfg,
		done:        make(chan struct{}),
	}
	t.Cleanup(u.close)
	u.wg.Add(1)
	go u.acceptLoop()
	return u
}

func (u *differentialRawUpstream) addr() string { return u.ln.Addr().String() }

func (u *differentialRawUpstream) acceptLoop() {
	defer u.wg.Done()
	for {
		c, err := u.ln.Accept()
		if err != nil {
			return
		}
		u.mu.Lock()
		if u.closed {
			u.mu.Unlock()
			_ = c.Close()
			return
		}
		u.accepts++
		first := u.accepts == 1
		if !first {
			u.mu.Unlock()
			_ = c.Close()
			continue
		}
		if u.tlsCfg != nil {
			c = tls.Server(c, u.tlsCfg)
		}
		u.conns = append(u.conns, c)
		u.wg.Add(1)
		u.mu.Unlock()
		go u.serve(c)
	}
}

// serve plays the script on c and records what it read and why it
// stopped; it ends on EOF, a step deadline, or close on cleanup.
func (u *differentialRawUpstream) serve(c net.Conn) {
	defer u.wg.Done()
	defer close(u.done)
	defer c.Close()
	var got []byte
	err := u.play(c, &got)
	u.mu.Lock()
	u.received = got
	u.err = err
	u.mu.Unlock()
}

func (u *differentialRawUpstream) play(c net.Conn, got *[]byte) error {
	want := 0
	for i, s := range u.steps {
		want += len(s.ClientSends)
		if err := readDifferentialRawUntil(c, got, want, u.stepTimeout); err != nil {
			return fmt.Errorf("step %d: read %d of %d client bytes: %w", i, len(*got), want, err)
		}
		if err := writeDifferentialRaw(c, s.UpstreamSends, u.maxWrite, u.stepTimeout); err != nil {
			return fmt.Errorf("step %d: write: %w", i, err)
		}
	}
	if err := readDifferentialRawToEOF(c, got, u.stepTimeout); err != nil {
		return fmt.Errorf("after the last step: read to EOF (%d bytes so far): %w", len(*got), err)
	}
	return nil
}

// wait blocks until the scripted connection ended or d elapsed, and
// returns what the upstream read, why it stopped (nil on a clean finish)
// and how many connections it accepted.
func (u *differentialRawUpstream) wait(d time.Duration) (received []byte, accepts int, err error) {
	select {
	case <-u.done:
	case <-time.After(d):
		u.mu.Lock()
		defer u.mu.Unlock()
		return nil, u.accepts, fmt.Errorf("the scripted connection did not end within %v (accepted %d)", d, u.accepts)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]byte(nil), u.received...), u.accepts, u.err
}

// acceptCount is how many connections the upstream accepted so far.
func (u *differentialRawUpstream) acceptCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.accepts
}

func (u *differentialRawUpstream) close() {
	u.mu.Lock()
	u.closed = true
	conns := u.conns
	u.mu.Unlock()
	_ = u.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	u.wg.Wait()
}

// runDifferentialRawClient plays the client side of the steps on c: for
// step i it writes ClientSends[i] (in writes of at most maxWrite bytes
// when maxWrite > 0), then reads until it holds every UpstreamSends byte
// up to and including step i. After the last step it half-closes and
// reads to EOF. It returns every byte read, extra ones included, and why
// it stopped early (nil on a clean finish). It always closes c.
func runDifferentialRawClient(c net.Conn, steps []DifferentialRawStep, maxWrite int, stepTimeout time.Duration) ([]byte, error) {
	defer c.Close()
	var got []byte
	want := 0
	for i, s := range steps {
		if err := writeDifferentialRaw(c, s.ClientSends, maxWrite, stepTimeout); err != nil {
			return got, fmt.Errorf("step %d: write: %w", i, err)
		}
		want += len(s.UpstreamSends)
		if err := readDifferentialRawUntil(c, &got, want, stepTimeout); err != nil {
			return got, fmt.Errorf("step %d: read %d of %d upstream bytes: %w", i, len(got), want, err)
		}
	}
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		return got, fmt.Errorf("client conn %T cannot half-close", c)
	}
	if err := cw.CloseWrite(); err != nil {
		return got, fmt.Errorf("half-close: %w", err)
	}
	if err := readDifferentialRawToEOF(c, &got, stepTimeout); err != nil {
		return got, fmt.Errorf("after the last step: read to EOF (%d bytes so far): %w", len(got), err)
	}
	return got, nil
}

// readDifferentialRawUntil appends reads to got until it holds at least
// want bytes or the deadline passes.
func readDifferentialRawUntil(c net.Conn, got *[]byte, want int, d time.Duration) error {
	if len(*got) >= want {
		return nil
	}
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 32*1024)
	for len(*got) < want {
		n, err := c.Read(buf)
		*got = append(*got, buf[:n]...)
		if err != nil && len(*got) < want {
			return err
		}
	}
	return nil
}

// readDifferentialRawToEOF appends reads to got until EOF.
func readDifferentialRawToEOF(c net.Conn, got *[]byte, d time.Duration) error {
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 32*1024)
	for {
		n, err := c.Read(buf)
		*got = append(*got, buf[:n]...)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func writeDifferentialRaw(c net.Conn, b []byte, maxWrite int, d time.Duration) error {
	_ = c.SetWriteDeadline(time.Now().Add(d))
	for len(b) > 0 {
		n := len(b)
		if maxWrite > 0 && n > maxWrite {
			n = maxWrite
		}
		if _, err := c.Write(b[:n]); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}
