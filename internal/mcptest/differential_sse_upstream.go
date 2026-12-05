package mcptest

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// differentialSSEWritePause separates two writes of a split response so
// the proxy likely sees them as separate reads: without it, loopback TCP
// coalesces back-to-back writes and a "split" body arrives whole. The
// kernel may still coalesce writes, so exact read boundaries are not
// guaranteed.
const differentialSSEWritePause = 2 * time.Millisecond

// differentialSSEUpstream is a plain-TCP HTTP/1.1 upstream for the SSE
// differential oracle. On its first connection it reads one request head,
// writes the scripted response (head and body) verbatim, in writes of at
// most maxWrite bytes separated by differentialSSEWritePause, and keeps
// every byte it wrote. Then it closes the connection - that end is the
// body's delimiter for a close-delimited response - or, with holdOpen,
// keeps it open until release (a chunked body must end by its own
// framing). Later connections are only counted and closed.
type differentialSSEUpstream struct {
	ln       net.Listener
	response []byte
	maxWrite int
	holdOpen bool
	timeout  time.Duration

	mu          sync.Mutex
	accepts     int
	request     []byte
	wrote       []byte
	err         error
	conns       []net.Conn
	closed      bool
	done        chan struct{}
	releaseCh   chan struct{}
	releaseOnce sync.Once
	wg          sync.WaitGroup
}

// startDifferentialSSEUpstream listens on loopback; t.Cleanup closes the
// listener and every connection and joins every goroutine. timeout bounds
// every read and write, and the hold of a holdOpen connection.
func startDifferentialSSEUpstream(t *testing.T, response []byte, maxWrite int, holdOpen bool, timeout time.Duration) *differentialSSEUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mcptest: differential sse upstream listen: %v", err)
	}
	u := &differentialSSEUpstream{
		ln:        ln,
		response:  append([]byte(nil), response...),
		maxWrite:  maxWrite,
		holdOpen:  holdOpen,
		timeout:   timeout,
		done:      make(chan struct{}),
		releaseCh: make(chan struct{}),
	}
	t.Cleanup(u.close)
	u.wg.Add(1)
	go u.acceptLoop()
	return u
}

func (u *differentialSSEUpstream) addr() string { return u.ln.Addr().String() }

func (u *differentialSSEUpstream) acceptLoop() {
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
		if u.accepts > 1 {
			u.mu.Unlock()
			_ = c.Close()
			continue
		}
		u.conns = append(u.conns, c)
		u.wg.Add(1)
		u.mu.Unlock()
		go u.serve(c)
	}
}

func (u *differentialSSEUpstream) serve(c net.Conn) {
	defer u.wg.Done()
	defer close(u.done)
	defer c.Close()
	req, err := readDifferentialSSEHead(c, u.timeout)
	u.mu.Lock()
	u.request = req
	u.mu.Unlock()
	if err != nil {
		u.finish(fmt.Errorf("read request head (%d bytes): %w", len(req), err))
		return
	}
	err = writeDifferentialSSESplit(c, u.response, u.maxWrite, u.timeout, func(b []byte) {
		u.mu.Lock()
		u.wrote = append(u.wrote, b...)
		u.mu.Unlock()
	})
	if err != nil {
		u.finish(fmt.Errorf("write response: %w", err))
		return
	}
	if u.holdOpen {
		select {
		case <-u.releaseCh:
		case <-time.After(u.timeout):
		}
	}
	u.finish(nil)
}

func (u *differentialSSEUpstream) finish(err error) {
	u.mu.Lock()
	u.err = err
	u.mu.Unlock()
}

// release ends the hold of a holdOpen connection.
func (u *differentialSSEUpstream) release() {
	u.releaseOnce.Do(func() { close(u.releaseCh) })
}

// wait blocks until the scripted connection ended or d elapsed, and
// returns the request head it read, every byte it wrote and why it
// stopped (nil on a clean finish).
func (u *differentialSSEUpstream) wait(d time.Duration) (request, wrote []byte, err error) {
	select {
	case <-u.done:
	case <-time.After(d):
		u.mu.Lock()
		defer u.mu.Unlock()
		return append([]byte(nil), u.request...), append([]byte(nil), u.wrote...),
			fmt.Errorf("the scripted connection did not end within %v (accepted %d)", d, u.accepts)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]byte(nil), u.request...), append([]byte(nil), u.wrote...), u.err
}

// acceptCount is how many connections the upstream accepted so far.
func (u *differentialSSEUpstream) acceptCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.accepts
}

func (u *differentialSSEUpstream) close() {
	u.mu.Lock()
	u.closed = true
	conns := u.conns
	u.mu.Unlock()
	u.release()
	_ = u.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	u.wg.Wait()
}

// readDifferentialSSEHead reads from c until it holds a CRLF CRLF and
// returns the bytes through it. A peer that sends more than the head
// before waiting is an error (neither side here pipelines).
func readDifferentialSSEHead(c net.Conn, d time.Duration) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(d))
	var got []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		if i := bytes.Index(got, []byte("\r\n\r\n")); i >= 0 {
			if i+4 != len(got) {
				return got, fmt.Errorf("%d bytes after the head", len(got)-i-4)
			}
			return got, nil
		}
		if err != nil {
			return got, err
		}
	}
}

// writeDifferentialSSESplit writes b to c in writes of at most maxWrite
// bytes (all of b when maxWrite <= 0), pausing between writes, and passes
// each written slice to wrote. writeDifferentialRaw is not reused: it
// neither pauses between writes nor reports the bytes written, and the
// oracle keeps every byte that reached the wire, even a partial write.
func writeDifferentialSSESplit(c net.Conn, b []byte, maxWrite int, d time.Duration, wrote func([]byte)) error {
	_ = c.SetWriteDeadline(time.Now().Add(d))
	for first := true; len(b) > 0; first = false {
		if !first {
			time.Sleep(differentialSSEWritePause)
		}
		n := len(b)
		if maxWrite > 0 && n > maxWrite {
			n = maxWrite
		}
		w, err := c.Write(b[:n])
		wrote(b[:w])
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// frameDifferentialSSEChunked frames body with Transfer-Encoding:
// chunked (RFC 9112 §7.1): one chunk per entry of sizes, then one chunk
// of the remainder, then the last chunk. Sizes are lowercase hex (the
// proxy writes uppercase, so a copied size line would show). ext, when
// non-empty, follows every size line as ";ext"; trailers is the trailer
// section (each field line ending CRLF) before the final CRLF.
func frameDifferentialSSEChunked(body []byte, sizes []int, ext, trailers string) []byte {
	var b []byte
	chunk := func(p []byte) {
		b = strconv.AppendInt(b, int64(len(p)), 16)
		if ext != "" {
			b = append(b, ';')
			b = append(b, ext...)
		}
		b = append(b, "\r\n"...)
		b = append(b, p...)
		if len(p) > 0 {
			b = append(b, "\r\n"...)
		}
	}
	for _, n := range sizes {
		if n > len(body) {
			n = len(body)
		}
		if n == 0 {
			break
		}
		chunk(body[:n])
		body = body[n:]
	}
	if len(body) > 0 {
		chunk(body)
	}
	chunk(nil)
	b = append(b, trailers...)
	return append(b, "\r\n"...)
}

// errDifferentialSSEChunked reports malformed chunked framing.
var errDifferentialSSEChunked = errors.New("malformed chunked body")

// dechunkDifferentialSSE parses the chunked body at the start of b
// strictly (hex size, optional extensions, CRLF line ends, CRLF after
// each chunk's data, trailer field lines, final CRLF). It returns the
// data, how many bytes of b the body spans, and whether it is complete;
// complete is false with a nil error when b ends inside the body.
// readChunkedBody is not reused: it reads from a bufio.Reader, while the
// oracle re-parses a growing byte slice and needs the body's span.
func dechunkDifferentialSSE(b []byte) (data []byte, n int, complete bool, err error) {
	off := 0
	for {
		line, next, ok := differentialSSECRLFLine(b, off)
		if !ok {
			return data, off, false, nil
		}
		size, perr := parseDifferentialSSEChunkSize(line)
		if perr != nil {
			return data, off, false, fmt.Errorf("%w: chunk size line %q at offset %d: %v", errDifferentialSSEChunked, line, off, perr)
		}
		off = next
		if size == 0 {
			return dechunkDifferentialSSETrailers(b, off, data)
		}
		if len(b)-off < size+2 {
			return data, off, false, nil
		}
		if b[off+size] != '\r' || b[off+size+1] != '\n' {
			return data, off, false, fmt.Errorf("%w: no CRLF after %d bytes of chunk data at offset %d", errDifferentialSSEChunked, size, off)
		}
		data = append(data, b[off:off+size]...)
		off += size + 2
	}
}

// dechunkDifferentialSSETrailers reads the trailer section starting at off
// through its final empty line.
func dechunkDifferentialSSETrailers(b []byte, off int, data []byte) ([]byte, int, bool, error) {
	for {
		line, next, ok := differentialSSECRLFLine(b, off)
		if !ok {
			return data, off, false, nil
		}
		off = next
		if len(line) == 0 {
			return data, off, true, nil
		}
		if bytes.IndexByte(line, ':') <= 0 {
			return data, off, false, fmt.Errorf("%w: trailer line %q", errDifferentialSSEChunked, line)
		}
	}
}

// differentialSSECRLFLine returns the line at off up to its CRLF (a bare
// CR or LF stays in the line and fails the caller's parse) and the offset
// after the CRLF; ok is false when no CRLF follows yet.
func differentialSSECRLFLine(b []byte, off int) ([]byte, int, bool) {
	i := bytes.Index(b[off:], []byte("\r\n"))
	if i < 0 {
		return nil, off, false
	}
	return b[off : off+i], off + i + 2, true
}

// parseDifferentialSSEChunkSize parses "<hex>[;ext...]". The size is
// capped at math.MaxInt32 (bitSize 31) so int(n) is never negative, even
// on 32-bit platforms.
func parseDifferentialSSEChunkSize(line []byte) (int, error) {
	if i := bytes.IndexByte(line, ';'); i >= 0 {
		line = line[:i]
	}
	if len(line) == 0 || len(line) > 8 {
		return 0, fmt.Errorf("size of %d hex digits", len(line))
	}
	n, err := strconv.ParseUint(string(line), 16, 31)
	if err != nil {
		return 0, err
	}
	return int(n), nil
}
