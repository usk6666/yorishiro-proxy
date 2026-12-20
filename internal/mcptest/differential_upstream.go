package mcptest

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// differentialUpstream is a plain-TCP HTTP/1.1 upstream that records the
// exact bytes of every request it reads, in arrival order, and answers
// each with a fixed response. It keeps serving a connection after
// answering, so keep-alive reuse by the proxy is observed too.
type differentialUpstream struct {
	ln       net.Listener
	response []byte

	mu     sync.Mutex
	hits   [][]byte
	conns  []net.Conn
	closed bool
	notify chan struct{}
}

// startDifferentialUpstream listens on loopback; t.Cleanup closes the
// listener and every accepted connection, which ends every goroutine.
func startDifferentialUpstream(t *testing.T, response []byte) *differentialUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mcptest: differential upstream listen: %v", err)
	}
	u := &differentialUpstream{
		ln:       ln,
		response: append([]byte(nil), response...),
		notify:   make(chan struct{}, 1),
	}
	t.Cleanup(u.close)
	go u.acceptLoop()
	return u
}

func (u *differentialUpstream) addr() string { return u.ln.Addr().String() }

func (u *differentialUpstream) acceptLoop() {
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
		u.conns = append(u.conns, c)
		u.mu.Unlock()
		go u.serve(c)
	}
}

// serve reads Content-Length framed requests and writes the response
// verbatim after each, until a read error (EOF, deadline, or close on
// cleanup), or until differentialUpstreamCloses says the exchange ends
// the connection.
func (u *differentialUpstream) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	for {
		req, err := readHTTP1Message(br)
		if err != nil {
			return
		}
		u.mu.Lock()
		u.hits = append(u.hits, req)
		u.mu.Unlock()
		select {
		case u.notify <- struct{}{}:
		default:
		}
		if _, err := c.Write(u.response); err != nil {
			return
		}
		if differentialUpstreamCloses(req, u.response) {
			return
		}
	}
}

// differentialUpstreamCloses reports whether the upstream closes the
// connection after answering req with resp: when the final response is
// close-delimited for req's method (no Transfer-Encoding or
// Content-Length, not 1xx / 204 / 304, not to HEAD; RFC 9112 §6.3 item 8),
// and after a request carrying both Transfer-Encoding and Content-Length
// (RFC 9112 §6.3 item 3 lets a server answer and then close it).
func differentialUpstreamCloses(req, resp []byte) bool {
	rq, err := splitHTTP1Message(req)
	if err == nil && len(rq.header("Transfer-Encoding")) > 0 && len(rq.header("Content-Length")) > 0 {
		return true
	}
	_, final, err := splitHTTP1Interims(resp)
	if err != nil {
		return false
	}
	rs, err := splitHTTP1Message(final)
	if err != nil {
		return false
	}
	status := strings.SplitN(rs.StartLine, " ", 3)
	if len(status) < 2 || status[1] == "204" || status[1] == "304" || strings.HasPrefix(status[1], "1") ||
		differentialRequestMethod(req) == "HEAD" {
		return false
	}
	return len(rs.header("Transfer-Encoding")) == 0 && len(rs.header("Content-Length")) == 0
}

// waitHit returns the n-th (1-based) request the upstream read.
func (u *differentialUpstream) waitHit(n int, timeout time.Duration) ([]byte, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		u.mu.Lock()
		if len(u.hits) >= n {
			h := u.hits[n-1]
			u.mu.Unlock()
			return h, nil
		}
		got := len(u.hits)
		u.mu.Unlock()
		select {
		case <-u.notify:
		case <-deadline.C:
			return nil, fmt.Errorf("upstream read %d requests within %v, want at least %d", got, timeout, n)
		}
	}
}

func (u *differentialUpstream) hitCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.hits)
}

func (u *differentialUpstream) close() {
	u.mu.Lock()
	u.closed = true
	conns := u.conns
	u.conns = nil
	u.mu.Unlock()
	_ = u.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

// differentialRoundTrip writes req to addr over a fresh TCP connection and
// returns the exact bytes of one response (see readHTTP1Response).
func differentialRoundTrip(addr string, req []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("write request to %s: %w", addr, err)
	}
	resp, err := readHTTP1Response(bufio.NewReader(conn), differentialRequestMethod(req))
	if err != nil {
		return resp, fmt.Errorf("read response from %s: %w", addr, err)
	}
	return resp, nil
}

// readHTTP1Message reads one request and returns its exact wire bytes. The
// body follows RFC 9112 §6.3: Transfer-Encoding (chunked) wins over any
// Content-Length, else the Content-Length (one, or several with the
// identical value), else no body.
func readHTTP1Message(br *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	if err := readHTTP1Head(br, &buf); err != nil {
		return buf.Bytes(), err
	}
	m, err := splitHTTP1Message(buf.Bytes())
	if err != nil {
		return buf.Bytes(), err
	}
	if len(m.header("Transfer-Encoding")) > 0 {
		err := readChunkedBody(br, &buf)
		return buf.Bytes(), err
	}
	n, err := m.declaredLength()
	if err != nil {
		return buf.Bytes(), err
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return buf.Bytes(), fmt.Errorf("read %d body bytes: %w", n, err)
	}
	buf.Write(body)
	return buf.Bytes(), nil
}
