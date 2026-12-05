package mcptest

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// differentialWSUpstream is a scripted plain-TCP WebSocket upstream. On
// the first connection it reads the upgrade request by hand, answers
// 101 with Sec-WebSocket-Extensions set to the spec's value verbatim
// (omitted when empty), then plays the server side of the script with
// playDifferentialWSPeer. Later connections are only counted and closed.
type differentialWSUpstream struct {
	ln          net.Listener
	extensions  string
	sends       [][][]byte
	recv        []int
	stepTimeout time.Duration

	mu       sync.Mutex
	accepts  int
	received []differentialWSWireFrame
	gotExt   []string
	err      error
	conns    []net.Conn
	closed   bool
	done     chan struct{}
	wg       sync.WaitGroup
}

// startDifferentialWSUpstream listens on loopback; t.Cleanup closes the
// listener and every connection and joins every goroutine.
func startDifferentialWSUpstream(t *testing.T, extensions string, sends [][][]byte, recv []int, stepTimeout time.Duration) *differentialWSUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mcptest: differential ws upstream listen: %v", err)
	}
	u := &differentialWSUpstream{
		ln: ln, extensions: extensions, sends: sends, recv: recv,
		stepTimeout: stepTimeout, done: make(chan struct{}),
	}
	t.Cleanup(u.close)
	u.wg.Add(1)
	go u.acceptLoop()
	return u
}

func (u *differentialWSUpstream) addr() string { return u.ln.Addr().String() }

func (u *differentialWSUpstream) acceptLoop() {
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

// serve plays the script on c; it ends on EOF, a step deadline, or
// close on cleanup.
func (u *differentialWSUpstream) serve(c net.Conn) {
	defer u.wg.Done()
	defer close(u.done)
	defer c.Close()
	br := bufio.NewReader(c)
	var got []differentialWSWireFrame
	gotExt, err := u.handshake(c, br)
	if err == nil {
		got, err = playDifferentialWSPeer(c, br, false, u.sends, u.recv, u.stepTimeout)
	}
	u.mu.Lock()
	u.received, u.gotExt, u.err = got, gotExt, err
	u.mu.Unlock()
}

func (u *differentialWSUpstream) handshake(c net.Conn, br *bufio.Reader) ([]string, error) {
	_ = c.SetDeadline(time.Now().Add(u.stepTimeout))
	start, headers, err := readDifferentialWSHead(br)
	if err != nil {
		return nil, fmt.Errorf("read upgrade request: %w", err)
	}
	if !strings.HasPrefix(start, "GET ") {
		return nil, fmt.Errorf("upgrade request line %q", start)
	}
	key := differentialWSHeader(headers, "Sec-WebSocket-Key")
	if len(key) != 1 || !headerContainsToken(strings.Join(differentialWSHeader(headers, "Upgrade"), ","), "websocket") {
		return nil, fmt.Errorf("not a WebSocket upgrade: %q", headers)
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + computeWSAccept(key[0]) + "\r\n"
	if u.extensions != "" {
		resp += "Sec-WebSocket-Extensions: " + u.extensions + "\r\n"
	}
	if _, err := c.Write([]byte(resp + "\r\n")); err != nil {
		return nil, fmt.Errorf("write 101: %w", err)
	}
	_ = c.SetDeadline(time.Time{})
	return differentialWSHeader(headers, "Sec-WebSocket-Extensions"), nil
}

// wait blocks until the scripted connection ended or d elapsed, and
// returns the frames the upstream read, the Sec-WebSocket-Extensions
// values of the upgrade request, and why it stopped (nil when it
// finished).
func (u *differentialWSUpstream) wait(d time.Duration) ([]differentialWSWireFrame, []string, error) {
	select {
	case <-u.done:
	case <-time.After(d):
		u.mu.Lock()
		defer u.mu.Unlock()
		return nil, nil, fmt.Errorf("the scripted connection did not end within %v (accepted %d)", d, u.accepts)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.received, u.gotExt, u.err
}

func (u *differentialWSUpstream) acceptCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.accepts
}

func (u *differentialWSUpstream) close() {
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

// readDifferentialWSHead reads an HTTP/1.1 head line by line up to the
// empty line, returning the start line and the header fields in wire
// order with their values trimmed of surrounding whitespace.
func readDifferentialWSHead(br *bufio.Reader) (string, [][2]string, error) {
	var start string
	var headers [][2]string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return start, headers, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return start, headers, nil
		}
		if start == "" {
			start = line
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return start, headers, fmt.Errorf("malformed header line %q", line)
		}
		headers = append(headers, [2]string{name, strings.TrimSpace(value)})
	}
}

// differentialWSHeader returns every value of the header name
// (case-insensitive) in wire order.
func differentialWSHeader(headers [][2]string, name string) []string {
	var out []string
	for _, h := range headers {
		if strings.EqualFold(h[0], name) {
			out = append(out, h[1])
		}
	}
	return out
}
