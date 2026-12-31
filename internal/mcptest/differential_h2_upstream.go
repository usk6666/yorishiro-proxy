package mcptest

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2ConnDeadline bounds every read and write on an oracle h2 connection,
// so a stalled peer cannot wedge a goroutine past the test.
const h2ConnDeadline = 15 * time.Second

// differentialH2Upstream is a TLS (ALPN h2) upstream that decodes every
// request stream it reads, records it in arrival order, and answers it
// with a fixed response written frame by frame. Per connection it ACKs
// SETTINGS, answers PING and ignores WINDOW_UPDATE / PRIORITY.
type differentialH2Upstream struct {
	ln       net.Listener
	response H2Message
	// roots trusts the upstream's self-signed leaf; the direct leg
	// verifies the upstream against it.
	roots *x509.CertPool

	mu    sync.Mutex
	hits  []H2Message
	conns []net.Conn
	// accepted counts every accepted connection (conns is cleared on
	// close).
	accepted int
	closed   bool
	notify   chan struct{}
	wg       sync.WaitGroup

	// respond, when set (setRespond, guarded by mu), picks the response
	// for each decoded request instead of response.
	respond func(req H2Message) H2Message

	// script, when set (setScript, guarded by mu), drives each
	// connection instead of the read-all-then-answer loop.
	script h2ConnScript
}

// h2ConnScript runs one upstream connection after the preface and
// SETTINGS: it reads and writes frames on fr (one HPACK encoder enc / hb
// and stream decoder dec per connection) and returns the request stream
// it decoded once that stream ended.
type h2ConnScript func(fr *http2.Framer, enc *hpack.Encoder, hb *bytes.Buffer, dec *h2StreamDecoder) (H2Message, error)

// startDifferentialH2Upstream listens on loopback; t.Cleanup closes the
// listener and every connection and joins every goroutine.
func startDifferentialH2Upstream(t *testing.T, response H2Message) *differentialH2Upstream {
	t.Helper()
	leaf, err := newSelfSignedLeaf("localhost", "127.0.0.1")
	if err != nil {
		t.Fatalf("mcptest: differential h2 upstream cert: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("mcptest: differential h2 upstream listen: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		_ = ln.Close()
		t.Fatalf("mcptest: differential h2 upstream cert parse: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leafCert)
	return runDifferentialH2Upstream(t, ln, response, roots)
}

// startDifferentialH2CUpstream is startDifferentialH2Upstream on a
// cleartext listener: the upstream speaks h2c with prior knowledge
// (RFC 9113 §3.3) and roots is nil.
func startDifferentialH2CUpstream(t *testing.T, response H2Message) *differentialH2Upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mcptest: differential h2c upstream listen: %v", err)
	}
	return runDifferentialH2Upstream(t, ln, response, nil)
}

func runDifferentialH2Upstream(t *testing.T, ln net.Listener, response H2Message, roots *x509.CertPool) *differentialH2Upstream {
	t.Helper()
	u := &differentialH2Upstream{ln: ln, response: response, roots: roots, notify: make(chan struct{}, 1)}
	t.Cleanup(u.close)
	u.wg.Add(1)
	go u.acceptLoop()
	return u
}

func (u *differentialH2Upstream) addr() string { return u.ln.Addr().String() }

func (u *differentialH2Upstream) acceptLoop() {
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
		u.conns = append(u.conns, c)
		u.accepted++
		u.wg.Add(1)
		u.mu.Unlock()
		go u.serve(c)
	}
}

// serve runs one connection until a read error (EOF, deadline, GOAWAY or
// close on cleanup). One HPACK encoder per connection, shared by its
// streams: the first response block decodes on its own, later ones may
// reference the dynamic table earlier responses filled.
func (u *differentialH2Upstream) serve(c net.Conn) {
	defer u.wg.Done()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(h2ConnDeadline))
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(c, c)
	if err := fr.WriteSettings(); err != nil {
		return
	}
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	dec := newH2StreamDecoder()
	u.mu.Lock()
	script := u.script
	u.mu.Unlock()
	if script != nil {
		u.serveScripted(fr, enc, &hb, dec, script)
		return
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		if handled, ok := answerH2Control(fr, f); handled {
			if !ok {
				return
			}
			continue
		}
		id, done, err := dec.feed(f)
		if err != nil {
			return
		}
		if !done || id == 0 {
			continue
		}
		resp := u.recordHit(dec.message(id))
		if err := writeH2Message(fr, enc, &hb, id, resp); err != nil {
			return
		}
	}
}

// serveScripted runs script on the connection, records the request it
// returns, then keeps the connection open (answering control frames)
// until a read error, as serve does.
func (u *differentialH2Upstream) serveScripted(fr *http2.Framer, enc *hpack.Encoder, hb *bytes.Buffer, dec *h2StreamDecoder, script h2ConnScript) {
	req, err := script(fr, enc, hb, dec)
	if err != nil {
		return
	}
	u.recordHit(req)
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		if _, ok := answerH2Control(fr, f); !ok {
			return
		}
	}
}

// recordHit appends req to the hits, wakes waitHit, and returns the
// response to answer it with.
func (u *differentialH2Upstream) recordHit(req H2Message) H2Message {
	u.mu.Lock()
	u.hits = append(u.hits, req)
	resp := u.response
	if u.respond != nil {
		resp = u.respond(req)
	}
	u.mu.Unlock()
	select {
	case u.notify <- struct{}{}:
	default:
	}
	return resp
}

// answerH2Control handles connection-level frames: it ACKs SETTINGS and
// answers PING. handled reports that f was such a frame (or one to
// ignore); ok is false when the connection should end (GOAWAY or a write
// error).
func answerH2Control(fr *http2.Framer, f http2.Frame) (handled, ok bool) {
	switch f := f.(type) {
	case *http2.SettingsFrame:
		if !f.IsAck() {
			return true, fr.WriteSettingsAck() == nil
		}
		return true, true
	case *http2.PingFrame:
		if !f.IsAck() {
			return true, fr.WritePing(true, f.Data) == nil
		}
		return true, true
	case *http2.WindowUpdateFrame, *http2.PriorityFrame:
		return true, true
	case *http2.GoAwayFrame:
		return true, false
	}
	return false, true
}

// waitHit returns the n-th (1-based) request stream the upstream decoded.
func (u *differentialH2Upstream) waitHit(n int, timeout time.Duration) (H2Message, error) {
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
			return H2Message{}, fmt.Errorf("h2 upstream decoded %d requests within %v, want at least %d", got, timeout, n)
		}
	}
}

// setRespond makes the upstream answer each request with respond(req).
func (u *differentialH2Upstream) setRespond(respond func(req H2Message) H2Message) {
	u.mu.Lock()
	u.respond = respond
	u.mu.Unlock()
}

// setScript makes the upstream run script on every connection.
func (u *differentialH2Upstream) setScript(script h2ConnScript) {
	u.mu.Lock()
	u.script = script
	u.mu.Unlock()
}

// connCount is how many connections the upstream accepted.
func (u *differentialH2Upstream) connCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.accepted
}

func (u *differentialH2Upstream) hitCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.hits)
}

func (u *differentialH2Upstream) close() {
	u.mu.Lock()
	u.closed = true
	conns := u.conns
	u.conns = nil
	u.mu.Unlock()
	_ = u.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	u.wg.Wait()
}
