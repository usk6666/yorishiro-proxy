//go:build e2e

package proxybuild_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	gohttp "net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/cert"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
)

// USK-1504: a client that CONNECTs to a further upstream proxy through
// one of yorishiro's HTTP/1 relay paths must get a byte tunnel once that
// proxy answers 2xx. The fixtures below are a fake upstream proxy (it
// answers the CONNECT itself and then serves the tunnel) and the client
// side of a TLS session carried inside the tunnel.

// tunnelProxyOpts selects how a fakeTunnelProxy behaves.
type tunnelProxyOpts struct {
	// outerTLS makes it an HTTPS proxy: TLS with its own cert first.
	outerTLS bool
	// requireAuth answers 407 (keep-alive) until a CONNECT carries
	// Proxy-Authorization.
	requireAuth bool
	// status is the success status line (default "200 Connection Established").
	status string
	// replyHeaders are extra header lines ("Name: v\r\n") on the 2xx.
	replyHeaders string
	// banner is written after the 2xx head, in the same write unless
	// bannerSeparate.
	banner         string
	bannerSeparate bool
	// lineEcho answers each tunnel line with "ok <line>" until "QUIT"
	// instead of serving TLS.
	lineEcho bool
	// beforeReply runs after the CONNECT head is read and before the 2xx.
	beforeReply func()
}

// fakeTunnelProxy is an upstream HTTP proxy. After a 2xx to CONNECT it
// serves, inside the tunnel, either a line echo or TLS (cert from its own
// CA, so a client trusting only that CA proves the tunnel was not MITM'd)
// carrying HTTP/1.1 answered by serveHTTPS.
type fakeTunnelProxy struct {
	*tcpTestServer
	ca     *cert.CA
	mu     sync.Mutex
	heads  []string
	lines  []string
	tunnel *tapConn // the tunnel leg after the 2xx head (last connection)
}

func newFakeTunnelProxy(t *testing.T, o tunnelProxyOpts) *fakeTunnelProxy {
	t.Helper()
	ca := &cert.CA{}
	if err := ca.Generate(); err != nil {
		t.Fatalf("fake proxy CA: %v", err)
	}
	iss := cert.NewIssuer(ca)
	tlsCfg := &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := h.ServerName
			if name == "" {
				name = "proxy.test"
			}
			return iss.GetCertificate(name)
		},
	}
	status := o.status
	if status == "" {
		status = "200 Connection Established"
	}
	fp := &fakeTunnelProxy{ca: ca}
	fp.tcpTestServer = newTCPTestServer(t, "tcp4", "127.0.0.1:0", func(c net.Conn) {
		var conn net.Conn = c
		if o.outerTLS {
			tc := tls.Server(c, tlsCfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			conn = tc
		}
		br := bufio.NewReader(conn)
		for {
			head, err := readTunnelHead(br)
			if err != nil {
				return
			}
			fp.mu.Lock()
			fp.heads = append(fp.heads, head)
			fp.mu.Unlock()
			if o.requireAuth && !strings.Contains(strings.ToLower(head), "\r\nproxy-authorization:") {
				_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"t\"\r\nContent-Length: 0\r\n\r\n")
				continue
			}
			break
		}
		if o.beforeReply != nil {
			o.beforeReply()
		}
		reply := "HTTP/1.1 " + status + "\r\n" + o.replyHeaders + "\r\n"
		if o.banner != "" && !o.bannerSeparate {
			reply += o.banner
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
		// Everything past the 2xx head is tunnel payload; tap records it
		// (a banner sharing the head's write included).
		tap := &tapConn{Conn: conn, r: br}
		if o.banner != "" && !o.bannerSeparate {
			tap.noteSent(o.banner)
		}
		fp.mu.Lock()
		fp.tunnel = tap
		fp.mu.Unlock()
		if o.banner != "" && o.bannerSeparate {
			time.Sleep(50 * time.Millisecond)
			if _, err := io.WriteString(tap, o.banner); err != nil {
				return
			}
		}
		if o.lineEcho {
			lr := bufio.NewReader(tap)
			for {
				line, err := lr.ReadString('\n')
				if err != nil {
					return
				}
				fp.mu.Lock()
				fp.lines = append(fp.lines, line)
				fp.mu.Unlock()
				fmt.Fprintf(tap, "ok %s", line)
				if strings.TrimSpace(line) == "QUIT" {
					return
				}
			}
		}
		inner := tls.Server(tap, tlsCfg)
		if err := inner.Handshake(); err != nil {
			return
		}
		serveHTTPS(inner)
	})
	return fp
}

func (fp *fakeTunnelProxy) seenHeads() []string {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return append([]string(nil), fp.heads...)
}

func (fp *fakeTunnelProxy) seenLines() []string {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return append([]string(nil), fp.lines...)
}

// tunnelBytes returns what the fake proxy read from and wrote into the
// tunnel (after the 2xx head) on its last tunnel connection.
func (fp *fakeTunnelProxy) tunnelBytes() (received, sent []byte) {
	fp.mu.Lock()
	tap := fp.tunnel
	fp.mu.Unlock()
	if tap == nil {
		return nil, nil
	}
	return tap.bytes()
}

func (fp *fakeTunnelProxy) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(fp.ca.Certificate())
	return pool
}

// readTunnelHead reads one request head up to and including the blank line.
func readTunnelHead(br *bufio.Reader) (string, error) {
	var head strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		head.WriteString(line)
		if line == "\r\n" {
			return head.String(), nil
		}
	}
}

// bufConn reads through r (a bufio.Reader that may hold bytes already
// read off Conn) and writes to Conn.
type bufConn struct {
	net.Conn
	r io.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// tapConn reads through r and writes to Conn like bufConn, keeping a copy
// of every byte read and written.
type tapConn struct {
	net.Conn
	r       io.Reader
	mu      sync.Mutex
	in, out bytes.Buffer
}

func (c *tapConn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.mu.Lock()
	c.in.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

func (c *tapConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.out.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

// noteSent records s as written without writing it (it went out in an
// earlier write on the underlying conn).
func (c *tapConn) noteSent(s string) {
	c.mu.Lock()
	c.out.WriteString(s)
	c.mu.Unlock()
}

// bytes returns copies of everything read and written so far.
func (c *tapConn) bytes() (in, out []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.in.Bytes()), bytes.Clone(c.out.Bytes())
}

// sendConnect writes a CONNECT for target (with extra header lines) and
// reads the answer as a CONNECT response (a 2xx has no body).
func sendConnect(t *testing.T, c net.Conn, br *bufio.Reader, target, extra string) *gohttp.Response {
	t.Helper()
	if _, err := io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\n"+extra+"\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	resp, err := gohttp.ReadResponse(br, &gohttp.Request{Method: gohttp.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	return resp
}

// innerTLSGet runs TLS (trusting only the fake proxy's CA) through the
// tunnel on c/br and returns the body of one GET /inner.
func innerTLSGet(t *testing.T, c net.Conn, br *bufio.Reader, fp *fakeTunnelProxy, sni string) string {
	t.Helper()
	body, _ := innerTLSGetTap(t, c, br, fp, sni)
	return body
}

// innerTLSGetTap is innerTLSGet that also returns the client's tap of the
// tunnel: every byte it wrote into and read out of it.
func innerTLSGetTap(t *testing.T, c net.Conn, br *bufio.Reader, fp *fakeTunnelProxy, sni string) (string, *tapConn) {
	t.Helper()
	tap := &tapConn{Conn: c, r: br}
	tc := tls.Client(tap, &tls.Config{
		ServerName: sni,
		RootCAs:    fp.roots(),
		NextProtos: []string{"http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS through the tunnel: %v (the CONNECT 200 did not switch the connection to a byte tunnel)", err)
	}
	if !fp.issued(tc.ConnectionState().PeerCertificates[0]) {
		t.Fatal("inner TLS leaf not issued by the fake proxy's CA: the tunnel was MITM'd")
	}
	resp, body := httpsGet(t, tc, bufio.NewReader(tc), "/inner", sni, true)
	if resp.StatusCode != 200 {
		t.Fatalf("inner status = %d", resp.StatusCode)
	}
	return body, tap
}

// issued reports whether leaf was signed by the fake proxy's own CA.
func (fp *fakeTunnelProxy) issued(leaf *x509.Certificate) bool {
	return leaf.CheckSignatureFrom(fp.ca.Certificate()) == nil
}

// connectStream waits for the Stream whose send flow is the CONNECT to
// target and returns it with its flows once at least wantFlows exist.
func connectStream(t *testing.T, s *usk1181Store, target string, wantFlows int) (*flow.Stream, []*flow.Flow) {
	t.Helper()
	return waitStream(t, s, wantFlows, func(st *flow.Stream) bool {
		for _, f := range s.flowsOf(st.ID) {
			if f.Direction == "send" && f.Sequence == 0 && f.Method == "CONNECT" && strings.HasPrefix(string(f.RawBytes), "CONNECT "+target+" ") {
				return true
			}
		}
		return false
	})
}

// assertTunnelRecordedAsRaw checks the tunnel bytes went into the CONNECT
// Stream as raw chunks numbered from 2 (decision 6), the Stream was
// retagged raw, and no tunnel byte was recorded as an HTTP request.
func assertTunnelRecordedAsRaw(t *testing.T, s *usk1181Store, st *flow.Stream, sendPrefix []byte) {
	t.Helper()
	waitUpdate(t, s, st.ID, "protocol retag to raw", func(u flow.StreamUpdate) bool { return u.Protocol == "raw" })
	deadline := time.Now().Add(5 * time.Second)
	var fl []*flow.Flow
	for {
		fl = s.flowsOf(st.ID)
		var send, recv bool
		for _, f := range fl {
			if f.Sequence >= 2 && f.Direction == "send" {
				send = true
			}
			if f.Sequence >= 2 && f.Direction == "receive" {
				recv = true
			}
		}
		if send && recv {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no raw tunnel flows in both directions within 5s; flows=%d", len(fl))
		}
		time.Sleep(20 * time.Millisecond)
	}
	minSeq := map[string]*flow.Flow{}
	for _, f := range fl {
		if f.Sequence < 2 {
			continue
		}
		if f.Method != "" || f.StatusCode != 0 {
			t.Errorf("tunnel flow seq %d %s recorded as HTTP (method %q status %d)", f.Sequence, f.Direction, f.Method, f.StatusCode)
		}
		if cur, ok := minSeq[f.Direction]; !ok || f.Sequence < cur.Sequence {
			minSeq[f.Direction] = f
		}
	}
	for dir, f := range minSeq {
		if f.Sequence != 2 {
			t.Errorf("first %s tunnel flow Sequence = %d, want 2", dir, f.Sequence)
		}
	}
	if f := minSeq["send"]; f != nil && !bytes.HasPrefix(f.RawBytes, sendPrefix) {
		t.Errorf("first send tunnel chunk = %q, want prefix %q", trimForLog(f.RawBytes), sendPrefix)
	}
	for _, f := range fl {
		if f.Direction == "send" && f.Sequence == 0 && f.Method != "CONNECT" {
			t.Errorf("send flow seq 0 Method = %q, want CONNECT", f.Method)
		}
	}
}

// assertTunnelBytes is the USK-1468 byte-equality oracle for a tunnel:
// the recorded raw chunks (Sequence >= 2) of each direction, concatenated
// in Sequence order, must equal what the client sent and what it read,
// and those must equal what the fake proxy received and sent. Only the
// chunk boundaries may differ (TCP keeps none), so a dropped or
// duplicated chunk at a replay seam (the bufio remainder, a banner in the
// 2xx's write) fails here.
func assertTunnelBytes(t *testing.T, s *usk1181Store, st *flow.Stream, fp *fakeTunnelProxy, clientSent, clientRead []byte) {
	t.Helper()
	proxyReceived, proxySent := fp.tunnelBytes()
	if !bytes.Equal(proxyReceived, clientSent) {
		t.Errorf("upstream proxy received %d tunnel bytes, client sent %d (prefix %q vs %q)",
			len(proxyReceived), len(clientSent), trimForLog(proxyReceived), trimForLog(clientSent))
	}
	if !bytes.Equal(clientRead, proxySent) {
		t.Errorf("client read %d tunnel bytes, upstream proxy sent %d (prefix %q vs %q)",
			len(clientRead), len(proxySent), trimForLog(clientRead), trimForLog(proxySent))
	}
	concat := func(dir string) []byte {
		fl := s.flowsOf(st.ID)
		sort.SliceStable(fl, func(i, j int) bool { return fl[i].Sequence < fl[j].Sequence })
		var b []byte
		for _, f := range fl {
			if f.Direction == dir && f.Sequence >= 2 {
				b = append(b, f.RawBytes...)
			}
		}
		return b
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		send, recv := concat("send"), concat("receive")
		if bytes.Equal(send, clientSent) && bytes.Equal(recv, proxySent) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorded tunnel bytes differ: send %d bytes (want %d, the client's), receive %d bytes (want %d, the proxy's)",
				len(send), len(clientSent), len(recv), len(proxySent))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func trimForLog(b []byte) []byte {
	if len(b) > 32 {
		return b[:32]
	}
	return b
}

// T1 (smoke): on a transparent listener a plain-HTTP CONNECT to an
// upstream proxy becomes a byte tunnel on the 200: TLS inside it reaches
// the proxy's server unmodified, and the tunnel is recorded as raw on the
// CONNECT Stream.
func TestTransparent_ConnectTunnel_TLSThroughUpstreamProxy_Smoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fp := newFakeTunnelProxy(t, tunnelProxyOpts{})
	p := startTransparentProxy(t, ctx, fp.addr(), nil)

	c := p.dial(t)
	br := bufio.NewReader(c)
	resp := sendConnect(t, c, br, "inner.example:443", "Host: inner.example:443\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	got, tap := innerTLSGetTap(t, c, br, fp, "inner.example")
	if want := "tls host=inner.example path=/inner proto=HTTP/1.1"; got != want {
		t.Fatalf("inner body = %q, want %q", got, want)
	}
	if heads := fp.seenHeads(); len(heads) != 1 || !strings.HasPrefix(heads[0], "CONNECT inner.example:443 HTTP/1.1\r\n") {
		t.Fatalf("upstream proxy saw heads %q, want one CONNECT inner.example:443", heads)
	}
	_ = c.Close()

	st, _ := connectStream(t, p.store, "inner.example:443", 2)
	assertTunnelRecordedAsRaw(t, p.store, st, []byte{0x16, 0x03})
	clientRead, clientSent := tap.bytes()
	assertTunnelBytes(t, p.store, st, fp, clientSent, clientRead)
}
