//go:build e2e && !e2e_smoke

// USK-1535: routing of request lines inside tunnels. Plaintext CONNECT /
// SOCKS5 / tcp_forwards auto streams and the decrypted stream of a no-ALPN
// TLS MITM share one rule: CR / LF bytes before the request line are
// skipped (RFC 9112 §2.2), and any RFC 9110 method token followed by a
// request line that names an HTTP version goes to the HTTP/1.x Layer, so
// the HTTP pipeline (Safety Input Filter, target scope paths) sees it.
// Other line protocols keep the raw relay.
package mcptest_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// Entry points a client reaches the upstream through.
const (
	reqLineEntryCONNECT    = "connect"
	reqLineEntrySOCKS5     = "socks5"
	reqLineEntryForward    = "tcp_forwards_auto"
	reqLineEntryNoALPNTLS  = "connect_tls_no_alpn"
	reqLineUpstreamAnswer  = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	reqLineDestructiveBody = "DROP TABLE users"
)

var reqLineEntries = []string{reqLineEntryCONNECT, reqLineEntrySOCKS5, reqLineEntryForward, reqLineEntryNoALPNTLS}

// reqLineUpstream is an invented HTTP/1.1 upstream (plaintext, or TLS
// with no ALPN) that, like nginx, skips CR / LF bytes before a request
// line, reads a Content-Length body, answers reqLineUpstreamAnswer to
// every request, and records every (decrypted) byte it receives.
type reqLineUpstream struct {
	addr string
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (u *reqLineUpstream) received() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.buf.String()
}

func (u *reqLineUpstream) record(b []byte) {
	u.mu.Lock()
	u.buf.Write(b)
	u.mu.Unlock()
}

func startReqLineUpstream(t *testing.T, useTLS bool) *reqLineUpstream {
	t.Helper()
	var ln net.Listener
	var err error
	if useTLS {
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.StartTLS() // only for its certificate
		cert := srv.TLS.Certificates
		srv.Close()
		ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert})
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	u := &reqLineUpstream{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go u.serve(c)
		}
	}()
	return u
}

func (u *reqLineUpstream) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	for {
		for {
			b, err := br.Peek(1)
			if err != nil {
				return
			}
			if b[0] != '\r' && b[0] != '\n' {
				break
			}
			_, _ = br.Discard(1)
			u.record(b[:1])
		}
		length := 0
		for {
			s, err := br.ReadString('\n')
			u.record([]byte(s))
			if err != nil {
				return
			}
			if s == "\r\n" || s == "\n" {
				break
			}
			if name, value, ok := strings.Cut(s, ":"); ok && strings.EqualFold(name, "Content-Length") {
				length, _ = strconv.Atoi(strings.TrimSpace(value))
			}
		}
		if length > 0 {
			body := make([]byte, length)
			n, err := io.ReadFull(br, body)
			u.record(body[:n])
			if err != nil {
				return
			}
		}
		if _, err := io.WriteString(c, reqLineUpstreamAnswer); err != nil {
			return
		}
	}
}

// openReqLineEntry starts the proxy on h for entry and returns a client
// connection that reaches up through it.
func openReqLineEntry(t *testing.T, h *mcptest.Harness, entry string, up *reqLineUpstream) net.Conn {
	t.Helper()
	switch entry {
	case reqLineEntryForward:
		fwd := startForwards(t, h, nil, map[string]any{"target": up.addr, "protocol": "auto"})[0]
		c, err := net.DialTimeout("tcp", fwd, 5*time.Second)
		if err != nil {
			t.Fatalf("dial forward: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	case reqLineEntryNoALPNTLS:
		proxyAddr := startProxyWithPassthrough(t, h)
		raw := openServerFirstTunnel(t, mcptest.DifferentialRawEntryCONNECT, proxyAddr, up.addr)
		tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"}) //nolint:gosec // proxy's ephemeral MITM CA
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("client TLS handshake: %v", err)
		}
		_ = tc.SetDeadline(time.Time{})
		if p := tc.ConnectionState().NegotiatedProtocol; p != "" {
			t.Fatalf("negotiated ALPN %q, want none", p)
		}
		return tc
	default:
		proxyAddr := startProxyWithPassthrough(t, h)
		return openServerFirstTunnel(t, entry, proxyAddr, up.addr)
	}
}

// reqLineRoundTrip writes chunks on c (50 ms apart) and reads one
// response. err is non-nil when no response could be read.
func reqLineRoundTrip(t *testing.T, c net.Conn, chunks ...string) (code int, server string, err error) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	for i, ch := range chunks {
		if i > 0 {
			time.Sleep(50 * time.Millisecond)
		}
		if _, werr := io.WriteString(c, ch); werr != nil {
			t.Fatalf("write request: %v", werr)
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, "", err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Server"), nil
}

// waitHTTPStreamsBlockedBy waits until exactly n http Streams are recorded
// with blocked_by=by.
func waitHTTPStreamsBlockedBy(t *testing.T, h *mcptest.Harness, by string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		flows := queryHTTPFlows(t, h, map[string]any{"blocked_by": by})
		if len(flows) == n {
			return
		}
		if len(flows) > n || time.Now().After(deadline) {
			t.Fatalf("%d http Streams with blocked_by=%s, want %d (raw Streams: %d)", len(flows), by, n, len(queryRawFlows(t, h, nil)))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestE2E_TunnelRequestLineRouting_SafetyInput(t *testing.T) {
	head := func(requestLine, host string) string {
		return requestLine + "\r\nHost: " + host + "\r\nContent-Length: " + strconv.Itoa(len(reqLineDestructiveBody)) + "\r\n\r\n" + reqLineDestructiveBody
	}
	requests := []struct {
		name  string
		build func(host string) string
	}{
		{"unlisted method", func(h string) string { return head("PROPFIND /x HTTP/1.1", h) }},
		{"CRLF before request line", func(h string) string { return "\r\n" + head("POST /x HTTP/1.1", h) }},
		{"40-char method", func(h string) string { return head(strings.Repeat("M", 40)+" /x HTTP/1.1", h) }},
	}
	for _, entry := range reqLineEntries {
		for _, rq := range requests {
			t.Run(entry+"/"+rq.name, func(t *testing.T) {
				up := startReqLineUpstream(t, entry == reqLineEntryNoALPNTLS)
				h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: safetyFilterDestructiveSQLConfig})
				c := openReqLineEntry(t, h, entry, up)

				code, server, err := reqLineRoundTrip(t, c, rq.build(up.addr))
				if err == nil && code == http.StatusOK {
					t.Errorf("response = %d (Server %q), want the request blocked", code, server)
				}
				if got := up.received(); strings.Contains(got, reqLineDestructiveBody) {
					t.Errorf("upstream received the blocked body: %q", got)
				}
				waitHTTPStreamsBlockedBy(t, h, "safety_filter", 1)
				if raw := queryRawFlows(t, h, nil); len(raw) != 0 {
					t.Errorf("%d raw Streams recorded, want 0", len(raw))
				}
			})
		}
	}
}

func TestE2E_TunnelRequestLineRouting_PathPrefixDeny(t *testing.T) {
	type request struct {
		name   string
		chunks func(host string) []string
	}
	requests := []request{
		{"unlisted method", func(h string) []string {
			return []string{"PROPFIND /admin/x HTTP/1.1\r\nHost: " + h + "\r\n\r\n"}
		}},
		{"CRLF before request line", func(h string) []string {
			return []string{"\r\nGET /admin/x HTTP/1.1\r\nHost: " + h + "\r\n\r\n"}
		}},
	}
	for _, entry := range reqLineEntries {
		rs := requests
		if entry == reqLineEntryCONNECT {
			rs = append(rs, request{"first line in two writes", func(h string) []string {
				return []string{"PROP", "FIND /admin/x HTTP/1.1\r\nHost: " + h + "\r\n\r\n"}
			}})
		}
		for _, rq := range rs {
			t.Run(entry+"/"+rq.name, func(t *testing.T) {
				up := startReqLineUpstream(t, entry == reqLineEntryNoALPNTLS)
				h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: leadingEmptyLinesDenyConfig})
				c := openReqLineEntry(t, h, entry, up)

				code, server, err := reqLineRoundTrip(t, c, rq.chunks(up.addr)...)
				if err != nil || code != http.StatusForbidden || server != "yorishiro-proxy" {
					t.Errorf("response = %d (Server %q, err %v), want the proxy's 403", code, server, err)
				}
				if got := up.received(); strings.Contains(got, "/admin") {
					t.Errorf("upstream received the denied path: %q", got)
				}
				waitBlockedHTTPStreams(t, h, 1)
			})
		}
	}
}

// TestE2E_TunnelRequestLineRouting_LineProtocolsStayRaw: first lines of
// non-HTTP line protocols are relayed and recorded byte for byte as raw.
func TestE2E_TunnelRequestLineRouting_LineProtocolsStayRaw(t *testing.T) {
	cases := []struct {
		name     string
		entry    string
		innerTLS bool
		client   string
		upstream string
	}{
		{"connect/ssh identification", mcptest.DifferentialRawEntryCONNECT, false, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", "SSH-2.0-OpenSSH_9.6 srv\r\n"},
		{"socks5/redis inline", mcptest.DifferentialRawEntrySOCKS5, false, "SET k v\r\n", "+OK\r\n"},
		{"connect tls no ALPN/irc", mcptest.DifferentialRawEntryCONNECT, true, "NICK x\r\n", ":srv 001 x :hi\r\n"},
		{"connect tls no ALPN/memcached", mcptest.DifferentialRawEntryCONNECT, true, "get foo\r\n", "END\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
			h.AssertDifferentialRaw(t, mcptest.DifferentialRawSpec{
				Entry:    tc.entry,
				InnerTLS: tc.innerTLS,
				Steps:    []mcptest.DifferentialRawStep{{ClientSends: []byte(tc.client), UpstreamSends: []byte(tc.upstream)}},
			})
		})
	}

	t.Run("tcp_forwards auto/ssh identification", func(t *testing.T) {
		const sent = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n"
		up := startReqLineUpstream(t, false)
		h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
		c := openReqLineEntry(t, h, reqLineEntryForward, up)
		if _, err := io.WriteString(c, sent); err != nil {
			t.Fatalf("write: %v", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for up.received() != sent && time.Now().Before(deadline) {
			time.Sleep(25 * time.Millisecond)
		}
		if got := up.received(); got != sent {
			t.Fatalf("upstream received %q, want %q", got, sent)
		}
		waitRawFlows(t, h, nil, nil, 5*time.Second, "tcp_forwards auto line protocol")
		if n := len(queryHTTPFlows(t, h, nil)); n != 0 {
			t.Errorf("%d http Streams recorded, want 0", n)
		}
	})
}
