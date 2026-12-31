//go:build e2e && !e2e_smoke

// USK-1541: RFC 9112 §2.2 lets a server ignore empty lines (CRLF) received
// before a request line, and common servers skip any CR / LF bytes there.
// The proxy must read the request line behind them the same way, so the
// target scope judges and the flow records the request the upstream acts
// on. These tests drive the production listener through CONNECT + TLS MITM
// with requests that start with CR / LF bytes.
package mcptest_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// leadingEmptyLinesDenyConfig allows 127.0.0.1 and denies its /admin
// prefix.
const leadingEmptyLinesDenyConfig = `{"target_scope_policy":{"allows":[{"hostname":"127.0.0.1"}],"denies":[{"hostname":"127.0.0.1","path_prefix":"/admin"}]}}`

// leadingEmptyLinesResponse is what crlfTolerantTLSUpstream answers to
// every request.
const leadingEmptyLinesResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

// crlfTolerantTLSUpstream is an invented TLS HTTP/1.1 upstream that, like
// nginx, skips CR / LF bytes before a request line (RFC 9112 §2.2). It
// reads bodiless requests (head up to the empty line), answers each with
// leadingEmptyLinesResponse, and records every plaintext byte it receives.
type crlfTolerantTLSUpstream struct {
	addr string
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (u *crlfTolerantTLSUpstream) received() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.buf.String()
}

func (u *crlfTolerantTLSUpstream) record(b []byte) {
	u.mu.Lock()
	u.buf.Write(b)
	u.mu.Unlock()
}

func startCRLFTolerantTLSUpstream(t *testing.T) *crlfTolerantTLSUpstream {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.StartTLS() // only for its certificate
	cert := srv.TLS.Certificates
	srv.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	u := &crlfTolerantTLSUpstream{addr: ln.Addr().String()}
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

func (u *crlfTolerantTLSUpstream) serve(c net.Conn) {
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
		for {
			s, err := br.ReadString('\n')
			u.record([]byte(s))
			if err != nil {
				return
			}
			if s == "\r\n" || s == "\n" {
				break
			}
		}
		if _, err := io.WriteString(c, leadingEmptyLinesResponse); err != nil {
			return
		}
	}
}

// mitmTunnel opens a CONNECT tunnel to target and runs a client TLS
// handshake over it offering alpn (nil: no ALPN extension).
func mitmTunnel(t *testing.T, proxyAddr, target string, alpn []string) *liveTLSConn {
	t.Helper()
	raw, err := dialCONNECTTunnel(proxyAddr, target)
	if err != nil {
		t.Fatalf("CONNECT: %v", err)
	}
	if alpn == nil {
		return clientTLSOver(t, raw)
	}
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1", NextProtos: alpn}) //nolint:gosec
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		t.Fatalf("client TLS handshake: %v", err)
	}
	_ = tc.SetDeadline(time.Time{})
	t.Cleanup(func() { _ = tc.Close() })
	return &liveTLSConn{Conn: tc, br: bufio.NewReader(tc)}
}

// sendTunnelRequest writes req verbatim on c and reads one response. It
// returns the status, the Server header, and the response bytes as read.
func sendTunnelRequest(t *testing.T, c *liveTLSConn, req string) (int, string, string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatalf("write request: %v", err)
	}
	var got bytes.Buffer
	resp, err := http.ReadResponse(bufio.NewReader(io.TeeReader(c.br, &got)), nil)
	if err != nil {
		t.Fatalf("read response: %v (read %q)", err, got.String())
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Server"), got.String()
}

// assertDeniedPathNotForwarded checks the proxy answered 403 itself, the
// upstream never received the denied path, and the block was recorded.
func assertDeniedPathNotForwarded(t *testing.T, h *mcptest.Harness, up *crlfTolerantTLSUpstream, code int, server string) {
	t.Helper()
	if code != http.StatusForbidden || server != "yorishiro-proxy" {
		t.Errorf("response = %d (Server %q), want the proxy's 403", code, server)
	}
	if got := up.received(); strings.Contains(got, "/admin") {
		t.Errorf("upstream received the denied path: %q", got)
	}
	waitBlockedHTTPStreams(t, h, 1)
}

func TestE2E_LeadingEmptyLines_FirstRequestDeniedPath(t *testing.T) {
	up := startCRLFTolerantTLSUpstream(t)
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: leadingEmptyLinesDenyConfig})
	proxyAddr := startProxyWithPassthrough(t, h)

	c := mitmTunnel(t, proxyAddr, up.addr, []string{"http/1.1"})
	code, server, _ := sendTunnelRequest(t, c, "\r\nGET /admin/x HTTP/1.1\r\nHost: "+up.addr+"\r\n\r\n")
	assertDeniedPathNotForwarded(t, h, up, code, server)
}

func TestE2E_LeadingEmptyLines_SecondRequestDeniedPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		alpn []string
	}{
		{name: "ALPN http/1.1", alpn: []string{"http/1.1"}},
		{name: "no ALPN", alpn: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := startCRLFTolerantTLSUpstream(t)
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: leadingEmptyLinesDenyConfig})
			proxyAddr := startProxyWithPassthrough(t, h)

			c := mitmTunnel(t, proxyAddr, up.addr, tc.alpn)
			if code, _, _ := sendTunnelRequest(t, c, "GET /ok HTTP/1.1\r\nHost: "+up.addr+"\r\n\r\n"); code != http.StatusOK {
				t.Fatalf("GET /ok = %d, want 200", code)
			}
			code, server, _ := sendTunnelRequest(t, c, "\r\nGET /admin/x HTTP/1.1\r\nHost: "+up.addr+"\r\n\r\n")
			assertDeniedPathNotForwarded(t, h, up, code, server)
		})
	}
}

// TestE2E_LeadingEmptyLines_AllowedRequestFaithful is the oracle check
// (byte equality, HTTP/1.x) for an allowed request that starts with CRLF:
// the upstream receives the bytes the client sent, the client receives
// the bytes the upstream sent, and the flow records both as sent along
// with the request line behind the CRLF and the LeadingEmptyLines anomaly.
func TestE2E_LeadingEmptyLines_AllowedRequestFaithful(t *testing.T) {
	up := startCRLFTolerantTLSUpstream(t)
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: leadingEmptyLinesDenyConfig})
	proxyAddr := startProxyWithPassthrough(t, h)

	c := mitmTunnel(t, proxyAddr, up.addr, []string{"http/1.1"})
	sent := "\r\nGET /ok HTTP/1.1\r\nHost: " + up.addr + "\r\nX-Case:  kept\r\n\r\n"
	code, _, clientGot := sendTunnelRequest(t, c, sent)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if clientGot != leadingEmptyLinesResponse {
		t.Errorf("client received %q, want the upstream's %q", clientGot, leadingEmptyLinesResponse)
	}
	if got := up.received(); got != sent {
		t.Errorf("upstream received %q, want the client's bytes %q", got, sent)
	}

	var flow map[string]any
	deadline := time.Now().Add(10 * time.Second)
	for flow == nil && time.Now().Before(deadline) {
		if flows := queryHTTPFlows(t, h, map[string]any{"state": "complete"}); len(flows) == 1 {
			flow = flows[0]
		} else {
			time.Sleep(25 * time.Millisecond)
		}
	}
	if flow == nil {
		t.Fatalf("no complete http Stream within 10s (streams: %v)", queryHTTPFlows(t, h, nil))
	}
	id, _ := flow["id"].(string)
	detail := pollFlowDetail(t, h, id, "raw_request", "raw_response").Decoded
	if m, _ := detail["method"].(string); m != "GET" {
		t.Errorf("recorded method = %q, want GET", m)
	}
	if u, _ := detail["url"].(string); !strings.HasSuffix(u, "/ok") {
		t.Errorf("recorded url = %q, want it to end with /ok", u)
	}
	if raw := decodeB64Field(t, detail, "raw_request"); raw != sent {
		t.Errorf("recorded raw_request = %q, want %q", raw, sent)
	}
	if raw := decodeB64Field(t, detail, "raw_response"); raw != leadingEmptyLinesResponse {
		t.Errorf("recorded raw_response = %q, want %q", raw, leadingEmptyLinesResponse)
	}
	found := false
	anomalies, _ := detail["anomalies"].([]any)
	for _, a := range anomalies {
		if m, ok := a.(map[string]any); ok && m["type"] == "LeadingEmptyLines" {
			found = true
		}
	}
	if !found {
		t.Errorf("recorded anomalies = %v, want LeadingEmptyLines", anomalies)
	}
}
