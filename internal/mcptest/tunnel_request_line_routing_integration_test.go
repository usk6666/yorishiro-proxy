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
		// RFC 9112 §3 whitespace in the request line (USK-1544).
		{"HTAB after method", func(h string) string { return head("POST\t/x HTTP/1.1", h) }},
		{"leading SP", func(h string) string { return head(" POST /x HTTP/1.1", h) }},
		{"leading HTAB", func(h string) string { return head("\tPOST /x HTTP/1.1", h) }},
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
		name string
		// first, when set, is an allowed request sent before chunks on
		// the same connection (keep-alive).
		first  func(host string) string
		chunks func(host string) []string
	}
	deniedLine := func(line string) func(string) []string {
		return func(h string) []string { return []string{line + "\r\nHost: " + h + "\r\n\r\n"} }
	}
	requests := []request{
		{name: "unlisted method", chunks: func(h string) []string {
			return []string{"PROPFIND /admin/x HTTP/1.1\r\nHost: " + h + "\r\n\r\n"}
		}},
		{name: "CRLF before request line", chunks: func(h string) []string {
			return []string{"\r\nGET /admin/x HTTP/1.1\r\nHost: " + h + "\r\n\r\n"}
		}},
		// RFC 9112 §3 whitespace in the request line (USK-1544).
		{name: "HTAB after method", chunks: deniedLine("GET\t/admin/x HTTP/1.1")},
		{name: "leading SP", chunks: deniedLine(" GET /admin/x HTTP/1.1")},
		{name: "leading HTAB", chunks: deniedLine("\tGET /admin/x HTTP/1.1")},
		{name: "doubled SP", chunks: deniedLine("GET  /admin/x HTTP/1.1")},
		{
			name:   "HTAB line on a keep-alive second request",
			first:  func(h string) string { return "GET /ok HTTP/1.1\r\nHost: " + h + "\r\n\r\n" },
			chunks: deniedLine("GET\t/admin/x HTTP/1.1"),
		},
	}
	for _, entry := range reqLineEntries {
		rs := requests
		if entry == reqLineEntryCONNECT {
			rs = append(rs, request{name: "first line in two writes", chunks: func(h string) []string {
				return []string{"PROP", "FIND /admin/x HTTP/1.1\r\nHost: " + h + "\r\n\r\n"}
			}}, request{name: "method and HTAB in two writes", chunks: func(h string) []string {
				return []string{"GET", "\t/admin/x HTTP/1.1\r\nHost: " + h + "\r\n\r\n"}
			}})
		}
		for _, rq := range rs {
			t.Run(entry+"/"+rq.name, func(t *testing.T) {
				up := startReqLineUpstream(t, entry == reqLineEntryNoALPNTLS)
				h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: leadingEmptyLinesDenyConfig})
				c := openReqLineEntry(t, h, entry, up)

				if rq.first != nil {
					if code, _, err := reqLineRoundTrip(t, c, rq.first(up.addr)); err != nil || code != http.StatusOK {
						t.Fatalf("first request = %d (err %v), want 200", code, err)
					}
				}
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
		// HTAB-separated line protocol commands (USK-1544).
		{"connect/redis inline with HTAB", mcptest.DifferentialRawEntryCONNECT, false, "SET\tk\tv\r\n", "+OK\r\n"},
		{"socks5/memcached with HTAB", mcptest.DifferentialRawEntrySOCKS5, false, "get\tfoo\r\n", "END\r\n"},
		{"connect tls no ALPN/redis inline with HTAB", mcptest.DifferentialRawEntryCONNECT, true, "SET\tk\tv\r\n", "+OK\r\n"},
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

// TestE2E_TunnelRequestLineRouting_WhitespaceFaithful is the oracle check
// (byte equality, HTTP/1.x) for an allowed request whose request line is
// split by HTAB (USK-1544): the upstream receives the bytes the client
// sent, the client receives the bytes the upstream sent, and the flow
// records the request as an http Stream with the parts a lenient server
// reads, the wire bytes as sent, and the RequestLineWhitespace anomaly.
func TestE2E_TunnelRequestLineRouting_WhitespaceFaithful(t *testing.T) {
	for _, entry := range reqLineEntries {
		t.Run(entry, func(t *testing.T) {
			up := startReqLineUpstream(t, entry == reqLineEntryNoALPNTLS)
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: leadingEmptyLinesDenyConfig})
			c := openReqLineEntry(t, h, entry, up)

			sent := "GET\t/ok\tHTTP/1.1\r\nHost: " + up.addr + "\r\nX-Case:  kept\r\n\r\n"
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(c, sent); err != nil {
				t.Fatalf("write request: %v", err)
			}
			var clientGot bytes.Buffer
			resp, err := http.ReadResponse(bufio.NewReader(io.TeeReader(c, &clientGot)), nil)
			if err != nil {
				t.Fatalf("read response: %v (read %q, upstream got %q)", err, clientGot.String(), up.received())
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			_ = c.SetDeadline(time.Time{})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if clientGot.String() != reqLineUpstreamAnswer {
				t.Errorf("client received %q, want the upstream's %q", clientGot.String(), reqLineUpstreamAnswer)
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
				t.Fatalf("no complete http Stream within 10s (http: %v, raw: %d)", queryHTTPFlows(t, h, nil), len(queryRawFlows(t, h, nil)))
			}
			if raw := queryRawFlows(t, h, nil); len(raw) != 0 {
				t.Errorf("%d raw Streams recorded, want 0", len(raw))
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
			if raw := decodeB64Field(t, detail, "raw_response"); raw != reqLineUpstreamAnswer {
				t.Errorf("recorded raw_response = %q, want %q", raw, reqLineUpstreamAnswer)
			}
			found := false
			anomalies, _ := detail["anomalies"].([]any)
			for _, a := range anomalies {
				if m, ok := a.(map[string]any); ok && m["type"] == "RequestLineWhitespace" {
					found = true
				}
			}
			if !found {
				t.Errorf("recorded anomalies = %v, want RequestLineWhitespace", anomalies)
			}
		})
	}
}
