//go:build e2e && !e2e_smoke

// USK-1533 exhaustive tier: a CONNECT / SOCKS5 tunnel to a service that
// speaks first (SMTP, FTP, IMAPS, ...) works with no config. A client
// that stays silent for 300 ms makes the proxy dial the upstream early;
// whichever side then speaks first picks the route. Inside TLS without
// ALPN the same rule runs on the decrypted bytes.
package mcptest_test

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

var serverFirstEntries = []string{mcptest.DifferentialRawEntryCONNECT, mcptest.DifferentialRawEntrySOCKS5}

// T1 / T2: a plaintext banner reaches a silent client through CONNECT and
// SOCKS5, the exchange that follows is relayed byte for byte, and both
// directions are recorded as one raw Stream.
func TestE2E_ServerFirstTunnel_PlaintextBanner(t *testing.T) {
	for _, entry := range serverFirstEntries {
		t.Run(entry, func(t *testing.T) {
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
			res := h.AssertDifferentialRaw(t, mcptest.DifferentialRawSpec{
				Entry: entry,
				Steps: []mcptest.DifferentialRawStep{
					{UpstreamSends: []byte("220 mail.example ESMTP ready\r\n")},
					{ClientSends: []byte("EHLO client.example\r\n"), UpstreamSends: []byte("250 mail.example\r\n")},
				},
			})
			if res.ReceiveChunks == 0 {
				t.Errorf("no receive chunk recorded for the banner")
			}
		})
	}
}

// T3: inside TLS with no ALPN, a server-first greeting and a client-first
// non-HTTP payload are both relayed and recorded as raw decrypted bytes.
// The harness keeps the default tls_fingerprint.
func TestE2E_ServerFirstTunnel_TLSNoALPN(t *testing.T) {
	scripts := map[string][]mcptest.DifferentialRawStep{
		"server-first": {
			{UpstreamSends: []byte("* OK IMAP4rev1 ready\r\n")},
			{ClientSends: []byte("a1 LOGOUT\r\n"), UpstreamSends: []byte("* BYE\r\na1 OK\r\n")},
		},
		"client-first-binary": {
			{ClientSends: []byte{0x00, 0x01, 0xfe, 'b', 'i', 'n'}, UpstreamSends: []byte{0x7f, 0x00, 'a', 'c', 'k'}},
		},
	}
	for _, entry := range serverFirstEntries {
		for name, steps := range scripts {
			t.Run(entry+"/"+name, func(t *testing.T) {
				h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
				h.AssertDifferentialRaw(t, mcptest.DifferentialRawSpec{Entry: entry, InnerTLS: true, Steps: steps})
			})
		}
	}
}

// countingListener counts accepted TCP connections.
type countingListener struct {
	net.Listener
	accepts *atomic.Int64
}

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepts.Add(1)
	}
	return c, err
}

// startCountingHTTPUpstream starts an HTTP (or HTTPS) upstream answering
// 200 "ok" and returns its address and TCP accept counter.
func startCountingHTTPUpstream(t *testing.T, useTLS bool) (string, *atomic.Int64) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	accepts := &atomic.Int64{}
	srv.Listener = countingListener{Listener: srv.Listener, accepts: accepts}
	if useTLS {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), accepts
}

// openServerFirstTunnel opens a CONNECT or SOCKS5 tunnel to target.
func openServerFirstTunnel(t *testing.T, entry, proxyAddr, target string) net.Conn {
	t.Helper()
	var c net.Conn
	if entry == mcptest.DifferentialRawEntryCONNECT {
		var err error
		if c, err = dialCONNECTTunnel(proxyAddr, target); err != nil {
			t.Fatalf("CONNECT %s: %v", target, err)
		}
	} else {
		host, portStr, _ := net.SplitHostPort(target)
		port, _ := strconv.Atoi(portStr)
		c = socks5DialNoAuth(t, proxyAddr, host, port)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// T4: a client silent for 2 s that then speaks HTTP or TLS is recorded as
// before. Plain HTTP reuses the early connection (1 upstream accept); TLS
// closes it and the MITM dials again (2 accepts, by design).
func TestE2E_ServerFirstTunnel_SilentClientThenHTTP(t *testing.T) {
	for _, entry := range serverFirstEntries {
		for _, useTLS := range []bool{false, true} {
			scheme, wantAccepts := "http", int64(1)
			if useTLS {
				scheme, wantAccepts = "https", 2
			}
			t.Run(entry+"/"+scheme, func(t *testing.T) {
				target, accepts := startCountingHTTPUpstream(t, useTLS)
				h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
				proxyAddr := startProxyWithPassthrough(t, h)
				h.MustOK(t, "configure", map[string]any{"request_timeout_ms": 10000})

				raw := openServerFirstTunnel(t, entry, proxyAddr, target)
				time.Sleep(2 * time.Second)

				var c net.Conn = raw
				if useTLS {
					tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1", NextProtos: []string{"http/1.1"}}) //nolint:gosec // proxy's ephemeral MITM CA
					c = tc
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := fmt.Fprintf(c, "GET /silent HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target); err != nil {
					t.Fatalf("write request: %v", err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil {
					t.Fatalf("read response: %v", err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK || string(body) != "ok" {
					t.Fatalf("response = %d %q, want 200 \"ok\"", resp.StatusCode, body)
				}

				deadline := time.Now().Add(5 * time.Second)
				var flows []map[string]any
				for {
					flows = queryHTTPFlows(t, h, map[string]any{"state": "complete"})
					if len(flows) > 0 || time.Now().After(deadline) {
						break
					}
					time.Sleep(25 * time.Millisecond)
				}
				if len(flows) != 1 {
					t.Fatalf("recorded %d complete http flows, want 1", len(flows))
				}
				if s, _ := flows[0]["scheme"].(string); s != scheme {
					t.Errorf("flow scheme = %q, want %q", s, scheme)
				}
				if n := accepts.Load(); n != wantAccepts {
					t.Errorf("upstream accepted %d connections, want %d", n, wantAccepts)
				}
			})
		}
	}
}

// serverFirstTLSStreamUpstream is serverFirstStreamUpstream over TLS with
// no ALPN: after the handshake it writes chunks copies of payload.
func serverFirstTLSStreamUpstream(t *testing.T, payload string, chunks int, gap time.Duration) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.StartTLS() // only for its certificate
	cert := srv.TLS.Certificates
	srv.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for i := 0; i < chunks; i++ {
					if _, err := c.Write([]byte(payload)); err != nil {
						return
					}
					time.Sleep(gap)
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

// T5: a path-scoped allow admits the tunnel provisionally, but a raw relay
// never yields a path, so a server-first upstream's bytes never reach the
// client and the refusal is recorded as blocked_by target_scope.
func TestE2E_ServerFirstTunnel_PathScopeAllowRawRefused(t *testing.T) {
	const payload = "220 server-first stream chunk\r\n"
	for _, entry := range serverFirstEntries {
		for _, useTLS := range []bool{false, true} {
			name := entry + "/plain"
			if useTLS {
				name = entry + "/tls"
			}
			t.Run(name, func(t *testing.T) {
				var target string
				if useTLS {
					target = serverFirstTLSStreamUpstream(t, payload, 30, 250*time.Millisecond)
				} else {
					target = serverFirstStreamUpstream(t, payload, 30, 250*time.Millisecond)
				}
				h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: pathAllowPolicyConfig})
				proxyAddr := startProxyWithPassthrough(t, h)

				var c net.Conn = openServerFirstTunnel(t, entry, proxyAddr, target)
				if useTLS {
					tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"}) //nolint:gosec // proxy's ephemeral MITM CA
					_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
					if err := tc.Handshake(); err != nil {
						t.Fatalf("client TLS handshake: %v", err)
					}
					c = tc
				}

				// Stay silent well into the upstream's stream.
				_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
				got, _ := io.ReadAll(c)
				if len(got) != 0 {
					t.Errorf("client received %d upstream bytes over a raw relay admitted only by a path-scoped allow, want 0 (first bytes %q)",
						len(got), got[:min(len(got), 64)])
				}

				waitBlockedRawStream(t, h)
				for _, f := range queryRawFlows(t, h, nil) {
					if n, _ := f["message_count"].(float64); n != 0 {
						t.Errorf("raw Stream %v recorded %v messages, want 0", f["id"], n)
					}
					if ps, _ := f["protocol_summary"].(map[string]any); ps != nil {
						if rb, _ := ps["receive_bytes"].(string); rb != "" && rb != "0" {
							t.Errorf("raw Stream %v recorded receive_bytes=%s, want 0", f["id"], rb)
						}
					}
				}
			})
		}
	}
}
