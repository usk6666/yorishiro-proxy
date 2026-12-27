//go:build e2e && !e2e_smoke

// USK-1508: RFC 9112 §7.1 writes the last chunk as 1*("0"), so "00" ends a
// chunked body. When the proxy read "00" as a mid-body zero-size chunk, a
// line after it was a chunk size to the proxy but a trailer field to an
// RFC-reading upstream (nginx), so a request placed after it reached the
// upstream inside the first request's body, never judged by target scope
// nor recorded as its own Stream. These tests drive the production plain
// HTTP forward proxy with that shape against an upstream that reads chunked
// bodies the RFC way.
package mcptest_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// rfcChunkedUpstream is a keep-alive HTTP/1.1 upstream that reads each
// request the RFC 9112 way — a chunked body ends at the first chunk whose
// size is numerically zero, then a trailer section — and answers each with
// a 200 "ok". It records every byte it receives, across connections.
type rfcChunkedUpstream struct {
	addr string
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (u *rfcChunkedUpstream) received() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.buf.String()
}

func startRFCChunkedUpstream(t *testing.T) *rfcChunkedUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	u := &rfcChunkedUpstream{addr: ln.Addr().String()}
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

func (u *rfcChunkedUpstream) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	line := func() (string, error) {
		s, err := br.ReadString('\n')
		u.mu.Lock()
		u.buf.WriteString(s)
		u.mu.Unlock()
		return s, err
	}
	for {
		chunked := false
		for {
			s, err := line()
			if err != nil {
				return
			}
			if s == "\r\n" {
				break
			}
			if strings.EqualFold(strings.TrimSpace(s), "transfer-encoding: chunked") {
				chunked = true
			}
		}
		if chunked {
			for {
				s, err := line()
				if err != nil {
					return
				}
				sz := strings.TrimSpace(strings.SplitN(s, ";", 2)[0])
				n, err := strconv.ParseInt(sz, 16, 64)
				if err != nil {
					return
				}
				if n == 0 {
					for {
						tr, err := line()
						if err != nil {
							return
						}
						if tr == "\r\n" {
							break
						}
					}
					break
				}
				data := make([]byte, n+2)
				if _, err := io.ReadFull(br, data); err != nil {
					return
				}
				u.mu.Lock()
				u.buf.Write(data)
				u.mu.Unlock()
			}
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
			return
		}
	}
}

// readProxyResponse reads one response from br and returns its status and
// Server header.
func readProxyResponse(t *testing.T, br *bufio.Reader, what string) (int, string) {
	t.Helper()
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read %s: %v", what, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("Server")
}

// recordedRawRequest returns the raw_request and conn_id of the complete
// http Stream whose URL ends with path, waiting up to 5s.
func recordedRawRequest(t *testing.T, h *mcptest.Harness, path string) (string, any) {
	t.Helper()
	var id string
	deadline := time.Now().Add(5 * time.Second)
	for id == "" && time.Now().Before(deadline) {
		for _, f := range queryHTTPFlows(t, h, map[string]any{"state": "complete"}) {
			if u, _ := f["url"].(string); strings.HasSuffix(u, path) {
				id, _ = f["id"].(string)
			}
		}
		if id == "" {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if id == "" {
		t.Fatalf("no complete http Stream for %s within 5s (streams: %v)", path, queryHTTPFlows(t, h, nil))
	}
	detail := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": id})
	rawB64, _ := detail.Decoded["raw_request"].(string)
	raw, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		t.Fatalf("decode raw_request: %v", err)
	}
	return string(raw), detail.Decoded["conn_id"]
}

func TestE2E_ChunkedLastChunk00_HiddenRequestScopeChecked(t *testing.T) {
	tests := []struct {
		name   string
		config string
		// hidden returns the request placed after "00" for the target.
		hidden func(target string) string
		// marker must never reach the upstream.
		marker string
	}{
		{
			name:   "denied Host",
			config: hostScopePolicyConfig,
			hidden: func(target string) string {
				return "GET http://" + target + "/smuggled HTTP/1.1\r\nHost: denied.example\r\n\r\n"
			},
			marker: "denied.example",
		},
		{
			name:   "denied path",
			config: `{"target_scope_policy":{"allows":[{"hostname":"127.0.0.1"}],"denies":[{"hostname":"127.0.0.1","path_prefix":"/admin"}]}}`,
			hidden: func(target string) string {
				return "GET http://" + target + "/admin/smuggled HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
			},
			marker: "/admin",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := startRFCChunkedUpstream(t)
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: tt.config})
			proxyAddr := startProxyWithPassthrough(t, h)

			hidden := tt.hidden(up.addr)
			// A reader that takes "00" for a mid-body chunk reads the next
			// line as the size of a chunk holding the CRLF and the hidden
			// request; an RFC reader takes it as a trailer field line.
			hexLen := fmt.Sprintf("%x", len("\r\n"+hidden))
			body := "1\r\nA\r\n00\r\n" + hexLen + "\r\n\r\n"
			first := "POST http://" + up.addr + "/a HTTP/1.1\r\nHost: " + up.addr + "\r\nTransfer-Encoding: chunked\r\n\r\n" + body

			c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, first+hidden+"\r\n0\r\n\r\n"); err != nil {
				t.Fatalf("write: %v", err)
			}
			br := bufio.NewReader(c)
			if code, _ := readProxyResponse(t, br, "response to /a"); code != http.StatusOK {
				t.Errorf("/a = %d, want 200 from the upstream", code)
			}
			code, server := readProxyResponse(t, br, "response to the hidden request")
			if code != http.StatusForbidden || server != "yorishiro-proxy" {
				t.Errorf("hidden request = %d (Server %q), want the proxy's 403", code, server)
			}

			wantUp := "POST /a HTTP/1.1\r\nHost: " + up.addr + "\r\nTransfer-Encoding: chunked\r\n\r\n" + body
			if got := up.received(); got != wantUp || strings.Contains(got, tt.marker) {
				t.Errorf("upstream received %q, want exactly %q (no %q)", got, wantUp, tt.marker)
			}
			raw, connID := recordedRawRequest(t, h, "/a")
			if raw != first {
				t.Errorf("recorded raw_request = %q, want the request as received %q", raw, first)
			}
			// A Stream refused by target scope is recorded without messages;
			// the one blocked Stream on the client's connection is the
			// hidden request.
			blocked := waitBlockedHTTPStreams(t, h, 1)
			id, _ := blocked[0]["id"].(string)
			detail := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": id})
			if got, want := detail.Decoded["conn_id"], connID; want == nil || want == "" || got != want {
				t.Errorf("blocked Stream conn_id = %v, want %v (the connection that carried /a)", got, want)
			}
		})
	}
}

func TestE2E_ChunkedLastChunk00_KeepAliveNextRequest(t *testing.T) {
	up := startRFCChunkedUpstream(t)
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: hostScopePolicyConfig})
	proxyAddr := startProxyWithPassthrough(t, h)

	first := "POST http://" + up.addr + "/first HTTP/1.1\r\nHost: " + up.addr + "\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"5\r\nhello\r\n00\r\n\r\n"
	second := "GET http://" + up.addr + "/second HTTP/1.1\r\nHost: " + up.addr + "\r\n\r\n"

	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	if _, err := io.WriteString(c, first); err != nil {
		t.Fatalf("write first: %v", err)
	}
	if code, _ := readProxyResponse(t, br, "response to /first"); code != http.StatusOK {
		t.Errorf("/first = %d, want 200", code)
	}
	if _, err := io.WriteString(c, second); err != nil {
		t.Fatalf("write second: %v", err)
	}
	if code, _ := readProxyResponse(t, br, "response to /second"); code != http.StatusOK {
		t.Errorf("/second = %d, want 200", code)
	}
	if raw, _ := recordedRawRequest(t, h, "/first"); raw != first {
		t.Errorf("recorded raw_request = %q, want %q", raw, first)
	}
	if raw, _ := recordedRawRequest(t, h, "/second"); raw != second {
		t.Errorf("recorded raw_request = %q, want %q", raw, second)
	}
}
