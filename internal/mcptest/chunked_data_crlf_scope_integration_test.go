//go:build e2e && !e2e_smoke

// USK-1509: RFC 9112 §7.1 ends chunk data with CRLF. When the proxy took any
// two bytes after chunk data as that CRLF, a bare LF there was a line end to
// an LF-tolerant upstream, which then read the next line as the chunk size
// while the proxy read it one byte later. The two disagreed on where the
// body ended, so a request inside the body reached such an upstream without
// being judged by target scope or recorded as its own Stream. These tests
// drive the production plain HTTP forward proxy with chunk data followed by
// a bare LF and check that the proxy ends the exchange there.
package mcptest_test

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// lfTolerantChunkedUpstream is an invented fixture modelling an upstream
// that accepts a bare LF where RFC 9112 requires the CRLF after chunk data.
// Otherwise it reads requests like rfcChunkedUpstream: a chunked body ends
// at the first zero-size chunk and its trailer section, and each request is
// answered with a 200 "ok". It records every byte it receives.
type lfTolerantChunkedUpstream struct {
	addr string
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (u *lfTolerantChunkedUpstream) received() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.buf.String()
}

func startLFTolerantChunkedUpstream(t *testing.T) *lfTolerantChunkedUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	u := &lfTolerantChunkedUpstream{addr: ln.Addr().String()}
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

func (u *lfTolerantChunkedUpstream) record(b []byte) {
	u.mu.Lock()
	u.buf.Write(b)
	u.mu.Unlock()
}

func (u *lfTolerantChunkedUpstream) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	line := func() (string, error) {
		s, err := br.ReadString('\n')
		u.record([]byte(s))
		return s, err
	}
	// dataEnd accepts CRLF or a bare LF after chunk data.
	dataEnd := func() bool {
		b, err := br.ReadByte()
		if err != nil {
			return false
		}
		u.record([]byte{b})
		if b == '\r' {
			if b, err = br.ReadByte(); err != nil {
				return false
			}
			u.record([]byte{b})
		}
		return b == '\n'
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
				data := make([]byte, n)
				if _, err := io.ReadFull(br, data); err != nil {
					return
				}
				u.record(data)
				if !dataEnd() {
					return
				}
			}
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
			return
		}
	}
}

// recordedErrorRawField returns field (raw_request / raw_response) of the
// error-state http Stream whose URL ends with path, waiting up to 10s.
func recordedErrorRawField(t *testing.T, h *mcptest.Harness, path, field string) string {
	t.Helper()
	var id string
	deadline := time.Now().Add(10 * time.Second)
	for id == "" && time.Now().Before(deadline) {
		for _, f := range queryHTTPFlows(t, h, map[string]any{"state": "error"}) {
			if u, _ := f["url"].(string); strings.HasSuffix(u, path) {
				id, _ = f["id"].(string)
			}
		}
		if id == "" {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if id == "" {
		t.Fatalf("no error-state http Stream for %s within 10s (streams: %v)", path, queryHTTPFlows(t, h, nil))
	}
	return decodeB64Field(t, pollFlowDetail(t, h, id, field).Decoded, field)
}

// readUntilClosed reads conn until the proxy ends it, bounded by 5s. It
// reports a connection still open after 5s and returns what was read.
func readUntilClosed(t *testing.T, c net.Conn) string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Errorf("client read %q, then %v; want the proxy to close the connection within 5s", b, err)
	}
	return string(b)
}

func TestE2E_ChunkDataBareLF_HiddenRequestNeverForwarded(t *testing.T) {
	tests := []struct {
		name   string
		config string
		hidden func(target string) string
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
			up := startLFTolerantChunkedUpstream(t)
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: tt.config})
			proxyAddr := startProxyWithPassthrough(t, h)

			hidden := tt.hidden(up.addr)
			// After "A\n" an LF-tolerant upstream reads the next line "15"
			// as the chunk size (0x15 bytes), a reader that takes the two
			// bytes after the data as CRLF reads "5". The 0x15 bytes cover
			// the 5-byte chunk, its CRLF, the next size line and 9 pad
			// bytes; the upstream's body then ends at "0", and the reader
			// of "5" sees the hidden request as chunk data.
			const pad = "ppppppppp"
			inner := pad + "\r\n0\r\n\r\n" + hidden
			sent := "1\r\nA\n15\r\nhello\r\n" + fmt.Sprintf("%03x", len(inner)) + "\r\n" + inner + "\r\n0\r\n\r\n"
			head := "POST http://" + up.addr + "/a HTTP/1.1\r\nHost: " + up.addr + "\r\nTransfer-Encoding: chunked\r\n\r\n"
			// The proxy reads the chunk data "A" and the two bytes after it.
			const bodyRead = "1\r\nA\n1"

			c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(c, head+sent); err != nil {
				t.Fatalf("write: %v", err)
			}
			if got := readUntilClosed(t, c); strings.Contains(got, "ok") || strings.Contains(got, "403") {
				t.Errorf("client read %q, want the connection closed without an answer to either request", got)
			}

			wantUpPrefix := "POST /a HTTP/1.1\r\nHost: " + up.addr + "\r\nTransfer-Encoding: chunked\r\n\r\n" + bodyRead
			got := up.received()
			if strings.Contains(got, tt.marker) || strings.Contains(got, "smuggled") {
				t.Errorf("upstream received the hidden request: %q", got)
			}
			if !strings.HasPrefix(wantUpPrefix, got) {
				t.Errorf("upstream received %q, want at most %q", got, wantUpPrefix)
			}

			if raw := recordedErrorRawField(t, h, "/a", "raw_request"); raw != head+bodyRead {
				t.Errorf("recorded raw_request = %q, want the bytes the proxy read %q", raw, head+bodyRead)
			}
			if flows := queryHTTPFlows(t, h, map[string]any{"state": "complete"}); len(flows) != 0 {
				t.Errorf("complete http Streams = %v, want none", flows)
			}
		})
	}
}

// rawResponseUpstream answers every connection's first request with resp
// and keeps the connection open until the client closes it.
func rawResponseUpstream(t *testing.T, resp string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				br := bufio.NewReader(c)
				for {
					s, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if s == "\r\n" {
						break
					}
				}
				if _, err := io.WriteString(c, resp); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, br)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestE2E_ChunkDataBareLF_ResponseStreamError(t *testing.T) {
	const respHead = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	const bodyRead = "3\r\nabc\nX"
	upAddr := rawResponseUpstream(t, respHead+bodyRead+"1\r\nZ\r\n0\r\n\r\n")
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := startProxyWithPassthrough(t, h)

	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "GET http://"+upAddr+"/r HTTP/1.1\r\nHost: "+upAddr+"\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := readUntilClosed(t, c)
	if strings.Contains(got, "1\r\nZ") || strings.HasSuffix(got, "0\r\n\r\n") {
		t.Errorf("client read %q, want nothing past the two bytes after the chunk data", got)
	}

	if raw := recordedErrorRawField(t, h, "/r", "raw_response"); raw != respHead+bodyRead {
		t.Errorf("recorded raw_response = %q, want the bytes the proxy read %q", raw, respHead+bodyRead)
	}
}
