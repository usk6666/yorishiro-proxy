//go:build e2e && !e2e_smoke

// USK-1516: RFC 9112 §7.1 requires a chunk-size line to carry at least one
// hex digit. The proxy read a chunk-size line with no size as the end of a
// buffered body, so it parsed what followed as the next request on the
// connection, while a peer that skips such a line kept reading the same
// body. These tests drive the production plain HTTP forward proxy with a
// body Safety rule (which buffers request bodies) and check that the proxy
// ends the exchange at the empty line and forwards nothing after it.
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

// blankSizeTolerantUpstream is an invented fixture modelling an upstream
// that skips a chunk-size line with no digits and reads a chunk size as the
// line's leading hex digits, ignoring what follows them. A chunked body
// ends at the first zero-size chunk and its trailer section. Each request
// is answered with a 200 "ok" as soon as its head was read. It records every
// byte it receives.
type blankSizeTolerantUpstream struct {
	addr string
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (u *blankSizeTolerantUpstream) received() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.buf.String()
}

func (u *blankSizeTolerantUpstream) record(b []byte) {
	u.mu.Lock()
	u.buf.Write(b)
	u.mu.Unlock()
}

func startBlankSizeTolerantUpstream(t *testing.T) *blankSizeTolerantUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	u := &blankSizeTolerantUpstream{addr: ln.Addr().String()}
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

// leadingHex parses the leading hex digits of s. ok is false when s does
// not start with one.
func leadingHex(s string) (n int64, ok bool) {
	end := 0
	for end < len(s) && strings.IndexByte("0123456789abcdefABCDEF", s[end]) >= 0 {
		end++
	}
	if end == 0 {
		return 0, false
	}
	v, err := strconv.ParseInt(s[:end], 16, 64)
	return v, err == nil
}

func (u *blankSizeTolerantUpstream) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	line := func() (string, error) {
		s, err := br.ReadString('\n')
		u.record([]byte(s))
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
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
			return
		}
		if !chunked {
			continue
		}
		for {
			s, err := line()
			if err != nil {
				return
			}
			if strings.TrimSpace(s) == "" {
				continue
			}
			n, ok := leadingHex(strings.TrimLeft(s, " \t"))
			if !ok {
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
			u.record(data)
		}
	}
}

// chunkedEmptySizeLineConfig buffers request bodies (a Safety input rule
// reads them) and denies the /admin path on the loopback upstream.
const chunkedEmptySizeLineConfig = `{
  "safety_filter": {
    "enabled": true,
    "input": {"action": "block", "rules": [{"preset": "destructive-sql"}]}
  },
  "target_scope_policy": {
    "allows": [{"hostname": "127.0.0.1"}],
    "denies": [{"hostname": "127.0.0.1", "path_prefix": "/admin"}]
  }
}`

func TestE2E_ChunkSizeLineEmpty_Buffered_NothingForwardedPastIt(t *testing.T) {
	for _, emptyLine := range []string{"\r\n", " \r\n", ";x\r\n"} {
		t.Run(fmt.Sprintf("%q", emptyLine), func(t *testing.T) {
			up := startBlankSizeTolerantUpstream(t)
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: chunkedEmptySizeLineConfig})
			proxyAddr := startProxyWithPassthrough(t, h)

			hidden := "GET http://" + up.addr + "/admin/smuggled HTTP/1.1\r\nHost: " + up.addr + "\r\n\r\n"
			// A reader that ends the body at the empty line reads the next
			// line as a request line (method "0") whose body is the hidden
			// request. A reader that skips the empty line reads "0 ..." as
			// the last chunk and the two header lines as its trailers, and
			// then the hidden request as the next request.
			after := "0 http://" + up.addr + "/ok HTTP/1.1\r\nHost: " + up.addr + "\r\n" +
				"Content-Length: " + strconv.Itoa(len(hidden)) + "\r\n\r\n" + hidden
			head := "POST http://" + up.addr + "/a HTTP/1.1\r\nHost: " + up.addr + "\r\nTransfer-Encoding: chunked\r\n\r\n"
			body := "5\r\nhello\r\n" + emptyLine

			c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(c, head+body+after); err != nil {
				t.Fatalf("write: %v", err)
			}
			if got := readUntilClosed(t, c); strings.Contains(got, "ok") {
				t.Errorf("client read %q, want the connection closed without an upstream answer", got)
			}

			got := up.received()
			if strings.Contains(got, "smuggled") || strings.Contains(got, "/admin") {
				t.Errorf("upstream received the hidden request: %q", got)
			}
			if strings.Contains(got, "/ok") || strings.Contains(got, "Content-Length") {
				t.Errorf("upstream received bytes past the empty chunk-size line: %q", got)
			}
			if got != "" {
				t.Errorf("upstream received %q, want nothing (the buffered body never ended cleanly)", got)
			}
			if flows := queryHTTPFlows(t, h, map[string]any{"state": "complete"}); len(flows) != 0 {
				t.Errorf("complete http Streams = %v, want none", flows)
			}
		})
	}
}
