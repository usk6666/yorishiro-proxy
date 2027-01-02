//go:build e2e && !e2e_smoke

// USK-1550: an over-long chunk-size line is rejected. Through the
// production plain HTTP forward proxy (default streamed bodies), the bytes
// the peer receives and the raw bytes the flow records are a prefix of what
// was sent, the request after the body never reaches the upstream, and the
// Stream ends in state "error".
package mcptest_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// chunkSizeLineLimitBody returns a chunked body whose first chunk-size line
// is longer than the parser's 4096-byte limit, followed by the rest of the
// body and then an ordinary request to /after-limit.
func chunkSizeLineLimitBody(nextRequest string) []byte {
	return []byte("1;" + strings.Repeat("e", 4094) +
		"ZZZZ\r\nA\r\n0\r\n\r\n" + nextRequest)
}

// byteRecorder accumulates every byte read from its connections.
type byteRecorder struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *byteRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}

func (r *byteRecorder) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.buf.Bytes()...)
}

// chunkLimitFlow polls for the http Stream whose URL ends with path until
// it leaves state "active", and returns its state and decoded raw bytes.
func chunkLimitFlow(t *testing.T, h *mcptest.Harness, path string) (state string, rawReq, rawResp []byte) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, f := range queryHTTPFlows(t, h, nil) {
			u, _ := f["url"].(string)
			st, _ := f["state"].(string)
			id, _ := f["id"].(string)
			if !strings.HasSuffix(u, path) || st == "active" || id == "" {
				continue
			}
			res := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": id})
			var d struct {
				State       string `json:"state"`
				RawRequest  string `json:"raw_request"`
				RawResponse string `json:"raw_response"`
			}
			if err := json.Unmarshal([]byte(res.Text), &d); err != nil {
				t.Fatalf("decode query(flow): %v", err)
			}
			req, err1 := base64.StdEncoding.DecodeString(d.RawRequest)
			resp, err2 := base64.StdEncoding.DecodeString(d.RawResponse)
			if err1 != nil || err2 != nil {
				t.Fatalf("decode raw_request / raw_response: %v / %v", err1, err2)
			}
			return d.State, req, resp
		}
		if time.Now().After(deadline) {
			t.Fatalf("no finished http Stream for %s within 10s (streams: %v)", path, queryHTTPFlows(t, h, nil))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// assertWirePrefix checks that got is a non-empty prefix of sent that is
// longer than head.
func assertWirePrefix(t *testing.T, what string, got, sent []byte, head int) {
	t.Helper()
	if len(got) <= head || !bytes.HasPrefix(sent, got) {
		i := 0
		for i < len(got) && i < len(sent) && got[i] == sent[i] {
			i++
		}
		t.Errorf("%s = %d bytes, want a prefix of the %d sent bytes longer than the %d-byte head (first difference at offset %d: %.16q)",
			what, len(got), len(sent), head, i, got[i:])
	}
}

func TestE2E_ChunkSizeLineLimit_ForwardAndRecordWirePrefix(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		rec := &byteRecorder{}
		upDone := make(chan struct{})
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = io.Copy(rec, c)
			close(upDone)
		}()
		up := ln.Addr().String()

		h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
		proxyAddr := startProxyWithPassthrough(t, h)

		clientHead := "POST http://" + up + "/limit HTTP/1.1\r\nHost: " + up + "\r\nTransfer-Encoding: chunked\r\n\r\n"
		body := chunkSizeLineLimitBody("GET http://" + up + "/after-limit HTTP/1.1\r\nHost: " + up + "\r\n\r\n")
		sent := append([]byte(clientHead), body...)

		c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write(sent); err != nil {
			t.Fatalf("write: %v", err)
		}
		_, _ = io.Copy(io.Discard, bufio.NewReader(c))

		state, rawReq, _ := chunkLimitFlow(t, h, "/limit")
		if state != "error" {
			t.Errorf("Stream state = %q, want error", state)
		}
		assertWirePrefix(t, "recorded raw_request", rawReq, sent, len(clientHead))

		select {
		case <-upDone:
		case <-time.After(10 * time.Second):
			t.Errorf("upstream connection was not closed within 10s")
		}
		got := rec.bytes()
		upHead := "POST /limit HTTP/1.1\r\nHost: " + up + "\r\nTransfer-Encoding: chunked\r\n\r\n"
		if !bytes.HasPrefix(got, []byte(upHead)) {
			t.Fatalf("upstream received %.200q, want it to start with the origin-form head %q", got, upHead)
		}
		assertWirePrefix(t, "upstream-received body", got[len(upHead):], body, 0)
		if bytes.Contains(got, []byte("/after-limit")) {
			t.Errorf("upstream received the request to /after-limit")
		}
	})

	t.Run("response", func(t *testing.T) {
		respHead := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
		upSent := append([]byte(respHead), chunkSizeLineLimitBody("HTTP/1.1 204 No Content\r\n\r\n")...)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, _, err := readUploadHead(bufio.NewReader(c)); err != nil {
				return
			}
			_, _ = c.Write(upSent)
		}()
		up := ln.Addr().String()

		h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
		proxyAddr := startProxyWithPassthrough(t, h)

		c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, "GET http://"+up+"/limit-response HTTP/1.1\r\nHost: "+up+"\r\n\r\n"); err != nil {
			t.Fatalf("write: %v", err)
		}
		got, _ := io.ReadAll(c)
		assertWirePrefix(t, "client-received response", got, upSent, len(respHead))

		state, _, rawResp := chunkLimitFlow(t, h, "/limit-response")
		if state != "error" {
			t.Errorf("Stream state = %q, want error", state)
		}
		assertWirePrefix(t, "recorded raw_response", rawResp, upSent, len(respHead))
	})
}
