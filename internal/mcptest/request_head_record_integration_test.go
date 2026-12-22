//go:build e2e && !e2e_smoke

package mcptest_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	gohttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// USK-1181 guard: a keep-alive connection that ends with zero bytes of a
// next request is a normal close and must not leave an error flow. Only the
// completed exchange is recorded. (The idle-deadline variant of the same
// zero-byte rule is pinned at the Layer by
// TestChannelNext_IdleExpiryZeroBytes_NoRequestHeadError: the 120s idle
// bound is not reachable from MCP.)
func TestE2E_KeepAliveZeroByteClose_NotRecorded(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	upstream := httptest.NewServer(gohttp.HandlerFunc(func(w gohttp.ResponseWriter, _ *gohttp.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	host := strings.TrimPrefix(upstream.URL, "http://")

	startRes := h.MustOK(t, "proxy_start", map[string]any{
		"listen_addr":        "127.0.0.1:0",
		"request_timeout_ms": 300,
	})
	proxyAddr, _ := startRes.Decoded["listen_addr"].(string)

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	br := bufio.NewReader(conn)
	if _, err := fmt.Fprintf(conn, "GET http://%s/one HTTP/1.1\r\nHost: %s\r\n\r\n", host, host); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := gohttp.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	// Stay idle (well past request_timeout_ms, under the keep-alive idle
	// bound), then close with zero bytes of a next request.
	time.Sleep(3 * 300 * time.Millisecond)
	_ = conn.Close()

	// Settle: the completed exchange must be recorded first, so the
	// absence check below cannot pass vacuously.
	deadline := time.Now().Add(5 * time.Second)
	for {
		res := h.MustOK(t, "query", map[string]any{"resource": "flows", "filter": map[string]any{"state": "complete"}})
		if n, _ := res.Decoded["count"].(float64); n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("completed exchange not recorded: %s", res.Text)
		}
		time.Sleep(50 * time.Millisecond)
	}
	watch := time.Now().Add(1 * time.Second)
	for time.Now().Before(watch) {
		res := h.MustOK(t, "query", map[string]any{"resource": "flows", "filter": map[string]any{"state": "error"}})
		if n, _ := res.Decoded["count"].(float64); n != 0 {
			t.Fatalf("zero-byte keep-alive close was recorded as an error flow: %s", res.Text)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// USK-1181 (414 via MCP): a request line over the parser limit is answered
// 414; the agent sees the proxy-returned response and a prefix of the bytes
// sent. Full tier only: the proxy records up to the raw-capture cap (~2 MiB)
// of the 4 MiB line, so every query(flow) returns megabytes of base64 and the
// test runs several times slower than its smoke siblings (USK-1226).
func TestE2E_RequestLineTooLong_RecordedWithResponse(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	upstream := startHoldingUpstream(t)

	startRes := h.MustOK(t, "proxy_start", map[string]any{"listen_addr": "127.0.0.1:0"})
	proxyAddr, _ := startRes.Decoded["listen_addr"].(string)
	if proxyAddr == "" {
		t.Fatalf("proxy_start: missing listen_addr: %s", startRes.Text)
	}

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	payload := "GET http://" + upstream + "/" + strings.Repeat("x", 4<<20) + " HTTP/1.1\r\nHost: " + upstream + "\r\n\r\n"
	// Half-close once the upload is done so the proxy's post-414 drain
	// ends at EOF instead of waiting out its linger deadline.
	go func() {
		_, _ = conn.Write([]byte(payload))
		_ = conn.(*net.TCPConn).CloseWrite()
	}()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, _ := io.ReadAll(conn)
	if !strings.HasPrefix(string(got), "HTTP/1.1 414 ") {
		t.Fatalf("client read %.120q, want HTTP/1.1 414", got)
	}

	entry := pollErrorFlow(t, h, "request_line_too_long")
	id, _ := entry["id"].(string)
	detail := pollFlowDetail(t, h, id, "raw_request", "raw_response")
	if code, _ := detail.Decoded["response_status_code"].(float64); int(code) != 414 {
		t.Errorf("response_status_code = %v, want 414", detail.Decoded["response_status_code"])
	}
	if resp := decodeB64Field(t, detail.Decoded, "raw_response"); resp != string(got) {
		t.Errorf("raw_response = %q, want the bytes the client read %q", resp, got)
	}
	if req := decodeB64Field(t, detail.Decoded, "raw_request"); req == "" || !strings.HasPrefix(payload, req) {
		t.Errorf("raw_request is not a non-empty prefix of the rejected request (%d bytes)", len(req))
	}
}
