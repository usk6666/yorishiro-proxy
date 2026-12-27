//go:build e2e && !e2e_smoke

// USK-1412 exhaustive tier: a client that resets the connection (TCP RST)
// mid-upload is recorded like one that closes it (USK-1229 / USK-1414),
// whether the request body is streamed or buffered for a plugin hook.
// Helpers live in request_body_streaming_smoke_integration_test.go.
package mcptest_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// TestE2E_RequestBody_ClientResetMidBody covers the USK-1412 Test Plan
// #11: the send message keeps the partial body marked truncated and the
// Stream ends in error. On the buffered exchange the upstream closes once
// it read the bytes it is sent: the request is forwarded as received,
// still short of its Content-Length, and the upstream write side is not
// half-closed (a deferred follow-up), so the upstream would otherwise wait
// for the rest.
func TestE2E_RequestBody_ClientResetMidBody(t *testing.T) {
	const sent = 100
	cases := []struct {
		name     string
		buffered bool
	}{
		{name: "streamed"},
		{name: "buffered", buffered: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upGot := make(chan int, 1)
			upstream, _ := startUploadUpstream(t, func(_ net.Conn, br *bufio.Reader) {
				if _, _, err := readUploadHead(br); err != nil {
					return
				}
				n, _ := io.ReadFull(br, make([]byte, sent))
				if !tc.buffered {
					// Stay open until the proxy mirrors the reset as EOF:
					// closing first would end the exchange before the
					// client's reset is observed.
					_, _ = io.Copy(io.Discard, br)
				}
				upGot <- n
			})
			cfg := ""
			if tc.buffered {
				scriptPath := writePluginScript(t, "request_stamp.star", pluginScriptRequestStamp)
				cfg = bodyLimitConfigJSON(t, map[string]any{
					"plugins": []map[string]any{{"name": "request_stamp", "path": scriptPath}},
				})
			}
			h, proxyAddr := startBodyLimitProxy(t, cfg)

			c := dialUploadProxy(t, proxyAddr)
			fmt.Fprintf(c, "POST http://%s/reset-upload HTTP/1.1\r\nHost: %s\r\nContent-Length: 1000\r\n\r\n%s", upstream, upstream, strings.Repeat("r", sent))
			if tc.buffered {
				// Nothing is recorded or forwarded until the body ends;
				// give the bytes time to reach the proxy, since SO_LINGER
				// 0 discards anything still in the send queue.
				time.Sleep(200 * time.Millisecond)
			} else {
				waitUploadStream(t, h, "", "")
			}
			tcp, ok := c.(*net.TCPConn)
			if !ok {
				t.Fatalf("client conn = %T, want *net.TCPConn", c)
			}
			// SO_LINGER 0: Close sends RST, so the proxy's pending read
			// fails with ECONNRESET rather than reading EOF.
			if err := tcp.SetLinger(0); err != nil {
				t.Fatalf("SetLinger: %v", err)
			}
			_ = tcp.Close()

			select {
			case n := <-upGot:
				if n != sent {
					t.Errorf("upstream read %d body bytes, want %d", n, sent)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("upstream did not receive the partial body after the client reset mid-body")
			}
			st := waitUploadStream(t, h, "/reset-upload", "error")
			id, _ := st["id"].(string)
			send := queryUploadMessages(t, h, id, "send")
			if len(send) == 0 {
				t.Fatal("no send message recorded")
			}
			found := false
			for _, m := range send {
				if b, _ := m["body"].(string); b != strings.Repeat("r", sent) {
					t.Errorf("recorded request body = %q, want the %d bytes received", b, sent)
				}
				md, _ := m["metadata"].(map[string]any)
				if _, ok := md["http_anomaly_truncated_body"]; ok {
					found = true
				}
			}
			if !found {
				t.Errorf("no send message carries metadata http_anomaly_truncated_body; send=%v", send)
			}
		})
	}
}
