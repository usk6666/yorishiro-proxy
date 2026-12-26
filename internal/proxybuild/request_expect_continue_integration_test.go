//go:build e2e && !e2e_smoke

package proxybuild_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// USK-1420 Test Plan #11: on the plain-HTTP forward proxy, a request made
// buffered by a Safety body-target rule that asks for 100-continue gets the
// proxy's own 100 Continue after its target is resolved, and the exchange
// completes and records ProxyContinue. A later keep-alive request whose
// target cannot be resolved is refused with no 100 first.
func TestProxybuild_PlainHTTP_BufferedExpectContinue_ProxyContinue(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	upstream := startUSK1162Upstream(t)
	host := strings.TrimPrefix(upstream.URL, "http://")
	store := &usk1181Store{}
	_, proxyAddr := startUSK1422Manager(t, ctx, store, t.TempDir())

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	head := "POST http://" + host + "/post HTTP/1.1\r\nHost: " + host +
		"\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"
	if _, err := io.WriteString(conn, head); err != nil {
		t.Fatalf("write head: %v", err)
	}
	const want100 = "HTTP/1.1 100 Continue\r\n\r\n"
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(want100))
	n, err := io.ReadFull(br, got)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || string(got) != want100 {
		t.Fatalf("client read %q (err %v) after the head, want the proxy's %q", got[:n], err, want100)
	}
	if _, err := io.WriteString(conn, "hello"); err != nil {
		t.Fatalf("write body: %v", err)
	}
	code, body := usk1162ReadResponse(t, conn, br)
	for code == 100 {
		code, body = usk1162ReadResponse(t, conn, br)
	}
	if code != 200 || body != "path=/post body=hello" {
		t.Fatalf("buffered Expect request = %d %q, want 200 path=/post body=hello", code, body)
	}

	deadline := time.Now().Add(5 * time.Second)
	var proxyContinue string
	for time.Now().Before(deadline) && proxyContinue == "" {
		store.mu.Lock()
		for _, f := range store.flows {
			if f.Direction == "send" {
				proxyContinue = f.Metadata["http_anomaly_proxy_continue"]
			}
		}
		store.mu.Unlock()
		if proxyContinue == "" {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if proxyContinue != "HTTP/1.1 100 Continue" {
		t.Errorf("send Metadata[http_anomaly_proxy_continue] = %q, want %q", proxyContinue, "HTTP/1.1 100 Continue")
	}

	// An absolute-form target without an authority cannot be routed: the
	// refusal comes first, with no 100 Continue before it.
	if _, err := io.WriteString(conn, "POST http:///x HTTP/1.1\r\nHost: "+host+
		"\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"); err != nil {
		t.Fatalf("write unroutable head: %v", err)
	}
	rest := usk1162AwaitClose(t, br, conn, 5*time.Second)
	if !strings.HasPrefix(rest, "HTTP/1.1 400 ") {
		t.Errorf("unroutable request answered %q, want a 400 with no 100 Continue first", rest)
	}
}
