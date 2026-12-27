//go:build e2e && !e2e_smoke

package proxybuild_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
)

// USK-1412: an upstream that resets the connection (TCP RST) mid-body is
// recorded like one that closes it (USK-1229): the client gets exactly the
// bytes the upstream sent and then the connection ends, and the exchange
// is an aborted error whose response flow carries the TruncatedBody
// anomaly and the exact wire bytes — whether the body is streamed or
// buffered for a plugin hook.

// usk1412ReplyThenReset reads one request, writes reply verbatim, and
// resets the TCP connection under the TLS session. tls.Conn.Close would
// send close_notify first (a clean end), so the reset goes to the
// underlying TCP conn: SO_LINGER 0, then Close sends RST.
func usk1412ReplyThenReset(t *testing.T, reply string) usk1229Handler {
	return func(_ int, c net.Conn, br *bufio.Reader) {
		if _, err := usk1229ReadHead(br); err != nil {
			return
		}
		if _, err := c.Write([]byte(reply)); err != nil {
			t.Errorf("upstream write: %v", err)
			return
		}
		tc, ok := c.(*tls.Conn)
		if !ok {
			t.Errorf("upstream conn = %T, want *tls.Conn", c)
			return
		}
		tcp, ok := tc.NetConn().(*net.TCPConn)
		if !ok {
			t.Errorf("upstream net conn = %T, want *net.TCPConn", tc.NetConn())
			return
		}
		// Let the reply reach the proxy before the reset: SO_LINGER 0
		// discards anything still in the send queue.
		time.Sleep(50 * time.Millisecond)
		_ = tcp.SetLinger(0)
		_ = tcp.Close()
	}
}

// usk1412OnResponseEngine loads an http on_response hook, which makes the
// response body buffered (proxybuild.NewHTTPBodyModeFunc).
func usk1412OnResponseEngine(t *testing.T) *pluginv2.Engine {
	t.Helper()
	eng := pluginv2.NewEngine(nil)
	if err := eng.LoadPlugins(context.Background(), []pluginv2.PluginConfig{{
		Path:    filepath.Join("testdata", "body_mode_on_response.star"),
		OnError: string(pluginv2.OnErrorAbort),
	}}); err != nil {
		t.Fatalf("LoadPlugins: %v", err)
	}
	return eng
}

// TestProxybuild_MITM_H1UpstreamResetMidBody covers the USK-1412 Test Plan
// #10 through BuildLiveStack's CONNECT MITM path.
func TestProxybuild_MITM_H1UpstreamResetMidBody(t *testing.T) {
	bodies := []struct{ name, reply string }{
		{name: "short content-length", reply: usk1229TruncatedCL},
		{name: "unterminated chunked", reply: usk1229TruncatedChunked},
	}
	modes := []struct {
		name   string
		engine func(t *testing.T) *pluginv2.Engine
	}{
		{name: "streamed", engine: func(*testing.T) *pluginv2.Engine { return nil }},
		{name: "buffered", engine: usk1412OnResponseEngine},
	}
	for _, mode := range modes {
		for _, tc := range bodies {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()

				up := startUSK1229Upstream(t, true, usk1412ReplyThenReset(t, tc.reply))
				store, proxyAddr := startUSK1229MITM(t, ctx, mode.engine(t))
				c, br := usk1229DialMITM(t, proxyAddr, up.Addr())

				start := time.Now()
				if _, err := c.Write([]byte("GET /reset HTTP/1.1\r\nHost: " + up.Addr() + "\r\n\r\n")); err != nil {
					t.Fatalf("write request: %v", err)
				}
				got := usk1229ReadUntilClose(t, c, br, start, time.Second, 3*time.Second)
				if string(got) != tc.reply {
					t.Errorf("client received %q, want exactly the upstream's bytes %q", got, tc.reply)
				}

				st := requireUSK1229ErrorStream(t, store, "mid-body")
				recv := usk1229FlowsFor(store, st.ID, "receive")
				if len(recv) == 0 {
					t.Fatalf("no receive flow recorded for stream %s", st.ID)
				}
				if !bytes.Equal(recv[0].RawBytes, []byte(tc.reply)) {
					t.Errorf("receive flow RawBytes = %q, want %q", recv[0].RawBytes, tc.reply)
				}
				if _, ok := recv[0].Metadata["http_anomaly_truncated_body"]; !ok {
					t.Errorf("receive flow Metadata = %v, want http_anomaly_truncated_body", recv[0].Metadata)
				}
			})
		}
	}
}
