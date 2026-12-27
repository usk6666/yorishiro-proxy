//go:build e2e

package proxybuild_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/cert"
	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
	"github.com/usk6666/yorishiro-proxy/internal/rules/common"
	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

// USK-1422: a request whose body must be buffered (a Safety input rule
// targets the body) and exceeds max_body_size is refused with 413 and
// recorded as a state=error Stream with the head and the leading
// max_body_size body bytes.

const (
	usk1422MaxBody = 8192
	usk1422Spill   = 2048
)

// usk1422Upstream is a plain TCP origin that records every byte it reads.
type usk1422Upstream struct {
	ln  net.Listener
	mu  sync.Mutex
	got bytes.Buffer
}

func startUSK1422Upstream(t *testing.T) *usk1422Upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	u := &usk1422Upstream{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						u.mu.Lock()
						u.got.Write(buf[:n])
						u.mu.Unlock()
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return u
}

func (u *usk1422Upstream) addr() string { return u.ln.Addr().String() }

func (u *usk1422Upstream) received() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.got.Len()
}

// startUSK1422Manager starts a Manager whose HTTP Safety engine has a body
// rule (destructive-sql), so every request body is buffered, with a small
// max_body_size and spill threshold spilling into spillDir.
func startUSK1422Manager(t *testing.T, ctx context.Context, store flow.Writer, spillDir string) (*proxybuild.Manager, string) {
	t.Helper()
	return startUSK1422ManagerSpill(t, ctx, store, spillDir, usk1422Spill)
}

// startUSK1422ManagerSpill is startUSK1422Manager with the given
// body_spill_threshold (0 leaves the default, which is above
// usk1422MaxBody).
func startUSK1422ManagerSpill(t *testing.T, ctx context.Context, store flow.Writer, spillDir string, spill int64) (*proxybuild.Manager, string) {
	t.Helper()
	logger := testutil.DiscardLogger()
	ca := &cert.CA{}
	if err := ca.Generate(); err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	safety := httprules.NewSafetyEngine()
	if err := safety.LoadPreset(common.PresetDestructiveSQL); err != nil {
		t.Fatalf("LoadPreset: %v", err)
	}
	buildCfg := &connector.BuildConfig{
		ProxyConfig:        &config.ProxyConfig{},
		Issuer:             cert.NewIssuer(ca),
		InsecureSkipVerify: true,
		MaxBodySize:        usk1422MaxBody,
		BodySpillDir:       spillDir,
		BodySpillThreshold: spill,
	}
	mgr, err := proxybuild.NewManager(proxybuild.ManagerConfig{
		Logger: logger,
		StackFactory: func(ctx context.Context, name, addr string) (*proxybuild.Stack, error) {
			return proxybuild.BuildLiveStack(ctx, proxybuild.Deps{
				Logger:           logger,
				ListenerName:     name,
				ListenAddr:       addr,
				FlowStore:        store,
				BuildConfig:      buildCfg,
				HTTPSafetyEngine: safety,
			})
		},
		BuildConfig: buildCfg,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.SetRequestTimeout(30 * time.Second)
	t.Cleanup(func() { _ = mgr.StopAll(context.Background()) })
	if err := mgr.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("manager.Start: %v", err)
	}
	_, addr := mgr.Status()
	return mgr, addr
}

// usk1422Body returns n deterministic body bytes no Safety preset matches.
func usk1422Body(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}

// usk1422Exchange writes payload on conn (in the background, half-closing
// when the conn supports it) and returns everything read before EOF.
func usk1422Exchange(t *testing.T, conn net.Conn, payload []byte) []byte {
	t.Helper()
	go func() {
		_, _ = conn.Write(payload)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, _ := io.ReadAll(conn)
	return got
}

// usk1422Recorded checks the Stream, the send / receive flows and the spill
// dir for one refused request, returning the send flow.
func usk1422Recorded(t *testing.T, store *usk1181Store, scheme string, clientGot []byte, spillDir string) *flow.Flow {
	t.Helper()
	if !strings.HasPrefix(string(clientGot), "HTTP/1.1 413 ") {
		t.Fatalf("client read %.120q, want HTTP/1.1 413", clientGot)
	}
	st, flows := awaitErrorStream(t, store, "request_body_too_large", 2, 5*time.Second)
	if st.Protocol != "http" || st.Scheme != scheme {
		t.Errorf("stream protocol/scheme = %q/%q, want http/%s", st.Protocol, st.Scheme, scheme)
	}
	for k, v := range map[string]string{"closed_by": "proxy", "phase": "body", "wrote_response": "true"} {
		if st.Tags[k] != v {
			t.Errorf("Tags[%q] = %q, want %q", k, st.Tags[k], v)
		}
	}
	var send, recv *flow.Flow
	for _, f := range flows {
		switch f.Direction {
		case "send":
			send = f
		case "receive":
			recv = f
		}
	}
	if send == nil || recv == nil {
		t.Fatalf("want send + receive flows, got %d", len(flows))
	}
	if !send.BodyTruncated {
		t.Error("send BodyTruncated = false, want true")
	}
	if got := send.Metadata["http_anomaly_body_too_large"]; got != "max_body_size="+strconv.Itoa(usk1422MaxBody) {
		t.Errorf("send Metadata[http_anomaly_body_too_large] = %q, want max_body_size=%d", got, usk1422MaxBody)
	}
	if send.Metadata["http_anomaly_raw_body_truncated"] == "" {
		t.Error("send Metadata[http_anomaly_raw_body_truncated] is empty")
	}
	if recv.StatusCode != 413 || string(recv.RawBytes) != string(clientGot) {
		t.Errorf("receive status = %d RawBytes = %.80q, want 413 and the bytes the client read", recv.StatusCode, recv.RawBytes)
	}
	if recv.Metadata["proxy_generated"] != "true" {
		t.Errorf("receive Metadata[proxy_generated] = %q, want true", recv.Metadata["proxy_generated"])
	}
	awaitSpillDirEmpty(t, spillDir)
	return send
}

// awaitSpillDirEmpty waits until dir holds no file (the buffers are
// released right after the record is written).
func awaitSpillDirEmpty(t *testing.T, dir string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(entries) == 0 {
			return
		}
		if time.Now().After(deadline) {
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Errorf("spill dir still holds %v; want empty", names)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestProxybuild_PlainHTTP_RequestBodyTooLargeRecorded_Smoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	upstream := startUSK1422Upstream(t)
	spillDir := t.TempDir()
	store := &usk1181Store{}
	_, proxyAddr := startUSK1422Manager(t, ctx, store, spillDir)

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	body := usk1422Body(2 * usk1422MaxBody)
	head := "POST http://" + upstream.addr() + "/upload?id=7 HTTP/1.1\r\nHost: " + upstream.addr() +
		"\r\nX-Trace: Kept\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	got := usk1422Exchange(t, conn, append([]byte(head), body...))

	send := usk1422Recorded(t, store, "http", got, spillDir)
	if !bytes.Equal(send.Body, body[:usk1422MaxBody]) {
		t.Errorf("send Body = %d bytes, want the leading %d body bytes", len(send.Body), usk1422MaxBody)
	}
	if want := head + string(body[:usk1422MaxBody]); string(send.RawBytes) != want {
		t.Errorf("send RawBytes = %d bytes, want the header section + the leading %d body wire bytes (%d)",
			len(send.RawBytes), usk1422MaxBody, len(want))
	}
	if send.Method != "POST" || send.URL == nil || send.URL.Path != "/upload" || send.URL.RawQuery != "id=7" {
		t.Errorf("send Method/URL = %q/%v, want POST /upload?id=7", send.Method, send.URL)
	}
	if v := send.Headers["X-Trace"]; len(v) != 1 || v[0] != "Kept" {
		t.Errorf("send Headers[X-Trace] = %v, want [Kept]", v)
	}
	if n := upstream.received(); n != 0 {
		t.Errorf("upstream received %d bytes; want the refused request never forwarded", n)
	}
}
