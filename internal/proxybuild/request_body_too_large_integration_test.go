//go:build e2e && !e2e_smoke

package proxybuild_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	gohttp "net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

// USK-1422 exhaustive: the over-limit refusal and its record on a chunked
// body and on the CONNECT-MITM and tcp_forwards entry paths.

func TestProxybuild_PlainHTTP_ChunkedRequestBodyTooLargeRecorded(t *testing.T) {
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

	sem := usk1422Body(2 * usk1422MaxBody)
	var wire bytes.Buffer
	for off := 0; off < len(sem); off += 100 {
		end := min(off+100, len(sem))
		fmt.Fprintf(&wire, "%x\r\n%s\r\n", end-off, sem[off:end])
	}
	wire.WriteString("0\r\n\r\n")
	head := "POST http://" + upstream.addr() + "/c HTTP/1.1\r\nHost: " + upstream.addr() +
		"\r\nTransfer-Encoding: chunked\r\n\r\n"
	got := usk1422Exchange(t, conn, append([]byte(head), wire.Bytes()...))

	send := usk1422Recorded(t, store, "http", got, spillDir)
	if !bytes.Equal(send.Body, sem[:usk1422MaxBody]) {
		t.Errorf("send Body = %d bytes, want the leading %d decoded bytes", len(send.Body), usk1422MaxBody)
	}
	// The raw capture keeps the leading max_body_size wire bytes, chunk
	// framing included.
	if want := head + wire.String()[:usk1422MaxBody]; string(send.RawBytes) != want {
		t.Errorf("send RawBytes = %d bytes, want the header section + the leading %d chunked wire bytes (%d)",
			len(send.RawBytes), usk1422MaxBody, len(want))
	}
	if n := upstream.received(); n != 0 {
		t.Errorf("upstream received %d bytes; want the refused request never forwarded", n)
	}
}

func TestProxybuild_CONNECT_MITM_RequestBodyTooLargeRecorded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	hits := make(chan struct{}, 8)
	upstream := httptest.NewTLSServer(gohttp.HandlerFunc(func(w gohttp.ResponseWriter, _ *gohttp.Request) {
		hits <- struct{}{}
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	target := strings.TrimPrefix(upstream.URL, "https://")

	spillDir := t.TempDir()
	store := &usk1181Store{}
	_, proxyAddr := startUSK1422Manager(t, ctx, store, spillDir)
	raw, err := connectTunnelDialerForPoolTest(proxyAddr, target)
	if err != nil {
		t.Fatalf("CONNECT: %v", err)
	}
	defer raw.Close()
	tconn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // test
		NextProtos:         []string{"http/1.1"},
		ServerName:         "127.0.0.1",
	})
	_ = tconn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	body := usk1422Body(2 * usk1422MaxBody)
	head := "POST /tls HTTP/1.1\r\nHost: " + target + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	got := usk1422Exchange(t, tconn, append([]byte(head), body...))

	send := usk1422Recorded(t, store, "https", got, spillDir)
	if !bytes.Equal(send.Body, body[:usk1422MaxBody]) {
		t.Errorf("send Body = %d bytes, want the leading %d body bytes", len(send.Body), usk1422MaxBody)
	}
	if len(hits) != 0 {
		t.Error("upstream served the refused request")
	}
}

func TestProxybuild_TCPForward_RequestBodyTooLargeRecorded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	upstream := startUSK1422Upstream(t)
	spillDir := t.TempDir()
	store := &usk1181Store{}
	mgr, _ := startUSK1422Manager(t, ctx, store, spillDir)
	if err := mgr.StartTCPForwards(ctx, proxybuild.TCPForwardParams{
		Forwards: map[string]*config.ForwardConfig{
			"0": {Target: upstream.addr(), Protocol: "http"},
		},
	}); err != nil {
		t.Fatalf("StartTCPForwards: %v", err)
	}
	fwdAddr := mgr.TCPForwardAddrs()["0"]
	if fwdAddr == "" {
		t.Fatal("TCPForwardAddrs missing port 0")
	}

	conn, err := net.DialTimeout("tcp", fwdAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial forward: %v", err)
	}
	defer conn.Close()
	body := usk1422Body(2 * usk1422MaxBody)
	head := "POST /fwd HTTP/1.1\r\nHost: " + upstream.addr() + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	got := usk1422Exchange(t, conn, append([]byte(head), body...))

	send := usk1422Recorded(t, store, "http", got, spillDir)
	if want := head + string(body[:usk1422MaxBody]); string(send.RawBytes) != want {
		t.Errorf("send RawBytes = %d bytes, want %d", len(send.RawBytes), len(want))
	}
	if n := upstream.received(); n != 0 {
		t.Errorf("upstream received %d bytes; want the refused request never forwarded", n)
	}
}

// TestProxybuild_PlainHTTP_RequestBodyTooLargeRecorded_DefaultSpill leaves
// body_spill_threshold at its default, far above max_body_size, so the
// over-limit body ends before the in-memory read fills (review F-1).
func TestProxybuild_PlainHTTP_RequestBodyTooLargeRecorded_DefaultSpill(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	upstream := startUSK1422Upstream(t)
	spillDir := t.TempDir()
	store := &usk1181Store{}
	_, proxyAddr := startUSK1422ManagerSpill(t, ctx, store, spillDir, 0)

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	body := usk1422Body(2 * usk1422MaxBody)
	head := "POST http://" + upstream.addr() + "/upload HTTP/1.1\r\nHost: " + upstream.addr() +
		"\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	got := usk1422Exchange(t, conn, append([]byte(head), body...))

	send := usk1422Recorded(t, store, "http", got, spillDir)
	if !bytes.Equal(send.Body, body[:usk1422MaxBody]) {
		t.Errorf("send Body = %d bytes, want the leading %d body bytes", len(send.Body), usk1422MaxBody)
	}
	if n := upstream.received(); n != 0 {
		t.Errorf("upstream received %d bytes; want the refused request never forwarded", n)
	}
}
