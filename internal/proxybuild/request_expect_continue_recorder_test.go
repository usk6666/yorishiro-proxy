package proxybuild

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
)

// USK-1420 Test Plan #9: a buffered Expect: 100-continue request refused
// with 413 after the proxy's own 100 Continue is recorded with the
// ProxyContinue anomaly on its send Flow. The *RequestHeadError is the one
// a real client-facing http1 Layer builds, not a hand-built value.

func TestRequestHeadRecorder_BodyTooLargeAfterProxyContinue(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()

	const maxBody = 4096
	l := http1.New(server, "s", envelope.Send,
		http1.WithRequestBodyMode(func(*envelope.Envelope, *envelope.HTTPMessage) layer.BodyMode { return layer.Buffer() }),
		http1.WithMaxBodySize(maxBody),
		http1.WithBodySpillDir(t.TempDir()))
	defer l.Close()

	body := strings.Repeat("x", 2*maxBody)
	head := "POST /up HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\n\r\n"
	go func() {
		_, _ = io.WriteString(client, head+body)
		_ = client.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, client)
	}()

	var ch layer.Channel
	select {
	case ch = <-l.Channels():
	case <-time.After(5 * time.Second):
		t.Fatal("no Channel")
	}
	_, nextErr := ch.Next(context.Background())
	var head413 *http1.RequestHeadError
	if !errors.As(nextErr, &head413) || head413.Reason != http1.RequestBodyTooLarge {
		t.Fatalf("Next err = %v, want a RequestBodyTooLarge *RequestHeadError", nextErr)
	}

	store := &headRecStore{}
	rec := buildRequestHeadRecorder(store, nil, "live", 1<<20, silentLogger())
	if !recordH1RequestHead(context.Background(), rec, "conn-1", "example.test:80", nextErr) {
		t.Fatal("recordH1RequestHead = false, want true")
	}
	_, flows := store.snapshot()
	if len(flows) != 2 || flows[0].Direction != "send" {
		t.Fatalf("flows = %d (first direction %q), want send + receive", len(flows), flowDirection(flows))
	}
	send := flows[0]
	if got := send.Metadata["http_anomaly_proxy_continue"]; got != "HTTP/1.1 100 Continue" {
		t.Errorf("send Metadata[http_anomaly_proxy_continue] = %q, want %q (metadata %v)", got, "HTTP/1.1 100 Continue", send.Metadata)
	}
	if send.Metadata["http_anomaly_body_too_large"] == "" {
		t.Errorf("send Metadata[http_anomaly_body_too_large] is empty (metadata %v)", send.Metadata)
	}
}

func flowDirection(fs []*flow.Flow) string {
	if len(fs) == 0 {
		return ""
	}
	return fs[0].Direction
}
