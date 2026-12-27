//go:build e2e && !e2e_smoke

// USK-1423 exhaustive tier: an upstream that answers a streamed h2 upload
// early (413 with END_STREAM) and then resets the request half with
// RST_STREAM(NO_ERROR) — what Go's net/http2 server does when a handler
// returns without draining the request body (RFC 9113 §8.1).
package proxybuild_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/config"
)

var (
	earlyPart1 = []byte("upload-part-one")
	earlyPart2 = []byte("upload-part-two")
)

// earlyResponseOrigin answers each request with 413 + END_STREAM as soon as
// the first request DATA arrives, then resets the stream with NO_ERROR.
func earlyResponseOrigin(_ int, p *h2Peer, req h2Ev) {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case ev := <-p.stream(req.stream):
			if ev.kind != "data" {
				continue
			}
			_ = p.writeHeaders(req.stream, true, hpack.HeaderField{Name: ":status", Value: "413"})
			_ = p.writeRST(req.stream, http2.ErrCodeNo)
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// assertEarlyResponseUpload drives the client side and checks the wire and
// the recording: the 413 ends with END_STREAM, the next client DATA is
// answered with RST_STREAM(NO_ERROR), the Stream completes, the send Flow
// holds the bytes read and the receive Flow the 413.
func assertEarlyResponseUpload(t *testing.T, cli *h2Peer, store *flowStoreForH2Pool, head []hpack.HeaderField) {
	t.Helper()
	mustWrite(t, cli.writeHeaders(1, false, head...))
	mustWrite(t, cli.writeData(1, false, earlyPart1))

	evs := cli.collectUntilEnd(t, 1, 10*time.Second)
	if len(evs) == 0 || evs[0].kind != "headers" || evs[0].field(":status") != "413" || !evs[len(evs)-1].end {
		t.Fatalf("client events = %v, want the 413 ending with END_STREAM", evs)
	}
	// The client keeps uploading; the proxy stops reading and resets.
	_ = cli.writeData(1, false, earlyPart2)
	ev, ok := cli.next(t, 1, 10*time.Second)
	if !ok || ev.kind != "rst" || ev.code != http2.ErrCodeNo {
		t.Fatalf("after the 413 the client got %v (ok=%v), want RST_STREAM(NO_ERROR)", ev, ok)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		st := store.Streams()
		if len(st) == 1 && st[0].State == "complete" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("streams = %v, want one Stream in state complete", streamOutcomes(st))
		}
		time.Sleep(20 * time.Millisecond)
	}
	send := waitSemanticFlow(t, store, "send", 5*time.Second)
	full := append(append([]byte(nil), earlyPart1...), earlyPart2...)
	if !bytes.HasPrefix(send.Body, earlyPart1) || !bytes.HasPrefix(full, send.Body) {
		t.Errorf("recorded request body = %q, want part1 and at most part2 after it", send.Body)
	}
	if a := send.Metadata["http_anomaly_truncated_body"]; a != "" {
		t.Errorf("send flow records a truncated body (%q); the upstream stopping is not a truncation", a)
	}
	recv := waitSemanticFlow(t, store, "receive", 5*time.Second)
	if recv.StatusCode != 413 {
		t.Errorf("receive flow status = %d, want 413", recv.StatusCode)
	}
}

// TestH2EarlyResponse_UpstreamNoErrorResetStopsUpload (T4): CONNECT MITM.
func TestH2EarlyResponse_UpstreamNoErrorResetStopsUpload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	origin := startScriptedH2Origin(t, earlyResponseOrigin)
	store := &flowStoreForH2Pool{}
	proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{})
	cli := dialH2PeerThroughProxy(t, proxyAddr, origin.addr)
	assertEarlyResponseUpload(t, cli, store, requestFields("POST", origin.addr, "/upload", octetCT))
}

// TestH2EarlyResponse_TCPForwardH2 (T5): the same over tcp_forwards h2.
func TestH2EarlyResponse_TCPForwardH2(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	origin := startScriptedH2OriginH2C(t, earlyResponseOrigin)
	_, fwdAddr, store := startH2ForwardForRedialTest(t, ctx, config.ForwardConfig{
		Target: origin.addr, Protocol: "http2",
	})
	cli := dialH2PeerDirect(t, fwdAddr)
	assertEarlyResponseUpload(t, cli, store, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: origin.addr},
		{Name: ":path", Value: "/fwd-upload"},
		octetCT,
	})
}
