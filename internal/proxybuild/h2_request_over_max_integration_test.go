//go:build e2e && !e2e_smoke

// USK-1485: a buffered HTTP/2 request (a request-direction replace_body rule
// needs the whole body) whose DATA takes the body over max_body_size. The
// proxy answers the client 413 itself and resets the request half with
// RST_STREAM(NO_ERROR) (RFC 9113 §8.1); the origin never receives the
// request. The recording keeps what arrived: the Stream ends in error /
// request_body_too_large (the HTTP/1.x literal), one Send Flow holds the
// head as received with the leading max_body_size body bytes, every DATA
// byte received and the BodyTooLarge anomaly, and one synthetic Receive
// Flow holds the 413.
package proxybuild_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
)

const reqOverMax = 1000

// neverMatchingRequestTransform returns a Transform engine with one
// request-direction replace_body rule on every path whose pattern never
// matches: the rule only makes the request body buffered.
func neverMatchingRequestTransform(t *testing.T) *httprules.TransformEngine {
	t.Helper()
	tf := httprules.NewTransformEngine()
	rule, err := httprules.CompileTransformRule("rb", 0, httprules.DirectionRequest,
		"", "", nil, httprules.TransformReplaceBody, "", "", "never-matches", "y")
	if err != nil {
		t.Fatal(err)
	}
	tf.AddRule(*rule)
	return tf
}

func overMaxRequestPayloads() (first, second []byte) {
	return bytes.Repeat([]byte("a"), 600), bytes.Repeat([]byte("b"), 600)
}

func h2FieldValue(fields []hpack.HeaderField, name string) string {
	for _, f := range fields {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

// assertClient413ThenNoErrorRST reads the client side of stream 1: HEADERS
// :status 413, DATA END_STREAM with the 413 body, then RST_STREAM(NO_ERROR).
func assertClient413ThenNoErrorRST(t *testing.T, cli *h2Peer) {
	t.Helper()
	evs := cli.collectUntilEnd(t, 1, 10*time.Second)
	if len(evs) != 2 || evs[0].kind != "headers" || h2FieldValue(evs[0].fields, ":status") != "413" ||
		evs[1].kind != "data" || !evs[1].end || string(evs[1].data) != "request body too large\r\n" {
		t.Fatalf("client events = %v, want HEADERS :status 413 then DATA END_STREAM %q", evs, "request body too large\r\n")
	}
	if ct := h2FieldValue(evs[0].fields, "content-type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("413 content-type = %q, want text/plain; charset=utf-8", ct)
	}
	ev, ok := cli.next(t, 1, 10*time.Second)
	if !ok || ev.kind != "rst" || ev.code != http2.ErrCodeNo {
		t.Errorf("client event after the 413 = %v (received=%v), want RST_STREAM(NO_ERROR)", ev, ok)
	}
}

// assertRefusedRecording checks the Stream outcome and tags, the Send Flow
// and the synthetic 413 Receive Flow. wantErrorTag: the listener records
// the session error under tags["error"] (the CONNECT path does; the
// tcp_forwards h2 OnComplete records no error tag for any failure).
func assertRefusedRecording(t *testing.T, store *flowStoreForH2Pool, scheme string, wantRaw []byte, wantErrorTag bool) {
	t.Helper()
	waitStreamOutcomes(t, store, map[string]int{"error/request_body_too_large": 1}, 10*time.Second)
	st := store.Streams()[0]
	want := map[string]string{"closed_by": "proxy", "phase": "body", "wrote_response": "true"}
	var tagged bool
	for _, upd := range store.updatesFor(st.ID) {
		ok := true
		for k, v := range want {
			if upd.AppendTags[k] != v {
				ok = false
			}
		}
		if ok && (!wantErrorTag || strings.Contains(upd.AppendTags["error"], "request body exceeds max_body_size")) {
			tagged = true
		}
	}
	if !tagged {
		t.Errorf("no update of stream %s carries tags %v and the max_body_size error: %+v", st.ID, want, store.updatesFor(st.ID))
	}

	send := waitSemanticFlow(t, store, "send", 10*time.Second)
	if n := len(streamingSemanticFlows(store, "send")); n != 1 {
		t.Errorf("semantic send flows = %d, want 1", n)
	}
	if send.StreamID != st.ID {
		t.Errorf("send flow stream = %s, want %s", send.StreamID, st.ID)
	}
	if send.Method != "POST" || send.URL == nil || send.URL.Scheme != scheme {
		t.Errorf("send flow = %s %v, want POST %s://...", send.Method, send.URL, scheme)
	}
	if !bytes.Equal(send.Body, wantRaw[:reqOverMax]) {
		t.Errorf("send flow body = %d bytes, want the leading %d", len(send.Body), reqOverMax)
	}
	if got, w := send.Metadata["http_anomaly_body_too_large"], fmt.Sprintf("max_body_size=%d", reqOverMax); got != w {
		t.Errorf("send flow http_anomaly_body_too_large = %q, want %q (metadata %v)", got, w, send.Metadata)
	}
	if !bytes.Contains(send.RawBytes, wantRaw) {
		t.Errorf("send flow raw bytes (%d) do not hold the %d DATA bytes received", len(send.RawBytes), len(wantRaw))
	}

	recv := waitSemanticFlow(t, store, "receive", 10*time.Second)
	if n := len(streamingSemanticFlows(store, "receive")); n != 1 {
		t.Errorf("semantic receive flows = %d, want 1", n)
	}
	if recv.StatusCode != 413 || recv.Metadata["synthetic"] != "true" || recv.StreamID != st.ID {
		t.Errorf("receive flow = status %d synthetic %q stream %s, want 413 synthetic on %s",
			recv.StatusCode, recv.Metadata["synthetic"], recv.StreamID, st.ID)
	}
	if recv.Sequence != send.Sequence+1 {
		t.Errorf("receive flow sequence = %d, want %d", recv.Sequence, send.Sequence+1)
	}
}

func countH2FrameRows(store *flowStoreForH2Pool, direction string) int {
	n := 0
	for _, f := range store.Flows() {
		if f.Direction == direction && f.WireLevel == flow.WireLevelH2Frame {
			n++
		}
	}
	return n
}

// TestH2BufferedRequest_OverMaxBodySize_Refused413: CONNECT/MITM h2.
func TestH2BufferedRequest_OverMaxBodySize_Refused413(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	first, second := overMaxRequestPayloads()

	var hits atomic.Int32
	origin := startScriptedH2Origin(t, func(_ int, _ *h2Peer, _ h2Ev) { hits.Add(1) })
	store := &flowStoreForH2Pool{}
	proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{
		transform: neverMatchingRequestTransform(t), maxBody: reqOverMax,
	})
	cli := dialH2PeerThroughProxy(t, proxyAddr, origin.addr)
	mustWrite(t, cli.writeHeaders(1, false, requestFields("POST", origin.addr, "/upload", octetCT)...))
	mustWrite(t, cli.writeData(1, false, first))
	mustWrite(t, cli.writeData(1, false, second))

	assertClient413ThenNoErrorRST(t, cli)
	assertRefusedRecording(t, store, "https", append(append([]byte(nil), first...), second...), true)
	if n := countH2FrameRows(store, "send"); n != 2 {
		t.Errorf("send h2-frame rows = %d, want 2 (one per DATA frame, unchanged)", n)
	}
	assertOriginNeverHit(t, &hits)
}

// TestH2BufferedRequest_OverMaxBodySize_TCPForward: the same through
// tcp_forwards (Protocol "http2", h2c on both legs).
func TestH2BufferedRequest_OverMaxBodySize_TCPForward(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	first, second := overMaxRequestPayloads()

	var hits atomic.Int32
	origin := startScriptedH2OriginH2C(t, func(_ int, _ *h2Peer, _ h2Ev) { hits.Add(1) })
	tf := neverMatchingRequestTransform(t)
	_, fwdAddr, store := startH2ForwardWithDeps(t, ctx, config.ForwardConfig{
		Target: origin.addr, Protocol: "http2",
	}, func(d *proxybuild.Deps) {
		d.HTTPTransformEngine = tf
		d.BuildConfig.MaxBodySize = reqOverMax
	})
	cli := dialH2PeerDirect(t, fwdAddr)
	mustWrite(t, cli.writeHeaders(1, false,
		hpack.HeaderField{Name: ":method", Value: "POST"},
		hpack.HeaderField{Name: ":scheme", Value: "http"},
		hpack.HeaderField{Name: ":authority", Value: origin.addr},
		hpack.HeaderField{Name: ":path", Value: "/upload"},
		octetCT))
	mustWrite(t, cli.writeData(1, false, first))
	mustWrite(t, cli.writeData(1, false, second))

	assertClient413ThenNoErrorRST(t, cli)
	assertRefusedRecording(t, store, "http", append(append([]byte(nil), first...), second...), false)
	assertOriginNeverHit(t, &hits)
}

// TestH2GRPCWebRequest_OverMaxBodySize_Refused413: gRPC-Web over HTTP/2 is
// always buffered, so a request over max_body_size is refused the same way.
func TestH2GRPCWebRequest_OverMaxBodySize_Refused413(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// One LPM frame declaring 1195 bytes, sent in two DATA frames.
	frame := append([]byte{0x00, 0x00, 0x00, 0x04, 0xab}, bytes.Repeat([]byte("z"), 0x4ab)...)

	var hits atomic.Int32
	origin := startScriptedH2Origin(t, func(_ int, _ *h2Peer, _ h2Ev) { hits.Add(1) })
	store := &flowStoreForH2Pool{}
	proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{maxBody: reqOverMax})
	cli := dialH2PeerThroughProxy(t, proxyAddr, origin.addr)
	mustWrite(t, cli.writeHeaders(1, false, requestFields("POST", origin.addr, "/pkg.Svc/Call",
		hpack.HeaderField{Name: "content-type", Value: "application/grpc-web+proto"})...))
	mustWrite(t, cli.writeData(1, false, frame[:600]))
	mustWrite(t, cli.writeData(1, false, frame[600:]))

	assertClient413ThenNoErrorRST(t, cli)
	waitStreamOutcomes(t, store, map[string]int{"error/request_body_too_large": 1}, 10*time.Second)
	send := waitSemanticFlow(t, store, "send", 10*time.Second)
	if got, w := send.Metadata["http_anomaly_body_too_large"], fmt.Sprintf("max_body_size=%d", reqOverMax); got != w {
		t.Errorf("send flow http_anomaly_body_too_large = %q, want %q (metadata %v)", got, w, send.Metadata)
	}
	if !bytes.Equal(send.Body, frame[:reqOverMax]) {
		t.Errorf("send flow body = %d bytes, want the leading %d", len(send.Body), reqOverMax)
	}
	assertOriginNeverHit(t, &hits)
}

// TestH2StreamedRequest_OverMaxBodySize_Forwarded (guard): with no rule the
// request body streams, and max_body_size does not bound a streamed body.
func TestH2StreamedRequest_OverMaxBodySize_Forwarded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	first, second := overMaxRequestPayloads()
	want := append(append([]byte(nil), first...), second...)

	got := make(chan []byte, 1)
	origin := startScriptedH2Origin(t, func(_ int, p *h2Peer, req h2Ev) {
		go func() {
			body, _ := dataPayloads(p.collectUntilEnd(t, req.stream, 10*time.Second))
			got <- body
			_ = p.writeHeaders(req.stream, true, hpack.HeaderField{Name: ":status", Value: "204"})
		}()
	})
	store := &flowStoreForH2Pool{}
	proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{maxBody: reqOverMax})
	cli := dialH2PeerThroughProxy(t, proxyAddr, origin.addr)
	mustWrite(t, cli.writeHeaders(1, false, requestFields("POST", origin.addr, "/upload", octetCT)...))
	mustWrite(t, cli.writeData(1, false, first))
	mustWrite(t, cli.writeData(1, true, second))

	select {
	case b := <-got:
		if !bytes.Equal(b, want) {
			t.Errorf("origin received %d body bytes, want all %d", len(b), len(want))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("origin never received the request body")
	}
	evs := cli.collectUntilEnd(t, 1, 10*time.Second)
	if len(evs) != 1 || evs[0].kind != "headers" || h2FieldValue(evs[0].fields, ":status") != "204" {
		t.Errorf("client events = %v, want HEADERS :status 204", evs)
	}
	waitStreamOutcomes(t, store, map[string]int{"complete/": 1}, 10*time.Second)
}
