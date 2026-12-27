//go:build e2e && !e2e_smoke

// USK-1425: a buffered HTTP/2 request (a rule needs the whole body, so the
// aggregator emits nothing before END_STREAM) that the client resets
// mid-body. The h2-frame Send overlay has already created the Stream row
// (state active) from the first DATA frame, but the session never received
// an envelope and the upstream was never dialed, so OnComplete would see an
// empty StreamID. The Stream must still end in error.
package proxybuild_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
)

// uploadRequestTransform returns a Transform engine with one request-direction
// replace_body rule on /upload, which makes the request body buffered.
func uploadRequestTransform(t *testing.T) *httprules.TransformEngine {
	t.Helper()
	tf := httprules.NewTransformEngine()
	rule, err := httprules.CompileTransformRule("rb", 0, httprules.DirectionRequest,
		"", "^/upload$", nil, httprules.TransformReplaceBody, "", "", "x", "y")
	if err != nil {
		t.Fatal(err)
	}
	tf.AddRule(*rule)
	return tf
}

// waitActiveStreamRow polls until exactly one Stream row exists in state
// active — the row the h2-frame Send overlay creates from the first DATA
// frame of the buffered request.
func waitActiveStreamRow(t *testing.T, store *flowStoreForH2Pool, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		st := store.Streams()
		if len(st) == 1 && st[0].State == "active" {
			return st[0].ID
		}
		if time.Now().After(deadline) {
			t.Fatalf("streams = %v, want one active Stream created by the h2-frame overlay", streamOutcomes(st))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// assertErrorTag checks that the terminal update of streamID carries the
// session's client-side error under tags["error"].
func assertErrorTag(t *testing.T, store *flowStoreForH2Pool, streamID string) {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	for _, upd := range store.updates[streamID] {
		if strings.HasPrefix(upd.AppendTags["error"], "client.Next:") {
			return
		}
	}
	t.Errorf("no update of stream %s carries tags[error] starting with %q: %+v", streamID, "client.Next:", store.updates[streamID])
}

// assertOriginNeverHit checks that the origin saw no request stream within
// a short settle window.
func assertOriginNeverHit(t *testing.T, hits *atomic.Int32) {
	t.Helper()
	time.Sleep(500 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Errorf("origin received %d request stream(s), want 0 (the buffered request must not be sent)", n)
	}
}

// TestH2BufferedRequest_ClientRSTMidBody_StreamEndsError: CONNECT/MITM h2,
// client sends HEADERS + DATA (no END_STREAM) + RST_STREAM(CANCEL) on a
// buffered request → exactly one Stream, ending error/canceled; the origin
// never receives the request.
func TestH2BufferedRequest_ClientRSTMidBody_StreamEndsError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var hits atomic.Int32
	origin := startScriptedH2Origin(t, func(_ int, _ *h2Peer, _ h2Ev) { hits.Add(1) })
	store := &flowStoreForH2Pool{}
	proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{transform: uploadRequestTransform(t)})
	cli := dialH2PeerThroughProxy(t, proxyAddr, origin.addr)

	mustWrite(t, cli.writeHeaders(1, false, requestFields("POST", origin.addr, "/upload", octetCT)...))
	mustWrite(t, cli.writeData(1, false, []byte("part1")))
	id := waitActiveStreamRow(t, store, 10*time.Second)
	mustWrite(t, cli.writeRST(1, http2.ErrCodeCancel))

	waitStreamOutcomes(t, store, map[string]int{"error/canceled": 1}, 10*time.Second)
	assertErrorTag(t, store, id)
	assertOriginNeverHit(t, &hits)
}

// TestH2BufferedRequest_ClientRSTMidBody_TCPForward: same scenario through
// tcp_forwards (Protocol "http2", h2c on both legs).
func TestH2BufferedRequest_ClientRSTMidBody_TCPForward(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var hits atomic.Int32
	origin := startScriptedH2OriginH2C(t, func(_ int, _ *h2Peer, _ h2Ev) { hits.Add(1) })
	tf := uploadRequestTransform(t)
	_, fwdAddr, store := startH2ForwardWithDeps(t, ctx, config.ForwardConfig{
		Target: origin.addr, Protocol: "http2",
	}, func(d *proxybuild.Deps) { d.HTTPTransformEngine = tf })
	cli := dialH2PeerDirect(t, fwdAddr)

	mustWrite(t, cli.writeHeaders(1, false,
		hpack.HeaderField{Name: ":method", Value: "POST"},
		hpack.HeaderField{Name: ":scheme", Value: "http"},
		hpack.HeaderField{Name: ":authority", Value: origin.addr},
		hpack.HeaderField{Name: ":path", Value: "/upload"},
		octetCT))
	mustWrite(t, cli.writeData(1, false, []byte("part1")))
	waitActiveStreamRow(t, store, 10*time.Second)
	mustWrite(t, cli.writeRST(1, http2.ErrCodeCancel))

	waitStreamOutcomes(t, store, map[string]int{"error/canceled": 1}, 10*time.Second)
	// No tags["error"] check here: the tcp_forwards h2 OnComplete
	// (tcpForwardH2SessionOpts) writes State / FailureReason only, on every
	// error path, unlike the CONNECT path's buildOnCompleteFunc.
	assertOriginNeverHit(t, &hits)
}

// TestH2BufferedRequest_ClientRSTAfterHeaders_NoStream (guard): a buffered
// request reset after HEADERS with no DATA creates no overlay row, and the
// fallback StreamID must not create a Stream either.
func TestH2BufferedRequest_ClientRSTAfterHeaders_NoStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var hits atomic.Int32
	origin := startScriptedH2Origin(t, func(_ int, _ *h2Peer, _ h2Ev) { hits.Add(1) })
	store := &flowStoreForH2Pool{}
	proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{transform: uploadRequestTransform(t)})
	cli := dialH2PeerThroughProxy(t, proxyAddr, origin.addr)

	mustWrite(t, cli.writeHeaders(1, false, requestFields("POST", origin.addr, "/upload", octetCT)...))
	mustWrite(t, cli.writeRST(1, http2.ErrCodeCancel))

	assertOriginNeverHit(t, &hits)
	if st := store.Streams(); len(st) != 0 {
		t.Errorf("streams = %v, want none for a request reset before any DATA", streamOutcomes(st))
	}
}
