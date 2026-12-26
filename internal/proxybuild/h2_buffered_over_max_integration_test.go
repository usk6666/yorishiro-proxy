//go:build e2e && !e2e_smoke

// USK-1486: a buffered HTTP/2 response (a response-direction replace_body
// rule needs the whole body) whose DATA takes the body over max_body_size.
// The client wire is unchanged: no HEADERS, only RST_STREAM (the proxy
// never synthesizes a response the upstream did not complete; USK-1444),
// and the origin's stream is reset with INTERNAL_ERROR. The recording now
// keeps what arrived: one Receive Flow with the leading max_body_size body
// bytes, the whole raw DATA received and the BodyTooLarge anomaly, and the
// Stream in error / internal_error.
package proxybuild_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
)

func TestH2BufferedResponse_OverMaxBodySize(t *testing.T) {
	const maxBody = 1000
	first := bytes.Repeat([]byte("a"), 600)
	second := bytes.Repeat([]byte("b"), 600)
	wantRaw := append(append([]byte(nil), first...), second...)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	originPeer := make(chan *h2Peer, 1)
	origin := startScriptedH2Origin(t, func(_ int, p *h2Peer, req h2Ev) {
		_ = p.writeHeaders(req.stream, false,
			hpack.HeaderField{Name: ":status", Value: "200"},
			hpack.HeaderField{Name: "content-type", Value: "application/octet-stream"})
		_ = p.writeData(req.stream, false, first)
		_ = p.writeData(req.stream, false, second)
		select {
		case originPeer <- p:
		default:
		}
	})
	tf := httprules.NewTransformEngine()
	rule, err := httprules.CompileTransformRule("rb", 0, httprules.DirectionResponse,
		"", "^/toobig$", nil, httprules.TransformReplaceBody, "", "", "never-matches", "y")
	if err != nil {
		t.Fatal(err)
	}
	tf.AddRule(*rule)

	store := &flowStoreForH2Pool{}
	proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{transform: tf, maxBody: maxBody})
	cli := dialH2PeerThroughProxy(t, proxyAddr, origin.addr)
	mustWrite(t, cli.writeHeaders(1, true, requestFields("GET", origin.addr, "/toobig")...))

	// Client view (unchanged by USK-1486): no HEADERS, only RST_STREAM.
	evs := cli.collectUntilEnd(t, 1, 10*time.Second)
	if len(evs) != 1 || evs[0].kind != "rst" || evs[0].code != http2.ErrCodeCancel {
		t.Errorf("client events = %v, want only RST_STREAM(CANCEL)", evs)
	}

	// Origin view: its stream is reset with INTERNAL_ERROR.
	var p *h2Peer
	select {
	case p = <-originPeer:
	case <-time.After(10 * time.Second):
		t.Fatal("origin never answered the request")
	}
	var originCode http2.ErrCode
	var gotRST bool
	for deadline := time.Now().Add(10 * time.Second); !gotRST && time.Now().Before(deadline); {
		ev, ok := p.next(t, 1, time.Until(deadline))
		if !ok {
			break
		}
		if ev.kind == "rst" {
			originCode, gotRST = ev.code, true
		}
	}
	if !gotRST || originCode != http2.ErrCodeInternal {
		t.Errorf("origin RST_STREAM = %v (received=%v), want INTERNAL_ERROR", originCode, gotRST)
	}

	waitStreamOutcomes(t, store, map[string]int{"error/internal_error": 1}, 10*time.Second)

	// Recording (USK-1486): the Receive Flow keeps the leading bytes.
	recv := streamingSemanticFlows(store, "receive")
	for deadline := time.Now().Add(10 * time.Second); len(recv) == 0 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		recv = streamingSemanticFlows(store, "receive")
	}
	if len(recv) != 1 {
		t.Fatalf("receive flows = %d, want 1", len(recv))
	}
	fl := recv[0]
	if fl.StatusCode != 200 {
		t.Errorf("receive flow status = %d, want 200", fl.StatusCode)
	}
	if !bytes.Equal(fl.Body, wantRaw[:maxBody]) {
		t.Errorf("recorded receive body = %d bytes, want the leading %d", len(fl.Body), maxBody)
	}
	if got, want := fl.Metadata["http_anomaly_body_too_large"], fmt.Sprintf("max_body_size=%d", maxBody); got != want {
		t.Errorf("receive flow http_anomaly_body_too_large = %q, want %q (metadata %v)", got, want, fl.Metadata)
	}
	if !bytes.HasSuffix(fl.RawBytes, wantRaw) {
		t.Errorf("receive flow raw bytes (%d) do not end with the %d DATA bytes received", len(fl.RawBytes), len(wantRaw))
	}
}
