//go:build e2e

// USK-1485 smoke: an HTTP/2 client (net/http) sends a buffered request
// whose body is over max_body_size through the CONNECT/MITM path. It gets
// the proxy's 413, the Stream records request_body_too_large with the Send
// Flow and its BodyTooLarge anomaly, and no spill file is left behind.
package proxybuild_test

import (
	"bytes"
	"context"
	"fmt"
	gohttp "net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
)

func TestH2BufferedRequest_OverMaxBodySize_Smoke(t *testing.T) {
	const maxBody = 1000
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var hits atomic.Int32
	origin := startScriptedH2Origin(t, func(_ int, _ *h2Peer, _ h2Ev) { hits.Add(1) })
	tf := httprules.NewTransformEngine()
	rule, err := httprules.CompileTransformRule("rb", 0, httprules.DirectionRequest,
		"", "", nil, httprules.TransformReplaceBody, "", "", "never-matches", "y")
	if err != nil {
		t.Fatal(err)
	}
	tf.AddRule(*rule)
	spill := t.TempDir()
	store := &flowStoreForH2Pool{}
	proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{
		transform: tf, maxBody: maxBody, spillDir: spill, spillThreshold: 256,
	})

	body := bytes.Repeat([]byte("q"), 1200)
	client := newH2ClientThroughProxyForPoolTest(proxyAddr, origin.addr)
	req, err := gohttp.NewRequestWithContext(ctx, gohttp.MethodPost, "https://"+origin.addr+"/upload", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != gohttp.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", resp.StatusCode)
	}

	waitStreamOutcomes(t, store, map[string]int{"error/request_body_too_large": 1}, 10*time.Second)
	send := waitSemanticFlow(t, store, "send", 10*time.Second)
	if got, want := send.Metadata["http_anomaly_body_too_large"], fmt.Sprintf("max_body_size=%d", maxBody); got != want {
		t.Errorf("send flow http_anomaly_body_too_large = %q, want %q", got, want)
	}
	if !bytes.Equal(send.Body, body[:maxBody]) {
		t.Errorf("send flow body = %d bytes, want the leading %d", len(send.Body), maxBody)
	}
	entries, err := os.ReadDir(spill)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("%d spill files remain, want 0", len(entries))
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("origin received %d request stream(s), want 0", n)
	}
}
