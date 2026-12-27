//go:build e2e && !e2e_smoke

// USK-1494: the record copies RecordStep keeps of a streamed HTTP body move
// to a temp file in body_spill_dir once they pass body_spill_threshold, on
// the live BuildLiveStack CONNECT MITM path (HTTP/1.1 and HTTP/2). The
// record is the same as without spilling, the temp files are gone once the
// body ended, and an unusable spill dir never stops the forwarding.
package proxybuild_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	gohttp "net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
)

const (
	captureSpillThreshold = 64 << 10
	captureSpillPart1     = 512 << 10
	captureSpillPart2     = 64 << 10
)

// captureSpillFiles lists the body-spill temp files in dir.
func captureSpillFiles(dir string) []string {
	n, _ := filepath.Glob(filepath.Join(dir, config.BodySpillPrefix+"*"))
	return n
}

// waitCaptureSpillFiles polls until dir holds at least one spill file.
func waitCaptureSpillFiles(t *testing.T, dir string, within time.Duration) {
	t.Helper()
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		if len(captureSpillFiles(dir)) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %s* file in the spill dir while the body was forwarded past the threshold", config.BodySpillPrefix)
}

// waitNoCaptureSpillFiles polls until dir holds no spill file.
func waitNoCaptureSpillFiles(t *testing.T, dir string, within time.Duration) {
	t.Helper()
	end := time.Now().Add(within)
	for {
		left := captureSpillFiles(dir)
		if len(left) == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("spill files left after the body ended: %v", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitCompleteSemanticFlow polls until a semantic flow of direction whose
// body capture has completed (Body non-empty or BodyTruncated) is recorded.
func waitCompleteSemanticFlow(t *testing.T, store *flowStoreForH2Pool, direction string, timeout time.Duration) *flow.Flow {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, f := range streamingSemanticFlows(store, direction) {
			if len(f.Body) > 0 || f.BodyTruncated {
				return f
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s flow with a body recorded within %v", direction, timeout)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// startCaptureSpillH1Upstream answers one GET with a Content-Length
// response: the head and part1, then part2 once gate opens. It returns the
// address and the exact response bytes it wrote.
func startCaptureSpillH1Upstream(t *testing.T, gate *gateCh) (string, []byte, []byte) {
	t.Helper()
	part1 := makeStreamingBody(captureSpillPart1)
	part2 := bytes.Repeat([]byte("z"), captureSpillPart2)
	body := append(append([]byte(nil), part1...), part2...)
	head := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n")
	wire := append(append([]byte(nil), head...), body...)
	up := startUSK1229Upstream(t, true, func(_ int, c net.Conn, br *bufio.Reader) {
		if _, err := usk1229ReadHead(br); err != nil {
			return
		}
		if _, err := c.Write(append(append([]byte(nil), head...), part1...)); err != nil {
			return
		}
		gate.wait(20 * time.Second)
		_, _ = c.Write(part2)
	})
	return up.Addr(), wire, body
}

// h1CaptureSpillGet sends a GET through the MITM tunnel and returns the
// response head + body bytes; it reads part1 before opening gate (after
// running midway) and the rest after.
func h1CaptureSpillGet(t *testing.T, proxyAddr, upAddr string, wireLen int, gate *gateCh, midway func()) []byte {
	t.Helper()
	c, br := usk1229DialMITM(t, proxyAddr, upAddr)
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(c, "GET /big HTTP/1.1\r\nHost: "+upAddr+"\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	got := make([]byte, wireLen)
	first := wireLen - captureSpillPart2
	if _, err := io.ReadFull(br, got[:first]); err != nil {
		t.Fatalf("read head + part 1: %v", err)
	}
	midway()
	gate.open()
	if _, err := io.ReadFull(br, got[first:]); err != nil {
		t.Fatalf("read part 2: %v", err)
	}
	return got
}

// TestRecordCaptureSpill_H1StreamedResponse: an HTTP/1.1 streamed response
// over the threshold puts the record copies in the spill dir while it is
// forwarded; afterwards the dir is empty, and the client, the upstream and
// the flow all have the same bytes.
func TestRecordCaptureSpill_H1StreamedResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	spillDir := t.TempDir()
	gate := newGateCh()
	defer gate.open()
	upAddr, wire, body := startCaptureSpillH1Upstream(t, gate)

	store := &flowStoreForH2Pool{}
	proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{spillDir: spillDir, spillThreshold: captureSpillThreshold})
	got := h1CaptureSpillGet(t, proxyAddr, upAddr, len(wire), gate, func() {
		waitCaptureSpillFiles(t, spillDir, 5*time.Second)
	})
	if !bytes.Equal(got, wire) {
		t.Fatalf("client received %d bytes differing from the %d the upstream wrote", len(got), len(wire))
	}

	fl := waitCompleteSemanticFlow(t, store, "receive", 10*time.Second)
	if !bytes.Equal(fl.Body, body) {
		t.Errorf("recorded Body len = %d, want the %d bytes sent", len(fl.Body), len(body))
	}
	if !bytes.Equal(fl.RawBytes, wire) {
		t.Errorf("recorded RawBytes len = %d, want the %d wire bytes", len(fl.RawBytes), len(wire))
	}
	if fl.BodyTruncated {
		t.Errorf("BodyTruncated = true, want false")
	}
	waitNoCaptureSpillFiles(t, spillDir, 5*time.Second)
}

// TestRecordCaptureSpill_H2StreamedResponseAndRequest: the same over HTTP/2,
// for a streamed response and a streamed request body.
func TestRecordCaptureSpill_H2StreamedResponseAndRequest(t *testing.T) {
	t.Run("response", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		spillDir := t.TempDir()
		part1 := makeStreamingBody(captureSpillPart1)
		part2 := bytes.Repeat([]byte("z"), captureSpillPart2)
		gate := newGateCh()
		defer gate.open()
		upAddr, _, upShutdown := startH2TLSUpstreamForPoolTest(t, "localhost", gohttp.HandlerFunc(func(w gohttp.ResponseWriter, r *gohttp.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(200)
			_, _ = w.Write(part1)
			w.(gohttp.Flusher).Flush()
			gate.wait(20 * time.Second)
			_, _ = w.Write(part2)
		}))
		defer upShutdown()

		store := &flowStoreForH2Pool{}
		proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{spillDir: spillDir, spillThreshold: captureSpillThreshold})
		cli := newH2ClientThroughProxyForPoolTest(proxyAddr, upAddr)
		req, _ := gohttp.NewRequestWithContext(ctx, gohttp.MethodGet, "https://"+upAddr+"/big", nil)
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		got := make([]byte, len(part1))
		if _, err := io.ReadFull(resp.Body, got); err != nil {
			t.Fatalf("read part 1: %v", err)
		}
		waitCaptureSpillFiles(t, spillDir, 5*time.Second)
		gate.open()
		rest, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read rest: %v", err)
		}
		want := append(append([]byte(nil), part1...), part2...)
		if !bytes.Equal(append(got, rest...), want) {
			t.Fatalf("client received %d bytes differing from the %d sent", len(got)+len(rest), len(want))
		}

		fl := waitCompleteSemanticFlow(t, store, "receive", 10*time.Second)
		if !bytes.Equal(fl.Body, want) {
			t.Errorf("recorded Body len = %d, want the %d bytes sent", len(fl.Body), len(want))
		}
		if fl.BodyTruncated || fl.Metadata["http_anomaly_raw_body_truncated"] != "" {
			t.Errorf("record marked cut: BodyTruncated=%v raw=%q", fl.BodyTruncated, fl.Metadata["http_anomaly_raw_body_truncated"])
		}
		if len(fl.RawBytes) < len(want) {
			t.Errorf("recorded RawBytes len = %d, want at least the %d body bytes", len(fl.RawBytes), len(want))
		}
		waitNoCaptureSpillFiles(t, spillDir, 5*time.Second)
	})

	t.Run("request", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		spillDir := t.TempDir()
		part1 := makeStreamingBody(captureSpillPart1)
		part2 := bytes.Repeat([]byte("q"), captureSpillPart2)
		originGotPart1 := newGateCh()
		gotBody := make(chan []byte, 1)
		upAddr, _, upShutdown := startH2TLSUpstreamForPoolTest(t, "localhost", gohttp.HandlerFunc(func(w gohttp.ResponseWriter, r *gohttp.Request) {
			b := make([]byte, len(part1))
			if _, err := io.ReadFull(r.Body, b); err != nil {
				w.WriteHeader(500)
				return
			}
			originGotPart1.open()
			rest, _ := io.ReadAll(r.Body)
			gotBody <- append(b, rest...)
			w.WriteHeader(200)
		}))
		defer upShutdown()

		store := &flowStoreForH2Pool{}
		proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{spillDir: spillDir, spillThreshold: captureSpillThreshold})
		cli := newH2ClientThroughProxyForPoolTest(proxyAddr, upAddr)
		pr, pw := io.Pipe()
		defer pw.Close()
		req, _ := gohttp.NewRequestWithContext(ctx, gohttp.MethodPost, "https://"+upAddr+"/upload", pr)
		done := make(chan int, 1)
		go func() {
			resp, err := cli.Do(req)
			if err != nil {
				done <- -1
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			done <- resp.StatusCode
		}()
		go func() { _, _ = pw.Write(part1) }()
		if !originGotPart1.wait(10 * time.Second) {
			t.Fatal("origin did not receive the first part of the request body")
		}
		waitCaptureSpillFiles(t, spillDir, 5*time.Second)
		if _, err := pw.Write(part2); err != nil {
			t.Fatalf("write part 2: %v", err)
		}
		pw.Close()
		want := append(append([]byte(nil), part1...), part2...)
		select {
		case b := <-gotBody:
			if !bytes.Equal(b, want) {
				t.Fatalf("origin received %d bytes differing from the %d sent", len(b), len(want))
			}
		case <-time.After(10 * time.Second):
			t.Fatal("origin never read the whole request body")
		}
		if st := <-done; st != 200 {
			t.Fatalf("client status = %d, want 200", st)
		}

		fl := waitCompleteSemanticFlow(t, store, "send", 10*time.Second)
		if !bytes.Equal(fl.Body, want) {
			t.Errorf("recorded request Body len = %d, want the %d bytes sent", len(fl.Body), len(want))
		}
		if fl.BodyTruncated {
			t.Errorf("BodyTruncated = true, want false")
		}
		waitNoCaptureSpillFiles(t, spillDir, 5*time.Second)
	})
}

// TestRecordCaptureSpill_UnusableSpillDir: with a spill dir that cannot be
// written, the client still receives the whole body over HTTP/1.1 and
// HTTP/2, and the flow keeps the leading bytes marked cut.
func TestRecordCaptureSpill_UnusableSpillDir(t *testing.T) {
	assertCut := func(t *testing.T, fl *flow.Flow, body []byte) {
		t.Helper()
		if !fl.BodyTruncated {
			t.Errorf("BodyTruncated = false, want true after the spill failed")
		}
		if len(fl.Body) > captureSpillThreshold || !bytes.HasPrefix(body, fl.Body) {
			t.Errorf("recorded Body len = %d, want a leading prefix of at most %d bytes", len(fl.Body), captureSpillThreshold)
		}
		if d := fl.Metadata["http_anomaly_raw_body_truncated"]; !strings.Contains(d, "body spill") {
			t.Errorf("raw-truncated detail = %q, want it to name the spill failure", d)
		}
	}
	unusable := func(t *testing.T) string {
		dir := filepath.Join(t.TempDir(), "missing")
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("spill dir %s unexpectedly exists", dir)
		}
		return dir
	}

	t.Run("h1", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		gate := newGateCh()
		defer gate.open()
		upAddr, wire, body := startCaptureSpillH1Upstream(t, gate)
		store := &flowStoreForH2Pool{}
		proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{spillDir: unusable(t), spillThreshold: captureSpillThreshold})
		got := h1CaptureSpillGet(t, proxyAddr, upAddr, len(wire), gate, func() {})
		if !bytes.Equal(got, wire) {
			t.Fatalf("client received %d bytes differing from the %d the upstream wrote", len(got), len(wire))
		}
		assertCut(t, waitCompleteSemanticFlow(t, store, "receive", 10*time.Second), body)
	})

	t.Run("h2", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		body := makeStreamingBody(captureSpillPart1 + captureSpillPart2)
		upAddr, _, upShutdown := startH2TLSUpstreamForPoolTest(t, "localhost", gohttp.HandlerFunc(func(w gohttp.ResponseWriter, r *gohttp.Request) {
			w.WriteHeader(200)
			_, _ = w.Write(body)
		}))
		defer upShutdown()
		store := &flowStoreForH2Pool{}
		proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{spillDir: unusable(t), spillThreshold: captureSpillThreshold})
		cli := newH2ClientThroughProxyForPoolTest(proxyAddr, upAddr)
		req, _ := gohttp.NewRequestWithContext(ctx, gohttp.MethodGet, "https://"+upAddr+"/big", nil)
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("client received %d bytes, want all %d", len(got), len(body))
		}
		assertCut(t, waitCompleteSemanticFlow(t, store, "receive", 10*time.Second), body)
	})
}
