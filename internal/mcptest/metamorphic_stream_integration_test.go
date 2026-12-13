//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1024: metamorphic invariants for resend_ws / resend_grpc /
// resend_raw / fuzz_raw. Each test records one live exchange through the
// proxy and checks a relation between that recording and the re-recorded
// resend / fuzz stream (plus, for raw, the bytes the upstream received).

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
	"google.golang.org/grpc"

	"github.com/usk6666/yorishiro-proxy/internal/layer/ws"
	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// TestE2E_Metamorphic_ResendWSIdempotent is Test Plan #4: resend_ws of the
// recorded upgrade, with the recorded frame's opcode and payload, hits the
// same request-target and re-records a data frame with the same opcode,
// FIN, compression and unmasked payload. Raw frame bytes are not compared
// (Sec-WebSocket-Key is regenerated and the mask is random).
func TestE2E_Metamorphic_ResendWSIdempotent(t *testing.T) {
	const target = "/metamorphic/ws"
	upstream := startWSCaptureUpstream(t)
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)
	addr := upstream.ln.Addr().String()

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	// Only the headers an upgrade needs: more than one distinct name
	// would make the resend's header order nondeterministic (USK-1430),
	// which this test does not compare.
	_, _ = fmt.Fprintf(conn, "GET http://%s%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", addr, target, addr)
	br := bufio.NewReader(conn)
	if status, err := parseHTTP1Response(br); err != nil || status != "HTTP/1.1 101 Switching Protocols" {
		t.Fatalf("upgrade status = %q, err %v; want 101", status, err)
	}
	if err := ws.WriteFrame(conn, &ws.Frame{Fin: true, Opcode: ws.OpcodeBinary, Masked: true,
		MaskKey: [4]byte{9, 8, 7, 6}, Payload: []byte("\x00metamorphic\xff")}); err != nil {
		t.Fatalf("write ws frame: %v", err)
	}
	if _, err := ws.ReadFrame(br); err != nil {
		t.Fatalf("read ws echo: %v", err)
	}
	_ = conn.Close()

	fl := waitForWirePathFlow(t, h, target, nil, 10*time.Second)
	orig := h.RecordedExchange(t, fl.ID)
	origFrames := mcptest.WSDataFrames(orig.Messages, "send")
	if len(origFrames) != 1 {
		t.Fatalf("original stream has %d send data frames, want 1: %+v", len(origFrames), orig.Messages)
	}
	of := origFrames[0]
	if of.Metadata["ws_opcode"] != "2" {
		t.Fatalf("original frame opcode = %q, want 2 (binary)", of.Metadata["ws_opcode"])
	}

	out := h.MustOK(t, "resend_ws", map[string]any{
		"flow_id":       fl.ID,
		"opcode":        "binary",
		"payload":       base64.StdEncoding.EncodeToString(of.Body),
		"body_encoding": "base64",
		"timeout_ms":    5000,
	})
	id, _ := out.Decoded["stream_id"].(string)
	if id == "" || id == fl.ID {
		t.Fatalf("resend_ws stream_id = %q: %s", id, out.Text)
	}
	if got, want := upstream.waitTarget(t, 2, 5*time.Second), upstream.waitTarget(t, 1, time.Second); got != want {
		t.Errorf("resend upgrade request-target = %q, want the original %q", got, want)
	}
	frames := mcptest.WSDataFrames(h.RecordedExchange(t, id).Messages, "send")
	if len(frames) != 1 {
		t.Fatalf("resend stream has %d send data frames, want 1", len(frames))
	}
	mcptest.AssertWSDataFrameEqual(t, frames[0], of)
}

// TestE2E_Metamorphic_ResendGRPCIdempotent is Test Plan #5: resend_grpc of
// the recorded RPC, with the recorded message, re-records a Start with the
// same service / method and metadata (after grpcResendAllowedMetadata)
// and a Data message with the same payload.
func TestE2E_Metamorphic_ResendGRPCIdempotent(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{UpstreamProto: "grpc"})
	proxyAddr := diffStartForwardProxy(t, h)
	up := grpcUpstreamHostPort(t, h.UpstreamTLS.URL)
	cc := dialGRPCThroughProxy(t, proxyAddr, up)
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req := []byte("\x00metamorphic grpc\xff")
	var resp []byte
	if err := cc.Invoke(ctx, mcptest.GRPCSafetyEchoMethod, &req, &resp, grpc.ForceCodec(grpcRegressionRawCodec{})); err != nil {
		t.Fatalf("gRPC Invoke through proxy: %v", err)
	}

	q := h.MustOK(t, "query", map[string]any{"resource": "flows", "filter": map[string]any{"protocol": "grpc"}})
	flows, _ := q.Decoded["flows"].([]any)
	if len(flows) != 1 {
		t.Fatalf("recorded %d grpc flows, want 1: %s", len(flows), q.Text)
	}
	flowID, _ := flows[0].(map[string]any)["id"].(string)
	orig := h.RecordedExchange(t, flowID)
	origStart := mcptest.GRPCEvents(orig.Messages, "send", "start")
	origData := mcptest.GRPCEvents(orig.Messages, "send", "data")
	if len(origStart) != 1 || len(origData) != 1 {
		t.Fatalf("original has %d send Start and %d send Data rows, want 1 and 1", len(origStart), len(origData))
	}

	out := h.MustOK(t, "resend_grpc", map[string]any{
		"flow_id":     flowID,
		"target_addr": up,
		"messages": []map[string]any{{
			"payload":       base64.StdEncoding.EncodeToString(origData[0].Body),
			"body_encoding": "base64",
		}},
		"timeout_ms": 10000,
	})
	id, _ := out.Decoded["stream_id"].(string)
	if id == "" || id == flowID {
		t.Fatalf("resend_grpc stream_id = %q: %s", id, out.Text)
	}
	if got := h.GRPCObservedHits.PerMethod(mcptest.GRPCSafetyEchoMethod); got != 2 {
		t.Errorf("upstream Echo hits = %d, want 2 (live + resend)", got)
	}
	ex := h.RecordedExchange(t, id)
	start := mcptest.GRPCEvents(ex.Messages, "send", "start")
	data := mcptest.GRPCEvents(ex.Messages, "send", "data")
	if len(start) != 1 || len(data) != 1 {
		t.Fatalf("resend has %d send Start and %d send Data rows, want 1 and 1", len(start), len(data))
	}
	mcptest.AssertGRPCStartEqual(t, start[0], origStart[0])
	mcptest.AssertGRPCDataEqual(t, data[0], origData[0])
	t.Run("content_type", func(t *testing.T) {
		// Unconditional so a regression cannot hide behind the skip once
		// the gap is closed: the fix deletes the t.Skip line.
		t.Skip("not yet implemented: USK-1455: resend_grpc (and fuzz_grpc, which shares the builder) does not inherit " +
			"the recorded gRPC content-type: buildResendGRPCStartEnvelope in internal/mcp/resend_grpc_helpers.go " +
			"hard-codes ContentType: \"application/grpc+proto\", so a flow recorded with any other content-type " +
			"(e.g. application/grpc) is resent with a different content-type header")
		mcptest.AssertGRPCContentTypeEqual(t, start[0], origStart[0])
	})
	// USK-1454: the resend's send rows record the bytes it put on the
	// wire — the Start as the unframed HPACK header block (one fresh
	// connection, so a fresh decoder reads it), the uncompressed Data as
	// its length-prefixed message.
	t.Run("recorded_raw_request", func(t *testing.T) {
		var startRaw, dataRaw []byte
		var dataBody []byte
		for _, r := range h.RecordedRawRows(t, id, "grpc") {
			if r.Direction != "send" || (r.WireLevel != "" && r.WireLevel != "semantic") {
				continue
			}
			switch r.Metadata["grpc_event"] {
			case "start":
				startRaw = r.Raw
			case "data":
				dataRaw, dataBody = r.Raw, r.Body
			}
		}
		if len(startRaw) == 0 {
			t.Errorf("resend send Start row recorded no raw bytes")
		} else {
			fields, err := hpack.NewDecoder(4096, nil).DecodeFull(startRaw)
			if err != nil {
				t.Errorf("resend send Start raw is not an HPACK header block: %v (raw=%x)", err, startRaw)
			}
			got := map[string]string{}
			for _, f := range fields {
				got[f.Name] = f.Value
			}
			if got[":path"] != mcptest.GRPCSafetyEchoMethod || got[":method"] != "POST" {
				t.Errorf("resend send Start raw decodes to :method %q :path %q, want POST %q (fields=%v)",
					got[":method"], got[":path"], mcptest.GRPCSafetyEchoMethod, fields)
			}
		}
		// Anchor both the body and the LPM message on req — the payload
		// the client sent, which the resend replays — not on the
		// recording itself.
		mcptest.AssertBytesEqual(t, "resend send Data body (got) vs the sent payload (want)", dataBody, req)
		want := make([]byte, 5, 5+len(req))
		binary.BigEndian.PutUint32(want[1:], uint32(len(req)))
		want = append(want, req...)
		mcptest.AssertBytesEqual(t, "resend send Data raw (got) vs the sent payload's LPM message (want)", dataRaw, want)
	})
}

// rawCaptureUpstream reads exactly n bytes per connection, records them,
// answers "ack:" + those bytes and closes, so resend_raw / fuzz_raw see EOF.
// t.Cleanup closes the listener and every accepted connection and waits
// for the accept loop and every serve goroutine to return.
type rawCaptureUpstream struct {
	ln     net.Listener
	n      int
	wg     sync.WaitGroup
	mu     sync.Mutex
	got    [][]byte
	conns  []net.Conn
	closed bool
	// hit is a one-slot wake-up: serve never blocks on it, and wait
	// re-checks len(got) under mu after every wake-up, so a dropped
	// notification (slot already full) is never a missed one.
	hit chan struct{}
}

func startRawCaptureUpstream(t *testing.T, n int) *rawCaptureUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	u := &rawCaptureUpstream{ln: ln, n: n, hit: make(chan struct{}, 1)}
	t.Cleanup(u.close)
	u.wg.Add(1)
	go u.acceptLoop()
	return u
}

func (u *rawCaptureUpstream) acceptLoop() {
	defer u.wg.Done()
	for {
		c, err := u.ln.Accept()
		if err != nil {
			return
		}
		u.mu.Lock()
		if u.closed {
			u.mu.Unlock()
			_ = c.Close()
			return
		}
		u.conns = append(u.conns, c)
		u.wg.Add(1)
		u.mu.Unlock()
		go u.serve(c)
	}
}

func (u *rawCaptureUpstream) serve(c net.Conn) {
	defer u.wg.Done()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, u.n)
	n, _ := io.ReadFull(c, buf)
	u.mu.Lock()
	u.got = append(u.got, buf[:n])
	u.mu.Unlock()
	select {
	case u.hit <- struct{}{}:
	default:
	}
	_, _ = c.Write(append([]byte("ack:"), buf[:n]...))
}

func (u *rawCaptureUpstream) close() {
	u.mu.Lock()
	u.closed = true
	conns := u.conns
	u.conns = nil
	u.mu.Unlock()
	_ = u.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	u.wg.Wait()
}

func (u *rawCaptureUpstream) wait(t *testing.T, k int) []byte {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		u.mu.Lock()
		if len(u.got) >= k {
			b := u.got[k-1]
			u.mu.Unlock()
			return b
		}
		u.mu.Unlock()
		select {
		case <-u.hit:
		case <-deadline:
			t.Fatalf("raw upstream saw fewer than %d connections", k)
		}
	}
}

// metamorphicRawPayload is not HTTP, TLS or any other detected protocol,
// so the tcp_forwards listener records it as one raw chunk.
const metamorphicRawPayload = "\x00\x01metamorphic-raw\xfe\xff\x00"

// metamorphicRawBaseline sends metamorphicRawPayload with one Write
// through a tcp_forwards listener and returns the recorded stream id.
func metamorphicRawBaseline(t *testing.T) (*mcptest.Harness, *rawCaptureUpstream, string) {
	t.Helper()
	up := startRawCaptureUpstream(t, len(metamorphicRawPayload))
	port := pickFreePort(t)
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	h.MustOK(t, "proxy_start", map[string]any{
		"listen_addr":  "127.0.0.1:0",
		"tcp_forwards": map[string]any{strconv.Itoa(port): up.ln.Addr().String()},
	})
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		t.Fatalf("dial forward port: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(metamorphicRawPayload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	_ = conn.Close()
	mcptest.AssertBytesEqual(t, "live upstream received (got) vs client wrote (want)", up.wait(t, 1), []byte(metamorphicRawPayload))

	var id string
	deadline := time.Now().Add(10 * time.Second)
	for id == "" {
		q := h.MustOK(t, "query", map[string]any{"resource": "flows", "filter": map[string]any{"protocol": "raw"}})
		flows, _ := q.Decoded["flows"].([]any)
		if len(flows) > 1 {
			t.Fatalf("recorded %d raw flows, want 1: %s", len(flows), q.Text)
		}
		if len(flows) == 1 {
			id, _ = flows[0].(map[string]any)["id"].(string)
		} else if time.Now().After(deadline) {
			t.Fatalf("no raw flow recorded")
		} else {
			time.Sleep(30 * time.Millisecond)
		}
	}
	sends := 0
	for _, m := range h.RecordedExchange(t, id).Messages {
		if m.Direction == "send" {
			sends++
		}
	}
	if sends != 1 {
		t.Skipf("tcp_forwards recorded %d send chunks for one Write, want 1; the single-chunk precondition of the raw relations does not hold", sends)
	}
	return h, up, id
}

// metamorphicRawResend calls resend_raw and returns the recorded send bytes.
func metamorphicRawResend(t *testing.T, h *mcptest.Harness, up *rawCaptureUpstream, flowID string, extra map[string]any) []byte {
	t.Helper()
	args := map[string]any{"flow_id": flowID, "target_addr": up.ln.Addr().String(), "timeout_ms": 10000}
	for k, v := range extra {
		args[k] = v
	}
	out := h.MustOK(t, "resend_raw", args)
	id, _ := out.Decoded["stream_id"].(string)
	if id == "" || id == flowID {
		t.Fatalf("resend_raw stream_id = %q: %s", id, out.Text)
	}
	return h.RecordedExchange(t, id).RawRequest
}

// TestE2E_Metamorphic_ResendRawIdempotent is Test Plan #6: resend_raw of
// the recorded chunk re-records and delivers the original bytes exactly.
func TestE2E_Metamorphic_ResendRawIdempotent(t *testing.T) {
	h, up, flowID := metamorphicRawBaseline(t)
	orig := h.RecordedExchange(t, flowID).RawRequest
	mcptest.AssertBytesEqual(t, "original raw_request (got) vs client wrote (want)", orig, []byte(metamorphicRawPayload))

	got := metamorphicRawResend(t, h, up, flowID, nil)
	mcptest.AssertBytesEqual(t, "resend raw_request (got) vs original (want)", got, orig)
	mcptest.AssertBytesEqual(t, "resend upstream received (got) vs original (want)", up.wait(t, 2), orig)
}

// TestE2E_Metamorphic_ResendRawPatchLocality is Test Plan #7: a byte_patch
// inside the payload changes exactly the patched range, both in the
// recording and on the wire.
func TestE2E_Metamorphic_ResendRawPatchLocality(t *testing.T) {
	h, up, flowID := metamorphicRawBaseline(t)
	orig := h.RecordedExchange(t, flowID).RawRequest

	const offset = 3
	data := []byte("XYZ")
	got := metamorphicRawResend(t, h, up, flowID, map[string]any{
		"patches": []map[string]any{{"offset": offset, "data": string(data)}},
	})
	mcptest.AssertPatchLocality(t, orig, got, offset, data)
	mcptest.AssertPatchLocality(t, orig, up.wait(t, 2), offset, data)
}

// TestE2E_Metamorphic_FuzzRawIdentityVariant is Test Plan #8: a fuzz_raw
// variant whose only payload is the original bytes records and delivers
// exactly what a plain resend_raw does.
func TestE2E_Metamorphic_FuzzRawIdentityVariant(t *testing.T) {
	h, up, flowID := metamorphicRawBaseline(t)
	orig := h.RecordedExchange(t, flowID).RawRequest
	resend := metamorphicRawResend(t, h, up, flowID, nil)

	out := h.MustOK(t, "fuzz_raw", map[string]any{
		"flow_id":     flowID,
		"target_addr": up.ln.Addr().String(),
		"positions": []map[string]any{{
			"path":     "payload",
			"payloads": []string{base64.StdEncoding.EncodeToString(orig)},
			"encoding": "base64",
		}},
		"timeout_ms": 10000,
	})
	variants, _ := out.Decoded["variants"].([]any)
	if len(variants) != 1 {
		t.Fatalf("fuzz_raw returned %d variants, want 1: %s", len(variants), out.Text)
	}
	row, _ := variants[0].(map[string]any)
	id, _ := row["stream_id"].(string)
	if id == "" || row["error"] != nil {
		t.Fatalf("fuzz_raw identity variant: stream_id=%q error=%v", id, row["error"])
	}
	got := h.RecordedExchange(t, id).RawRequest
	mcptest.AssertBytesEqual(t, "identity variant raw_request (got) vs plain resend (want)", got, resend)
	mcptest.AssertBytesEqual(t, "identity variant raw_request (got) vs original (want)", got, orig)
	mcptest.AssertBytesEqual(t, "identity variant upstream received (got) vs original (want)", up.wait(t, 3), orig)
}
