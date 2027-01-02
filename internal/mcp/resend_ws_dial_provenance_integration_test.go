//go:build e2e && !e2e_smoke

package mcp

import (
	"bufio"
	"context"
	"crypto/tls"
	"net/http"
	"testing"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/usk6666/yorishiro-proxy/internal/connector/transport"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer/ws"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
)

// usk1065Observation is what the TLS-only WebSocket upstream saw on one
// connection: the negotiated ALPN, the upgrade request's Authorization
// header and the payload of the first data frame.
type usk1065Observation struct {
	alpn          string
	authorization string
	payload       string
}

// startUSK1065TLSWSEcho starts a WebSocket echo upstream that speaks only
// TLS (a cleartext upgrade GET fails its handshake and is never answered).
// The fixture is invented for this test: a tls.Listener with a self-signed
// certificate, offering ALPN http/1.1, in front of the same echo logic as
// handleWSEchoConn.
func startUSK1065TLSWSEcho(t *testing.T) (string, <-chan usk1065Observation) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{alpnTestCert(t, "127.0.0.1")},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	seen := make(chan usk1065Observation, 16)
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go serveUSK1065TLSWSEcho(c.(*tls.Conn), seen)
		}
	}()
	return ln.Addr().String(), seen
}

func serveUSK1065TLSWSEcho(c *tls.Conn, seen chan<- usk1065Observation) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		return
	}
	obs := usk1065Observation{alpn: c.ConnectionState().NegotiatedProtocol}
	r := bufio.NewReader(c)
	req, err := http.ReadRequest(r)
	if err != nil {
		return
	}
	obs.authorization = req.Header.Get("Authorization")
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: dummy-accept-key\r\n" +
		"\r\n"
	if _, err := c.Write([]byte(resp)); err != nil {
		return
	}
	frame, err := ws.ReadFrame(r)
	if err != nil {
		return
	}
	obs.payload = string(frame.Payload)
	seen <- obs
	_ = ws.WriteFrame(c, &ws.Frame{Fin: true, Opcode: frame.Opcode, Payload: frame.Payload})
}

func waitUSK1065Observation(t *testing.T, seen <-chan usk1065Observation) usk1065Observation {
	t.Helper()
	select {
	case o := <-seen:
		return o
	case <-time.After(5 * time.Second):
		t.Fatal("the TLS upstream saw no WebSocket frame")
		return usk1065Observation{}
	}
}

// setupUSK1065WSSession wires resend_ws / fuzz_ws with a TLS transport
// that accepts the self-signed upstream, plus the fuzz store.
func setupUSK1065WSSession(t *testing.T) (*gomcp.ClientSession, flow.Store) {
	t.Helper()
	store := newTestStore(t)
	ctx := context.Background()
	opts := []ServerOption{
		WithPluginv2Engine(pluginv2.NewEngine(nil)),
		WithTLSTransport(&transport.StandardTransport{InsecureSkipVerify: true}),
	}
	if fs, ok := store.(flow.FuzzStore); ok {
		opts = append(opts, WithFuzzStore(fs))
	}
	srv := newServer(ctx, nil, store, nil, opts...)
	ct, st := gomcp.NewInMemoryTransports()
	ss, err := srv.server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { ss.Close() })
	client := gomcp.NewClient(&gomcp.Implementation{Name: "usk1065-test", Version: "v0.0.1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs, store
}

// assertUSK1065SourceUnchanged checks that the recorded source stream
// still carries the declared scheme and version.
func assertUSK1065SourceUnchanged(t *testing.T, store flow.Store, id string) {
	t.Helper()
	flows, err := store.GetFlows(context.Background(), id, flow.FlowListOptions{Direction: "send"})
	if err != nil || len(flows) != 1 {
		t.Fatalf("source GetFlows: %v (%d flows)", err, len(flows))
	}
	if flows[0].URL.Scheme != "http" || flows[0].HTTPVersion != "h2" {
		t.Errorf("source send flow = (%q, %q), want (http, h2)", flows[0].URL.Scheme, flows[0].HTTPVersion)
	}
}

// TestResendWS_USK1065_DeclaredHTTPOverObservedTLSDialsTLS is Test Plan
// row 9: a WebSocket-over-h2 flow recorded with `:scheme: http` over a TLS
// connection is resent over TLS (ALPN http/1.1) to a TLS-only upstream.
func TestResendWS_USK1065_DeclaredHTTPOverObservedTLSDialsTLS(t *testing.T) {
	addr, seen := startUSK1065TLSWSEcho(t)
	cs, store := setupUSK1065WSSession(t)
	flowID := saveUSK1065WSFlow(t, store, "http://"+addr+"/ws", "h2", "TLS 1.3")

	res := callResendWS(t, cs, map[string]any{
		"flow_id":    flowID,
		"opcode":     "text",
		"payload":    "hello over tls",
		"timeout_ms": 5000,
	})
	if res.IsError {
		t.Fatalf("resend_ws failed: %s", extractTextContent(res))
	}
	var out resendWSResult
	decodeStructuredResult(t, res, &out)

	obs := waitUSK1065Observation(t, seen)
	if obs.alpn != "http/1.1" {
		t.Errorf("negotiated ALPN = %q, want http/1.1", obs.alpn)
	}
	if obs.authorization != "Bearer recorded-secret" {
		t.Errorf("upstream Authorization = %q, want the recorded value", obs.authorization)
	}
	if obs.payload != "hello over tls" {
		t.Errorf("upstream payload = %q, want %q", obs.payload, "hello over tls")
	}
	if out.Opcode != "text" || out.Payload != "hello over tls" {
		t.Errorf("result frame = (%s, %q), want the echoed text", out.Opcode, out.Payload)
	}
	for _, marker := range []string{usk1065UpgradeMarker, `observed "TLS 1.3"`, usk1065HostMarker} {
		if !containsSubstr(out.Warnings, marker) {
			t.Errorf("warnings = %q, want one containing %q", out.Warnings, marker)
		}
	}

	if out.StreamID == "" || out.StreamID == flowID {
		t.Fatalf("result stream_id = %q, want a new stream", out.StreamID)
	}
	flows, err := store.GetFlows(context.Background(), out.StreamID, flow.FlowListOptions{})
	if err != nil {
		t.Fatalf("GetFlows(new stream): %v", err)
	}
	var sentPayload string
	for _, f := range flows {
		if f.Direction == "send" && string(f.Body) == "hello over tls" {
			sentPayload = string(f.Body)
		}
	}
	if sentPayload == "" {
		t.Errorf("new stream has no send flow carrying the payload (%d flows)", len(flows))
	}
	assertUSK1065SourceUnchanged(t, store, flowID)
}

// TestFuzzWS_USK1065_DeclaredHTTPOverObservedTLSDialsTLS is Test Plan row
// 10: fuzz_ws shares the builder, so every variant dials TLS.
func TestFuzzWS_USK1065_DeclaredHTTPOverObservedTLSDialsTLS(t *testing.T) {
	addr, seen := startUSK1065TLSWSEcho(t)
	cs, store := setupUSK1065WSSession(t)
	flowID := saveUSK1065WSFlow(t, store, "http://"+addr+"/ws", "h2", "TLS 1.3")

	out := callFuzzWS(t, cs, map[string]any{
		"flow_id":    flowID,
		"opcode":     "text",
		"timeout_ms": 5000,
		"positions":  []map[string]any{{"path": "payload", "payloads": []string{"variant-a", "variant-b"}}},
	})
	if out.CompletedVariants != 2 {
		t.Fatalf("completed variants = %d, want 2 (rows %+v)", out.CompletedVariants, out.Variants)
	}
	for _, v := range out.Variants {
		if v.Error != "" || v.Opcode != "text" {
			t.Errorf("variant %d = opcode %q error %q, want an echoed text frame", v.Index, v.Opcode, v.Error)
		}
	}
	for _, marker := range []string{usk1065UpgradeMarker, usk1065HostMarker} {
		if !containsSubstr(out.Warnings, marker) {
			t.Errorf("warnings = %q, want one containing %q", out.Warnings, marker)
		}
	}
	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		obs := waitUSK1065Observation(t, seen)
		if obs.alpn != "http/1.1" {
			t.Errorf("variant ALPN = %q, want http/1.1", obs.alpn)
		}
		got[obs.payload] = true
	}
	if !got["variant-a"] || !got["variant-b"] {
		t.Errorf("upstream payloads = %v, want variant-a and variant-b", got)
	}
	assertUSK1065SourceUnchanged(t, store, flowID)
}
