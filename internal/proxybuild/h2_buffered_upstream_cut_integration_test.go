//go:build e2e && !e2e_smoke

// USK-1424: a buffered HTTP/2 response (a response-direction replace_body
// rule needs the whole body, so the aggregator emits nothing before
// END_STREAM) that the origin cuts mid-body — RST_STREAM(NO_ERROR), a
// dropped connection, or a reset with another code. The proxy never
// synthesizes a response the upstream did not complete: the client gets no
// HEADERS, only RST_STREAM. The recording keeps what arrived: one Receive
// Flow with the partial body marked truncated, and the Stream in error.
package proxybuild_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/flow"
	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
)

// cutResponseTransform returns a Transform engine with one
// response-direction replace_body rule on /cut, which makes the response
// body buffered.
func cutResponseTransform(t *testing.T) *httprules.TransformEngine {
	t.Helper()
	tf := httprules.NewTransformEngine()
	rule, err := httprules.CompileTransformRule("rb", 0, httprules.DirectionResponse,
		"", "^/cut$", nil, httprules.TransformReplaceBody, "", "", "never-matches", "y")
	if err != nil {
		t.Fatal(err)
	}
	tf.AddRule(*rule)
	return tf
}

// TestH2BufferedResponse_UpstreamCutMidBody: CONNECT/MITM h2, origin sends
// HEADERS + DATA("partial") then ends the stream without END_STREAM.
func TestH2BufferedResponse_UpstreamCutMidBody(t *testing.T) {
	partial := []byte("partial body bytes")
	cases := []struct {
		name       string
		end        func(p *h2Peer, stream uint32)
		clientCode http2.ErrCode
	}{
		{"rst_no_error", func(p *h2Peer, s uint32) { _ = p.writeRST(s, http2.ErrCodeNo) }, http2.ErrCodeCancel},
		{"connection_drop", func(p *h2Peer, _ uint32) { _ = p.conn.Close() }, http2.ErrCodeCancel},
		{"rst_other_code", func(p *h2Peer, s uint32) { _ = p.writeRST(s, http2.ErrCode(0x1234)) }, http2.ErrCode(0x1234)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			origin := startScriptedH2Origin(t, func(_ int, p *h2Peer, req h2Ev) {
				_ = p.writeHeaders(req.stream, false,
					hpack.HeaderField{Name: ":status", Value: "200"},
					hpack.HeaderField{Name: "content-type", Value: "application/octet-stream"})
				_ = p.writeData(req.stream, false, partial)
				tc.end(p, req.stream)
			})
			store := &flowStoreForH2Pool{}
			proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{transform: cutResponseTransform(t)})
			cli := dialH2PeerThroughProxy(t, proxyAddr, origin.addr)
			mustWrite(t, cli.writeHeaders(1, true, requestFields("GET", origin.addr, "/cut")...))

			evs := cli.collectUntilEnd(t, 1, 10*time.Second)
			if len(evs) != 1 || evs[0].kind != "rst" || evs[0].code != tc.clientCode {
				t.Errorf("client events = %v, want only RST_STREAM(%v)", evs, tc.clientCode)
			}

			waitStreamOutcomes(t, store, map[string]int{"error/aborted": 1}, 10*time.Second)
			recv := streamingSemanticFlows(store, "receive")
			if len(recv) != 1 {
				t.Fatalf("receive flows = %d, want 1", len(recv))
			}
			fl := recv[0]
			if !bytes.Equal(fl.Body, partial) {
				t.Errorf("recorded receive body = %q, want %q", fl.Body, partial)
			}
			if fl.Metadata["http_anomaly_truncated_body"] == "" {
				t.Errorf("receive flow metadata lacks http_anomaly_truncated_body: %v", fl.Metadata)
			}
			if !bytes.HasSuffix(fl.RawBytes, partial) {
				t.Errorf("receive flow raw bytes (%d) do not end with the DATA payload %q", len(fl.RawBytes), partial)
			}
		})
	}
}

// TestH2GRPCWebResponse_UpstreamCutMidBody: gRPC-Web over HTTP/2 is always
// buffered, so an origin that cuts the response mid-body (one complete LPM
// frame, then part of a second, no trailer frame) reaches the client-facing
// aggregator with the truncated HTTPMessage gRPC-Web rebuilds
// (buildHTTPMessage carries AnomalyTruncatedBody). The client gets no
// HEADERS, only RST_STREAM, and the Receive side records the raw bytes that
// arrived. The Stream state, the reset code and the gRPC-Web flows'
// anomalies are a documented gap (RFC-001 §3.2.1 "Ends") and are not
// asserted here.
func TestH2GRPCWebResponse_UpstreamCutMidBody(t *testing.T) {
	// LPM: flag 0x00, length 3, "abc"; then a frame declaring 16 bytes
	// with only 4 present.
	partial := []byte{0x00, 0x00, 0x00, 0x00, 0x03, 'a', 'b', 'c', 0x00, 0x00, 0x00, 0x00, 0x10, 'w', 'x', 'y', 'z'}
	cases := []struct {
		name string
		end  func(p *h2Peer, stream uint32)
	}{
		{"rst_no_error", func(p *h2Peer, s uint32) { _ = p.writeRST(s, http2.ErrCodeNo) }},
		{"connection_drop", func(p *h2Peer, _ uint32) { _ = p.conn.Close() }},
		{"rst_other_code", func(p *h2Peer, s uint32) { _ = p.writeRST(s, http2.ErrCode(0x1234)) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			origin := startScriptedH2Origin(t, func(_ int, p *h2Peer, req h2Ev) {
				_ = p.writeHeaders(req.stream, false,
					hpack.HeaderField{Name: ":status", Value: "200"},
					hpack.HeaderField{Name: "content-type", Value: "application/grpc-web+proto"})
				_ = p.writeData(req.stream, false, partial)
				tc.end(p, req.stream)
			})
			store := &flowStoreForH2Pool{}
			proxyAddr := startH2StreamProxy(t, ctx, store, h2StreamProxyOpts{})
			cli := dialH2PeerThroughProxy(t, proxyAddr, origin.addr)
			mustWrite(t, cli.writeHeaders(1, true, requestFields("POST", origin.addr, "/pkg.Svc/Call",
				hpack.HeaderField{Name: "content-type", Value: "application/grpc-web+proto"})...))

			evs := cli.collectUntilEnd(t, 1, 10*time.Second)
			if len(evs) != 1 || evs[0].kind != "rst" {
				t.Errorf("client events = %v, want only RST_STREAM", evs)
			}

			start := waitGRPCWebReceiveStart(t, store, 10*time.Second)
			if start.Metadata["protocol"] != "grpc-web" {
				t.Errorf("receive start flow protocol = %q, want grpc-web", start.Metadata["protocol"])
			}
			if !bytes.Equal(start.RawBytes, partial) {
				t.Errorf("receive start flow raw bytes = %x, want the DATA payload %x", start.RawBytes, partial)
			}
		})
	}
}

// waitGRPCWebReceiveStart polls until the semantic Receive Start flow of a
// gRPC-Web stream is recorded.
func waitGRPCWebReceiveStart(t *testing.T, store *flowStoreForH2Pool, timeout time.Duration) *flow.Flow {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, f := range streamingSemanticFlows(store, "receive") {
			if f.Metadata["grpc_event"] == "start" {
				return f
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no gRPC-Web receive start flow recorded within %v", timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
