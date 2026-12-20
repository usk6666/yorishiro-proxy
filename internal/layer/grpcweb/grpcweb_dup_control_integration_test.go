//go:build e2e && !e2e_smoke

package grpcweb_test

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/layer/grpcweb"
)

// TestGRPCWeb_DuplicateGRPCTimeoutOverHTTP1 (USK-1463): a gRPC-Web
// request over HTTP/1.1 carrying grpc-timeout twice reaches the upstream
// with both lines verbatim, and is recorded with the LAST value (as the
// native gRPC path records it) plus one grpc_anomaly_duplicate_control_header
// entry whose Detail matches the native path byte for byte.
func TestGRPCWeb_DuplicateGRPCTimeoutOverHTTP1(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	upstreamLn, upstreamReqs := startGRPCWebHTTP1Upstream(t, func([]byte) []byte {
		return buildGRPCWebResponseHTTP([]byte("pong"), 0, "OK", false)
	})
	target := upstreamLn.Addr().String()

	proxyAddr, store, _, sessionDone := startGRPCWebHTTP1Proxy(t, ctx, pipelineOpts{})

	body := grpcweb.EncodeFrame(false, false, []byte("ping"))
	req := fmt.Sprintf("POST /pkg.Echo/Say HTTP/1.1\r\nHost: %s\r\n"+
		"Content-Type: application/grpc-web+proto\r\n"+
		"grpc-timeout: 5S\r\nGrpc-Timeout: 7S\r\n"+
		"Content-Length: %d\r\nConnection: close\r\n\r\n", target, len(body))
	conn := connectThroughProxy(t, proxyAddr, target, nil)
	if _, err := conn.Write(append([]byte(req), body...)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp := readUntilClose(conn, 15*time.Second)
	conn.Close()
	if !bytes.Contains(resp, []byte("200 OK")) {
		t.Errorf("client did not see 200 OK; resp=%q", resp)
	}

	select {
	case <-sessionDone:
	case <-time.After(15 * time.Second):
		t.Fatal("timeout waiting for session to complete")
	}
	upstreamLn.Close()
	reqs := upstreamReqs()
	if len(reqs) != 1 {
		t.Fatalf("upstream requests = %d, want 1", len(reqs))
	}
	headers, _ := splitHTTPMessage(t, reqs[0])
	if got, want := headerValues(headers, "grpc-timeout"), []string{"5S", "7S"}; !slices.Equal(got, want) {
		t.Errorf("upstream grpc-timeout lines = %q, want %q (forwarded verbatim)", got, want)
	}

	start := firstFlowWithEvent(flowsForFirstStream(store), "send", "start")
	if start == nil {
		t.Fatal("missing send-start flow")
	}
	if got := start.Metadata["grpc_timeout"]; got != "7S" {
		t.Errorf("recorded grpc_timeout = %q, want 7S (last occurrence, as on native gRPC)", got)
	}
	const wantDetail = `grpc-timeout=["5S","7S"]`
	if got, ok := start.Metadata["grpc_anomaly_duplicate_control_header"]; !ok || got != wantDetail {
		t.Errorf("recorded grpc_anomaly_duplicate_control_header = %q (present=%v), want %q; metadata=%v",
			got, ok, wantDetail, start.Metadata)
	}
}
