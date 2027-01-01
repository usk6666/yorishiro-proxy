//go:build e2e

package mcptest_test

// USK-1436: the gRPC differential oracle over CONNECT + TLS (ALPN h2).
// Each case sends one gRPC call directly to a fresh frame-exact h2
// upstream and through the proxy, and AssertDifferentialGRPC checks
// invariants (i)–(iii) in both directions: DATA framing is the only
// allowed difference on the legs; LPMs, headers and trailers are strict.
//
// This file is in the smoke tier (merge gate). Only its representative
// case is here; the other cases are in
// differential_grpc_exhaustive_integration_test.go (full tier only).

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

const diffGRPCPath = "/mcptest.differential.Echo/"

// diffGRPCRequest returns a gRPC request for method carrying data as its
// DATA frames: grpc-go's regular headers, with the pseudo-headers in the
// Firefox order like the HTTP/2 oracle's requests. Under the default
// "none" fingerprint the proxy relays the client's pseudo-header order
// (USK-1438); an explicit browser fingerprint re-orders them, an
// HTTP/2-layer behavior this oracle does not cover.
//
// grpc-timeout is "1000m" on purpose (USK-1452): the native Layer's
// formatter renders that duration "1S", so a recording that re-renders
// instead of keeping the wire value is caught. grpc-accept-encoding keeps
// its wire spacing, which a re-join of the parsed list would lose.
func diffGRPCRequest(method string, data ...[]byte) func(string) mcptest.H2Message {
	return diffGRPCRequestTimeout(method, "1000m", data...)
}

// diffGRPCRequestTimeout is diffGRPCRequest with the given grpc-timeout.
func diffGRPCRequestTimeout(method, timeout string, data ...[]byte) func(string) mcptest.H2Message {
	return func(up string) mcptest.H2Message {
		return mcptest.H2Message{
			Headers: []mcptest.H2Field{
				{Name: ":method", Value: "POST"},
				{Name: ":path", Value: diffGRPCPath + method},
				{Name: ":authority", Value: up},
				{Name: ":scheme", Value: "https"},
				{Name: "content-type", Value: "application/grpc"},
				{Name: "user-agent", Value: "grpc-go/1.70.0"},
				{Name: "te", Value: "trailers"},
				{Name: "grpc-timeout", Value: timeout},
				{Name: "grpc-accept-encoding", Value: "gzip, identity"},
				{Name: "x-call", Value: method},
			},
			Data: data,
			End:  mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
		}
	}
}

// diffGRPCResponseHeaders is grpc-go's response header block, with the
// grpc-accept-encoding grpc-go advertises (recorded verbatim on the
// Receive Start, USK-1452).
func diffGRPCResponseHeaders() []mcptest.H2Field {
	return []mcptest.H2Field{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: "application/grpc"},
		{Name: "grpc-accept-encoding", Value: "identity, gzip"},
	}
}

// diffGRPCOKTrailers is grpc-go's trailer block for status OK, plus one
// custom trailer.
func diffGRPCOKTrailers() []mcptest.H2Field {
	return []mcptest.H2Field{{Name: "grpc-status", Value: "0"}, {Name: "x-trailer", Value: "t1"}}
}

// diffGRPCResponse is headers, data as DATA frames, then trailers.
func diffGRPCResponse(trailers []mcptest.H2Field, data ...[]byte) mcptest.H2Message {
	return mcptest.H2Message{
		Headers:  diffGRPCResponseHeaders(),
		Data:     data,
		Trailers: trailers,
		End:      mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
	}
}

// diffGRPCLPM is one uncompressed LPM carrying s.
func diffGRPCLPM(s string) []byte { return mcptest.GRPCLPMBytes(0, []byte(s)) }

// diffGRPCSplit cuts b at the given offsets into DATA frames.
func diffGRPCSplit(b []byte, offsets ...int) [][]byte {
	var out [][]byte
	prev := 0
	for _, o := range offsets {
		out = append(out, b[prev:o])
		prev = o
	}
	return append(out, b[prev:])
}

// assertDiffGRPCResultPopulated guards against a vacuous oracle: every
// leg decoded a header block, the recording was identified, and the
// recorded LPM counts are the sent ones.
func assertDiffGRPCResultPopulated(t *testing.T, res mcptest.DifferentialGRPCResult, reqLPMs, respLPMs int) {
	t.Helper()
	if res.FlowID == "" {
		t.Errorf("Result.FlowID is empty: no recorded flow was compared")
	}
	for name, m := range map[string]mcptest.H2Message{
		"UpstreamViaDirect": res.UpstreamViaDirect,
		"UpstreamViaProxy":  res.UpstreamViaProxy,
		"ClientViaDirect":   res.ClientViaDirect,
		"ClientViaProxy":    res.ClientViaProxy,
		"RecordedRequest":   res.RecordedRequest,
		"RecordedResponse":  res.RecordedResponse,
	} {
		if len(m.Headers) == 0 {
			t.Errorf("Result.%s has no headers", name)
		}
	}
	if n := len(res.RecordedRequestLPMs); n != reqLPMs {
		t.Errorf("Result.RecordedRequestLPMs has %d LPMs, want %d", n, reqLPMs)
	}
	if n := len(res.RecordedResponseLPMs); n != respLPMs {
		t.Errorf("Result.RecordedResponseLPMs has %d LPMs, want %d", n, respLPMs)
	}
	if res.UpstreamHits != 2 {
		t.Errorf("Result.UpstreamHits = %d, want 2 (one per leg)", res.UpstreamHits)
	}
}

func runDiffGRPC(t *testing.T, spec mcptest.DifferentialGRPCSpec) mcptest.DifferentialGRPCResult {
	t.Helper()
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	return h.AssertDifferentialGRPC(t, diffStartForwardProxy(t, h), spec)
}

// TestE2E_DifferentialGRPC_Unary (E1): one request LPM, one response LPM.
func TestE2E_DifferentialGRPC_Unary(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request:  diffGRPCRequest("Unary", diffGRPCLPM("\x0a\x05hello")),
		Response: diffGRPCResponse(diffGRPCOKTrailers(), diffGRPCLPM("\x0a\x05world")),
	})
	assertDiffGRPCResultPopulated(t, res, 1, 1)
	if len(res.RecordedResponse.Trailers) == 0 {
		t.Errorf("RecordedResponse.Trailers is empty: the recorded trailer block was not rebuilt")
	}
}

// TestE2E_DifferentialGRPC_ClientPseudoOrderKept: a unary call whose
// pseudo-headers arrive :path first reaches the upstream in that order
// under the default tls_fingerprint (USK-1438).
func TestE2E_DifferentialGRPC_ClientPseudoOrderKept(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request:  diffPathFirst(diffGRPCRequest("Unary", diffGRPCLPM("\x0a\x05hello"))),
		Response: diffGRPCResponse(diffGRPCOKTrailers(), diffGRPCLPM("\x0a\x05world")),
	})
	assertDiffGRPCResultPopulated(t, res, 1, 1)
}
