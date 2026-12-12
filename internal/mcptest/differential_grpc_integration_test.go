//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1436: the gRPC differential oracle over CONNECT + TLS (ALPN h2).
// Each case sends one gRPC call directly to a fresh frame-exact h2
// upstream and through the proxy, and AssertDifferentialGRPC checks
// invariants (i)–(iii) in both directions: DATA framing is the only
// allowed difference on the legs; LPMs, headers and trailers are strict.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

const diffGRPCPath = "/mcptest.differential.Echo/"

// diffGRPCRequest returns a gRPC request for method carrying data as its
// DATA frames: grpc-go's regular headers, with the pseudo-headers in the
// proxy's default (Firefox) fingerprint order like the HTTP/2 oracle's
// requests — the proxy re-orders request pseudo-headers to its
// fingerprint, an HTTP/2-layer behavior this oracle does not cover.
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

// diffGRPCCat concatenates LPMs into one DATA frame.
func diffGRPCCat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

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

// TestE2E_DifferentialGRPC_UnparseableTimeout: a grpc-timeout the Layer
// cannot parse ("soon") reaches the upstream verbatim and is recorded
// verbatim as grpc_timeout on the request Start (USK-1452).
func TestE2E_DifferentialGRPC_UnparseableTimeout(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request:  diffGRPCRequestTimeout("Unary", "soon", diffGRPCLPM("\x0a\x05hello")),
		Response: diffGRPCResponse(diffGRPCOKTrailers(), diffGRPCLPM("\x0a\x05world")),
	})
	assertDiffGRPCResultPopulated(t, res, 1, 1)
}

// TestE2E_DifferentialGRPC_ServerStreaming (E2): one request LPM, three
// response LPMs, each in its own DATA frame.
func TestE2E_DifferentialGRPC_ServerStreaming(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request:  diffGRPCRequest("ServerStream", diffGRPCLPM("\x08\x03")),
		Response: diffGRPCResponse(diffGRPCOKTrailers(), diffGRPCLPM("one"), diffGRPCLPM("two"), diffGRPCLPM("three")),
	})
	assertDiffGRPCResultPopulated(t, res, 1, 3)
}

// TestE2E_DifferentialGRPC_ClientStreaming (E3): three request LPMs in
// their own DATA frames, then END_STREAM on a separate empty DATA frame
// (grpc-go's CloseSend shape), one response LPM.
func TestE2E_DifferentialGRPC_ClientStreaming(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request:  diffGRPCRequest("ClientStream", diffGRPCLPM("a"), diffGRPCLPM("bb"), diffGRPCLPM("ccc"), []byte{}),
		Response: diffGRPCResponse(diffGRPCOKTrailers(), diffGRPCLPM("sum=6")),
	})
	assertDiffGRPCResultPopulated(t, res, 3, 1)
	if n := len(res.RecordedRequest.Data); n != 4 {
		t.Errorf("RecordedRequest has %d h2-frame rows, want 4 (3 LPM frames + the empty END_STREAM frame)", n)
	}
}

// TestE2E_DifferentialGRPC_ManyToMany (E4): several LPMs each way. This
// is NOT interleaved bidirectional streaming: the upstream answers only
// after the request stream ended (startDifferentialH2Upstream), so the
// directions do not overlap in time.
func TestE2E_DifferentialGRPC_ManyToMany(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request:  diffGRPCRequest("Bidi", diffGRPCLPM("ping-1"), diffGRPCLPM("ping-2"), diffGRPCLPM("")),
		Response: diffGRPCResponse(diffGRPCOKTrailers(), diffGRPCLPM("pong-1"), diffGRPCLPM(""), diffGRPCLPM("pong-2")),
	})
	assertDiffGRPCResultPopulated(t, res, 3, 3)
}

// TestE2E_DifferentialGRPC_SeveralLPMsPerFrame (E5): several LPMs in one
// DATA frame each way; the proxy re-frames per LPM (allowed), the
// recording keeps the one frame.
func TestE2E_DifferentialGRPC_SeveralLPMsPerFrame(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request:  diffGRPCRequest("Packed", diffGRPCCat(diffGRPCLPM("r1"), diffGRPCLPM("r2"), diffGRPCLPM("r3"))),
		Response: diffGRPCResponse(diffGRPCOKTrailers(), diffGRPCCat(diffGRPCLPM("s1"), diffGRPCLPM("s2")), diffGRPCCat(diffGRPCLPM("s3"), diffGRPCLPM("s4"), diffGRPCLPM("s5"))),
	})
	assertDiffGRPCResultPopulated(t, res, 3, 5)
	if n := len(res.RecordedResponse.Data); n != 2 {
		t.Errorf("RecordedResponse has %d h2-frame rows, want 2 (the source framing)", n)
	}
}

// TestE2E_DifferentialGRPC_LPMAcrossFrames (E6): LPMs cut across DATA
// frames — a prefix split inside its 5 bytes, a payload split, and a
// 20000-byte LPM spanning two maximum-size frames.
func TestE2E_DifferentialGRPC_LPMAcrossFrames(t *testing.T) {
	big := diffGRPCLPM(strings.Repeat("0123456789", 2000))
	small := diffGRPCCat(diffGRPCLPM("split-prefix"), diffGRPCLPM("split-payload"))
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		// Cut 1: inside the first prefix; cut 2: inside the second payload.
		Request: diffGRPCRequest("Fragmented", diffGRPCSplit(small, 3, len(diffGRPCLPM("split-prefix"))+9)...),
		Response: diffGRPCResponse(diffGRPCOKTrailers(),
			append(diffGRPCSplit(big, 16384), diffGRPCLPM("tail"))...),
	})
	assertDiffGRPCResultPopulated(t, res, 2, 2)
	if n := len(res.RecordedRequest.Data); n != 3 {
		t.Errorf("RecordedRequest has %d h2-frame rows, want 3 (the source framing)", n)
	}
}

// TestE2E_DifferentialGRPC_ErrorAfterMessages (E7): response LPMs, then
// grpc-status 13 with a grpc-message (canonical %-encoding) and
// grpc-status-details-bin (unpadded base64), grpc-go's trailer order.
func TestE2E_DifferentialGRPC_ErrorAfterMessages(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request: diffGRPCRequest("FailLate", diffGRPCLPM("go")),
		Response: diffGRPCResponse([]mcptest.H2Field{
			{Name: "grpc-status", Value: "13"},
			{Name: "grpc-message", Value: "internal: caf%C3%A9 100%25 broken"},
			{Name: "grpc-status-details-bin", Value: "CA0SBGJvb20"},
			{Name: "x-trailer", Value: "t1"},
		}, diffGRPCLPM("partial-1"), diffGRPCLPM("partial-2")),
	})
	assertDiffGRPCResultPopulated(t, res, 1, 2)
}

// TestE2E_DifferentialGRPC_ErrorNoMessages (E8): response headers, no
// DATA, then a trailer block with grpc-status 5.
func TestE2E_DifferentialGRPC_ErrorNoMessages(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request: diffGRPCRequest("FailEarly", diffGRPCLPM("go")),
		Response: diffGRPCResponse([]mcptest.H2Field{
			{Name: "grpc-status", Value: "5"},
			{Name: "grpc-message", Value: "not found"},
		}),
	})
	assertDiffGRPCResultPopulated(t, res, 1, 0)
}

// TestE2E_DifferentialGRPC_TrailersOnly (E9): the whole response is one
// header block with grpc-status and END_STREAM.
func TestE2E_DifferentialGRPC_TrailersOnly(t *testing.T) {
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request: diffGRPCRequest("Unimplemented", diffGRPCLPM("go")),
		Response: mcptest.H2Message{
			Headers: []mcptest.H2Field{
				{Name: ":status", Value: "200"},
				{Name: "content-type", Value: "application/grpc"},
				{Name: "grpc-status", Value: "12"},
				{Name: "grpc-message", Value: "unknown method Unimplemented"},
			},
			End: mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
		},
	})
	assertDiffGRPCResultPopulated(t, res, 1, 0)
	if len(res.RecordedResponse.Trailers) != 0 {
		t.Errorf("RecordedResponse.Trailers = %v, want none (trailers-only)", res.RecordedResponse.Trailers)
	}
}

// The trailer shapes below differ from grpc-go's canonical one. The gRPC
// Layer must relay an untouched trailer block verbatim rather than rebuild
// it from the parsed End; the oracle reports any difference on (ii) and
// allows none of it.

func diffGRPCTrailerCase(t *testing.T, trailers []mcptest.H2Field) {
	t.Helper()
	res := runDiffGRPC(t, mcptest.DifferentialGRPCSpec{
		Request:  diffGRPCRequest("Trailers", diffGRPCLPM("go")),
		Response: diffGRPCResponse(trailers, diffGRPCLPM("x")),
	})
	assertDiffGRPCResultPopulated(t, res, 1, 1)
}

func TestE2E_DifferentialGRPC_NonNumericStatus(t *testing.T) {
	diffGRPCTrailerCase(t, []mcptest.H2Field{{Name: "grpc-status", Value: "thirteen"}})
}

func TestE2E_DifferentialGRPC_StdBase64StatusDetails(t *testing.T) {
	// grpc-go writes unpadded base64; "+/8=" is padded and uses + and /,
	// so a proxy that re-encodes the decoded bytes changes it.
	diffGRPCTrailerCase(t, []mcptest.H2Field{
		{Name: "grpc-status", Value: "3"},
		{Name: "grpc-status-details-bin", Value: "+/8="},
	})
}

func TestE2E_DifferentialGRPC_NonCanonicalMessageEncoding(t *testing.T) {
	// Lower-case hex and an encoded printable byte (%41 = "A").
	diffGRPCTrailerCase(t, []mcptest.H2Field{
		{Name: "grpc-status", Value: "2"},
		{Name: "grpc-message", Value: "caf%c3%a9 %41"},
	})
}

func TestE2E_DifferentialGRPC_TrailerOrderAndDuplicates(t *testing.T) {
	diffGRPCTrailerCase(t, []mcptest.H2Field{
		{Name: "x-trailer", Value: "first"},
		{Name: "grpc-message", Value: "late status"},
		{Name: "grpc-status", Value: "4"},
		{Name: "grpc-status", Value: "4"},
	})
}
