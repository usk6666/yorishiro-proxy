//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1448: interleaved bidirectional gRPC streaming through the
// differential oracle. Client and upstream follow a shared step script,
// so response headers and messages cross the proxy while the request
// stream is still open; AssertDifferentialGRPCBidi then checks the same
// invariants (i)–(iii) as the one-shot gRPC oracle.

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

func runDiffGRPCBidi(t *testing.T, spec mcptest.DifferentialGRPCBidiSpec) mcptest.DifferentialGRPCResult {
	t.Helper()
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	return h.AssertDifferentialGRPCBidi(t, diffStartForwardProxy(t, h), spec)
}

// TestE2E_DifferentialGRPCBidi_Interleaved (T1): three round trips, each
// request LPM answered by a response LPM before the next one is sent;
// the request ends with an empty END_STREAM DATA frame (grpc-go's
// CloseSend shape), answered by the trailers.
func TestE2E_DifferentialGRPCBidi_Interleaved(t *testing.T) {
	res := runDiffGRPCBidi(t, mcptest.DifferentialGRPCBidiSpec{
		Request: diffGRPCRequest("Chat", diffGRPCLPM("ping-1"), diffGRPCLPM("ping-2"), diffGRPCLPM(""), []byte{}),
		Response: diffGRPCResponse(diffGRPCOKTrailers(),
			diffGRPCLPM("pong-1"), diffGRPCLPM("pong-2"), diffGRPCLPM("pong-3")),
		Steps: []mcptest.DifferentialGRPCBidiStep{
			{RequestUnits: 2, ResponseUnits: 2}, // headers + ping-1 / headers + pong-1
			{RequestUnits: 1, ResponseUnits: 1}, // ping-2 / pong-2
			{RequestUnits: 1, ResponseUnits: 1}, // empty LPM / pong-3
			{RequestUnits: 1, ResponseUnits: 1}, // END_STREAM / trailers
		},
	})
	assertDiffGRPCResultPopulated(t, res, 3, 3)
	if len(res.RecordedResponse.Trailers) == 0 {
		t.Errorf("RecordedResponse.Trailers is empty: the recorded trailer block was not rebuilt")
	}
}

// TestE2E_DifferentialGRPCBidi_ResponseEndsFirst (T2): the upstream sends
// its trailers while the request is still open; the client then sends
// one more LPM and END_STREAM, which must still reach the upstream and
// the recording, and the flow ends "complete".
func TestE2E_DifferentialGRPCBidi_ResponseEndsFirst(t *testing.T) {
	res := runDiffGRPCBidi(t, mcptest.DifferentialGRPCBidiSpec{
		Request: diffGRPCRequest("Chat",
			diffGRPCLPM("req-1"), diffGRPCLPM("req-2"), diffGRPCLPM("req-3"), diffGRPCLPM("req-after-end"), []byte{}),
		Response: diffGRPCResponse(diffGRPCOKTrailers(),
			diffGRPCLPM("resp-1"), diffGRPCLPM("resp-2"), diffGRPCLPM("resp-3")),
		Steps: []mcptest.DifferentialGRPCBidiStep{
			{RequestUnits: 2, ResponseUnits: 2}, // headers + req-1 / headers + resp-1
			{RequestUnits: 1, ResponseUnits: 1}, // req-2 / resp-2
			{RequestUnits: 1, ResponseUnits: 2}, // req-3 / resp-3 + trailers
			{RequestUnits: 2, ResponseUnits: 0}, // req-after-end + END_STREAM / -
		},
	})
	assertDiffGRPCResultPopulated(t, res, 4, 3)
}
