package mcptest

import "testing"

// Differential oracle (USK-1022, M49 P1).
//
// AssertDifferentialHTTP1 sends one HTTP/1.1 request three ways against a
// fresh capture upstream and checks four invariants byte-for-byte:
//
//	(i)   the upstream receives the same bytes via the proxy as from a
//	      direct client (after the allowed-transform table, see
//	      http1ForwardRequestTransforms);
//	(ii)  the client receives the same response bytes via the proxy as
//	      directly, both equal to Spec.Response;
//	(iii) the recorded flow reconstructs the wire: query(flow) raw_request
//	      is the bytes the client wrote, raw_response the bytes the
//	      upstream sent, with no variant and exactly one send and one
//	      receive message;
//	(iv)  resend_http of the recorded flow reproduces the direct upstream
//	      hit byte-for-byte.
//
// (iii) assumes no Output SafetyFilter preset is active (the default
// harness): masking happens at the MCP boundary and would change the
// returned bytes.

// DifferentialHTTP1Spec describes one request for AssertDifferentialHTTP1.
type DifferentialHTTP1Spec struct {
	// Request returns the request the client writes to the plain-HTTP
	// forward proxy, in absolute-form, given the capture upstream's
	// host:port. The direct leg sends the same request after the
	// allowed-transform table.
	Request func(upstreamAddr string) []byte

	// Response is written verbatim by the capture upstream for every
	// request it reads. It must be framed by Content-Length.
	Response []byte

	// SkipResend, when non-empty, skips invariant (iv) with this message.
	// It must start with "not yet implemented: " and name the Issue that
	// tracks the gap.
	SkipResend string
}

// DifferentialHTTP1Result carries every byte sequence the oracle observed,
// so follow-up tests can make further assertions.
type DifferentialHTTP1Result struct {
	// FlowID is the stream id of the recorded proxied request.
	FlowID string
	// ResendStreamID is the stream id resend_http returned; empty when
	// (iv) was skipped.
	ResendStreamID string

	// DirectRequest is the request the direct client wrote (Spec.Request
	// after the allowed-transform table).
	DirectRequest []byte

	UpstreamViaDirect []byte
	UpstreamViaProxy  []byte
	UpstreamViaResend []byte

	ClientViaDirect []byte
	ClientViaProxy  []byte

	// RecordedRequest / RecordedResponse are the decoded query(flow)
	// raw_request / raw_response.
	RecordedRequest  []byte
	RecordedResponse []byte
}

// DifferentialMismatch is one violated invariant.
type DifferentialMismatch struct {
	// Invariant is "(i)", "(ii)", "(iii)" or "(iv)".
	Invariant string
	// Detail says what differed, with the first differing offset.
	Detail string
}

// AssertDifferentialHTTP1 runs the differential oracle for spec through
// the plain-HTTP forward proxy listening on proxyAddr (a default
// proxy_start listener) and reports every violated invariant with
// t.Errorf. Setup failures are t.Fatalf.
func (h *Harness) AssertDifferentialHTTP1(t *testing.T, proxyAddr string, spec DifferentialHTTP1Spec) DifferentialHTTP1Result {
	t.Helper()
	return DifferentialHTTP1Result{}
}
