package mcptest

import (
	"strings"
	"testing"
	"time"
)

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
//	      is the bytes the client wrote, raw_response the final response
//	      the upstream sent, with no variant, exactly one send message
//	      and one receive message per response (each 1xx interim
//	      response, then the final one, in Sequence order);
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
	// request it reads. Zero or more 1xx interim responses (not 101) may
	// precede the final response, which must be framed by Content-Length
	// (identical duplicates allowed), by Transfer-Encoding: chunked alone
	// (a Content-Length beside it is ignored), by closing the connection
	// (the upstream then closes after writing it), or be bodyless: a
	// 204 / 304 or the response to HEAD (validateDifferentialResponse).
	// DifferentialHTTP1Corpus provides a diverse set.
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
//
// The call must be the only proxy traffic on h while it runs: it
// snapshots the recorded flow ids before the proxied leg and requires
// exactly one new proxy flow afterwards. Do not run it concurrently on
// one Harness (e.g. t.Parallel subtests sharing h), and do not send other
// requests through the proxy during the call; use a Harness per
// parallel subtest instead.
func (h *Harness) AssertDifferentialHTTP1(t *testing.T, proxyAddr string, spec DifferentialHTTP1Spec) DifferentialHTTP1Result {
	t.Helper()
	if spec.Request == nil {
		t.Fatalf("mcptest: DifferentialHTTP1Spec.Request is nil")
	}
	if spec.SkipResend != "" && !strings.HasPrefix(spec.SkipResend, "not yet implemented: ") {
		t.Fatalf("mcptest: DifferentialHTTP1Spec.SkipResend %q must start with \"not yet implemented: \"", spec.SkipResend)
	}
	up := startDifferentialUpstream(t, spec.Response)
	proxyReq := spec.Request(up.addr())
	if err := validateDifferentialHTTP1Spec(proxyReq, spec.Response); err != nil {
		t.Fatalf("mcptest: unsupported differential spec: %v", err)
	}

	// The legs run one after another, so the upstream's n-th hit belongs
	// to leg n: 1 direct, 2 proxy, 3 resend.
	var res DifferentialHTTP1Result
	var err error
	res.DirectRequest = applyForwardTransforms(proxyReq)
	if res.ClientViaDirect, err = differentialRoundTrip(up.addr(), res.DirectRequest); err != nil {
		t.Fatalf("mcptest: direct leg: %v", err)
	}
	res.UpstreamViaDirect = differentialWaitHit(t, up, 1)

	seen := h.differentialFlowIDs(t)
	if res.ClientViaProxy, err = differentialRoundTrip(proxyAddr, proxyReq); err != nil {
		t.Fatalf("mcptest: proxy leg: %v", err)
	}
	res.UpstreamViaProxy = differentialWaitHit(t, up, 2)
	res.FlowID = h.waitDifferentialFlow(t, seen)
	var rec differentialRecording
	res.RecordedRequest, res.RecordedResponse, rec = h.fetchDifferentialRecording(t, res.FlowID)

	obs := differentialHTTP1Observation{
		ProxyRequest: proxyReq,
		Response:     spec.Response,
		Result:       res,
		Recorded:     rec,
	}
	reportDifferentialMismatches(t, compareDifferentialHTTP1(obs))

	wantHits := 2
	t.Run("iv_resend", func(t *testing.T) {
		if spec.SkipResend != "" {
			t.Skip(spec.SkipResend)
		}
		res.ResendStreamID = h.differentialResend(t, res.FlowID)
		wantHits = 3
		if res.ResendStreamID == res.FlowID {
			t.Errorf("(iv) resend_http stream_id = %q, the original flow id; want a new stream", res.ResendStreamID)
		}
		res.UpstreamViaResend = differentialWaitHit(t, up, 3)
		obs.Result = res
		obs.ResendChecked = true
		var resend []DifferentialMismatch
		for _, m := range compareDifferentialHTTP1(obs) {
			if m.Invariant == "(iv)" {
				resend = append(resend, m)
			}
		}
		reportDifferentialMismatches(t, resend)
	})
	if got := up.hitCount(); got != wantHits {
		t.Errorf("mcptest: upstream read %d requests, want %d (one per leg)", got, wantHits)
	}
	return res
}

func differentialWaitHit(t *testing.T, up *differentialUpstream, n int) []byte {
	t.Helper()
	b, err := up.waitHit(n, 10*time.Second)
	if err != nil {
		t.Fatalf("mcptest: %v", err)
	}
	return b
}

func reportDifferentialMismatches(t *testing.T, ms []DifferentialMismatch) {
	t.Helper()
	for _, m := range ms {
		t.Errorf("%s %s", m.Invariant, m.Detail)
	}
}
