package mcptest

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

// Differential oracle for interleaved bidirectional gRPC streaming
// (USK-1448).
//
// AssertDifferentialGRPCBidi is AssertDifferentialGRPC with the two
// directions overlapping in time: client and upstream follow a shared
// script of steps. In each step the client writes its next request
// units, the upstream waits until they arrived and writes its next
// response units, and the client waits until those arrived. The
// response headers and messages are scheduled before the request ends
// (the validator insists), so a proxy that held the response until the
// request ended stalls the script, and the stalled step fails the leg.
//
// Invariants (i)–(iii) and the allowed difference (DATA re-framed per
// LPM) are those of AssertDifferentialGRPC, checked by the same
// comparator on the whole stream of each direction. The recording keeps
// no cross-direction order, so the interleaving is proven by the script,
// not by the recording.

// DifferentialGRPCBidiSpec describes one interleaved gRPC call.
type DifferentialGRPCBidiSpec struct {
	// Request and Response are as in DifferentialGRPCSpec; the upstream
	// writes Response in pieces as Steps say, not after the request
	// ended.
	Request  func(upstreamAddr string) H2Message
	Response H2Message

	// Steps split both streams into units: the header block, each DATA
	// frame, and (response only) the trailer block. Across all steps
	// the counts add up to every unit of each stream; no step may end
	// inside an LPM; step 1 sends the request headers; and the response
	// headers and its first DATA frame are due in a step before the one
	// that ends the request.
	Steps []DifferentialGRPCBidiStep
}

// DifferentialGRPCBidiStep is one step of the script: the client writes
// RequestUnits more units of the request, then the upstream, once they
// arrived, writes ResponseUnits more units of the response, and the
// client waits until those arrived.
type DifferentialGRPCBidiStep struct {
	RequestUnits, ResponseUnits int
}

// differentialGRPCBidiStepTimeout bounds each read phase of a step.
const differentialGRPCBidiStepTimeout = 10 * time.Second

// AssertDifferentialGRPCBidi runs the interleaved gRPC differential
// oracle for spec through the proxy listening on proxyAddr (a default
// proxy_start listener), like AssertDifferentialGRPC. A step that stalls
// on either leg is a t.Fatalf naming the leg, the step and what had
// arrived. It must be the only proxy traffic on h while it runs.
func (h *Harness) AssertDifferentialGRPCBidi(t *testing.T, proxyAddr string, spec DifferentialGRPCBidiSpec) DifferentialGRPCResult {
	t.Helper()
	if spec.Request == nil {
		t.Fatalf("mcptest: DifferentialGRPCBidiSpec.Request is nil")
	}
	up := startDifferentialH2Upstream(t, H2Message{})
	s := grpcBidiScript{resp: spec.Response, steps: spec.Steps}
	s.req = spec.Request(up.addr())
	if err := validateDifferentialGRPCBidiSpec(s.req, s.resp, s.steps); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialGRPCBidiSpec: %v", err)
	}
	up.setScript(s.serveUpstream)
	res := DifferentialGRPCResult{Request: s.req}

	// The legs run one after another, so the upstream's n-th hit belongs
	// to leg n: 1 direct, 2 proxy.
	res.ClientViaDirect, res.UpstreamViaDirect = s.leg(t, "direct leg", up.roots, "", up, 1)
	seen := h.differentialFlowIDs(t)
	res.ClientViaProxy, res.UpstreamViaProxy = s.leg(t, "proxy leg", h.differentialProxyCAPool(t), proxyAddr, up, 2)
	res.FlowID = h.waitDifferentialFlowState(t, seen, "complete")

	rb, ms := compareDifferentialGRPC(differentialGRPCObservation{
		Response: spec.Response,
		Result:   res,
		Recorded: h.fetchDifferentialGRPCRecording(t, res.FlowID),
	})
	res.RecordedRequest, res.RecordedResponse = rb.Request, rb.Response
	res.RecordedRequestLPMs, res.RecordedResponseLPMs = rb.RequestLPMs, rb.ResponseLPMs
	reportDifferentialMismatches(t, ms)

	res.UpstreamHits = up.hitCount()
	if res.UpstreamHits != 2 {
		t.Errorf("mcptest: h2 upstream decoded %d requests, want 2 (one per leg)", res.UpstreamHits)
	}
	return res
}

// validateDifferentialGRPCBidiSpec applies validateDifferentialGRPCSpec
// and the Steps rules of DifferentialGRPCBidiSpec.
func validateDifferentialGRPCBidiSpec(req, resp H2Message, steps []DifferentialGRPCBidiStep) error {
	if err := validateDifferentialGRPCSpec(req, resp); err != nil {
		return err
	}
	if len(steps) == 0 {
		return fmt.Errorf("spec.Steps: no steps")
	}
	if steps[0].RequestUnits < 1 {
		return fmt.Errorf("spec.Steps: step 1 must send the request headers")
	}
	c := grpcBidiCursor{reqEnd: -1, respHead: -1, respData: -1}
	for i, st := range steps {
		if err := c.advance(req, resp, st); err != nil {
			return fmt.Errorf("spec.Steps: step %d: %w", i+1, err)
		}
		c.mark(req, resp, i)
	}
	if n := h2UnitCount(req); c.req != n {
		return fmt.Errorf("spec.Steps: %d request units in total, want %d", c.req, n)
	}
	if n := h2UnitCount(resp); c.resp != n {
		return fmt.Errorf("spec.Steps: %d response units in total, want %d", c.resp, n)
	}
	if c.respHead >= c.reqEnd || (len(resp.Data) > 0 && c.respData >= c.reqEnd) {
		return fmt.Errorf("spec.Steps: not interleaved: the response headers and first DATA frame must be due before step %d, which ends the request", c.reqEnd+1)
	}
	return nil
}

// grpcBidiCursor walks the steps: the cumulative unit counts, and the
// (0-based) steps at which the request ended and the response headers
// and first response DATA frame were due.
type grpcBidiCursor struct {
	req, resp                  int
	reqEnd, respHead, respData int
}

func (c *grpcBidiCursor) advance(req, resp H2Message, st DifferentialGRPCBidiStep) error {
	if st.RequestUnits < 0 || st.ResponseUnits < 0 {
		return fmt.Errorf("negative unit count %+v", st)
	}
	c.req += st.RequestUnits
	c.resp += st.ResponseUnits
	if n := h2UnitCount(req); c.req > n {
		return fmt.Errorf("%d request units so far, the request has %d", c.req, n)
	}
	if n := h2UnitCount(resp); c.resp > n {
		return fmt.Errorf("%d response units so far, the response has %d", c.resp, n)
	}
	if _, err := parseGRPCLPMs(bytes.Join(h2DataDue(req, c.req), nil)); err != nil {
		return fmt.Errorf("ends inside an LPM of the request: %w", err)
	}
	if _, err := parseGRPCLPMs(bytes.Join(h2DataDue(resp, c.resp), nil)); err != nil {
		return fmt.Errorf("ends inside an LPM of the response: %w", err)
	}
	return nil
}

// mark records step i as the first at which each milestone was due.
func (c *grpcBidiCursor) mark(req, resp H2Message, i int) {
	first := func(at *int, due bool) {
		if *at < 0 && due {
			*at = i
		}
	}
	first(&c.reqEnd, c.req == h2UnitCount(req))
	first(&c.respHead, c.resp >= 1)
	first(&c.respData, c.resp >= 2 && len(resp.Data) > 0)
}

// h2DataDue is the DATA frames among the first units units of m.
func h2DataDue(m H2Message, units int) [][]byte {
	return m.Data[:max(0, min(units-1, len(m.Data)))]
}
