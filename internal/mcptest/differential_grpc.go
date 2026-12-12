package mcptest

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Differential oracle for native gRPC over HTTP/2 (USK-1436).
//
// AssertDifferentialGRPC adds the gRPC layer on top of the HTTP/2 oracle
// (AssertDifferentialH2): one gRPC call is sent twice against a fresh
// frame-exact h2 upstream (startDifferentialH2Upstream), directly and
// through the proxy (CONNECT + TLS, ALPN h2), and three invariants are
// checked in both directions:
//
//	(i)   the upstream decodes the request the client sent, directly and
//	      via the proxy alike;
//	(ii)  the client decodes Spec.Response, directly and via the proxy
//	      alike;
//	(iii) the recorded flow rebuilds the wire: the h2-frame overlay rows
//	      are the source DATA frames one to one, the grpc-lpm-frame rows
//	      and the GRPCData rows are the source LPMs one to one, and the
//	      GRPCStart / GRPCEnd rows' raw header blocks decode to the
//	      source headers and trailers.
//
// On (i) and (ii) the decoded streams are compared with compareH2Message
// after coalescing the DATA frames of each side: the gRPC Layer re-frames
// DATA per LPM by design (RFC-001 §9.2), so DATA frame boundaries are the
// one difference allowed beyond those of the HTTP/2 oracle. Everything
// gRPC is compared strictly: the LPM list parsed from the coalesced DATA
// (compressed-flag byte, declared length, payload), the header list and
// the trailer block (grpc-status, grpc-message, ... in order, byte for
// byte). The recording keeps the source framing, so it is compared frame
// by frame with no allowance.
//
// Out of scope: interleaved bidirectional streaming (the upstream answers
// once the request stream ended; see AssertDifferentialGRPCBidi), resets,
// buffered body mode.

// DifferentialGRPCSpec describes one gRPC call for AssertDifferentialGRPC.
type DifferentialGRPCSpec struct {
	// Request returns the request stream the client sends, given the
	// upstream's host:port (use it as :authority): headers with a
	// content-type starting with application/grpc, DATA frames whose
	// concatenation is a whole number of LPMs (GRPCLPMBytes), and
	// END_STREAM.
	Request func(upstreamAddr string) H2Message

	// Response is written verbatim by the upstream once the request
	// stream ended: response headers, DATA frames carrying whole LPMs
	// in total, and the trailer block with END_STREAM — or, for a
	// trailers-only response, one header block carrying grpc-status and
	// END_STREAM.
	Response H2Message
}

// DifferentialGRPCResult carries every decoded stream the oracle
// observed, so follow-up tests can make further assertions.
type DifferentialGRPCResult struct {
	// FlowID is the stream id of the recorded proxied call.
	FlowID string

	// Request is what both clients sent (Spec.Request).
	Request H2Message

	UpstreamViaDirect H2Message
	UpstreamViaProxy  H2Message

	ClientViaDirect H2Message
	ClientViaProxy  H2Message

	// RecordedRequest / RecordedResponse are rebuilt from the recording
	// (rebuildGRPCRecorded): headers from the GRPCStart row, DATA from
	// the h2-frame overlay rows, trailers from the GRPCEnd row.
	RecordedRequest  H2Message
	RecordedResponse H2Message

	// RecordedRequestLPMs / RecordedResponseLPMs are the LPMs of the
	// GRPCData rows, in order.
	RecordedRequestLPMs  []GRPCLPM
	RecordedResponseLPMs []GRPCLPM

	// UpstreamHits is how many requests the upstream read.
	UpstreamHits int
}

// GRPCLPM is one gRPC length-prefixed message as on the wire: the
// compressed-flag byte (not normalized to 0 / 1), the declared length and
// the payload.
type GRPCLPM struct {
	Flag    byte
	Length  uint32
	Payload []byte
}

// grpcLPMPrefixLen is the 5-byte LPM prefix: flag + big-endian length.
const grpcLPMPrefixLen = 5

// GRPCLPMBytes encodes one LPM: flag, the 4-byte big-endian length of
// payload, payload.
func GRPCLPMBytes(flag byte, payload []byte) []byte {
	b := make([]byte, grpcLPMPrefixLen, grpcLPMPrefixLen+len(payload))
	b[0] = flag
	binary.BigEndian.PutUint32(b[1:], uint32(len(payload)))
	return append(b, payload...)
}

// parseGRPCLPMs splits b into LPMs. It fails when b ends inside an LPM
// prefix or payload.
func parseGRPCLPMs(b []byte) ([]GRPCLPM, error) {
	var out []GRPCLPM
	for off := 0; off < len(b); {
		if len(b)-off < grpcLPMPrefixLen {
			return out, fmt.Errorf("%d trailing bytes at offset %d are shorter than an LPM prefix", len(b)-off, off)
		}
		n := binary.BigEndian.Uint32(b[off+1 : off+grpcLPMPrefixLen])
		start := off + grpcLPMPrefixLen
		if uint64(len(b)-start) < uint64(n) {
			return out, fmt.Errorf("LPM %d at offset %d declares %d payload bytes, only %d follow", len(out), off, n, len(b)-start)
		}
		end := start + int(n)
		out = append(out, GRPCLPM{Flag: b[off], Length: n, Payload: append([]byte{}, b[start:end]...)})
		off = end
	}
	return out, nil
}

// AssertDifferentialGRPC runs the gRPC differential oracle for spec
// through the proxy listening on proxyAddr (a default proxy_start
// listener) and reports every violated invariant with t.Errorf. Setup
// failures are t.Fatalf. It must be the only proxy traffic on h while it
// runs.
func (h *Harness) AssertDifferentialGRPC(t *testing.T, proxyAddr string, spec DifferentialGRPCSpec) DifferentialGRPCResult {
	t.Helper()
	if spec.Request == nil {
		t.Fatalf("mcptest: DifferentialGRPCSpec.Request is nil")
	}
	up := startDifferentialH2Upstream(t, spec.Response)
	res := DifferentialGRPCResult{Request: spec.Request(up.addr())}
	if err := validateDifferentialGRPCSpec(res.Request, spec.Response); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialGRPCSpec: %v", err)
	}

	// The legs run one after another, so the upstream's n-th hit belongs
	// to leg n: 1 direct, 2 proxy.
	var err error
	if res.ClientViaDirect, err = differentialH2Leg(up.roots, "", up.addr(), res.Request); err != nil {
		t.Fatalf("mcptest: direct leg: %v", err)
	}
	res.UpstreamViaDirect = differentialH2WaitHit(t, up, 1)

	seen := h.differentialFlowIDs(t)
	if res.ClientViaProxy, err = differentialH2Leg(h.differentialProxyCAPool(t), proxyAddr, up.addr(), res.Request); err != nil {
		t.Fatalf("mcptest: proxy leg: %v", err)
	}
	res.UpstreamViaProxy = differentialH2WaitHit(t, up, 2)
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

// validateDifferentialGRPCSpec rejects calls the oracle cannot carry or
// that are not gRPC: both messages must pass the HTTP/2 oracle's writer
// limits (validateDifferentialH2Message, except that a trailer block
// after no DATA is fine here — the recording keeps the blocks on
// separate rows), end with END_STREAM, and carry whole LPMs; the request
// must be routed to the gRPC Layer (content-type application/grpc...),
// and the response must carry grpc-status in its trailers or, when
// trailers-only, in its only header block.
func validateDifferentialGRPCSpec(req, resp H2Message) error {
	for _, m := range []struct {
		name string
		msg  H2Message
	}{{"spec.Request", req}, {"spec.Response", resp}} {
		if err := validateDifferentialGRPCMessage(m.msg); err != nil {
			return fmt.Errorf("%s: %w", m.name, err)
		}
	}
	if !strings.HasPrefix(h2FieldValue(req.Headers, "content-type"), "application/grpc") {
		return fmt.Errorf("spec.Request: content-type %q does not start with application/grpc", h2FieldValue(req.Headers, "content-type"))
	}
	if len(req.Trailers) > 0 {
		return fmt.Errorf("spec.Request: request trailers are not supported")
	}
	status := grpcStatusField(resp)
	if !status.ok {
		return fmt.Errorf("spec.Response: no grpc-status in the trailers (or, trailers-only, in the headers)")
	}
	return nil
}

func validateDifferentialGRPCMessage(m H2Message) error {
	if len(m.Headers) == 0 {
		return fmt.Errorf("no headers")
	}
	if m.End.Kind != H2EndStream {
		return fmt.Errorf("the stream must end with END_STREAM, got %s", m.End)
	}
	total := 0
	for i, d := range m.Data {
		if len(d) > h2MaxFrame {
			return fmt.Errorf("DATA frame %d is %d bytes, over %d", i, len(d), h2MaxFrame)
		}
		total += len(d)
	}
	if total > 65535 {
		return fmt.Errorf("%d DATA bytes exceed the default 65535-byte flow-control window", total)
	}
	if _, err := parseGRPCLPMs(bytes.Join(m.Data, nil)); err != nil {
		return fmt.Errorf("DATA is not a whole number of LPMs: %w", err)
	}
	return nil
}

// grpcStatus is the grpc-status field of a response: in the trailer
// block, or in the only header block of a trailers-only response.
type grpcStatus struct {
	value string
	ok    bool
}

func grpcStatusField(resp H2Message) grpcStatus {
	block := resp.Trailers
	if len(resp.Trailers) == 0 && len(resp.Data) == 0 {
		block = resp.Headers
	}
	for _, f := range block {
		if f.Name == "grpc-status" {
			return grpcStatus{value: f.Value, ok: true}
		}
	}
	return grpcStatus{}
}

// fetchDifferentialGRPCRecording reads the flow metadata and every
// message row (query(messages, wire_level=all)) with its stored raw
// bytes (manage export_flows, protocol grpc).
func (h *Harness) fetchDifferentialGRPCRecording(t *testing.T, id string) differentialGRPCRecording {
	t.Helper()
	raw := h.fetchDifferentialRawRecording(t, id, "grpc")
	res := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": id})
	var flow struct {
		Scheme string `json:"scheme"`
	}
	if err := json.Unmarshal([]byte(res.Text), &flow); err != nil {
		t.Fatalf("mcptest: decode query(flow): %v (text=%q)", err, res.Text)
	}
	return differentialGRPCRecording{
		Protocol:            raw.Protocol,
		Scheme:              flow.Scheme,
		State:               raw.State,
		HasOriginalRequest:  raw.HasOriginalRequest,
		HasOriginalResponse: raw.HasOriginalResponse,
		Rows:                raw.Chunks,
	}
}
