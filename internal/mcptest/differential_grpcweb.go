package mcptest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Differential oracle for gRPC-Web (USK-1437).
//
// gRPC-Web rides on HTTP/1.1 or HTTP/2, so the oracle has two entry
// points that share the gRPC-Web comparison:
//
//   - AssertDifferentialGRPCWebH1 sends one call through the plain-HTTP
//     forward proxy (absolute-form) against a plain-TCP upstream
//     (startDifferentialUpstream) and compares both legs byte for byte,
//     head and body, like AssertDifferentialHTTP1.
//   - AssertDifferentialGRPCWebH2 sends one call through CONNECT + TLS
//     (ALPN h2) against a frame-exact h2 upstream
//     (startDifferentialH2Upstream) and compares the decoded streams like
//     AssertDifferentialH2, except DATA frame boundaries: the gRPC-Web
//     Layer always buffers the body (RFC-001 §3.2.1), and buffered mode
//     re-splits DATA at 16384 bytes, so the legs are compared after
//     coalescing DATA — the one allowed difference beyond those of the
//     HTTP/2 oracle.
//
// Both check three invariants in both directions:
//
//	(i)   the upstream receives what the client sent, directly and via the
//	      proxy alike;
//	(ii)  the client receives Spec.Response, directly and via the proxy
//	      alike;
//	(iii) the recorded flow rebuilds the wire body: the GRPCData rows'
//	      raw bytes, then the receive GRPCEnd row's raw trailer frame,
//	      are the source frames one to one; the grpcweb-base64 row
//	      (-text only) is the wire body byte for byte; the h2-frame rows
//	      (HTTP/2 only) are the source DATA frames one to one; and the
//	      GRPCStart rows carry the structured head (method, url, status
//	      code, headers, content-type).
//
// The gRPC-Web layer itself has no allowed difference: the body (base64
// text included — re-encoding canonical base64 is a bug) and the frame
// list parsed from it, the trailer frame (flag 0x80) included, are
// compared strictly on every leg.
//
// Fixtures must use canonical heads on HTTP/1.1 (`Name: value`, no extra
// OWS, Content-Length framing): the gRPC-Web Layer rebuilds the head from
// the parsed message (RFC-001 §9.3 D4), so OWS and Transfer-Encoding
// chunk boundaries are documented differences this oracle does not
// cover. Compressed frames are out of scope.
//
// (iii) assumes no Output SafetyFilter preset is active (the default
// harness).

// DifferentialGRPCWebH1Spec describes one gRPC-Web call over HTTP/1.1
// for AssertDifferentialGRPCWebH1.
type DifferentialGRPCWebH1Spec struct {
	// Request returns the request the client writes to the plain-HTTP
	// forward proxy, in absolute-form, given the upstream's host:port: a
	// canonical head with Host, a gRPC-Web content-type and a
	// Content-Length body of whole data frames (base64 text for -text).
	// The direct leg sends it after the HTTP/1.1 oracle's
	// allowed-transform table.
	Request func(upstreamAddr string) []byte

	// Response is written verbatim by the upstream for every request it
	// reads: a Content-Length body of data frames and one trailer frame
	// last.
	Response []byte

	// SkipRecording, when non-empty, skips invariant (iii) with this
	// message. It must start with "not yet implemented: " and name the
	// Issue that tracks the gap.
	SkipRecording string
}

// DifferentialGRPCWebH1Result carries every byte sequence the oracle
// observed, so follow-up tests can make further assertions.
type DifferentialGRPCWebH1Result struct {
	// FlowID is the stream id of the recorded proxied call.
	FlowID string

	// ProxyRequest is Spec.Request; DirectRequest is it after the
	// allowed-transform table.
	ProxyRequest  []byte
	DirectRequest []byte

	UpstreamViaDirect []byte
	UpstreamViaProxy  []byte

	ClientViaDirect []byte
	ClientViaProxy  []byte

	// RecordedRequestFrames / RecordedResponseFrames are the frames the
	// recording rebuilt (GRPCData rows, then the receive GRPCEnd row's
	// trailer frame); nil when (iii) was skipped.
	RecordedRequestFrames  []GRPCLPM
	RecordedResponseFrames []GRPCLPM
}

// DifferentialGRPCWebH2Spec describes one gRPC-Web call over HTTP/2 for
// AssertDifferentialGRPCWebH2.
type DifferentialGRPCWebH2Spec struct {
	// Request returns the request stream the client sends, given the
	// upstream's host:port (use it as :authority): headers with a
	// gRPC-Web content-type, DATA frames whose concatenation is whole
	// data frames (base64 text for -text; a DATA frame may end anywhere,
	// inside a base64 quantum too), END_STREAM and no trailers.
	Request func(upstreamAddr string) H2Message

	// Response is written verbatim by the upstream: headers, DATA frames
	// whose concatenation is data frames plus one trailer frame last,
	// END_STREAM and no HTTP/2 trailers.
	Response H2Message

	// SkipRecording is DifferentialGRPCWebH1Spec.SkipRecording.
	SkipRecording string
}

// DifferentialGRPCWebH2Result carries every decoded stream the oracle
// observed.
type DifferentialGRPCWebH2Result struct {
	FlowID string

	// Request is what both clients sent (Spec.Request).
	Request H2Message

	UpstreamViaDirect H2Message
	UpstreamViaProxy  H2Message

	ClientViaDirect H2Message
	ClientViaProxy  H2Message

	RecordedRequestFrames  []GRPCLPM
	RecordedResponseFrames []GRPCLPM

	// UpstreamHits is how many requests the upstream read.
	UpstreamHits int
}

// grpcWebTrailerFlag is the frame flag bit marking the trailer frame.
const grpcWebTrailerFlag = 0x80

// skipNotYetImplemented validates a Skip* spec field.
func skipNotYetImplemented(field, v string) error {
	if v != "" && !strings.HasPrefix(v, "not yet implemented: ") {
		return fmt.Errorf("%s %q must start with \"not yet implemented: \"", field, v)
	}
	return nil
}

// AssertDifferentialGRPCWebH1 runs the gRPC-Web differential oracle over
// HTTP/1.1 through the plain-HTTP forward proxy on proxyAddr (a default
// proxy_start listener) and reports every violated invariant with
// t.Errorf. Setup failures are t.Fatalf. Like AssertDifferentialHTTP1, it
// must be the only proxy traffic on h while it runs.
func (h *Harness) AssertDifferentialGRPCWebH1(t *testing.T, proxyAddr string, spec DifferentialGRPCWebH1Spec) DifferentialGRPCWebH1Result {
	t.Helper()
	if spec.Request == nil {
		t.Fatalf("mcptest: DifferentialGRPCWebH1Spec.Request is nil")
	}
	if err := skipNotYetImplemented("DifferentialGRPCWebH1Spec.SkipRecording", spec.SkipRecording); err != nil {
		t.Fatalf("mcptest: %v", err)
	}
	up := startDifferentialUpstream(t, spec.Response)
	var res DifferentialGRPCWebH1Result
	res.ProxyRequest = spec.Request(up.addr())
	if err := validateDifferentialGRPCWebH1Spec(res.ProxyRequest, spec.Response); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialGRPCWebH1Spec: %v", err)
	}

	// The legs run one after another, so the upstream's n-th hit belongs
	// to leg n: 1 direct, 2 proxy.
	var err error
	res.DirectRequest = applyForwardTransforms(res.ProxyRequest)
	if res.ClientViaDirect, err = differentialRoundTrip(up.addr(), res.DirectRequest); err != nil {
		t.Fatalf("mcptest: direct leg: %v", err)
	}
	res.UpstreamViaDirect = differentialWaitHit(t, up, 1)

	seen := h.differentialFlowIDs(t)
	if res.ClientViaProxy, err = differentialRoundTrip(proxyAddr, res.ProxyRequest); err != nil {
		t.Fatalf("mcptest: proxy leg: %v", err)
	}
	res.UpstreamViaProxy = differentialWaitHit(t, up, 2)

	want, err := grpcWebH1RecordingWant(res.ProxyRequest, spec.Response)
	if err != nil {
		t.Fatalf("mcptest: %v", err)
	}
	// Over HTTP/1.x the -text overlay rows land on a second stream keyed
	// by the Layer's StreamID (connection id + "/client") instead of the
	// call's stream, which never completes. Only that stray stream is
	// tolerated by the wait, only for -text; iii_base64_overlay checks the
	// overlay rows on it, and iii_base64_overlay_placement asserts its
	// absence once the gap is fixed.
	overlaySkip := ""
	if want.Request.Text || want.Response.Text {
		overlaySkip = "not yet implemented: USK-1218"
	}
	res.FlowID = h.waitDifferentialGRPCWebH1Flow(t, seen, overlaySkip != "")

	reportDifferentialMismatches(t, compareDifferentialGRPCWebH1Legs(differentialGRPCWebH1Observation{
		Response: spec.Response,
		Result:   res,
	}))

	h.runGRPCWebRecordingChecks(t, res.FlowID, seen, spec.SkipRecording, overlaySkip, want, &res.RecordedRequestFrames, &res.RecordedResponseFrames)

	if got := up.hitCount(); got != 2 {
		t.Errorf("mcptest: upstream read %d requests, want 2 (one per leg)", got)
	}
	return res
}

// AssertDifferentialGRPCWebH2 runs the gRPC-Web differential oracle over
// HTTP/2 through the proxy on proxyAddr (CONNECT + TLS, ALPN h2) and
// reports every violated invariant with t.Errorf. Setup failures are
// t.Fatalf. It must be the only proxy traffic on h while it runs.
func (h *Harness) AssertDifferentialGRPCWebH2(t *testing.T, proxyAddr string, spec DifferentialGRPCWebH2Spec) DifferentialGRPCWebH2Result {
	t.Helper()
	if spec.Request == nil {
		t.Fatalf("mcptest: DifferentialGRPCWebH2Spec.Request is nil")
	}
	if err := skipNotYetImplemented("DifferentialGRPCWebH2Spec.SkipRecording", spec.SkipRecording); err != nil {
		t.Fatalf("mcptest: %v", err)
	}
	up := startDifferentialH2Upstream(t, spec.Response)
	res := DifferentialGRPCWebH2Result{Request: spec.Request(up.addr())}
	if err := validateDifferentialGRPCWebH2Spec(res.Request, spec.Response); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialGRPCWebH2Spec: %v", err)
	}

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

	reportDifferentialMismatches(t, compareDifferentialGRPCWebH2Legs(differentialGRPCWebH2Observation{
		Response: spec.Response,
		Result:   res,
	}))

	h.runGRPCWebRecordingChecks(t, res.FlowID, seen, spec.SkipRecording, "", grpcWebH2RecordingWant(res.Request, spec.Response),
		&res.RecordedRequestFrames, &res.RecordedResponseFrames)

	res.UpstreamHits = up.hitCount()
	if res.UpstreamHits != 2 {
		t.Errorf("mcptest: h2 upstream decoded %d requests, want 2 (one per leg)", res.UpstreamHits)
	}
	return res
}

// runGRPCWebRecordingChecks runs invariant (iii) as subtests: the
// recording rebuild (skipped with skip when set); for -text, the overlay
// row's content, read from whichever flow holds it (skip covers the frame
// rebuild only, not this), and its placement — in the call's own flow,
// with no other new flow (skipped with overlaySkip when set); and the two
// recording checks whose product gaps are tracked elsewhere. seen is the
// flow ids recorded before the proxy leg.
func (h *Harness) runGRPCWebRecordingChecks(t *testing.T, flowID string, seen map[string]bool, skip, overlaySkip string, want grpcWebRecordingWant, reqFrames, respFrames *[]GRPCLPM) {
	t.Helper()
	t.Run("iii_recording", func(t *testing.T) {
		if skip != "" {
			t.Skip(skip)
		}
		var ms []DifferentialMismatch
		*reqFrames, *respFrames, ms = compareDifferentialGRPCWebRecording(h.fetchDifferentialGRPCWebRecording(t, flowID), want)
		reportDifferentialMismatches(t, ms)
	})
	if want.Request.Text || want.Response.Text {
		t.Run("iii_base64_overlay", func(t *testing.T) {
			// Over HTTP/1.x the overlay rows land on the stray
			// "<conn>/client" stream (USK-1218): their content is checked
			// there, and that stream must hold nothing but them. Once the
			// gap is fixed there is no such stream and the call's own flow
			// is read instead.
			id := flowID
			if overlaySkip != "" {
				if phantom := h.newGRPCWebH1OverlayStreams(t, seen, flowID); len(phantom) == 1 {
					id = phantom[0].ID
				}
			}
			if id == flowID {
				reportDifferentialMismatches(t, compareGRPCWebBase64Overlay(h.fetchDifferentialGRPCWebRecording(t, flowID).Rows, want))
				return
			}
			rows := h.fetchDifferentialRecordingAnyProtocol(t, id).Chunks
			ms := compareGRPCWebOverlayStreamRows(id, rows)
			reportDifferentialMismatches(t, append(ms, compareGRPCWebBase64Overlay(rows, want)...))
		})
		t.Run("iii_base64_overlay_placement", func(t *testing.T) {
			var extra []differentialFlowRow
			for _, f := range h.differentialListFlows(t) {
				if !seen[f.ID] && f.ID != flowID {
					extra = append(extra, f)
				}
			}
			if overlaySkip != "" {
				if len(extra) == 0 && countGRPCWebBase64Rows(h.fetchDifferentialGRPCWebRecording(t, flowID).Rows) > 0 {
					t.Fatalf("mcptest: the overlay rows are in the call's flow %s and no stray stream was recorded: %q looks fixed, remove the skip", flowID, overlaySkip)
				}
				t.Skip(overlaySkip)
			}
			var ms []DifferentialMismatch
			for _, f := range extra {
				ms = append(ms, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf("the proxy leg recorded a second flow %s (state %s) besides the call's flow %s", f.ID, f.State, flowID)})
			}
			reportDifferentialMismatches(t, ms)
		})
	}
	t.Run("iii_head_raw", func(t *testing.T) {
		// The GRPCStart rows carry no raw head bytes (Raw is nil on the
		// gRPC-Web Start), so the recorded head cannot be compared with
		// the wire head yet.
		t.Skip("not yet implemented: USK-1280")
	})
	t.Run("iii_grpc_timeout_recording", func(t *testing.T) {
		// grpc-timeout and grpc-accept-encoding are stripped from the
		// GRPCStart metadata; the row records them verbatim as
		// grpc_timeout / grpc_accept_encoding (USK-1452).
		reportDifferentialMismatches(t, compareGRPCWebControlHeaders(h.fetchDifferentialGRPCWebRecording(t, flowID).Rows, want))
	})
}

// fetchDifferentialGRPCWebRecording reads the flow metadata and every
// message row with its raw bytes (protocol grpc-web).
func (h *Harness) fetchDifferentialGRPCWebRecording(t *testing.T, id string) differentialGRPCRecording {
	t.Helper()
	raw := h.fetchDifferentialRawRecording(t, id, "grpc-web")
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

// fetchDifferentialRecordingAnyProtocol is fetchDifferentialRawRecording
// under the protocol the flow is recorded with.
func (h *Harness) fetchDifferentialRecordingAnyProtocol(t *testing.T, id string) differentialRawRecording {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": id})
	var flow struct {
		Protocol string `json:"protocol"`
	}
	if err := json.Unmarshal([]byte(res.Text), &flow); err != nil {
		t.Fatalf("mcptest: decode query(flow): %v (text=%q)", err, res.Text)
	}
	return h.fetchDifferentialRawRecording(t, id, flow.Protocol)
}

// newGRPCWebH1OverlayStreams lists the new flows (not in seen, not the
// call's flowID) whose id ends in grpcWebH1OverlayStreamSuffix.
func (h *Harness) newGRPCWebH1OverlayStreams(t *testing.T, seen map[string]bool, flowID string) []differentialFlowRow {
	t.Helper()
	var out []differentialFlowRow
	for _, f := range h.differentialListFlows(t) {
		if !seen[f.ID] && f.ID != flowID && strings.HasSuffix(f.ID, grpcWebH1OverlayStreamSuffix) {
			out = append(out, f)
		}
	}
	return out
}

// grpcWebH1OverlayStreamSuffix ends the id of the stray stream the
// HTTP/1.x -text overlay rows are recorded on: the Layer's StreamID,
// connection id + "/client".
const grpcWebH1OverlayStreamSuffix = "/client"

// waitDifferentialGRPCWebH1Flow is waitDifferentialFlowState(seen,
// "complete") for the HTTP/1.1 proxy leg. When toleratePhantom is set
// (-text only), a new flow whose id ends in grpcWebH1OverlayStreamSuffix
// is left out of the "exactly one new flow" count; anything else still
// fails it. The iii_base64_overlay subtest checks that flow's rows, and
// iii_base64_overlay_placement reports it when it is not skipped.
func (h *Harness) waitDifferentialGRPCWebH1Flow(t *testing.T, seen map[string]bool, toleratePhantom bool) string {
	t.Helper()
	if !toleratePhantom {
		return h.waitDifferentialFlowState(t, seen, "complete")
	}
	deadline := time.Now().Add(differentialPollTimeout)
	for {
		var fresh, phantom []differentialFlowRow
		for _, f := range h.differentialListFlows(t) {
			switch {
			case seen[f.ID]:
			case strings.HasSuffix(f.ID, grpcWebH1OverlayStreamSuffix):
				phantom = append(phantom, f)
			default:
				fresh = append(fresh, f)
			}
		}
		if len(fresh) > 1 || len(phantom) > 1 {
			t.Fatalf("mcptest: the proxy leg recorded flows %+v (and overlay streams %+v), want 1 (and at most 1)", fresh, phantom)
		}
		if len(fresh) == 1 && fresh[0].State == "complete" {
			return fresh[0].ID
		}
		if time.Now().After(deadline) {
			t.Fatalf("mcptest: no complete flow for the proxy leg within %v (new flows: %+v, overlay streams: %+v)", differentialPollTimeout, fresh, phantom)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

// isGRPCWebContentType reports whether ct is a gRPC-Web media type, and
// whether it is a -text (base64) one. It is written independently of the
// proxy's internal/layer/grpcweb classifier.
func isGRPCWebContentType(ct string) (grpcWeb, text bool) {
	mt, _, _ := strings.Cut(ct, ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	switch {
	case mt == "application/grpc-web-text" || strings.HasPrefix(mt, "application/grpc-web-text+"):
		return true, true
	case mt == "application/grpc-web" || strings.HasPrefix(mt, "application/grpc-web+"):
		return true, false
	}
	return false, false
}

// decodeGRPCWebBody returns the binary frame stream of a wire body. A
// -text body is decoded leniently, the way gRPC-Web peers accept it
// (USK-1450): CR / LF are dropped, then the text is decoded one
// 4-character base64 quantum at a time (padding included, non-zero pad
// bits accepted), so one base64 string and a concatenation of separately
// padded base64 pieces both decode. A final 2- or 3-character quantum
// without padding is accepted too. Anything else — characters outside
// the alphabet, misplaced padding, one dangling character — is rejected.
func decodeGRPCWebBody(body []byte, text bool) ([]byte, error) {
	if !text {
		return body, nil
	}
	clean := make([]byte, 0, len(body))
	for _, b := range body {
		if b != '\r' && b != '\n' {
			clean = append(clean, b)
		}
	}
	out := make([]byte, 0, len(clean)/4*3+2)
	var q [3]byte
	for off := 0; off < len(clean); off += 4 {
		quantum := clean[off:min(off+4, len(clean))]
		enc := base64.StdEncoding
		if len(quantum) < 4 {
			if len(quantum) == 1 {
				return nil, fmt.Errorf("base64 body ends in one dangling character %q", quantum)
			}
			enc = base64.RawStdEncoding
		}
		n, err := enc.Decode(q[:], quantum)
		if err != nil {
			return nil, fmt.Errorf("base64 quantum at offset %d (%q, CR/LF dropped): %w", off, quantum, err)
		}
		out = append(out, q[:n]...)
	}
	return out, nil
}

// parseGRPCWebFrames decodes a wire body and splits it into frames.
func parseGRPCWebFrames(body []byte, text bool) ([]GRPCLPM, error) {
	bin, err := decodeGRPCWebBody(body, text)
	if err != nil {
		return nil, err
	}
	return parseGRPCLPMs(bin)
}

// validateGRPCWebFrames checks a source body's frames: flag 0 data
// frames, and — on the response only — exactly one trailer frame, last.
func validateGRPCWebFrames(body []byte, text, response bool) error {
	frames, err := parseGRPCWebFrames(body, text)
	if err != nil {
		return fmt.Errorf("body is not whole gRPC-Web frames: %w", err)
	}
	for i, f := range frames {
		last := i == len(frames)-1
		switch {
		case response && last && f.Flag == grpcWebTrailerFlag:
		case f.Flag != 0:
			return fmt.Errorf("frame %d has flag 0x%02x; only uncompressed data frames (and the response's trailer frame, last) are covered", i, f.Flag)
		}
	}
	if response && (len(frames) == 0 || frames[len(frames)-1].Flag != grpcWebTrailerFlag) {
		return errors.New("the response body must end with a trailer frame (flag 0x80)")
	}
	return nil
}

func validateDifferentialGRPCWebH1Spec(req, resp []byte) error {
	if err := validateDifferentialHTTP1Spec(req, resp); err != nil {
		return err
	}
	for _, side := range []struct {
		name     string
		b        []byte
		response bool
	}{{"request", req, false}, {"response", resp, true}} {
		m, err := splitHTTP1Message(side.b)
		if err != nil {
			return fmt.Errorf("%s: %w", side.name, err)
		}
		if len(m.header("Transfer-Encoding")) > 0 {
			return fmt.Errorf("%s: Transfer-Encoding is rewritten to Content-Length by the gRPC-Web Layer (a documented difference) and is not covered", side.name)
		}
		ct := m.header("Content-Type")
		if len(ct) != 1 {
			return fmt.Errorf("%s: %d Content-Type headers, want 1", side.name, len(ct))
		}
		ok, text := isGRPCWebContentType(ct[0])
		if !ok {
			return fmt.Errorf("%s: Content-Type %q is not gRPC-Web", side.name, ct[0])
		}
		if err := validateGRPCWebFrames(m.Body, text, side.response); err != nil {
			return fmt.Errorf("%s: %w", side.name, err)
		}
	}
	return nil
}

func validateDifferentialGRPCWebH2Spec(req, resp H2Message) error {
	if err := validateDifferentialH2Spec(req, resp); err != nil {
		return err
	}
	for _, side := range []struct {
		name     string
		m        H2Message
		response bool
	}{{"spec.Request", req, false}, {"spec.Response", resp, true}} {
		if side.m.End.Kind != H2EndStream {
			return fmt.Errorf("%s: the stream must end with END_STREAM, got %s", side.name, side.m.End)
		}
		if len(side.m.Trailers) > 0 {
			return fmt.Errorf("%s: HTTP/2 trailers are not part of gRPC-Web (the trailers ride in the body)", side.name)
		}
		ct := h2FieldValue(side.m.Headers, "content-type")
		ok, text := isGRPCWebContentType(ct)
		if !ok {
			return fmt.Errorf("%s: content-type %q is not gRPC-Web", side.name, ct)
		}
		if err := validateGRPCWebFrames(bytes.Join(side.m.Data, nil), text, side.response); err != nil {
			return fmt.Errorf("%s: %w", side.name, err)
		}
	}
	return nil
}
