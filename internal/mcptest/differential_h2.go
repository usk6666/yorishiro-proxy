package mcptest

import (
	"encoding/json"
	"fmt"
	"testing"
)

// Differential oracle for HTTP/2 (USK-1431).
//
// AssertDifferentialH2 sends one HTTP/2 request twice against a fresh h2
// upstream, directly and through the proxy (CONNECT + TLS, ALPN h2), and
// checks three invariants on the decoded stream (H2Message), not on
// bytes: the proxy re-encodes HPACK on the upstream leg and may use the
// dynamic table, so encoded header bytes never match.
//
//	(i)   the upstream decodes the request the client sent, directly and
//	      via the proxy alike;
//	(ii)  the client decodes Spec.Response, directly and via the proxy
//	      alike;
//	(iii) the recorded flow rebuilds the stream: the request the client
//	      sent and the response the upstream sent, with no variant,
//	      exactly one semantic send and receive row and only h2-frame
//	      overlay rows besides.
//
// The allowed differences — HPACK encoding and dynamic-table use, stream
// ids, 9-byte frame headers, padding, CONTINUATION fragmentation — are
// dropped by decoding; nothing else is allowed.
//
// (iii) assumes no Output SafetyFilter preset is active (the default
// harness).

// DifferentialH2Spec describes one request for AssertDifferentialH2.
type DifferentialH2Spec struct {
	// Request returns the request the client sends, given the upstream's
	// host:port (use it as :authority). It must end with END_STREAM (a
	// client-reset stream gets no relayed response). Both legs send it
	// unchanged on stream 1 of a fresh connection.
	Request func(upstreamAddr string) H2Message

	// Response is written verbatim by the upstream for every request it
	// reads. Each DATA entry is one DATA frame (at most 16384 bytes, at
	// most 65535 in total so the default flow-control window suffices).
	Response H2Message
}

// DifferentialH2Result carries every decoded stream the oracle observed,
// so follow-up tests can make further assertions.
type DifferentialH2Result struct {
	// FlowID is the stream id of the recorded proxied request.
	FlowID string

	// Request is what both clients sent (Spec.Request).
	Request H2Message

	UpstreamViaDirect H2Message
	UpstreamViaProxy  H2Message

	ClientViaDirect H2Message
	ClientViaProxy  H2Message

	// RecordedRequest / RecordedResponse are rebuilt from the recorded
	// flow (see rebuildH2Recorded).
	RecordedRequest  H2Message
	RecordedResponse H2Message

	// UpstreamHits is how many requests the upstream read.
	UpstreamHits int
}

// AssertDifferentialH2 runs the HTTP/2 differential oracle for spec
// through the proxy listening on proxyAddr (a default proxy_start
// listener) and reports every violated invariant with t.Errorf. Setup
// failures are t.Fatalf.
//
// Like AssertDifferentialHTTP1, the call must be the only proxy traffic
// on h while it runs.
func (h *Harness) AssertDifferentialH2(t *testing.T, proxyAddr string, spec DifferentialH2Spec) DifferentialH2Result {
	t.Helper()
	if spec.Request == nil {
		t.Fatalf("mcptest: DifferentialH2Spec.Request is nil")
	}
	up := startDifferentialH2Upstream(t, spec.Response)
	res := DifferentialH2Result{Request: spec.Request(up.addr())}
	if err := validateDifferentialH2Spec(res.Request, spec.Response); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialH2Spec: %v", err)
	}

	// The legs run one after another, so the upstream's n-th hit belongs
	// to leg n: 1 direct, 2 proxy.
	var err error
	if res.ClientViaDirect, err = differentialH2Leg("", up.addr(), res.Request); err != nil {
		t.Fatalf("mcptest: direct leg: %v", err)
	}
	res.UpstreamViaDirect = differentialH2WaitHit(t, up, 1)

	seen := h.differentialFlowIDs(t)
	if res.ClientViaProxy, err = differentialH2Leg(proxyAddr, up.addr(), res.Request); err != nil {
		t.Fatalf("mcptest: proxy leg: %v", err)
	}
	res.UpstreamViaProxy = differentialH2WaitHit(t, up, 2)
	res.FlowID = h.waitDifferentialFlow(t, seen)

	var rec differentialH2Recording
	rec.RawRequest, rec.RawResponse, rec.differentialRecording = h.fetchDifferentialRecording(t, res.FlowID)
	rec.RequestHeaders, rec.ResponseHeaders = h.fetchDifferentialHeaderMaps(t, res.FlowID)

	var ms []DifferentialMismatch
	res.RecordedRequest, res.RecordedResponse, ms = compareDifferentialH2(differentialH2Observation{
		Response: spec.Response,
		Result:   res,
		Recorded: rec,
	})
	reportDifferentialMismatches(t, ms)

	res.UpstreamHits = up.hitCount()
	if res.UpstreamHits != 2 {
		t.Errorf("mcptest: h2 upstream decoded %d requests, want 2 (one per leg)", res.UpstreamHits)
	}
	return res
}

func differentialH2Leg(proxyAddr, target string, req H2Message) (H2Message, error) {
	conn, err := differentialH2Dial(proxyAddr, target)
	if err != nil {
		return H2Message{}, err
	}
	return differentialH2RoundTrip(conn, req)
}

func differentialH2WaitHit(t *testing.T, up *differentialH2Upstream, n int) H2Message {
	t.Helper()
	m, err := up.waitHit(n, differentialPollTimeout)
	if err != nil {
		t.Fatalf("mcptest: %v", err)
	}
	return m
}

// validateDifferentialH2Spec validates both messages of a spec. The
// Request must end with END_STREAM: the test upstream answers every
// completed stream, reset ones included, but the proxy relays no response
// for a client-reset stream, so the proxy leg would only time out.
func validateDifferentialH2Spec(req, resp H2Message) error {
	if err := validateDifferentialH2Message(req); err != nil {
		return fmt.Errorf("spec.Request: %w", err)
	}
	if req.End.Kind != H2EndStream {
		return fmt.Errorf("spec.Request: the stream must end with END_STREAM, got %s", req.End)
	}
	if err := validateDifferentialH2Message(resp); err != nil {
		return fmt.Errorf("spec.Response: %w", err)
	}
	return nil
}

// validateDifferentialH2Message rejects messages the oracle's writer and
// readers cannot carry: an open-ended stream (a reader would wait for
// ever), a DATA frame over the default SETTINGS_MAX_FRAME_SIZE, or more
// DATA than the default flow-control window (the oracle sends no
// WINDOW_UPDATE).
func validateDifferentialH2Message(m H2Message) error {
	if len(m.Headers) == 0 {
		return fmt.Errorf("no headers")
	}
	if m.End.Kind != H2EndStream && m.End.Kind != H2EndReset {
		return fmt.Errorf("the stream must end with END_STREAM or RST_STREAM, got %s", m.End)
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
	return nil
}

// fetchDifferentialHeaderMaps returns query(flow) request_headers and
// response_headers (an unordered map view).
func (h *Harness) fetchDifferentialHeaderMaps(t *testing.T, id string) (req, resp map[string][]string) {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": id})
	var flow struct {
		RequestHeaders  map[string][]string `json:"request_headers"`
		ResponseHeaders map[string][]string `json:"response_headers"`
	}
	if err := json.Unmarshal([]byte(res.Text), &flow); err != nil {
		t.Fatalf("mcptest: decode query(flow): %v (text=%q)", err, res.Text)
	}
	return flow.RequestHeaders, flow.ResponseHeaders
}
