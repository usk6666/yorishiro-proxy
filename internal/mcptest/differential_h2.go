package mcptest

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"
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
// dropped by decoding. Two more are allowed explicitly (USK-1435, see
// compareDifferentialH2): REFUSED_STREAM after the response HEADERS
// reaching the client as CANCEL, and a recorded reset carrying no code.
// A raw dump cut at max_record_body_size is accepted only when flagged
// http_anomaly_raw_body_truncated (see rebuildH2Recorded), and so are
// h2-frame overlay rows cut by the same limit, which bounds their payload
// bytes per direction (see allowH2OverlayByteCut). Nothing else is
// allowed.
//
// A Response ending with RST_STREAM is checked in streamed body mode
// only: in buffered mode the reset stream records no response row
// (USK-1444), so use DifferentialH2Legs there.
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

	// H2CPriorKnowledge runs both legs as cleartext HTTP/2 with prior
	// knowledge (RFC 9113 §3.3) instead of CONNECT + TLS: the upstream
	// listens without TLS, the proxy leg sends the h2c preface straight to
	// proxyAddr (the listener's direct h2c path, USK-1536), and the
	// recording must carry scheme "http". The Request should then use
	// :scheme http.
	H2CPriorKnowledge bool
}

// startUpstream starts the upstream spec's legs talk to: cleartext for
// H2CPriorKnowledge, TLS otherwise.
func (spec DifferentialH2Spec) startUpstream(t *testing.T) *differentialH2Upstream {
	t.Helper()
	if spec.H2CPriorKnowledge {
		return startDifferentialH2CUpstream(t, spec.Response)
	}
	return startDifferentialH2Upstream(t, spec.Response)
}

// differentialH2SpecLeg runs one leg of spec against up: directly when
// proxyAddr is empty, through the proxy on proxyAddr otherwise. roots
// verifies the TLS peer (unused for H2CPriorKnowledge).
func differentialH2SpecLeg(spec DifferentialH2Spec, up *differentialH2Upstream, roots *x509.CertPool, proxyAddr string, req H2Message) (H2Message, error) {
	if spec.H2CPriorKnowledge {
		return differentialH2CLeg(proxyAddr, up.addr(), req)
	}
	return differentialH2Leg(roots, proxyAddr, up.addr(), req)
}

// differentialH2ProxyRoots is the pool the proxy leg verifies the MITM
// certificate against; nil for H2CPriorKnowledge, which has no TLS.
func (h *Harness) differentialH2ProxyRoots(t *testing.T, spec DifferentialH2Spec) *x509.CertPool {
	t.Helper()
	if spec.H2CPriorKnowledge {
		return nil
	}
	return h.differentialProxyCAPool(t)
}

// recordedScheme is the flow scheme spec's proxied request records.
func (spec DifferentialH2Spec) recordedScheme() string {
	if spec.H2CPriorKnowledge {
		return "http"
	}
	return "https"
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
	up := spec.startUpstream(t)
	res := DifferentialH2Result{Request: spec.Request(up.addr())}
	if err := validateDifferentialH2Spec(res.Request, spec.Response); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialH2Spec: %v", err)
	}

	// The legs run one after another, so the upstream's n-th hit belongs
	// to leg n: 1 direct, 2 proxy.
	var err error
	if res.ClientViaDirect, err = differentialH2SpecLeg(spec, up, up.roots, "", res.Request); err != nil {
		t.Fatalf("mcptest: direct leg: %v", err)
	}
	res.UpstreamViaDirect = differentialH2WaitHit(t, up, 1)

	seen := h.differentialFlowIDs(t)
	if res.ClientViaProxy, err = differentialH2SpecLeg(spec, up, h.differentialH2ProxyRoots(t, spec), proxyAddr, res.Request); err != nil {
		t.Fatalf("mcptest: proxy leg: %v", err)
	}
	res.UpstreamViaProxy = differentialH2WaitHit(t, up, 2)
	res.FlowID = h.waitDifferentialFlowState(t, seen, wantH2FlowState(spec.Response))

	var rec differentialH2Recording
	rec.RawRequest, rec.RawResponse, rec.differentialRecording = h.fetchDifferentialRecording(t, res.FlowID)
	rec.RequestHeaders, rec.ResponseHeaders = h.fetchDifferentialHeaderMaps(t, res.FlowID)

	var ms []DifferentialMismatch
	res.RecordedRequest, res.RecordedResponse, ms = compareDifferentialH2(differentialH2Observation{
		Response: spec.Response,
		Result:   res,
		Recorded: rec,
		Scheme:   spec.recordedScheme(),
	})
	reportDifferentialMismatches(t, ms)

	res.UpstreamHits = up.hitCount()
	if res.UpstreamHits != 2 {
		t.Errorf("mcptest: h2 upstream decoded %d requests, want 2 (one per leg)", res.UpstreamHits)
	}
	return res
}

// DifferentialH2Legs runs only the two legs of the oracle — spec's
// request directly and through the proxy on proxyAddr, against a fresh
// upstream answering spec.Response — and returns what each client
// decoded, comparing nothing. It is for inputs the full oracle cannot
// read back (e.g. a buffered-mode reset whose response is not recorded,
// USK-1444) and for witnesses of the proxy's body mode.
func (h *Harness) DifferentialH2Legs(t *testing.T, proxyAddr string, spec DifferentialH2Spec) (direct, viaProxy H2Message) {
	t.Helper()
	if spec.Request == nil {
		t.Fatalf("mcptest: DifferentialH2Spec.Request is nil")
	}
	up := spec.startUpstream(t)
	req := spec.Request(up.addr())
	if err := validateDifferentialH2Spec(req, spec.Response); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialH2Spec: %v", err)
	}
	var err error
	if direct, err = differentialH2SpecLeg(spec, up, up.roots, "", req); err != nil {
		t.Fatalf("mcptest: direct leg: %v", err)
	}
	if viaProxy, err = differentialH2SpecLeg(spec, up, h.differentialH2ProxyRoots(t, spec), proxyAddr, req); err != nil {
		t.Fatalf("mcptest: proxy leg: %v", err)
	}
	return direct, viaProxy
}

// DifferentialH2InterceptResult is what DifferentialH2InterceptLegs
// observed.
type DifferentialH2InterceptResult struct {
	// FlowID is the stream id of the recorded proxied request.
	FlowID string

	// Request is what both clients sent (Spec.Request).
	Request H2Message

	UpstreamViaDirect H2Message
	UpstreamViaProxy  H2Message

	ClientViaDirect H2Message
	ClientViaProxy  H2Message
}

// DifferentialH2InterceptLegs runs the two legs of the oracle against a
// proxy whose intercept rules hold the proxied request: the direct leg
// first, then the proxy leg in the background while release resolves the
// held entries through the intercept tool. release runs on the test
// goroutine (so it may use t.Fatalf) and must return once legDone is
// closed, which happens when the proxy leg's client finished. It compares nothing and returns what the
// upstream and the client decoded on each leg, and the proxied flow once
// it is recorded complete. The call must be the only proxy traffic on h
// while it runs.
func (h *Harness) DifferentialH2InterceptLegs(t *testing.T, proxyAddr string, spec DifferentialH2Spec, release func(legDone <-chan struct{})) DifferentialH2InterceptResult {
	t.Helper()
	if spec.Request == nil {
		t.Fatalf("mcptest: DifferentialH2Spec.Request is nil")
	}
	if release == nil {
		t.Fatalf("mcptest: DifferentialH2InterceptLegs: release is nil")
	}
	up := spec.startUpstream(t)
	res := DifferentialH2InterceptResult{Request: spec.Request(up.addr())}
	if err := validateDifferentialH2Spec(res.Request, spec.Response); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialH2Spec: %v", err)
	}

	var err error
	if res.ClientViaDirect, err = differentialH2SpecLeg(spec, up, up.roots, "", res.Request); err != nil {
		t.Fatalf("mcptest: direct leg: %v", err)
	}
	res.UpstreamViaDirect = differentialH2WaitHit(t, up, 1)

	seen := h.differentialFlowIDs(t)
	roots := h.differentialH2ProxyRoots(t, spec)
	type legResult struct {
		msg H2Message
		err error
	}
	done := make(chan legResult, 1)
	legDone := make(chan struct{})
	go func() {
		defer close(legDone)
		m, err := differentialH2SpecLeg(spec, up, roots, proxyAddr, res.Request)
		done <- legResult{m, err}
	}()
	release(legDone)
	// The leg's connection deadline (h2ConnDeadline) bounds this wait.
	r := <-done
	if r.err != nil {
		t.Fatalf("mcptest: proxy leg: %v", r.err)
	}
	res.ClientViaProxy = r.msg
	res.UpstreamViaProxy = differentialH2WaitHit(t, up, 2)
	res.FlowID = h.waitDifferentialFlowState(t, seen, wantH2FlowState(spec.Response))
	return res
}

// wantH2FlowState is the state the proxied flow must reach: a stream the
// upstream reset is recorded as "error", any other as "complete".
func wantH2FlowState(resp H2Message) string {
	if resp.End.Kind == H2EndReset {
		return "error"
	}
	return "complete"
}

// differentialH2CLeg sends req as cleartext h2c with prior knowledge to
// proxyAddr, or straight to target when proxyAddr is empty.
func differentialH2CLeg(proxyAddr, target string, req H2Message) (H2Message, error) {
	conn, err := differentialH2CDial(proxyAddr, target)
	if err != nil {
		return H2Message{}, err
	}
	return differentialH2RoundTrip(conn, req)
}

// differentialH2CDial opens the plain TCP connection an h2c leg speaks
// on: to proxyAddr, or to target when proxyAddr is empty.
func differentialH2CDial(proxyAddr, target string) (net.Conn, error) {
	dialAddr := target
	if proxyAddr != "" {
		dialAddr = proxyAddr
	}
	conn, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", dialAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(h2ConnDeadline))
	return conn, nil
}

func differentialH2Leg(roots *x509.CertPool, proxyAddr, target string, req H2Message) (H2Message, error) {
	conn, err := differentialH2Dial(roots, proxyAddr, target)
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
// ever), a DATA frame over the default SETTINGS_MAX_FRAME_SIZE, more
// DATA than the default flow-control window (the oracle sends no
// WINDOW_UPDATE), or trailers without a non-empty DATA frame (the
// recorded raw dump would be two adjacent header blocks with no payload
// to find the boundary by; see rebuildH2Recorded).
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
	if len(m.Trailers) > 0 && total == 0 {
		return fmt.Errorf("trailers need at least one non-empty DATA frame")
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
