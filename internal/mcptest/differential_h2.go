package mcptest

import "testing"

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
	// host:port (use it as :authority). It must end with END_STREAM or
	// RST_STREAM. Both legs send it unchanged on stream 1 of a fresh
	// connection.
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
	t.Fatalf("mcptest: AssertDifferentialH2: not implemented")
	return DifferentialH2Result{}
}
