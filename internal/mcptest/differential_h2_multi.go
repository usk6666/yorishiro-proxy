package mcptest

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"net"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// Differential oracle for several HTTP/2 streams on one connection
// (USK-1446). Each leg sends the streams one after another on ONE
// connection (ids 1, 3, 5, ...) with ONE HPACK encoder (h2Client), so later
// header blocks reference dynamic-table entries earlier streams added, on
// the client→proxy and upstream→proxy connections alike. Each stream is
// checked with the invariants and allowed differences of
// AssertDifferentialH2, nothing added. The recorded raw blocks are HPACK
// on their source connection, so they are rebuilt with one decoder per
// direction fed the flows in wire order: the client's order, since a
// stream starts only after the previous one is recorded. Out of scope:
// interleaved streams, table eviction, record caps, resets, buffered mode.

// DifferentialH2MultiSpec lists the streams of one connection, in order.
// The upstream answers each request with the Response of the entry whose
// request has the same :path, so the :paths must be distinct. Every
// Response must end with END_STREAM; the DATA of all requests, and of all
// responses, must each fit the default 65535-byte window.
type DifferentialH2MultiSpec struct {
	Streams []DifferentialH2Spec

	// H2CPriorKnowledge runs both legs as cleartext h2c with prior
	// knowledge, as DifferentialH2Spec.H2CPriorKnowledge does; the
	// Streams' own flag is ignored.
	H2CPriorKnowledge bool
}

// DifferentialH2MultiResult is one DifferentialH2Result per stream (their
// UpstreamHits are zero) plus the connection-level observations.
type DifferentialH2MultiResult struct {
	Streams []DifferentialH2Result
	// RecordedUsesDynamicTable[i] is true when neither the recorded send
	// nor the recorded receive header block of stream i decodes with a
	// fresh HPACK decoder: both reference an earlier stream's entries.
	RecordedUsesDynamicTable []bool
	// UpstreamHits is how many requests the upstream read (2 per stream).
	UpstreamHits int
	// UpstreamConns is how many connections the upstream accepted: 1 for
	// the direct leg plus however many the proxy opened.
	UpstreamConns int
}

// AssertDifferentialH2Multi runs spec directly and through the proxy on
// proxyAddr against one fresh upstream — the proxy pools upstream
// connections across client connections, so exactly one proxied
// connection per upstream — and reports every violated invariant with
// t.Errorf, prefixed with the stream. Setup failures are t.Fatalf. It
// must be the only proxy traffic on h while it runs.
func (h *Harness) AssertDifferentialH2Multi(t *testing.T, proxyAddr string, spec DifferentialH2MultiSpec) DifferentialH2MultiResult {
	t.Helper()
	one := DifferentialH2Spec{H2CPriorKnowledge: spec.H2CPriorKnowledge}
	up := one.startUpstream(t)
	n := len(spec.Streams)
	res := DifferentialH2MultiResult{Streams: make([]DifferentialH2Result, n), RecordedUsesDynamicTable: make([]bool, n)}
	byPath := map[string]H2Message{}
	for i, s := range spec.Streams {
		if s.Request == nil {
			t.Fatalf("mcptest: DifferentialH2MultiSpec.Streams[%d].Request is nil", i)
		}
		res.Streams[i].Request = s.Request(up.addr())
		byPath[h2FieldValue(res.Streams[i].Request.Headers, ":path")] = s.Response
	}
	if err := validateDifferentialH2Multi(res.Streams, spec.Streams, len(byPath)); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialH2MultiSpec: %v", err)
	}
	up.setRespond(func(req H2Message) H2Message {
		if resp, ok := byPath[h2FieldValue(req.Headers, ":path")]; ok {
			return resp
		}
		return H2Message{Headers: []H2Field{{Name: ":status", Value: "404"}}, End: H2StreamEnd{Kind: H2EndStream}}
	})

	// The legs run one after another: hits 1..n are the direct leg's
	// streams, n+1..2n the proxy leg's.
	direct := openH2MultiClient(t, spec.H2CPriorKnowledge, up.roots, "", up.addr())
	for i := range res.Streams {
		r := &res.Streams[i]
		var err error
		if r.ClientViaDirect, err = direct.roundTrip(r.Request); err != nil {
			t.Fatalf("mcptest: direct leg, stream %d: %v", i+1, err)
		}
		r.UpstreamViaDirect = differentialH2WaitHit(t, up, i+1)
	}
	_ = direct.conn.Close()

	via := openH2MultiClient(t, spec.H2CPriorKnowledge, h.differentialH2ProxyRoots(t, one), proxyAddr, up.addr())
	sendDec, recvDec := hpack.NewDecoder(4096, nil), hpack.NewDecoder(4096, nil)
	brokenAt := 0
	for i := range res.Streams {
		r := &res.Streams[i]
		seen := h.differentialFlowIDs(t)
		var err error
		if r.ClientViaProxy, err = via.roundTrip(r.Request); err != nil {
			t.Fatalf("mcptest: proxy leg, stream %d: %v", i+1, err)
		}
		r.UpstreamViaProxy = differentialH2WaitHit(t, up, n+i+1)
		r.FlowID = h.waitDifferentialFlowState(t, seen, "complete")

		var rec differentialH2Recording
		rec.RawRequest, rec.RawResponse, rec.differentialRecording = h.fetchDifferentialRecording(t, r.FlowID)
		rec.RequestHeaders, rec.ResponseHeaders = h.fetchDifferentialHeaderMaps(t, r.FlowID)
		res.RecordedUsesDynamicTable[i] = h2HeadNeedsTable("send", rec.RawRequest, rec.Messages) &&
			h2HeadNeedsTable("receive", rec.RawResponse, rec.Messages)
		var lines []string
		r.RecordedRequest, r.RecordedResponse, lines = checkDifferentialH2MultiStream(i, differentialH2Observation{
			Response: spec.Streams[i].Response, Result: *r, Recorded: rec, SendDec: sendDec, RecvDec: recvDec,
			Scheme: one.recordedScheme(),
		}, &brokenAt)
		for _, l := range lines {
			t.Error(l)
		}
	}
	res.UpstreamHits = up.hitCount()
	res.UpstreamConns = up.connCount()
	if res.UpstreamHits != 2*n {
		t.Errorf("mcptest: h2 upstream decoded %d requests, want %d (each stream once per leg)", res.UpstreamHits, 2*n)
	}
	return res
}

// validateDifferentialH2Multi checks each stream as AssertDifferentialH2
// does, plus the limits documented on DifferentialH2MultiSpec.
func validateDifferentialH2Multi(rs []DifferentialH2Result, specs []DifferentialH2Spec, paths int) error {
	if len(rs) < 2 || paths != len(rs) {
		return fmt.Errorf("%d streams with %d distinct :path values, want at least 2, all distinct", len(rs), paths)
	}
	var reqData, respData int
	for i, r := range rs {
		resp := specs[i].Response
		if err := validateDifferentialH2Spec(r.Request, resp); err != nil {
			return fmt.Errorf("stream %d: %w", i+1, err)
		}
		if resp.End.Kind != H2EndStream {
			return fmt.Errorf("stream %d: the response must end with END_STREAM, got %s", i+1, resp.End)
		}
		reqData += len(bytes.Join(r.Request.Data, nil))
		respData += len(bytes.Join(resp.Data, nil))
	}
	if reqData > 65535 || respData > 65535 {
		return fmt.Errorf("%d request / %d response DATA bytes: each must fit the default 65535-byte window", reqData, respData)
	}
	return nil
}

func h2FieldValue(fs []H2Field, name string) string {
	for _, f := range fs {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

// h2HeadNeedsTable reports whether dir's recorded header block fails to
// decode with a fresh HPACK decoder (see rebuildH2Recorded for the dump).
func h2HeadNeedsTable(dir string, raw []byte, msgs []differentialMessage) bool {
	var payload []byte
	var meta map[string]string
	overlays := 0
	for _, m := range msgs {
		switch {
		case m.Direction != dir:
		case m.WireLevel == "h2-frame":
			payload, overlays = append(payload, m.RawBytes...), overlays+1
		case m.WireLevel == "" || m.WireLevel == "semantic":
			meta = m.Metadata
		}
	}
	head, _, why := splitH2RawDump(raw, payload, meta, overlays)
	if why != "" {
		return false
	}
	_, err := decodeH2Block(head)
	return err != nil
}

// openH2MultiClient dials (see differentialH2Dial; a plain TCP dial for
// h2c) and opens an h2Client; t.Cleanup closes the connection.
func openH2MultiClient(t *testing.T, h2c bool, roots *x509.CertPool, proxyAddr, target string) *h2Client {
	t.Helper()
	var conn net.Conn
	var err error
	if h2c {
		conn, err = differentialH2CDial(proxyAddr, target)
	} else {
		conn, err = differentialH2Dial(roots, proxyAddr, target)
	}
	if err != nil {
		t.Fatalf("mcptest: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	c, err := newH2Client(conn)
	if err != nil {
		t.Fatalf("mcptest: %v", err)
	}
	return c
}
