package mcptest

import (
	"net"
	"testing"
)

// Helpers for checking what resend / fuzz streams record (USK-1454): the
// MCP synthetic producers fill Envelope.Raw before the pipeline, so their
// send rows carry the bytes they put on the wire.

// H2CCaptureUpstream is a cleartext HTTP/2 upstream (prior knowledge,
// RFC 9113 §3.3) that decodes every request stream it reads and answers
// it with a fixed response — the HTTP/2 differential oracle's upstream
// without TLS. Point resend_http with http_version "h2c" at it to read
// back the request the resend put on the wire.
type H2CCaptureUpstream struct{ u *differentialH2Upstream }

// StartH2CCaptureUpstream listens on loopback until test cleanup and
// answers every request with response (see DifferentialH2Spec.Response).
func StartH2CCaptureUpstream(t *testing.T, response H2Message) *H2CCaptureUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mcptest: h2c capture upstream listen: %v", err)
	}
	u := &differentialH2Upstream{ln: ln, response: response, notify: make(chan struct{}, 1)}
	t.Cleanup(u.close)
	u.wg.Add(1)
	go u.acceptLoop()
	return &H2CCaptureUpstream{u: u}
}

// Addr is the upstream's host:port.
func (c *H2CCaptureUpstream) Addr() string { return c.u.addr() }

// WaitRequest returns the n-th (1-based) request stream the upstream
// decoded, waiting for it.
func (c *H2CCaptureUpstream) WaitRequest(t *testing.T, n int) H2Message {
	t.Helper()
	return differentialH2WaitHit(t, c.u, n)
}

// RecordedH2Send rebuilds the send direction of streamID's recording the
// way the HTTP/2 differential oracle reads a live flow (rebuildH2Recorded):
// raw_request is the request header block, HPACK-encoded and unframed,
// followed by the DATA payloads (the semantic body when the stream has
// no h2-frame overlay rows). A fresh HPACK decoder is used, which is
// right for the first stream of a connection — every resend dials one.
// An empty raw_request, or one that does not have that shape, is reported
// with t.Errorf.
func (h *Harness) RecordedH2Send(t *testing.T, streamID string) H2Message {
	t.Helper()
	ex := h.RecordedExchange(t, streamID)
	if len(ex.RawRequest) == 0 {
		t.Errorf("mcptest: stream %s recorded an empty raw_request", streamID)
		return H2Message{}
	}
	msgs := h.fetchDifferentialMessages(t, streamID)
	// A stream with no h2-frame overlay rows (the synthetic producers
	// record none) carries its body only on the semantic row: stand it in
	// as the single DATA payload so the header block can be split off.
	overlays := 0
	for _, m := range msgs {
		if m.Direction == "send" && m.WireLevel == "h2-frame" {
			overlays++
		}
	}
	if overlays == 0 {
		for _, m := range ex.Messages {
			if m.Direction == "send" && len(m.Body) > 0 {
				msgs = append(msgs, differentialMessage{Direction: "send", WireLevel: "h2-frame", RawBytes: m.Body})
				break
			}
		}
	}
	m, ms, _ := rebuildH2Recorded("send", ex.RawRequest, msgs, ex.State, nil)
	reportDifferentialMismatches(t, ms)
	return m
}

// RecordedRawRow is one recorded message of a stream with its stored wire
// bytes (Flow.RawBytes). query(messages) emits raw_bytes only for rows
// without a body, so these come from manage export_flows.
type RecordedRawRow struct {
	Sequence  int
	Direction string
	// WireLevel is "" / "semantic" for a semantic row, else the overlay
	// level (h2-frame, grpc-lpm-frame, ...).
	WireLevel string
	Metadata  map[string]string
	Body      []byte
	// Raw is the stored wire bytes; HasRaw is false when the export
	// carried no row for this message.
	Raw    []byte
	HasRaw bool
}

// RecordedRawRows returns every recorded message of streamID (overlay rows
// included) with its stored raw bytes. protocol is the stream's protocol
// as the export filter takes it ("grpc", "ws", "raw", ...).
func (h *Harness) RecordedRawRows(t *testing.T, streamID, protocol string) []RecordedRawRow {
	t.Helper()
	rec := h.fetchDifferentialRawRecording(t, streamID, protocol)
	out := make([]RecordedRawRow, 0, len(rec.Chunks))
	for _, c := range rec.Chunks {
		out = append(out, RecordedRawRow{
			Sequence:  c.Sequence,
			Direction: c.Direction,
			WireLevel: c.WireLevel,
			Metadata:  c.Metadata,
			Body:      c.Body,
			Raw:       c.Raw,
			HasRaw:    c.HasRaw,
		})
	}
	return out
}
