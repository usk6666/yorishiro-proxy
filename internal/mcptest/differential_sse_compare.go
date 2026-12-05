package mcptest

import (
	"bytes"
	"fmt"
)

// differentialSSEObservation is the input of compareDifferentialSSE.
type differentialSSEObservation struct {
	// Chunked is true when the upstream framed the body with
	// Transfer-Encoding: chunked.
	Chunked bool

	// Stream is the SSE event stream the upstream sent (Spec.Body, the
	// de-chunked body).
	Stream []byte
	// UpstreamHead / UpstreamBody are the response head and body bytes the
	// upstream wrote; UpstreamBody is the chunked wire body in chunked
	// mode, else equal to Stream.
	UpstreamHead []byte
	UpstreamBody []byte

	// ClientHead / ClientBody are what the client read, split after the
	// first CRLF CRLF.
	ClientHead []byte
	ClientBody []byte

	// UpstreamErr / ClientErr describe a leg that did not finish; empty
	// when it did.
	UpstreamErr string
	ClientErr   string

	// UpstreamConns is how many connections the upstream accepted.
	UpstreamConns int

	Recorded differentialSSERecording
}

// differentialSSERecording is what the proxy recorded for the exchange.
type differentialSSERecording struct {
	Protocol            string
	State               string
	HasOriginalRequest  bool
	HasOriginalResponse bool
	// NewFlows is how many proxy streams the exchange added.
	NewFlows int
	// Rows are every query(messages, wire_level=all) row with its
	// exported raw bytes, in any order.
	Rows []differentialRawChunk
}

// compareDifferentialSSE returns every violated invariant of an SSE
// exchange. It is pure so the unit tests can prove each check fires.
func compareDifferentialSSE(obs differentialSSEObservation) []DifferentialMismatch {
	out := compareDifferentialSSELegs(obs)
	out = append(out, compareDifferentialSSEStream(obs)...)
	events, _ := differentialSSEEventRows(obs.Recorded.Rows)
	return append(out, compareDifferentialSSEEvents(obs.Stream, events)...)
}

// compareDifferentialSSELegs checks invariants (i) and (ii).
func compareDifferentialSSELegs(obs differentialSSEObservation) []DifferentialMismatch {
	var out []DifferentialMismatch
	addIf := func(bad bool, inv, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: inv, Detail: fmt.Sprintf(format, args...)})
		}
	}
	addIf(!bytes.Equal(obs.ClientHead, obs.UpstreamHead), "(i)",
		"client response head (got) vs upstream head (want): %s", diffBytes(obs.ClientHead, obs.UpstreamHead))
	addIf(obs.UpstreamErr != "", "(i)", "upstream leg did not finish: %s", obs.UpstreamErr)
	addIf(obs.UpstreamConns != 1, "(i)", "upstream accepted %d connections, want 1", obs.UpstreamConns)

	addIf(obs.ClientErr != "", "(ii)", "client leg did not finish: %s", obs.ClientErr)
	if !obs.Chunked {
		addIf(!bytes.Equal(obs.ClientBody, obs.UpstreamBody), "(ii)",
			"client body (got) vs upstream body (want): %s", diffBytes(obs.ClientBody, obs.UpstreamBody))
		return out
	}
	// The proxy re-frames every event as one chunk (writeEventToClient)
	// and ends with its own last chunk (finalizeSSEEventLoop), dropping
	// the upstream's chunk sizes, extensions and trailers: only the
	// de-chunked bytes are compared.
	got, n, complete, err := dechunkDifferentialSSE(obs.ClientBody)
	switch {
	case err != nil:
		addIf(true, "(ii)", "client body is not well-formed chunked: %v", err)
	case !complete:
		addIf(true, "(ii)", "client body ends before the last chunk (%d bytes)", len(obs.ClientBody))
	default:
		addIf(n != len(obs.ClientBody), "(ii)", "client body has %d bytes after the last chunk", len(obs.ClientBody)-n)
		addIf(!bytes.HasSuffix(obs.ClientBody[:n], []byte("0\r\n\r\n")), "(ii)",
			"client body does not end with a bare last chunk \"0\\r\\n\\r\\n\"")
		addIf(!bytes.Equal(got, obs.Stream), "(ii)",
			"client de-chunked body (got) vs upstream event stream (want): %s", diffBytes(got, obs.Stream))
	}
	return out
}

// compareDifferentialSSEStream checks invariant (iii): the stream row,
// the rows' shape, and that the recorded raw bytes rebuild the wire.
func compareDifferentialSSEStream(obs differentialSSEObservation) []DifferentialMismatch {
	rec := obs.Recorded
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf(format, args...)})
		}
	}
	addIf(rec.Protocol != "sse", "stream protocol = %q, want sse", rec.Protocol)
	addIf(rec.State != "complete", "stream state = %q, want complete", rec.State)
	addIf(rec.NewFlows != 1, "the exchange recorded %d streams, want 1", rec.NewFlows)
	addIf(rec.HasOriginalRequest, "original_request present: a send variant was recorded")
	addIf(rec.HasOriginalResponse, "original_response present: a receive variant was recorded")
	for _, r := range rec.Rows {
		addIf(r.Variant != "", "%s row sequence %d carries variant %q", r.Direction, r.Sequence, r.Variant)
	}

	events, chunks := differentialSSEEventRows(rec.Rows)
	addIf(len(events) == 0, "no sse event row recorded")
	got := differentialSSEConcatRaw(events, "event", addIf)

	blocks, _ := parseDifferentialSSE(obs.Stream)
	_, emitted := differentialSSEEmissions(blocks)
	if !obs.Chunked {
		addIf(len(chunks) != 0, "%d h1-chunk rows recorded for a body without chunked framing", len(chunks))
		addIf(!bytes.Equal(got, obs.Stream), "event rows' raw_bytes concatenated (got) vs upstream body (want): %s",
			diffBytes(got, obs.Stream))
		return out
	}
	// The h1-chunk overlay is the chunked wire body itself: sizes,
	// extensions, the last chunk and the trailers.
	wire := differentialSSEConcatRaw(chunks, "h1-chunk", addIf)
	addIf(!bytes.Equal(wire, obs.UpstreamBody), "h1-chunk rows' raw_bytes concatenated (got) vs upstream chunked body (want): %s",
		diffBytes(wire, obs.UpstreamBody))
	addIf(!bytes.Equal(got, emitted), "event rows' raw_bytes concatenated (got) vs the stream's event blocks (want): %s",
		diffBytes(got, emitted))
	return out
}

// differentialSSEConcatRaw concatenates rows' raw bytes (rows sorted by
// sequence), reporting a duplicate sequence or a row without exported
// raw bytes through addIf.
func differentialSSEConcatRaw(rows []differentialRawChunk, what string, addIf func(bool, string, ...any)) []byte {
	var b []byte
	for i, r := range rows {
		addIf(i > 0 && r.Sequence == rows[i-1].Sequence, "%s rows share sequence %d", what, r.Sequence)
		addIf(!r.HasRaw, "%s row sequence %d has no exported raw_bytes row", what, r.Sequence)
		b = append(b, r.Raw...)
	}
	return b
}

// compareDifferentialSSEEvents checks invariant (iv): the recorded
// events' structured values, in order, are the reference model's
// emissions for stream.
func compareDifferentialSSEEvents(stream []byte, rows []differentialRawChunk) []DifferentialMismatch {
	var out []DifferentialMismatch
	blocks, _ := parseDifferentialSSE(stream)
	want, _ := differentialSSEEmissions(blocks)
	got := make([]differentialSSEEvent, len(rows))
	for i, r := range rows {
		got[i] = differentialSSEEvent{
			Event: r.Metadata["sse_event"], Data: string(r.Body), ID: r.Metadata["sse_id"], Retry: r.Metadata["sse_retry_ms"],
		}
	}
	if len(got) != len(want) {
		out = append(out, DifferentialMismatch{Invariant: "(iv)", Detail: fmt.Sprintf(
			"recorded %d events, the stream emits %d: got %+v, want %+v", len(got), len(want), got, want)})
	}
	for i := 0; i < len(got) && i < len(want); i++ {
		if got[i] != want[i] {
			out = append(out, DifferentialMismatch{Invariant: "(iv)", Detail: fmt.Sprintf(
				"event %d (sequence %d): recorded %+v, want %+v", i, rows[i].Sequence, got[i], want[i])})
		}
	}
	return out
}

// differentialSSEEventRows returns, each sorted by sequence, the SSE
// event rows (metadata protocol "sse", semantic, receive, no variant)
// and the h1-chunk overlay rows.
func differentialSSEEventRows(rows []differentialRawChunk) (events, chunks []differentialRawChunk) {
	for _, r := range sortDifferentialRawChunks(rows) {
		if r.Variant != "" || r.Direction != "receive" {
			continue
		}
		switch {
		case r.WireLevel == "h1-chunk":
			chunks = append(chunks, r)
		case (r.WireLevel == "" || r.WireLevel == "semantic") && r.Metadata["protocol"] == "sse":
			events = append(events, r)
		}
	}
	return events, chunks
}
