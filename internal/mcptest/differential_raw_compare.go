package mcptest

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"sort"
)

// differentialRawObservation is the input of compareDifferentialRaw.
type differentialRawObservation struct {
	// ClientSent / UpstreamSent are the script: the concatenation of every
	// step's ClientSends / UpstreamSends.
	ClientSent   []byte
	UpstreamSent []byte

	// UpstreamReceived / ClientReceived are what each end read.
	UpstreamReceived []byte
	ClientReceived   []byte

	// UpstreamErr / ClientErr describe a leg that did not finish its
	// script (a step deadline, a reset); empty when it did.
	UpstreamErr string
	ClientErr   string

	// UpstreamConns is how many connections the upstream accepted.
	UpstreamConns int

	Recorded differentialRawRecording
}

// differentialRawRecording is what the proxy recorded for the exchange.
type differentialRawRecording struct {
	Protocol            string
	State               string
	HasOriginalRequest  bool
	HasOriginalResponse bool
	// NewFlows is how many proxy flows the exchange added.
	NewFlows int
	// Chunks are every query(messages, wire_level=all) row, in any order.
	Chunks []differentialRawChunk
}

// differentialRawChunk is one recorded message row with its body decoded.
type differentialRawChunk struct {
	// ID is the recorded message (flow) id; it keys the chunk's raw bytes
	// in the JSONL export.
	ID        string
	Sequence  int
	Direction string
	WireLevel string
	// Variant is metadata["variant"]; empty for an unmodified chunk.
	Variant string
	// Body is the L7 projection (Flow.Body = RawMessage.Bytes).
	Body []byte
	// Raw is the separately stored L4 projection (Flow.RawBytes, from
	// Envelope.Raw), read from manage export_flows because query(messages)
	// emits raw_bytes only for rows without a body. HasRaw is false when
	// the export carried no row with this chunk's ID.
	Raw    []byte
	HasRaw bool
}

// compareDifferentialRaw returns every violated invariant of a raw TCP
// exchange. Chunk boundaries are the only allowed difference, so every
// byte comparison is on concatenations and no chunk size or count is
// compared (beyond "at least one" for a non-empty direction). It is pure
// so the unit tests can prove each check fires.
func compareDifferentialRaw(obs differentialRawObservation) []DifferentialMismatch {
	return append(compareDifferentialRawLegs(obs), compareDifferentialRawRecording(obs)...)
}

// compareDifferentialRawLegs checks invariants (i) and (ii) only.
func compareDifferentialRawLegs(obs differentialRawObservation) []DifferentialMismatch {
	var out []DifferentialMismatch
	addIf := func(bad bool, inv, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: inv, Detail: fmt.Sprintf(format, args...)})
		}
	}
	addBytes := func(inv, what string, got, want []byte) {
		addIf(!bytes.Equal(got, want), inv, "%s: %s", what, diffBytes(got, want))
	}

	addBytes("(i)", "upstream received (got) vs client sent (want)", obs.UpstreamReceived, obs.ClientSent)
	addIf(obs.UpstreamErr != "", "(i)", "upstream leg did not finish its script: %s", obs.UpstreamErr)
	addIf(obs.UpstreamConns != 1, "(i)", "upstream accepted %d connections, want 1", obs.UpstreamConns)

	addBytes("(ii)", "client received (got) vs upstream sent (want)", obs.ClientReceived, obs.UpstreamSent)
	addIf(obs.ClientErr != "", "(ii)", "client leg did not finish its script: %s", obs.ClientErr)
	return out
}

func compareDifferentialRawRecording(obs differentialRawObservation) []DifferentialMismatch {
	rec := obs.Recorded
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf(format, args...)})
		}
	}
	addIf(rec.Protocol != "raw", "flow protocol = %q, want raw", rec.Protocol)
	addIf(rec.State != "complete", "flow state = %q, want complete", rec.State)
	addIf(rec.NewFlows != 1, "the exchange recorded %d flows, want 1", rec.NewFlows)
	addIf(rec.HasOriginalRequest, "original_request present: a send variant was recorded")
	addIf(rec.HasOriginalResponse, "original_response present: a receive variant was recorded")

	byDir := map[string][]differentialRawChunk{}
	for _, c := range rec.Chunks {
		switch {
		case c.WireLevel != "" && c.WireLevel != "semantic":
			addIf(true, "unexpected %s overlay row (%s, sequence %d) for a raw exchange", c.WireLevel, c.Direction, c.Sequence)
		case c.Variant != "":
			addIf(true, "%s chunk sequence %d carries variant %q", c.Direction, c.Sequence, c.Variant)
		case c.Direction == "send" || c.Direction == "receive":
			byDir[c.Direction] = append(byDir[c.Direction], c)
		default:
			addIf(true, "chunk with unknown direction %q (sequence %d)", c.Direction, c.Sequence)
		}
	}
	for _, d := range []struct {
		dir  string
		want []byte
		what string
	}{
		{"send", obs.ClientSent, "client sent"},
		{"receive", obs.UpstreamSent, "upstream sent"},
	} {
		chunks := sortDifferentialRawChunks(byDir[d.dir])
		for i := 1; i < len(chunks); i++ {
			addIf(chunks[i].Sequence == chunks[i-1].Sequence,
				"%s chunks share sequence %d", d.dir, chunks[i].Sequence)
		}
		addIf(len(d.want) > 0 && len(chunks) == 0, "no %s chunk recorded for %d %s bytes", d.dir, len(d.want), d.what)
		got := concatDifferentialRawChunks(chunks)
		addIf(!bytes.Equal(got, d.want), "recorded %s chunks concatenated (got) vs %s (want): %s",
			d.dir, d.what, diffBytes(got, d.want))
	}
	return out
}

// sortDifferentialRawChunks returns chunks stably sorted by sequence.
func sortDifferentialRawChunks(chunks []differentialRawChunk) []differentialRawChunk {
	out := append([]differentialRawChunk(nil), chunks...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Sequence < out[j].Sequence })
	return out
}

func concatDifferentialRawChunks(chunks []differentialRawChunk) []byte {
	var b []byte
	for _, c := range chunks {
		b = append(b, c.Body...)
	}
	return b
}

// differentialRawRow is one query(messages) row as returned on the wire.
type differentialRawRow struct {
	Sequence     int               `json:"sequence"`
	Direction    string            `json:"direction"`
	WireLevel    string            `json:"wire_level"`
	Body         string            `json:"body"`
	BodyEncoding string            `json:"body_encoding"`
	Metadata     map[string]string `json:"metadata"`
}

// differentialRawPage is one query(messages) page.
type differentialRawPage struct {
	Messages []differentialRawRow `json:"messages"`
	Total    int                  `json:"total"`
}

// collectDifferentialRawRows pages through query(messages) with fetch
// (given an offset) until it holds total rows, and decodes each row's
// body by its body_encoding.
func collectDifferentialRawRows(fetch func(offset int) (differentialRawPage, error)) ([]differentialRawChunk, error) {
	var out []differentialRawChunk
	for {
		page, err := fetch(len(out))
		if err != nil {
			return nil, err
		}
		for _, r := range page.Messages {
			body, err := decodeDifferentialRawBody(r.Body, r.BodyEncoding)
			if err != nil {
				return nil, fmt.Errorf("%s row sequence %d: %w", r.Direction, r.Sequence, err)
			}
			out = append(out, differentialRawChunk{
				Sequence:  r.Sequence,
				Direction: r.Direction,
				WireLevel: r.WireLevel,
				Variant:   r.Metadata["variant"],
				Body:      body,
			})
		}
		switch {
		case len(out) == page.Total:
			return out, nil
		case len(out) > page.Total:
			return nil, fmt.Errorf("collected %d rows, more than total %d", len(out), page.Total)
		case len(page.Messages) == 0:
			return nil, fmt.Errorf("empty page at offset %d before total %d", len(out), page.Total)
		}
	}
}

func decodeDifferentialRawBody(body, encoding string) ([]byte, error) {
	switch encoding {
	case "text", "":
		return []byte(body), nil
	case "base64":
		b, err := base64.StdEncoding.DecodeString(body)
		if err != nil {
			return nil, fmt.Errorf("decode base64 body: %w", err)
		}
		return b, nil
	default:
		return nil, fmt.Errorf("unknown body_encoding %q", encoding)
	}
}
