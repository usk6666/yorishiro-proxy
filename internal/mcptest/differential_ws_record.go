package mcptest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"

	wslayer "github.com/usk6666/yorishiro-proxy/internal/layer/ws"
)

// compareDifferentialWSRecording checks (iii): the stream is one
// complete "ws" stream without variants, and per direction its WS rows
// (the rows carrying ws_opcode), in sequence order, are the script's
// frames one to one - opcode, FIN and compression flag in metadata, the
// L7 body (unmasked; a compressed message decompressed) and the L4
// raw_bytes byte-identical to the frame the sending peer wrote.
func compareDifferentialWSRecording(obs differentialWSObservation) []DifferentialMismatch {
	rec := obs.Recorded
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf(format, args...)})
		}
	}
	addIf(rec.Protocol != "ws", "stream protocol = %q, want ws", rec.Protocol)
	addIf(rec.State != "complete", "stream state = %q, want complete", rec.State)
	addIf(rec.NewFlows != 1, "the exchange recorded %d streams, want 1", rec.NewFlows)
	addIf(rec.HasOriginalRequest, "original_request present: a send variant was recorded")
	addIf(rec.HasOriginalResponse, "original_response present: a receive variant was recorded")

	byDir, problems := splitDifferentialWSRows(rec.Rows)
	for _, p := range problems {
		addIf(true, "%s", p)
	}
	for _, d := range []struct {
		dir    string
		script []DifferentialWSFrame
		wrote  [][]byte
	}{
		{"send", obs.ClientScript, obs.ClientWrote},
		{"receive", obs.UpstreamScript, obs.UpstreamWrote},
	} {
		rows := sortDifferentialRawChunks(byDir[d.dir])
		for i := 1; i < len(rows); i++ {
			addIf(rows[i].Sequence == rows[i-1].Sequence, "%s WS rows share sequence %d", d.dir, rows[i].Sequence)
		}
		addIf(len(rows) != len(d.script), "%d %s WS rows, want %d (one per frame)", len(rows), d.dir, len(d.script))
		bodies := differentialWSRecordedBodies(d.script, d.wrote)
		compressed := differentialWSCompressedFrames(d.script)
		for i := 0; i < len(rows) && i < len(d.script); i++ {
			var wrote []byte
			if i < len(d.wrote) {
				wrote = d.wrote[i]
			}
			at := fmt.Sprintf("%s WS row %d (sequence %d)", d.dir, i, rows[i].Sequence)
			for _, p := range compareDifferentialWSRow(rows[i], d.script[i], compressed[i], bodies[i], wrote) {
				addIf(true, "%s %s", at, p)
			}
		}
	}
	return out
}

// splitDifferentialWSRows groups the WS rows (those carrying ws_opcode)
// by direction and describes every row a WS exchange must not record:
// an overlay row, a variant row, a WS row with an unknown direction.
// HTTP upgrade rows are skipped; the frame invariants do not cover them.
func splitDifferentialWSRows(rows []differentialRawChunk) (map[string][]differentialRawChunk, []string) {
	byDir := map[string][]differentialRawChunk{}
	var problems []string
	for _, r := range rows {
		_, isWS := r.Metadata["ws_opcode"]
		switch {
		case r.WireLevel != "" && r.WireLevel != "semantic":
			problems = append(problems, fmt.Sprintf("unexpected %s overlay row (%s, sequence %d)", r.WireLevel, r.Direction, r.Sequence))
		case r.Variant != "":
			problems = append(problems, fmt.Sprintf("%s row sequence %d carries variant %q", r.Direction, r.Sequence, r.Variant))
		case !isWS:
		case r.Direction == "send" || r.Direction == "receive":
			byDir[r.Direction] = append(byDir[r.Direction], r)
		default:
			problems = append(problems, fmt.Sprintf("WS row with unknown direction %q (sequence %d)", r.Direction, r.Sequence))
		}
	}
	return byDir, problems
}

// compareDifferentialWSRow compares one WS row with the script frame f it
// records: metadata, body, and the raw bytes the peer wrote (wrote; nil
// when the peer wrote no such frame, then raw_bytes is not compared).
func compareDifferentialWSRow(r differentialRawChunk, f DifferentialWSFrame, compressed bool, body, wrote []byte) []string {
	var out []string
	add := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, fmt.Sprintf(format, args...))
		}
	}
	add(r.Metadata["ws_opcode"] != strconv.Itoa(int(f.Opcode)), "ws_opcode = %q, want %d", r.Metadata["ws_opcode"], f.Opcode)
	add(r.Metadata["ws_fin"] != strconv.FormatBool(f.Fin), "ws_fin = %q, want %v", r.Metadata["ws_fin"], f.Fin)
	add(r.Metadata["ws_compressed"] != strconv.FormatBool(compressed), "ws_compressed = %q, want %v", r.Metadata["ws_compressed"], compressed)
	add(!bytes.Equal(r.Body, body), "body (got) vs sent (want): %s", diffBytes(r.Body, body))
	add(!r.HasRaw, "has no exported raw_bytes row")
	add(wrote != nil && !bytes.Equal(r.Raw, wrote), "raw_bytes (got) vs frame the peer wrote (want): %s", diffBytes(r.Raw, wrote))
	if f.Opcode == wslayer.OpcodeClose {
		code, reason := "0", ""
		if len(f.Payload) >= 2 {
			code, reason = strconv.Itoa(int(binary.BigEndian.Uint16(f.Payload))), string(f.Payload[2:])
		}
		add(r.Metadata["ws_close_code"] != code, "ws_close_code = %q, want %s", r.Metadata["ws_close_code"], code)
		add(r.Metadata["ws_close_reason"] != reason, "ws_close_reason = %q, want %q", r.Metadata["ws_close_reason"], reason)
	}
	return out
}

// differentialWSRecordedBodies is the body each script frame's row must
// carry: the plaintext of an uncompressed frame; the whole decompressed
// message on the FIN frame of a compressed message; and, on a non-FIN
// frame of a compressed message, that frame's compressed bytes as the
// sender wrote them (unmasked) - the layer cannot inflate a message
// before its last fragment.
func differentialWSRecordedBodies(script []DifferentialWSFrame, wrote [][]byte) [][]byte {
	out := make([][]byte, len(script))
	compressed := differentialWSCompressedFrames(script)
	var msg []byte
	for i, f := range script {
		switch {
		case !compressed[i]:
			out[i] = f.Payload
		case f.Fin:
			out[i] = append(msg, f.Payload...)
			msg = nil
		default:
			msg = append(msg, f.Payload...)
			if i < len(wrote) {
				if wf, err := parseDifferentialWSFrame(bytes.NewReader(wrote[i])); err == nil {
					out[i] = wf.Payload
				}
			}
		}
	}
	for i := range out {
		if out[i] == nil {
			out[i] = []byte{}
		}
	}
	return out
}
