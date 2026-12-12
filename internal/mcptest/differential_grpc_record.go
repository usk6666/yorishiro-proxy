package mcptest

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

// Wire levels of the rows a native gRPC call records.
const (
	grpcWireLevelH2Frame  = "h2-frame"
	grpcWireLevelLPMFrame = "grpc-lpm-frame"
)

// compareDifferentialGRPCRecording checks (iii): the flow is one
// complete grpc stream over https without variants, and per direction
// the recording rebuilds the source message (rebuildGRPCRecorded) with no
// allowed difference — the h2-frame rows keep the source DATA framing.
func compareDifferentialGRPCRecording(obs differentialGRPCObservation) (differentialGRPCRebuilt, []DifferentialMismatch) {
	rec := obs.Recorded
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf(format, args...)})
		}
	}
	addIf(rec.Protocol != "grpc", "flow protocol = %q, want grpc", rec.Protocol)
	addIf(rec.Scheme != "https", "flow scheme = %q, want https", rec.Scheme)
	addIf(rec.State != "complete", "flow state = %q, want complete", rec.State)
	addIf(rec.HasOriginalRequest, "original_request present: a request variant was recorded")
	addIf(rec.HasOriginalResponse, "original_response present: a response variant was recorded")
	for _, r := range rec.Rows {
		switch {
		case r.Variant != "":
			addIf(true, "%s row (%s, sequence %d) carries variant %q", r.Direction, wireLevelName(r.WireLevel), r.Sequence, r.Variant)
		case r.Direction != "send" && r.Direction != "receive":
			addIf(true, "row with unknown direction %q (%s, sequence %d)", r.Direction, wireLevelName(r.WireLevel), r.Sequence)
		case r.WireLevel != "" && r.WireLevel != "semantic" && r.WireLevel != grpcWireLevelH2Frame && r.WireLevel != grpcWireLevelLPMFrame:
			addIf(true, "unexpected %s overlay row (%s, sequence %d) for a gRPC call", r.WireLevel, r.Direction, r.Sequence)
		}
	}

	var rb differentialGRPCRebuilt
	var ms []DifferentialMismatch
	rb.Request, rb.RequestLPMs, ms = rebuildGRPCRecorded("send", rec.Rows, obs.Result.Request)
	out = append(out, ms...)
	rb.Response, rb.ResponseLPMs, ms = rebuildGRPCRecorded("receive", rec.Rows, obs.Response)
	out = append(out, ms...)
	out = append(out, compareH2Message("(iii)", "recorded request (got) vs client sent (want)", rb.Request, obs.Result.Request)...)
	out = append(out, compareH2Message("(iii)", "recorded response (got) vs upstream sent (want)", rb.Response, obs.Response)...)
	return rb, out
}

func wireLevelName(l string) string {
	if l == "" {
		return "semantic"
	}
	return l
}

// rebuildGRPCRecorded rebuilds one direction of the recorded call from
// its rows and checks the gRPC rows against source, the message the peer
// wrote:
//
//   - Headers: the one GRPCStart row's raw bytes, its header block as
//     HPACK encoded on the source connection.
//   - Data: the h2-frame overlay rows in sequence order, one per source
//     DATA frame (empty frames kept).
//   - Trailers: the GRPCEnd row's raw bytes, decoded with the SAME HPACK
//     decoder as the head block (the trailer block may reference the
//     dynamic table the head block filled). A trailers-only response's
//     End is synthesized from the head block and has no raw bytes of its
//     own, so it adds no trailers. The request side must have no End.
//   - End: END_STREAM (the flow is complete; resets are out of scope).
//
// The returned LPMs are the GRPCData rows', in sequence order: each row's
// raw bytes must be exactly one LPM, matching the row's grpc_compressed /
// grpc_wire_length metadata and, uncompressed, its body. A GRPCData row
// with no raw bytes is the end marker of a final empty END_STREAM DATA
// frame, which must be present exactly when source has one. The LPMs and
// the grpc-lpm-frame rows' raw bytes must both equal the LPMs of source's
// DATA strictly, and the End row's grpc_status the source grpc-status as
// parsed (grpcStatusProjection).
//
// One decoder per direction is right because each leg uses a fresh
// connection on both sides of the proxy, so the recorded call is the
// first stream of its source connection.
func rebuildGRPCRecorded(dir string, rows []differentialRawChunk, source H2Message) (H2Message, []GRPCLPM, []DifferentialMismatch) {
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: "recorded " + dir + ": " + fmt.Sprintf(format, args...)})
		}
	}

	var h2Frames, lpmFrames, starts, datas, ends []differentialRawChunk
	for _, r := range rows {
		if r.Direction != dir {
			continue
		}
		switch r.WireLevel {
		case grpcWireLevelH2Frame:
			h2Frames = append(h2Frames, r)
		case grpcWireLevelLPMFrame:
			lpmFrames = append(lpmFrames, r)
		case "", "semantic":
			switch ev := r.Metadata["grpc_event"]; ev {
			case "start":
				starts = append(starts, r)
			case "data":
				datas = append(datas, r)
			case "end":
				ends = append(ends, r)
			default:
				addIf(true, "semantic row sequence %d has grpc_event %q, want start, data or end", r.Sequence, ev)
			}
		}
	}

	var m H2Message
	for _, r := range sortDifferentialRawChunks(h2Frames) {
		addIf(!r.HasRaw, "h2-frame row sequence %d has no exported raw_bytes", r.Sequence)
		m.Data = append(m.Data, r.Raw)
	}
	m.End = H2StreamEnd{Kind: H2EndStream}

	hdec := hpack.NewDecoder(4096, nil)
	addIf(len(starts) != 1, "%d GRPCStart rows, want 1", len(starts))
	if len(starts) == 1 {
		fields, err := hdec.DecodeFull(starts[0].Raw)
		addIf(err != nil, "GRPCStart raw header block (%d bytes) does not HPACK-decode: %v", len(starts[0].Raw), err)
		if err == nil {
			m.Headers = toH2Fields(fields)
		}
		// USK-1452: grpc-timeout / grpc-accept-encoding are stripped
		// from the Start metadata, so the row must carry the wire values
		// verbatim as grpc_timeout / grpc_accept_encoding. The native
		// Layer parses the last occurrence, so that is the one recorded.
		out = append(out, compareGRPCControlHeaderKeys("recorded "+dir+" GRPCStart", starts[0].Metadata,
			h2FieldLastValue(source.Headers, "grpc-timeout"), h2FieldLastValue(source.Headers, "grpc-accept-encoding"))...)
	}
	m.Trailers, out = rebuildGRPCEnd(dir, ends, hdec, source, out)

	lpms, markers, ms := rebuildGRPCDataRows(dir, datas)
	out = append(out, ms...)
	wantMarker := grpcEndsWithEmptyData(source)
	addIf(markers != boolToInt(wantMarker), "%d end-marker GRPCData rows (no raw bytes), want %d", markers, boolToInt(wantMarker))

	wantLPMs, err := parseGRPCLPMs(bytes.Join(source.Data, nil))
	addIf(err != nil, "source DATA does not parse as LPMs: %v", err)
	out = append(out, compareGRPCLPMs("(iii)", "recorded "+dir+" GRPCData rows (got) vs LPMs sent (want)", lpms, wantLPMs)...)

	var lpmRaw []byte
	for _, r := range sortDifferentialRawChunks(lpmFrames) {
		addIf(!r.HasRaw, "grpc-lpm-frame row sequence %d has no exported raw_bytes", r.Sequence)
		one, err := parseGRPCLPMs(r.Raw)
		addIf(err != nil || len(one) != 1, "grpc-lpm-frame row sequence %d raw_bytes is not exactly one LPM (%d LPMs, err %v)", r.Sequence, len(one), err)
		lpmRaw = append(lpmRaw, r.Raw...)
	}
	out = append(out, compareGRPCLPMData("(iii)", "recorded "+dir+" grpc-lpm-frame rows (got) vs LPMs sent (want)", [][]byte{lpmRaw}, source.Data)...)
	return m, lpms, out
}

// h2FieldLastValue is the value of the last field named name in fs, or
// "" when there is none.
func h2FieldLastValue(fs []H2Field, name string) string {
	v := ""
	for _, f := range fs {
		if f.Name == name {
			v = f.Value
		}
	}
	return v
}

// rebuildGRPCEnd decodes the trailer block of dir's GRPCEnd row with hdec
// (already fed the head block) and checks its grpc_status against the
// source. It appends any mismatch to out.
func rebuildGRPCEnd(dir string, ends []differentialRawChunk, hdec *hpack.Decoder, source H2Message, out []DifferentialMismatch) ([]H2Field, []DifferentialMismatch) {
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: "recorded " + dir + ": " + fmt.Sprintf(format, args...)})
		}
	}
	if dir == "send" {
		addIf(len(ends) != 0, "%d GRPCEnd rows on the request side, want 0", len(ends))
		return nil, out
	}
	addIf(len(ends) != 1, "%d GRPCEnd rows, want 1", len(ends))
	if len(ends) != 1 {
		return nil, out
	}
	end := ends[0]
	if want, ok := grpcStatusProjection(source); ok {
		addIf(end.Metadata["grpc_status"] != want, "GRPCEnd grpc_status = %q, want %q (the grpc-status sent)", end.Metadata["grpc_status"], want)
	} else {
		// No decimal uint32 status was sent: a recorded grpc_status would
		// claim one (USK-1459). A present-but-invalid value is flagged.
		got, has := end.Metadata["grpc_status"]
		addIf(has, "GRPCEnd grpc_status = %q, want absent (no valid grpc-status was sent)", got)
		if st := grpcStatusField(source); st.ok {
			_, flagged := end.Metadata["grpc_anomaly_invalid_status"]
			addIf(!flagged, "GRPCEnd has no grpc_anomaly_invalid_status for grpc-status %q", st.value)
		}
	}
	if len(end.Raw) == 0 {
		// Trailers-only: the End is synthesized from the head block.
		addIf(len(source.Trailers) > 0, "GRPCEnd row has no raw trailer block, but %d trailers were sent", len(source.Trailers))
		return nil, out
	}
	fields, err := hdec.DecodeFull(end.Raw)
	addIf(err != nil, "GRPCEnd raw trailer block (%d bytes) does not HPACK-decode: %v", len(end.Raw), err)
	if err != nil {
		return nil, out
	}
	return toH2Fields(fields), out
}

// grpcStatusProjection is the grpc_status metadata the recording should
// carry for source's grpc-status: the L7 projection of the parsed status
// code, a uint32 in decimal. ok is false when there is no grpc-status or
// its value is not a decimal uint32 (e.g. "thirteen"): the L7 field has
// no form for it, so grpc_status must be absent and only the raw trailer
// block — compared byte for byte on (iii) — carries the value. A parseable non-canonical value ("07") projects
// to its canonical form ("7").
func grpcStatusProjection(source H2Message) (string, bool) {
	st := grpcStatusField(source)
	if !st.ok {
		return "", false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(st.value), 10, 32)
	if err != nil {
		return "", false
	}
	return strconv.FormatUint(n, 10), true
}

// rebuildGRPCDataRows parses dir's GRPCData rows in sequence order: each
// row's raw bytes as one LPM, cross-checked with its metadata and body.
// markers counts the rows without raw bytes (end markers).
func rebuildGRPCDataRows(dir string, datas []differentialRawChunk) (lpms []GRPCLPM, markers int, out []DifferentialMismatch) {
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: "recorded " + dir + ": " + fmt.Sprintf(format, args...)})
		}
	}
	for _, r := range sortDifferentialRawChunks(datas) {
		at := fmt.Sprintf("GRPCData row sequence %d", r.Sequence)
		addIf(!r.HasRaw, "%s has no exported raw_bytes", at)
		if len(r.Raw) == 0 {
			markers++
			addIf(r.Metadata["grpc_end_stream"] != "true" || r.Metadata["grpc_wire_length"] != "0",
				"%s has no raw bytes but is not an end marker (grpc_end_stream %q, grpc_wire_length %q)",
				at, r.Metadata["grpc_end_stream"], r.Metadata["grpc_wire_length"])
			continue
		}
		one, err := parseGRPCLPMs(r.Raw)
		if err != nil || len(one) != 1 {
			addIf(true, "%s raw_bytes is not exactly one LPM (%d LPMs, err %v)", at, len(one), err)
			lpms = append(lpms, one...)
			continue
		}
		l := one[0]
		lpms = append(lpms, l)
		addIf(r.Metadata["grpc_compressed"] != strconv.FormatBool(l.Flag != 0),
			"%s grpc_compressed = %q, want %v (flag 0x%02x)", at, r.Metadata["grpc_compressed"], l.Flag != 0, l.Flag)
		addIf(r.Metadata["grpc_wire_length"] != strconv.FormatUint(uint64(l.Length), 10),
			"%s grpc_wire_length = %q, want %d", at, r.Metadata["grpc_wire_length"], l.Length)
		addIf(l.Flag == 0 && !bytes.Equal(r.Body, l.Payload), "%s body (got) vs LPM payload (want): %s", at, diffBytes(r.Body, l.Payload))
	}
	return lpms, markers, out
}

// grpcEndsWithEmptyData reports whether m's END_STREAM rides an empty
// DATA frame after its last LPM — the shape the gRPC Layer records as an
// end-marker GRPCData row.
func grpcEndsWithEmptyData(m H2Message) bool {
	return len(m.Trailers) == 0 && len(m.Data) > 0 && len(m.Data[len(m.Data)-1]) == 0
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
