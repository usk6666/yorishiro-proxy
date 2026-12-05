package mcptest

import (
	"bytes"
	"fmt"
)

// differentialGRPCObservation is the input of compareDifferentialGRPC.
type differentialGRPCObservation struct {
	// Response is Spec.Response, what the upstream wrote.
	Response H2Message
	Result   DifferentialGRPCResult
	Recorded differentialGRPCRecording
}

// differentialGRPCRecording is what the oracle read back for the proxied
// call: the flow metadata and every message row with its raw bytes.
type differentialGRPCRecording struct {
	Protocol            string
	Scheme              string
	State               string
	HasOriginalRequest  bool
	HasOriginalResponse bool
	// Rows are every query(messages, wire_level=all) row, in any order,
	// with Raw from manage export_flows.
	Rows []differentialRawChunk
}

// differentialGRPCRebuilt is what compareDifferentialGRPC rebuilt from
// the recording.
type differentialGRPCRebuilt struct {
	Request, Response         H2Message
	RequestLPMs, ResponseLPMs []GRPCLPM
}

// compareDifferentialGRPC returns every violated invariant, plus the
// call rebuilt from the recording. It is pure so the unit tests can prove
// each check fires.
func compareDifferentialGRPC(obs differentialGRPCObservation) (differentialGRPCRebuilt, []DifferentialMismatch) {
	r := obs.Result
	var out []DifferentialMismatch

	// The direct legs cross no proxy, so they keep the source framing.
	out = append(out, compareH2Message("(i)", "direct leg: upstream decoded (got) vs client sent (want)", r.UpstreamViaDirect, r.Request)...)
	out = append(out, compareGRPCLeg("(i)", "upstream decoded via proxy (got) vs direct (want)", r.UpstreamViaProxy, r.UpstreamViaDirect, r.Request)...)
	out = append(out, compareH2Message("(ii)", "direct leg: client decoded (got) vs upstream sent (want)", r.ClientViaDirect, obs.Response)...)
	out = append(out, compareGRPCLeg("(ii)", "client decoded via proxy (got) vs direct (want)", r.ClientViaProxy, r.ClientViaDirect, obs.Response)...)

	rb, ms := compareDifferentialGRPCRecording(obs)
	return rb, append(out, ms...)
}

// compareGRPCLeg compares a proxy leg with its direct leg after
// coalescing the DATA frames of each (the allowed difference), and the
// LPMs parsed from the proxy leg with those of the source message
// strictly.
func compareGRPCLeg(inv, what string, viaProxy, direct, source H2Message) []DifferentialMismatch {
	out := compareH2Message(inv, what+", DATA coalesced", coalesceH2Data(viaProxy), coalesceH2Data(direct))
	out = append(out, compareGRPCLPMData(inv, what+": LPMs via proxy (got) vs sent (want)", viaProxy.Data, source.Data)...)
	return out
}

// coalesceH2Data returns m with its DATA frames joined into one (none
// when they carry no byte): the only framing the gRPC oracle ignores.
func coalesceH2Data(m H2Message) H2Message {
	joined := bytes.Join(m.Data, nil)
	m.Data = nil
	if len(joined) > 0 {
		m.Data = [][]byte{joined}
	}
	return m
}

// compareGRPCLPMData parses the LPMs of the got and want DATA frames
// (concatenated) and compares the lists strictly.
func compareGRPCLPMData(inv, what string, got, want [][]byte) []DifferentialMismatch {
	gl, gerr := parseGRPCLPMs(bytes.Join(got, nil))
	wl, werr := parseGRPCLPMs(bytes.Join(want, nil))
	var out []DifferentialMismatch
	if gerr != nil {
		out = append(out, DifferentialMismatch{Invariant: inv, Detail: fmt.Sprintf("%s: got DATA does not parse as LPMs: %v", what, gerr)})
	}
	if werr != nil {
		out = append(out, DifferentialMismatch{Invariant: inv, Detail: fmt.Sprintf("%s: want DATA does not parse as LPMs: %v", what, werr)})
	}
	return append(out, compareGRPCLPMs(inv, what, gl, wl)...)
}

// compareGRPCLPMs reports every difference between two LPM lists: the
// count, and per LPM the flag byte, the declared length and the payload.
func compareGRPCLPMs(inv, what string, got, want []GRPCLPM) []DifferentialMismatch {
	var out []DifferentialMismatch
	add := func(format string, args ...any) {
		out = append(out, DifferentialMismatch{Invariant: inv, Detail: what + ": " + fmt.Sprintf(format, args...)})
	}
	if len(got) != len(want) {
		add("%d LPMs, want %d (got lengths %v, want %v)", len(got), len(want), grpcLPMLengths(got), grpcLPMLengths(want))
	}
	for i := 0; i < min(len(got), len(want)); i++ {
		g, w := got[i], want[i]
		if g.Flag != w.Flag {
			add("LPM %d compressed flag 0x%02x, want 0x%02x", i, g.Flag, w.Flag)
		}
		if g.Length != w.Length {
			add("LPM %d length %d, want %d", i, g.Length, w.Length)
		}
		if !bytes.Equal(g.Payload, w.Payload) {
			add("LPM %d payload: %s", i, diffBytes(g.Payload, w.Payload))
		}
	}
	return out
}

func grpcLPMLengths(lpms []GRPCLPM) []uint32 {
	out := make([]uint32, len(lpms))
	for i, l := range lpms {
		out[i] = l.Length
	}
	return out
}
