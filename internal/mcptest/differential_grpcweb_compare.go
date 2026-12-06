package mcptest

import (
	"bytes"
	"fmt"
)

// differentialGRPCWebH1Observation is the input of
// compareDifferentialGRPCWebH1Legs.
type differentialGRPCWebH1Observation struct {
	// Response is Spec.Response, the bytes the upstream wrote.
	Response []byte
	Result   DifferentialGRPCWebH1Result
}

// differentialGRPCWebH2Observation is the input of
// compareDifferentialGRPCWebH2Legs.
type differentialGRPCWebH2Observation struct {
	// Response is Spec.Response, what the upstream wrote.
	Response H2Message
	Result   DifferentialGRPCWebH2Result
}

// compareDifferentialGRPCWebH1Legs checks (i) and (ii) over HTTP/1.1:
// every leg byte for byte (head and body, no allowance beyond the
// HTTP/1.1 oracle's request transforms), plus the frames parsed from the
// proxy legs' bodies against the source frames, so a mismatch names the
// frame. It is pure so the unit tests can prove each check fires.
func compareDifferentialGRPCWebH1Legs(obs differentialGRPCWebH1Observation) []DifferentialMismatch {
	r := obs.Result
	var out []DifferentialMismatch
	add := func(inv, what string, got, want []byte) {
		if !bytes.Equal(got, want) {
			out = append(out, DifferentialMismatch{Invariant: inv, Detail: what + ": " + diffBytes(got, want)})
		}
	}
	add("(i)", "direct leg: upstream received (got) vs direct client wrote (want)", r.UpstreamViaDirect, r.DirectRequest)
	add("(i)", "upstream received via proxy (got) vs direct (want)", r.UpstreamViaProxy, r.UpstreamViaDirect)
	out = append(out, compareGRPCWebH1Frames("(i)", "upstream received via proxy (got) vs client sent (want)", r.UpstreamViaProxy, r.ProxyRequest)...)

	add("(ii)", "direct leg: client received (got) vs upstream wrote (want)", r.ClientViaDirect, obs.Response)
	add("(ii)", "client received via proxy (got) vs direct (want)", r.ClientViaProxy, r.ClientViaDirect)
	out = append(out, compareGRPCWebH1Frames("(ii)", "client received via proxy (got) vs upstream wrote (want)", r.ClientViaProxy, obs.Response)...)
	return out
}

// compareGRPCWebH1Frames compares the frames of two HTTP/1.1 messages'
// bodies; the content-type of want says whether they are base64 text.
func compareGRPCWebH1Frames(inv, what string, got, want []byte) []DifferentialMismatch {
	wm, err := splitHTTP1Message(want)
	if err != nil {
		return []DifferentialMismatch{{Invariant: inv, Detail: fmt.Sprintf("%s: want message: %v", what, err)}}
	}
	gm, err := splitHTTP1Message(got)
	if err != nil {
		return []DifferentialMismatch{{Invariant: inv, Detail: fmt.Sprintf("%s: got message: %v", what, err)}}
	}
	_, text := isGRPCWebContentType(firstOr(wm.header("Content-Type"), ""))
	return compareGRPCWebFrames(inv, what+", frames", gm.Body, wm.Body, text)
}

func firstOr(vs []string, def string) string {
	if len(vs) == 0 {
		return def
	}
	return vs[0]
}

// compareDifferentialGRPCWebH2Legs checks (i) and (ii) over HTTP/2: the
// direct legs strictly (compareH2Message), the proxy legs with DATA
// coalesced on both sides (buffered mode re-frames DATA), and the
// concatenated DATA of each proxy leg against the source body byte for
// byte and frame by frame. It is pure.
func compareDifferentialGRPCWebH2Legs(obs differentialGRPCWebH2Observation) []DifferentialMismatch {
	r := obs.Result
	var out []DifferentialMismatch
	out = append(out, compareH2Message("(i)", "direct leg: upstream decoded (got) vs client sent (want)", r.UpstreamViaDirect, r.Request)...)
	out = append(out, compareGRPCWebH2Leg("(i)", "upstream decoded via proxy (got) vs direct (want)", r.UpstreamViaProxy, r.UpstreamViaDirect, r.Request)...)
	out = append(out, compareH2Message("(ii)", "direct leg: client decoded (got) vs upstream sent (want)", r.ClientViaDirect, obs.Response)...)
	out = append(out, compareGRPCWebH2Leg("(ii)", "client decoded via proxy (got) vs direct (want)", r.ClientViaProxy, r.ClientViaDirect, obs.Response)...)
	return out
}

func compareGRPCWebH2Leg(inv, what string, viaProxy, direct, source H2Message) []DifferentialMismatch {
	out := compareH2Message(inv, what+", DATA coalesced", coalesceH2Data(viaProxy), coalesceH2Data(direct))
	_, text := isGRPCWebContentType(h2FieldValue(source.Headers, "content-type"))
	return append(out, compareGRPCWebFrames(inv, what+": body via proxy (got) vs sent (want)",
		bytes.Join(viaProxy.Data, nil), bytes.Join(source.Data, nil), text)...)
}

// compareGRPCWebFrames compares two wire bodies byte for byte and the
// frame lists parsed from them strictly: count, flag byte (the trailer
// frame's 0x80 included), declared length, payload.
func compareGRPCWebFrames(inv, what string, got, want []byte, text bool) []DifferentialMismatch {
	var out []DifferentialMismatch
	if !bytes.Equal(got, want) {
		out = append(out, DifferentialMismatch{Invariant: inv, Detail: what + ": body " + diffBytes(got, want)})
	}
	gf, gerr := parseGRPCWebFrames(got, text)
	wf, werr := parseGRPCWebFrames(want, text)
	if gerr != nil {
		out = append(out, DifferentialMismatch{Invariant: inv, Detail: fmt.Sprintf("%s: got body does not parse as gRPC-Web frames: %v", what, gerr)})
	}
	if werr != nil {
		out = append(out, DifferentialMismatch{Invariant: inv, Detail: fmt.Sprintf("%s: want body does not parse as gRPC-Web frames: %v", what, werr)})
	}
	return append(out, compareGRPCLPMs(inv, what, gf, wf)...)
}
