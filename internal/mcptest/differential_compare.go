package mcptest

import (
	"bytes"
	"fmt"
	"sort"
)

// differentialHTTP1Observation is the input of compareDifferentialHTTP1.
type differentialHTTP1Observation struct {
	// ProxyRequest is the request the client wrote to the proxy.
	ProxyRequest []byte
	// Response is Spec.Response, the bytes the upstream wrote.
	Response []byte
	Result   DifferentialHTTP1Result
	Recorded differentialRecording
	// ResendChecked enables invariant (iv).
	ResendChecked bool
}

// differentialRecording is the flow metadata (iii) checks besides the raw
// dumps.
type differentialRecording struct {
	Protocol            string
	Scheme              string
	State               string
	HasOriginalRequest  bool
	HasOriginalResponse bool
	// Messages are query(messages, filter.wire_level=all) rows.
	Messages []differentialMessage
}

type differentialMessage struct {
	// Sequence orders rows within one (direction, wire level).
	Sequence  int
	Direction string
	WireLevel string
	RawBytes  []byte
	// Metadata is the row's query(messages) metadata (anomaly flags etc.).
	Metadata map[string]string
}

// compareDifferentialHTTP1 returns every violated invariant. It is pure so
// the unit tests can prove each check fires.
func compareDifferentialHTTP1(obs differentialHTTP1Observation) []DifferentialMismatch {
	r := obs.Result
	var out []DifferentialMismatch
	add := func(inv, what string, got, want []byte) {
		if !bytes.Equal(got, want) {
			out = append(out, DifferentialMismatch{Invariant: inv, Detail: what + ": " + diffBytes(got, want)})
		}
	}
	add("(i)", "direct leg: upstream received (got) vs direct client wrote (want)", r.UpstreamViaDirect, r.DirectRequest)
	add("(i)", "upstream received via proxy (got) vs direct (want)", r.UpstreamViaProxy, r.UpstreamViaDirect)

	add("(ii)", "direct leg: client received (got) vs upstream wrote (want)", r.ClientViaDirect, obs.Response)
	add("(ii)", "client received via proxy (got) vs direct (want)", r.ClientViaProxy, r.ClientViaDirect)

	add("(iii)", "query(flow) raw_request (got) vs bytes the client wrote (want)", r.RecordedRequest, obs.ProxyRequest)
	add("(iii)", "query(flow) raw_response (got) vs the final response the upstream wrote (want)",
		r.RecordedResponse, differentialFinalResponse(obs.Response))
	out = append(out, compareDifferentialRecording(obs)...)

	if obs.ResendChecked {
		add("(iv)", "upstream received via resend_http (got) vs direct (want)", r.UpstreamViaResend, r.UpstreamViaDirect)
	}
	return out
}

func compareDifferentialRecording(obs differentialHTTP1Observation) []DifferentialMismatch {
	rec := obs.Recorded
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf(format, args...)})
		}
	}
	addIf(rec.Protocol != "http", "flow protocol = %q, want http", rec.Protocol)
	addIf(rec.Scheme != "http", "flow scheme = %q, want http", rec.Scheme)
	addIf(rec.State != "complete", "flow state = %q, want complete", rec.State)
	addIf(rec.HasOriginalRequest, "original_request present: a request variant was recorded")
	addIf(rec.HasOriginalResponse, "original_response present: a response variant was recorded")

	var sends, receives []differentialMessage
	for _, m := range rec.Messages {
		switch {
		case m.WireLevel != "" && m.WireLevel != "semantic":
			addIf(true, "unexpected %s overlay message (%s) for a plain HTTP/1.1 exchange", m.WireLevel, m.Direction)
		case m.Direction == "send":
			sends = append(sends, m)
		case m.Direction == "receive":
			receives = append(receives, m)
		default:
			addIf(true, "message with unknown direction %q", m.Direction)
		}
	}
	// Each 1xx interim response is its own receive row before the final
	// response's, in wire order by Sequence.
	segs := differentialResponseSegments(obs.Response)
	addIf(len(sends) != 1 || len(receives) != len(segs),
		"query(messages) has %d send and %d receive rows, want 1 and %d", len(sends), len(receives), len(segs))
	if len(sends) == 1 {
		out = append(out, compareBodylessRaw("send", sends[0], obs.ProxyRequest)...)
	}
	if len(receives) == len(segs) {
		sort.SliceStable(receives, func(i, j int) bool { return receives[i].Sequence < receives[j].Sequence })
		for i, seg := range segs {
			out = append(out, compareBodylessRaw("receive", receives[i], seg)...)
		}
	}
	return out
}

// differentialResponseSegments splits the upstream's response bytes into
// its 1xx interim responses followed by the final response.
func differentialResponseSegments(resp []byte) [][]byte {
	interims, final, err := splitHTTP1Interims(resp)
	if err != nil {
		return [][]byte{resp}
	}
	return append(interims, final)
}

// differentialFinalResponse returns the final response of resp, after any
// 1xx interim responses: what query(flow) raw_response reconstructs.
func differentialFinalResponse(resp []byte) []byte {
	segs := differentialResponseSegments(resp)
	return segs[len(segs)-1]
}

// compareBodylessRaw checks a bodyless message's raw_bytes against the
// wire bytes. query(messages) carries raw_bytes only for bodyless
// messages, so body-bearing ones are covered by raw_request/raw_response.
func compareBodylessRaw(dir string, m differentialMessage, wire []byte) []DifferentialMismatch {
	msg, err := splitHTTP1Message(wire)
	if err != nil || len(msg.Body) != 0 {
		return nil
	}
	if bytes.Equal(m.RawBytes, wire) {
		return nil
	}
	return []DifferentialMismatch{{
		Invariant: "(iii)",
		Detail:    "bodyless " + dir + " message raw_bytes (got) vs wire (want): " + diffBytes(m.RawBytes, wire),
	}}
}

// diffBytes describes the first difference between got and want.
func diffBytes(got, want []byte) string {
	off := 0
	for off < len(got) && off < len(want) && got[off] == want[off] {
		off++
	}
	const ctx = 24
	lo := max(off-ctx, 0)
	return fmt.Sprintf("first difference at offset %d (got %d bytes, want %d bytes): got %q, want %q",
		off, len(got), len(want), got[lo:min(off+ctx, len(got))], want[lo:min(off+ctx, len(want))])
}
