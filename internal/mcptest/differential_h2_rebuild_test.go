package mcptest

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// Unit self-checks for the USK-1435 widening of the HTTP/2 oracle's
// recording reader: trailers, a raw dump cut at max_record_body_size, a
// stream reset by the upstream, and the REFUSED_STREAM allowance.

// diffH2TestRawShared is a recorded raw dump with trailers: head block ‖
// DATA payloads ‖ trailer block, both blocks from ONE encoder, as the
// upstream connection writes them (differential_h2_upstream.go serve).
func diffH2TestRawShared(m H2Message) []byte {
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	block := func(fs []H2Field) []byte {
		hb.Reset()
		for _, f := range fs {
			_ = enc.WriteField(hpack.HeaderField{Name: f.Name, Value: f.Value})
		}
		return append([]byte(nil), hb.Bytes()...)
	}
	out := append(block(m.Headers), bytes.Join(m.Data, nil)...)
	return append(out, block(m.Trailers)...)
}

func diffH2TestOverlays(dir string, data [][]byte, meta map[string]string) []differentialMessage {
	var out []differentialMessage
	for i, d := range data {
		out = append(out, differentialMessage{Direction: dir, WireLevel: "h2-frame", Sequence: i, RawBytes: d})
	}
	return append(out, differentialMessage{Direction: dir, WireLevel: "semantic", Metadata: meta})
}

// diffH2CounterBody is "00000000,00000001,..." cut to n bytes, so a cut
// position inside it is unique.
func diffH2CounterBody(n int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "%08d,", i)
	}
	return b.Bytes()[:n]
}

// U1: the trailer block references the dynamic table the head block
// filled, so it decodes only with the decoder that read the head block.
func TestRebuildH2Recorded_TrailersShareDynamicTable(t *testing.T) {
	want := diffH2TestResponse()
	want.Headers = append(want.Headers, H2Field{"x-up", "Alpha"})
	want.Data = [][]byte{[]byte("ab"), []byte("cd")}
	want.Trailers = []H2Field{{"x-up", "Alpha"}, {"x-checksum", "c0ffee"}}
	raw := diffH2TestRawShared(want)

	got, ms, _ := rebuildH2Recorded("receive", raw, diffH2TestOverlays("receive", want.Data, nil), "complete", nil)
	if len(ms) != 0 {
		t.Fatalf("rebuild mismatches = %+v, want none", ms)
	}
	if d := compareH2Message("(iii)", "rebuilt", got, want); len(d) != 0 {
		t.Errorf("rebuilt = %+v: %+v", got, d)
	}
}

// U2: a raw dump cut at the record cap is accepted only with the
// raw_body_truncated flag and only as a strict prefix of the overlays.
func TestRebuildH2Recorded_RawBodyCut(t *testing.T) {
	want := diffH2TestResponse()
	body := diffH2CounterBody(200)
	want.Data = [][]byte{body[:120], body[120:]}
	full := diffH2TestRaw(want)
	cut := full[:64]
	flag := map[string]string{h2MetaRawBodyTruncated: "cut"}

	got, ms, _ := rebuildH2Recorded("receive", cut, diffH2TestOverlays("receive", want.Data, flag), "complete", nil)
	if len(ms) != 0 {
		t.Errorf("cut + flag: mismatches = %+v, want none", ms)
	}
	if d := compareH2Message("(iii)", "rebuilt", got, want); len(d) != 0 {
		t.Errorf("cut + flag: rebuilt = %+v: %+v (Data must be the whole overlays)", got, d)
	}

	for name, tc := range map[string]struct {
		raw  []byte
		meta map[string]string
	}{
		"cut without flag":     {cut, nil},
		"non-prefix with flag": {append(append([]byte(nil), cut[:len(cut)-1]...), 'X'), flag},
		"whole dump with flag": {full, flag},
	} {
		_, ms, _ := rebuildH2Recorded("receive", tc.raw, diffH2TestOverlays("receive", want.Data, tc.meta), "complete", nil)
		if len(ms) == 0 || ms[0].Invariant != "(iii)" {
			t.Errorf("%s: mismatches = %+v, want a (iii) report", name, ms)
		}
	}
}

// diffH2TestResetObservation is the good observation of an upstream that
// reset the stream with code after HEADERS and one DATA frame.
func diffH2TestResetObservation(code uint32) differentialH2Observation {
	obs := diffH2TestGoodObservation()
	resp := obs.Response
	resp.End = H2StreamEnd{Kind: H2EndReset, Code: code}
	obs.Response, obs.Result.ClientViaDirect, obs.Result.ClientViaProxy = resp, resp, resp
	obs.Recorded.State = "error"
	obs.Recorded.Messages[3].Metadata = map[string]string{h2MetaTruncatedBody: "reset"}
	return obs
}

// U3: state "error" + truncated_body on the receive row rebuilds a reset
// response carrying the upstream's code; the request still ends cleanly.
func TestCompareDifferentialH2_UpstreamReset(t *testing.T) {
	obs := diffH2TestResetObservation(0x2)
	recReq, recResp, ms := compareDifferentialH2(obs)
	if len(ms) != 0 {
		t.Errorf("compareDifferentialH2(reset) = %+v, want no mismatch", ms)
	}
	if recResp.End != obs.Response.End {
		t.Errorf("recorded response end = %s, want %s", recResp.End, obs.Response.End)
	}
	if recReq.End.Kind != H2EndStream {
		t.Errorf("recorded request end = %s, want END_STREAM", recReq.End)
	}
}

// U4: the error state and the truncated_body flag must agree with how the
// upstream ended the stream.
func TestCompareDifferentialH2_ResetStateMismatches(t *testing.T) {
	noFlag := diffH2TestResetObservation(0x2)
	noFlag.Recorded.Messages[3].Metadata = nil
	cleanButError := diffH2TestGoodObservation()
	cleanButError.Recorded.State = "error"
	resetButComplete := diffH2TestResetObservation(0x2)
	resetButComplete.Recorded.State = "complete"

	for name, obs := range map[string]differentialH2Observation{
		"error state without truncated_body":   noFlag,
		"END_STREAM response with error state": cleanButError,
		"reset response with complete state":   resetButComplete,
	} {
		_, _, ms := compareDifferentialH2(obs)
		if len(ms) == 0 {
			t.Errorf("%s: no mismatch reported", name)
		}
		for _, m := range ms {
			if m.Invariant != "(iii)" {
				t.Errorf("%s: unexpected %+v", name, m)
			}
		}
	}
}

// U5: REFUSED_STREAM → CANCEL is allowed only after response HEADERS.
func TestCompareDifferentialH2_RefusedAfterHeadersAllowance(t *testing.T) {
	cancel := H2StreamEnd{Kind: H2EndReset, Code: h2CodeCancel}
	tests := []struct {
		name   string
		direct func(o *differentialH2Observation)
		wantOK bool
	}{
		{"REFUSED after headers", func(*differentialH2Observation) {}, true},
		{"PROTOCOL_ERROR is not allowed", func(o *differentialH2Observation) {
			*o = diffH2TestResetObservation(0x2)
		}, false},
		{"REFUSED without headers", func(o *differentialH2Observation) {
			o.Result.ClientViaDirect.Headers, o.Result.ClientViaProxy.Headers = nil, nil
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := diffH2TestResetObservation(h2CodeRefusedStream)
			tt.direct(&obs)
			obs.Result.ClientViaProxy.End = cancel
			_, _, ms := compareDifferentialH2(obs)
			var ii []DifferentialMismatch
			for _, m := range ms {
				if m.Invariant == "(ii)" && strings.Contains(m.Detail, "via proxy") && strings.Contains(m.Detail, "stream end") {
					ii = append(ii, m)
				}
			}
			if tt.wantOK && len(ii) != 0 {
				t.Errorf("allowed difference reported: %+v", ii)
			}
			if !tt.wantOK && len(ii) == 0 {
				t.Errorf("RST(8) vs %s not reported under (ii); got %+v", obs.Result.ClientViaDirect.End, ms)
			}
		})
	}
}

// diffH2TestOverlayCutObservation is the good observation of a response
// of three DATA frames whose receive overlays were cut by the per-stream
// overlay byte budget (max_record_body_size, USK-1427): the first frame
// whole, then the leading cutLen bytes of the second, marked
// raw_body_truncated; the third frame has no row. The raw dump is cut too
// (one byte into the second frame), as the record cap cuts it.
func diffH2TestOverlayCutObservation(cutLen int, flagLast bool) differentialH2Observation {
	obs := diffH2TestGoodObservation()
	resp := obs.Response
	body := diffH2CounterBody(30)
	resp.Data = [][]byte{body[:10], body[10:20], body[20:]}
	resp.Headers = []H2Field{{":status", "200"}, {"content-type", "text/plain"}}
	obs.Response, obs.Result.ClientViaDirect, obs.Result.ClientViaProxy = resp, resp, resp
	var cutMeta map[string]string
	if flagLast {
		cutMeta = map[string]string{h2MetaRawBodyTruncated: "capped"}
	}
	msgs := obs.Recorded.Messages[:2:2]
	msgs = append(msgs,
		differentialMessage{Direction: "receive", WireLevel: "h2-frame", Sequence: 0, RawBytes: resp.Data[0]},
		differentialMessage{Direction: "receive", WireLevel: "h2-frame", Sequence: 1, RawBytes: resp.Data[1][:cutLen], Metadata: cutMeta},
		differentialMessage{Direction: "receive", WireLevel: "semantic", Sequence: 2, Metadata: map[string]string{h2MetaRawBodyTruncated: "capped"}},
	)
	obs.Recorded.Messages = msgs
	full := diffH2TestRaw(resp)
	obs.Recorded.RawResponse = full[:len(full)-len(resp.Data[2])-len(resp.Data[1])+1]
	obs.Recorded.ResponseHeaders = diffH2TestHeaderMap(resp)
	return obs
}

// U-cut: overlay rows cut by the overlay byte budget are an allowed
// difference only when the last recorded row is marked raw_body_truncated
// and is a strict, non-empty prefix of the frame the upstream sent; the
// rebuilt response keeps the recorded (cut) DATA.
func TestCompareDifferentialH2_OverlayByteCut(t *testing.T) {
	obs := diffH2TestOverlayCutObservation(4, true)
	_, recResp, ms := compareDifferentialH2(obs)
	if len(ms) != 0 {
		t.Fatalf("compareDifferentialH2(overlay cut) = %+v, want no mismatch", ms)
	}
	if len(recResp.Data) != 2 || len(recResp.Data[1]) != 4 {
		t.Errorf("rebuilt response DATA = %q, want the 2 recorded rows (second cut to 4 bytes)", recResp.Data)
	}
	for name, o := range map[string]differentialH2Observation{
		"cut row without flag":      diffH2TestOverlayCutObservation(4, false),
		"flagged row not shortened": diffH2TestOverlayCutObservation(10, true),
	} {
		if _, _, ms := compareDifferentialH2(o); len(ms) == 0 {
			t.Errorf("%s: no mismatch, want a (iii) report", name)
		}
	}
	bad := diffH2TestOverlayCutObservation(4, true)
	bad.Recorded.Messages[3].RawBytes = []byte("XXXX")
	if _, _, ms := compareDifferentialH2(bad); len(ms) == 0 {
		t.Error("flagged row not a prefix of the sent frame: no mismatch, want a (iii) report")
	}

	flag := map[string]string{h2MetaRawBodyTruncated: "capped"}
	// Only an earlier, whole row is marked; the last row is whole and unmarked.
	firstOnly := diffH2TestOverlayCutObservation(10, false)
	firstOnly.Recorded.Messages[2].Metadata = flag
	// The last row is marked and cut, and an earlier whole row is marked too.
	both := diffH2TestOverlayCutObservation(4, true)
	both.Recorded.Messages[2].Metadata = flag
	// The overlay cut is marked, but the semantic row is not: an overlay
	// cut means the payloads exceeded max_record_body_size, so the raw dump
	// (header block + payloads) must have been cut and flagged too. The raw
	// dump here holds the recorded payloads whole, so only that rule fires.
	semUnflagged := diffH2TestOverlayCutObservation(4, true)
	semUnflagged.Recorded.Messages[4].Metadata = nil
	full := diffH2TestRaw(semUnflagged.Response)
	semUnflagged.Recorded.RawResponse = full[:len(full)-len(semUnflagged.Response.Data[2])-len(semUnflagged.Response.Data[1])+4]
	for name, o := range map[string]differentialH2Observation{
		"marked row 0, last row unmarked": firstOnly,
		"marked row 0 and the last row":   both,
		"overlay cut, semantic unflagged": semUnflagged,
	} {
		if _, _, ms := compareDifferentialH2(o); len(ms) == 0 {
			t.Errorf("%s: no mismatch, want a (iii) report", name)
		}
	}
}
