package mcptest

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Unit self-checks for the HTTP/2 differential oracle (USK-1431): the
// decoder erases exactly the allowed differences, and the comparison
// reports every other one with the right invariant tag.

const diffH2TestAuthority = "127.0.0.1:18443"

// diffH2TestRequest is the POST fixture shape of the e2e test: Firefox
// pseudo-header order, lowercase names, one DATA frame with END_STREAM.
func diffH2TestRequest() H2Message {
	return H2Message{
		Headers: []H2Field{
			{":method", "POST"}, {":path", "/differential/h2/post?q=1"},
			{":authority", diffH2TestAuthority}, {":scheme", "https"},
			{"content-type", "application/json"}, {"content-length", "15"},
			{"x-a", "One"},
		},
		Data: [][]byte{[]byte(`{"k":"v","n":1}`)},
		End:  H2StreamEnd{Kind: H2EndStream},
	}
}

func diffH2TestResponse() H2Message {
	return H2Message{
		Headers: []H2Field{
			{":status", "201"}, {"content-type", "text/plain"},
			{"x-up", "a"}, {"content-length", "5"},
		},
		Data: [][]byte{[]byte("hello")},
		End:  H2StreamEnd{Kind: H2EndStream},
	}
}

// diffH2TestFrames encodes msgs (stream id → message, in order) as one
// connection's frames with x/net's Framer and one HPACK encoder.
func diffH2TestFrames(t *testing.T, ids []uint32, msgs []H2Message) []byte {
	t.Helper()
	var wire, hb bytes.Buffer
	fr := http2.NewFramer(&wire, nil)
	enc := hpack.NewEncoder(&hb)
	for i, m := range msgs {
		if err := writeH2Message(fr, enc, &hb, ids[i], m); err != nil {
			t.Fatalf("writeH2Message: %v", err)
		}
	}
	return wire.Bytes()
}

// diffH2TestDecode runs the production decoder over a frame stream.
func diffH2TestDecode(t *testing.T, wire []byte) map[uint32]H2Message {
	t.Helper()
	fr := http2.NewFramer(nil, bytes.NewReader(wire))
	d := newH2StreamDecoder()
	out := map[uint32]H2Message{}
	for {
		f, err := fr.ReadFrame()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		id, done, err := d.feed(f)
		if err != nil {
			t.Fatalf("feed: %v", err)
		}
		if done {
			out[id] = d.message(id)
		}
	}
}

// diffH2PlainLiteral is an HPACK "literal header field without indexing,
// new name" with neither string Huffman-coded (RFC 7541 §6.2.2); the
// fields must be shorter than 127 bytes.
func diffH2PlainLiteral(fields []H2Field) []byte {
	var b []byte
	for _, f := range fields {
		b = append(b, 0x00, byte(len(f.Name)))
		b = append(b, f.Name...)
		b = append(b, byte(len(f.Value)))
		b = append(b, f.Value...)
	}
	return b
}

func TestH2StreamDecoder_AllowedDifferencesDecodeEqual(t *testing.T) {
	want := diffH2TestRequest()

	// A: x/net encoder (Huffman + incremental indexing), stream 1.
	a := diffH2TestDecode(t, diffH2TestFrames(t, []uint32{1}, []H2Message{want}))[1]

	// B: plain literals, stream 3, header block split across HEADERS +
	// two CONTINUATION frames, padded DATA.
	var wire bytes.Buffer
	fr := http2.NewFramer(&wire, nil)
	block := diffH2PlainLiteral(want.Headers)
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: block[:7], PadLength: 4}); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteContinuation(3, false, block[7:20]); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteContinuation(3, true, block[20:]); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteDataPadded(3, true, want.Data[0], make([]byte, 9)); err != nil {
		t.Fatal(err)
	}
	b := diffH2TestDecode(t, wire.Bytes())[3]

	// C: the same request twice on one connection; the second block
	// references the dynamic table the first one filled.
	c := diffH2TestDecode(t, diffH2TestFrames(t, []uint32{1, 3}, []H2Message{want, want}))[3]

	for name, got := range map[string]H2Message{"A": a, "B plain/continuation/padded": b, "C dynamic table": c} {
		if len(got.Headers) == 0 || len(got.Data) == 0 {
			t.Errorf("%s: decoded an empty model %+v", name, got)
		}
		if ms := compareH2Message("(i)", name, got, want); len(ms) != 0 {
			t.Errorf("%s: compareH2Message = %+v, want no mismatch", name, ms)
		}
	}
}

func TestH2StreamDecoder_TrailersAndReset(t *testing.T) {
	withTrailers := diffH2TestResponse()
	withTrailers.Trailers = []H2Field{{"grpc-status", "0"}}
	reset := diffH2TestRequest()
	reset.End = H2StreamEnd{Kind: H2EndReset, Code: 8}
	bodyless := H2Message{Headers: []H2Field{{":status", "204"}}, End: H2StreamEnd{Kind: H2EndStream}}

	got := diffH2TestDecode(t, diffH2TestFrames(t, []uint32{1, 3, 5},
		[]H2Message{withTrailers, reset, bodyless}))
	for id, want := range map[uint32]H2Message{1: withTrailers, 3: reset, 5: bodyless} {
		if len(got[id].Headers) == 0 {
			t.Errorf("stream %d: not decoded", id)
		}
		if ms := compareH2Message("(ii)", "round trip", got[id], want); len(ms) != 0 {
			t.Errorf("stream %d: %+v", id, ms)
		}
	}
}

// diffH2TestRaw is a recorded raw dump: the unframed HPACK block followed
// by the DATA payloads.
func diffH2TestRaw(m H2Message) []byte {
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range m.Headers {
		_ = enc.WriteField(hpack.HeaderField{Name: f.Name, Value: f.Value})
	}
	return append(hb.Bytes(), bytes.Join(m.Data, nil)...)
}

func diffH2TestHeaderMap(m H2Message) map[string][]string {
	out := map[string][]string{}
	for _, f := range m.Headers {
		if !strings.HasPrefix(f.Name, ":") {
			out[f.Name] = append(out[f.Name], f.Value)
		}
	}
	return out
}

// diffH2TestGoodObservation is an observation in which every invariant
// holds.
func diffH2TestGoodObservation() differentialH2Observation {
	req, resp := diffH2TestRequest(), diffH2TestResponse()
	msgs := []differentialMessage{
		{Direction: "send", WireLevel: "h2-frame", Sequence: 0, RawBytes: req.Data[0]},
		{Direction: "send", WireLevel: "semantic", Sequence: 0},
		{Direction: "receive", WireLevel: "h2-frame", Sequence: 0, RawBytes: resp.Data[0]},
		{Direction: "receive", WireLevel: "semantic", Sequence: 1},
	}
	return differentialH2Observation{
		Response: resp,
		Result: DifferentialH2Result{
			FlowID:            "flow-1",
			Request:           req,
			UpstreamViaDirect: req,
			UpstreamViaProxy:  req,
			ClientViaDirect:   resp,
			ClientViaProxy:    resp,
		},
		Recorded: differentialH2Recording{
			differentialRecording: differentialRecording{
				Protocol: "http", Scheme: "https", State: "complete", Messages: msgs,
			},
			RawRequest:      diffH2TestRaw(req),
			RawResponse:     diffH2TestRaw(resp),
			RequestHeaders:  diffH2TestHeaderMap(req),
			ResponseHeaders: diffH2TestHeaderMap(resp),
		},
	}
}

func TestCompareDifferentialH2_GoodObservationHasNoMismatch(t *testing.T) {
	obs := diffH2TestGoodObservation()
	recReq, recResp, ms := compareDifferentialH2(obs)
	if len(ms) != 0 {
		t.Errorf("compareDifferentialH2(good) = %+v, want no mismatch", ms)
	}
	if d := compareH2Message("", "rebuilt request", recReq, obs.Result.Request); len(d) != 0 || len(recReq.Headers) == 0 {
		t.Errorf("rebuilt request = %+v: %+v", recReq, d)
	}
	if d := compareH2Message("", "rebuilt response", recResp, obs.Response); len(d) != 0 || len(recResp.Headers) == 0 {
		t.Errorf("rebuilt response = %+v: %+v", recResp, d)
	}
}

func swapH2Headers(m H2Message, i, j int) H2Message {
	m.Headers = append([]H2Field(nil), m.Headers...)
	m.Headers[i], m.Headers[j] = m.Headers[j], m.Headers[i]
	return m
}

func TestCompareDifferentialH2_ReportsEveryMutation(t *testing.T) {
	tests := []struct {
		name   string
		inv    string
		mutate func(o *differentialH2Observation)
	}{
		{"proxy leg swaps two regular headers", "(i)", func(o *differentialH2Observation) {
			o.Result.UpstreamViaProxy = swapH2Headers(o.Result.UpstreamViaProxy, 4, 5)
		}},
		{"proxy leg reorders pseudo-headers", "(i)", func(o *differentialH2Observation) {
			o.Result.UpstreamViaProxy = swapH2Headers(o.Result.UpstreamViaProxy, 1, 3)
		}},
		{"proxy leg changes a value's case", "(i)", func(o *differentialH2Observation) {
			m := o.Result.UpstreamViaProxy
			m.Headers = append([]H2Field(nil), m.Headers...)
			m.Headers[6].Value = "one"
			o.Result.UpstreamViaProxy = m
		}},
		{"direct leg changes one DATA byte", "(i)", func(o *differentialH2Observation) {
			o.Result.UpstreamViaDirect.Data = [][]byte{[]byte(`{"k":"V","n":1}`)}
			o.Result.UpstreamViaProxy = o.Result.UpstreamViaDirect
		}},
		{"proxy leg splits DATA", "(i)", func(o *differentialH2Observation) {
			o.Result.UpstreamViaProxy.Data = [][]byte{[]byte(`{"k":"v",`), []byte(`"n":1}`)}
		}},
		{"proxy leg adds an empty END_STREAM DATA", "(ii)", func(o *differentialH2Observation) {
			o.Result.ClientViaProxy.Data = append([][]byte{}, o.Result.ClientViaProxy.Data...)
			o.Result.ClientViaProxy.Data = append(o.Result.ClientViaProxy.Data, []byte{})
		}},
		{"proxy leg resets instead of END_STREAM", "(ii)", func(o *differentialH2Observation) {
			o.Result.ClientViaProxy.End = H2StreamEnd{Kind: H2EndReset, Code: 8}
		}},
		{"direct leg reset code differs", "(ii)", func(o *differentialH2Observation) {
			o.Result.ClientViaDirect.End = H2StreamEnd{Kind: H2EndReset, Code: 8}
			o.Result.ClientViaProxy.End = H2StreamEnd{Kind: H2EndReset, Code: 2}
		}},
		{"proxy leg changes a trailer", "(ii)", func(o *differentialH2Observation) {
			o.Result.ClientViaProxy.Trailers = []H2Field{{"x-t", "1"}}
		}},
		{"recorded request raw suffix is not the DATA payloads", "(iii)", func(o *differentialH2Observation) {
			raw := append([]byte(nil), o.Recorded.RawRequest...)
			raw[len(raw)-1] ^= 0x20
			o.Recorded.RawRequest = raw
		}},
		{"recorded request header block reordered", "(iii)", func(o *differentialH2Observation) {
			o.Recorded.RawRequest = diffH2TestRaw(swapH2Headers(o.Result.Request, 4, 5))
		}},
		{"recorded response overlay payload differs", "(iii)", func(o *differentialH2Observation) {
			o.Recorded.Messages[2].RawBytes = []byte("hellO")
			o.Recorded.RawResponse = diffH2TestRaw(H2Message{Headers: o.Response.Headers, Data: [][]byte{[]byte("hellO")}})
		}},
		{"flow state active", "(iii)", func(o *differentialH2Observation) { o.Recorded.State = "active" }},
		{"flow scheme http", "(iii)", func(o *differentialH2Observation) { o.Recorded.Scheme = "http" }},
		{"flow protocol", "(iii)", func(o *differentialH2Observation) { o.Recorded.Protocol = "ws" }},
		{"request variant recorded", "(iii)", func(o *differentialH2Observation) { o.Recorded.HasOriginalRequest = true }},
		{"response variant recorded", "(iii)", func(o *differentialH2Observation) { o.Recorded.HasOriginalResponse = true }},
		{"second semantic send row", "(iii)", func(o *differentialH2Observation) {
			o.Recorded.Messages = append(o.Recorded.Messages, differentialMessage{Direction: "send", WireLevel: "semantic"})
		}},
		{"unexpected overlay kind", "(iii)", func(o *differentialH2Observation) {
			o.Recorded.Messages = append(o.Recorded.Messages, differentialMessage{Direction: "send", WireLevel: "h1-chunk"})
		}},
		{"request_headers map view differs", "(iii)", func(o *differentialH2Observation) {
			o.Recorded.RequestHeaders = map[string][]string{"x-a": {"One"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := diffH2TestGoodObservation()
			tt.mutate(&obs)
			_, _, ms := compareDifferentialH2(obs)
			found := false
			for _, m := range ms {
				if m.Invariant == tt.inv {
					found = true
				} else {
					t.Errorf("unexpected mismatch under another invariant: %+v", m)
				}
			}
			if !found {
				t.Errorf("mutation not reported under %s; got %+v", tt.inv, ms)
			}
		})
	}
}

func TestRebuildH2Recorded(t *testing.T) {
	req := diffH2TestRequest()
	msgs := []differentialMessage{
		{Direction: "send", WireLevel: "h2-frame", Sequence: 1, RawBytes: []byte("cd")},
		{Direction: "receive", WireLevel: "h2-frame", Sequence: 0, RawBytes: []byte("zz")},
		{Direction: "send", WireLevel: "h2-frame", Sequence: 0, RawBytes: []byte("ab")},
		{Direction: "send", WireLevel: "semantic", Sequence: 0},
	}
	req.Data = [][]byte{[]byte("ab"), []byte("cd")}
	raw := diffH2TestRaw(req)

	got, ms, _ := rebuildH2Recorded("send", raw, msgs, "complete", nil)
	if len(ms) != 0 {
		t.Errorf("rebuild mismatches = %+v, want none", ms)
	}
	if d := compareH2Message("", "rebuilt", got, req); len(d) != 0 || len(got.Headers) == 0 {
		t.Errorf("rebuilt = %+v: %+v", got, d)
	}

	_, ms, _ = rebuildH2Recorded("send", append(raw[:len(raw)-1:len(raw)-1], 'X'), msgs, "complete", nil)
	if len(ms) == 0 || ms[0].Invariant != "(iii)" {
		t.Errorf("wrong suffix: mismatches = %+v, want a (iii) report", ms)
	}

	bodyless := H2Message{Headers: req.Headers, End: H2StreamEnd{Kind: H2EndStream}}
	got, ms, _ = rebuildH2Recorded("send", diffH2TestRaw(bodyless), []differentialMessage{{Direction: "send", WireLevel: "semantic"}}, "complete", nil)
	if len(ms) != 0 || len(compareH2Message("", "", got, bodyless)) != 0 {
		t.Errorf("bodyless rebuild = %+v, %+v", got, ms)
	}
}

// TestValidateDifferentialH2Spec: a client-reset Request is rejected (the
// proxy relays no response for it, so the proxy leg would only time out),
// while a Response may end with RST_STREAM.
func TestValidateDifferentialH2Spec(t *testing.T) {
	reset := H2StreamEnd{Kind: H2EndReset, Code: 8}

	if err := validateDifferentialH2Spec(diffH2TestRequest(), diffH2TestResponse()); err != nil {
		t.Errorf("END_STREAM request + response: %v, want nil", err)
	}

	resp := diffH2TestResponse()
	resp.End = reset
	if err := validateDifferentialH2Spec(diffH2TestRequest(), resp); err != nil {
		t.Errorf("RST_STREAM response: %v, want nil", err)
	}

	req := diffH2TestRequest()
	req.End = reset
	err := validateDifferentialH2Spec(req, diffH2TestResponse())
	if err == nil || !strings.Contains(err.Error(), "Request") {
		t.Errorf("RST_STREAM request: err = %v, want a Request error", err)
	}
}

// TestValidateDifferentialH2Spec_TrailersNeedData (USK-1435): trailers
// with no non-empty DATA would leave the recorded dump two adjacent
// header blocks; the spec is rejected.
func TestValidateDifferentialH2Spec_TrailersNeedData(t *testing.T) {
	resp := diffH2TestResponse()
	resp.Trailers = []H2Field{{"x-checksum", "c0ffee"}}
	if err := validateDifferentialH2Spec(diffH2TestRequest(), resp); err != nil {
		t.Errorf("trailers after DATA: %v, want nil", err)
	}
	for name, data := range map[string][][]byte{"no DATA": nil, "empty DATA": {{}}} {
		resp.Data = data
		if err := validateDifferentialH2Spec(diffH2TestRequest(), resp); err == nil {
			t.Errorf("trailers with %s: err = nil, want rejection", name)
		}
	}
}
