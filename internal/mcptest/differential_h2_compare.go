package mcptest

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/net/http2/hpack"
)

// H2Field is one decoded HTTP/2 header field, pseudo-headers included,
// with the name and value exactly as HPACK decoded them.
type H2Field struct {
	Name  string
	Value string
}

// H2EndKind says how an HTTP/2 stream direction ended.
type H2EndKind uint8

const (
	// H2EndNone: no END_STREAM and no RST_STREAM was observed.
	H2EndNone H2EndKind = iota
	// H2EndStream: the last HEADERS or DATA frame carried END_STREAM.
	H2EndStream
	// H2EndReset: the direction ended with RST_STREAM (Code).
	H2EndReset
)

// H2StreamEnd is how one direction of an HTTP/2 stream ended.
type H2StreamEnd struct {
	Kind H2EndKind
	// Code is the RST_STREAM error code; zero unless Kind is H2EndReset.
	Code uint32
}

// H2Message is one direction of an HTTP/2 stream after decoding: what the
// differential oracle compares. Decoding drops, by construction, every
// difference the oracle allows: the HPACK representation (indexed vs
// literal, Huffman, dynamic-table use), stream ids, the 9-byte frame
// headers, padding and CONTINUATION fragmentation. The name is
// protocol-neutral so gRPC / gRPC-Web oracles can reuse it.
//
// Data is one entry per DATA frame, empty frames kept, so a split or a
// coalesced body is a difference. The proxy keeps DATA frame boundaries
// only in streamed body mode (the default); in buffered mode (an
// intercept / replace_body rule, a body Safety rule or a plugin hook needs
// the body whole) it coalesces DATA, and this model would report that.
type H2Message struct {
	// Headers is the first header block, pseudo-headers included, in wire
	// order.
	Headers []H2Field
	// Data is the payload of each DATA frame in order, padding removed.
	Data [][]byte
	// Trailers is the second header block, if any.
	Trailers []H2Field
	// End is how the direction ended.
	End H2StreamEnd
}

// differentialH2Observation is the input of compareDifferentialH2.
type differentialH2Observation struct {
	// Response is Spec.Response, what the upstream wrote.
	Response H2Message
	Result   DifferentialH2Result
	Recorded differentialH2Recording
	// SendDec / RecvDec, when set, decode the recorded send / receive
	// header blocks instead of a fresh decoder: one per direction of a
	// connection, already fed that connection's earlier flows in wire
	// order (AssertDifferentialH2Multi). nil means a fresh decoder.
	SendDec, RecvDec *hpack.Decoder
	// Scheme is the flow scheme the recording must carry; empty means
	// "https" (the CONNECT + TLS legs). The direct h2c legs
	// (DifferentialH2Spec.H2CPriorKnowledge) record "http".
	Scheme string
}

// differentialH2Recording is what the oracle read back for the proxied
// flow: the flow metadata and message rows, query(flow) raw_request /
// raw_response and the request_headers / response_headers map view.
type differentialH2Recording struct {
	differentialRecording
	RawRequest      []byte
	RawResponse     []byte
	RequestHeaders  map[string][]string
	ResponseHeaders map[string][]string
}

// compareH2Message reports every difference between got and want under
// invariant inv: header and trailer lists (order, name and value bytes),
// the DATA frame list frame by frame, and how the stream ended.
func compareH2Message(inv, what string, got, want H2Message) []DifferentialMismatch {
	var out []DifferentialMismatch
	add := func(format string, args ...any) {
		out = append(out, DifferentialMismatch{Invariant: inv, Detail: what + ": " + fmt.Sprintf(format, args...)})
	}
	if d := diffH2Fields(got.Headers, want.Headers); d != "" {
		add("headers %s", d)
	}
	if len(got.Data) != len(want.Data) {
		add("%d DATA frames, want %d (got %q, want %q)", len(got.Data), len(want.Data), got.Data, want.Data)
	} else {
		for i := range got.Data {
			if !bytes.Equal(got.Data[i], want.Data[i]) {
				add("DATA frame %d: %s", i, diffBytes(got.Data[i], want.Data[i]))
			}
		}
	}
	if d := diffH2Fields(got.Trailers, want.Trailers); d != "" {
		add("trailers %s", d)
	}
	if got.End != want.End {
		add("stream end %s, want %s", got.End, want.End)
	}
	return out
}

// diffH2Fields describes the first difference between two field lists,
// or returns "" when they are equal.
func diffH2Fields(got, want []H2Field) string {
	for i := 0; i < max(len(got), len(want)); i++ {
		if i >= len(got) || i >= len(want) || got[i] != want[i] {
			return fmt.Sprintf("differ at field %d (got %d fields, want %d): got %s, want %s",
				i, len(got), len(want), formatH2Fields(got), formatH2Fields(want))
		}
	}
	return ""
}

func formatH2Fields(fs []H2Field) string {
	parts := make([]string, len(fs))
	for i, f := range fs {
		parts[i] = fmt.Sprintf("%q", f.Name+": "+f.Value)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func (e H2StreamEnd) String() string {
	switch e.Kind {
	case H2EndStream:
		return "END_STREAM"
	case H2EndReset:
		return fmt.Sprintf("RST_STREAM(%d)", e.Code)
	default:
		return "none"
	}
}

// compareDifferentialH2 returns every violated invariant, plus the
// request and response rebuilt from the recording. It is pure so the unit
// tests can prove each check fires.
//
// Two differences are allowed beyond those decoding erases (USK-1435):
//
//   - REFUSED_STREAM after the response HEADERS reaches the client via the
//     proxy as CANCEL (allowH2RefusedAfterHeaders);
//   - the recording keeps no RST_STREAM code, so a recorded reset takes
//     the code the upstream sent (the client legs check the exact code).
func compareDifferentialH2(obs differentialH2Observation) (recReq, recResp H2Message, out []DifferentialMismatch) {
	recReq, recResp, out, _ = compareDifferentialH2Tracked(obs)
	return recReq, recResp, out
}

// compareDifferentialH2Tracked is compareDifferentialH2 plus decoderLost:
// true when either direction's rebuild stopped before feeding all its
// header blocks to its decoder, so a shared decoder's table is unknown.
func compareDifferentialH2Tracked(obs differentialH2Observation) (recReq, recResp H2Message, out []DifferentialMismatch, decoderLost bool) {
	r := obs.Result
	out = append(out, compareH2Message("(i)", "direct leg: upstream decoded (got) vs client sent (want)", r.UpstreamViaDirect, r.Request)...)
	out = append(out, compareH2Message("(i)", "upstream decoded via proxy (got) vs direct (want)", r.UpstreamViaProxy, r.UpstreamViaDirect)...)
	out = append(out, compareH2Message("(ii)", "direct leg: client decoded (got) vs upstream sent (want)", r.ClientViaDirect, obs.Response)...)
	out = append(out, compareH2Message("(ii)", "client decoded via proxy (got) vs direct (want)",
		allowH2RefusedAfterHeaders(r.ClientViaProxy, r.ClientViaDirect), r.ClientViaDirect)...)

	rec := obs.Recorded
	out = append(out, checkH2RecordingShape(rec, wantH2FlowState(obs.Response), obs.Scheme)...)
	var ms []DifferentialMismatch
	var sendLost, recvLost bool
	recReq, ms, sendLost = rebuildH2Recorded("send", rec.RawRequest, rec.Messages, rec.State, obs.SendDec)
	out = append(out, ms...)
	recResp, ms, recvLost = rebuildH2Recorded("receive", rec.RawResponse, rec.Messages, rec.State, obs.RecvDec)
	out = append(out, ms...)
	// Allowed difference: a streamed body cut by RST_STREAM is recorded
	// with only http_anomaly_truncated_body and state "error"; the code is
	// not stored (pipeline/record_step_stream.go finishStreamedFlow).
	if recResp.End.Kind == H2EndReset && obs.Response.End.Kind == H2EndReset {
		recResp.End.Code = obs.Response.End.Code
	}
	wantReq, ms := allowH2OverlayByteCut("send", rec.Messages, recReq, r.Request)
	out = append(out, ms...)
	wantResp, ms := allowH2OverlayByteCut("receive", rec.Messages, recResp, obs.Response)
	out = append(out, ms...)
	out = append(out, compareH2Message("(iii)", "recorded request (got) vs client sent (want)", recReq, wantReq)...)
	out = append(out, compareH2Message("(iii)", "recorded response (got) vs upstream sent (want)", recResp, wantResp)...)
	out = append(out, compareH2HeaderMap("request_headers", rec.RequestHeaders, r.Request.Headers)...)
	out = append(out, compareH2HeaderMap("response_headers", rec.ResponseHeaders, obs.Response.Headers)...)
	return recReq, recResp, out, sendLost || recvLost
}

// allowH2OverlayByteCut applies the allowed difference of the per-stream
// overlay byte budget (max_record_body_size bounds the payload bytes
// across a direction's h2-frame rows, USK-1427): when dir's last h2-frame
// row is marked http_anomaly_raw_body_truncated, the recorded DATA list is
// the frames sent up to the one that crossed the budget, that last one
// cut to a strict, non-empty prefix, and the later frames have no row. It
// returns want with its DATA trimmed to that shape, so compareH2Message
// still checks every recorded byte; more than one marked row, a marked
// row that is not the last, a cut that is not such a prefix, or a cut
// whose semantic row lacks the same mark (the raw dump shares the cap, so
// it must be cut too) is a mismatch. Without a mark it returns want
// unchanged.
func allowH2OverlayByteCut(dir string, msgs []differentialMessage, got, want H2Message) (H2Message, []DifferentialMismatch) {
	overlays, semMeta := h2DirRows(dir, msgs)
	cutAt, marked := -1, 0
	for i, m := range overlays {
		if _, ok := m.Metadata[h2MetaRawBodyTruncated]; ok {
			cutAt = i
			marked++
		}
	}
	if cutAt < 0 {
		return want, nil
	}
	bad := func(format string, args ...any) (H2Message, []DifferentialMismatch) {
		return want, []DifferentialMismatch{{Invariant: "(iii)", Detail: fmt.Sprintf("recorded %s: ", dir) + fmt.Sprintf(format, args...)}}
	}
	n := len(got.Data)
	if marked != 1 || cutAt != len(overlays)-1 || n != len(overlays) {
		return bad("%d of %d h2-frame rows are marked %s (the last at row %d), but only the last recorded row may be cut", marked, len(overlays), h2MetaRawBodyTruncated, cutAt)
	}
	// The overlay budget and the raw-dump cap are the same
	// max_record_body_size: payloads past it put the dump (header block +
	// payloads) past it too, so the semantic row must be flagged as well.
	if _, ok := semMeta[h2MetaRawBodyTruncated]; !ok {
		return bad("h2-frame row %d is marked %s, but the semantic row is not: an overlay cut implies the raw dump was cut too", cutAt, h2MetaRawBodyTruncated)
	}
	if n > len(want.Data) {
		return bad("%d h2-frame rows, more than the %d DATA frames sent", n, len(want.Data))
	}
	last, sent := got.Data[n-1], want.Data[n-1]
	if len(last) == 0 || len(last) >= len(sent) || !bytes.HasPrefix(sent, last) {
		return bad("h2-frame row %d is marked %s but is not a strict, non-empty prefix of DATA frame %d: %s", n-1, h2MetaRawBodyTruncated, n-1, diffBytes(last, sent))
	}
	trimmed := want
	trimmed.Data = append(append([][]byte(nil), want.Data[:n-1]...), sent[:len(last):len(last)])
	return trimmed, nil
}

// h2DirRows returns dir's h2-frame overlay rows in Sequence order and the
// metadata of its semantic row.
func h2DirRows(dir string, msgs []differentialMessage) (overlays []differentialMessage, semMeta map[string]string) {
	for _, m := range msgs {
		switch {
		case m.Direction != dir:
		case m.WireLevel == "h2-frame":
			overlays = append(overlays, m)
		case m.WireLevel == "" || m.WireLevel == "semantic":
			semMeta = m.Metadata
		}
	}
	sort.SliceStable(overlays, func(i, j int) bool { return overlays[i].Sequence < overlays[j].Sequence })
	return overlays, semMeta
}

// checkDifferentialH2MultiStream compares stream i (0-based) of one
// proxied connection, whose obs carries the connection's shared decoders
// (AssertDifferentialH2Multi), and returns each mismatch as an error
// line. *brokenAt is the first stream (1-based) that left a shared
// decoder's table unknown, 0 while none has: a later stream's lines are
// marked as a possible cascade, the breaking stream's own are not.
func checkDifferentialH2MultiStream(i int, obs differentialH2Observation, brokenAt *int) (recReq, recResp H2Message, lines []string) {
	recReq, recResp, ms, lost := compareDifferentialH2Tracked(obs)
	note := ""
	if *brokenAt > 0 {
		note = fmt.Sprintf(" (may cascade from the HPACK decode failure on stream %d)", *brokenAt)
	} else if lost {
		*brokenAt = i + 1
	}
	for _, m := range ms {
		lines = append(lines, fmt.Sprintf("%s stream %d (h2 id %d): %s%s", m.Invariant, i+1, 2*i+1, m.Detail, note))
	}
	return recReq, recResp, lines
}

// RST_STREAM error codes (RFC 9113 §7) the oracle treats specially.
const (
	h2CodeRefusedStream uint32 = 0x7
	h2CodeCancel        uint32 = 0x8
)

// allowH2RefusedAfterHeaders returns viaProxy with direct's end when the
// only end difference is the allowed one: the upstream reset with
// REFUSED_STREAM after it sent the response HEADERS, and the proxy reset
// the client stream with CANCEL instead. RFC 9113 §8.7 lets REFUSED_STREAM
// promise that no application processing happened, which is false once a
// response has started, so the proxy's client channel rewrites it
// (internal/layer/http2/channel.go closeStream; see the CloseWithCode
// doc). Any other end difference is still reported.
func allowH2RefusedAfterHeaders(viaProxy, direct H2Message) H2Message {
	if direct.End == (H2StreamEnd{Kind: H2EndReset, Code: h2CodeRefusedStream}) &&
		len(direct.Headers) > 0 &&
		viaProxy.End == (H2StreamEnd{Kind: H2EndReset, Code: h2CodeCancel}) {
		viaProxy.End = direct.End
	}
	return viaProxy
}

// checkH2RecordingShape checks the flow metadata and message rows: the
// wanted flow state, one semantic send and receive row, only h2-frame
// overlays besides, and a bodyless semantic row's raw_bytes equal to its
// raw dump. wantScheme is the flow scheme; empty means "https".
func checkH2RecordingShape(rec differentialH2Recording, wantState, wantScheme string) []DifferentialMismatch {
	if wantScheme == "" {
		wantScheme = "https"
	}
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf(format, args...)})
		}
	}
	addIf(rec.Protocol != "http", "flow protocol = %q, want http", rec.Protocol)
	addIf(rec.Scheme != wantScheme, "flow scheme = %q, want %s", rec.Scheme, wantScheme)
	addIf(rec.State != wantState, "flow state = %q, want %s", rec.State, wantState)
	addIf(rec.HasOriginalRequest, "original_request present: a request variant was recorded")
	addIf(rec.HasOriginalResponse, "original_response present: a response variant was recorded")

	semantic := map[string]int{}
	for _, m := range rec.Messages {
		switch {
		case m.WireLevel == "h2-frame":
		case m.WireLevel != "" && m.WireLevel != "semantic":
			addIf(true, "unexpected %s overlay message (%s) for an HTTP/2 exchange", m.WireLevel, m.Direction)
		case m.Direction == "send" || m.Direction == "receive":
			semantic[m.Direction]++
			raw := rec.RawRequest
			if m.Direction == "receive" {
				raw = rec.RawResponse
			}
			addIf(len(m.RawBytes) > 0 && !bytes.Equal(m.RawBytes, raw),
				"bodyless %s message raw_bytes (got) vs raw dump (want): %s", m.Direction, diffBytes(m.RawBytes, raw))
		default:
			addIf(true, "message with unknown direction %q", m.Direction)
		}
	}
	addIf(semantic["send"] != 1 || semantic["receive"] != 1,
		"query(messages) has %d semantic send and %d semantic receive rows, want 1 and 1", semantic["send"], semantic["receive"])
	return out
}

// Semantic-row metadata keys rebuildH2Recorded reads (the anomaly
// metadata of pipeline/record_step.go).
const (
	h2MetaRawBodyTruncated = "http_anomaly_raw_body_truncated"
	h2MetaTruncatedBody    = "http_anomaly_truncated_body"
)

// rebuildH2Recorded rebuilds one direction of the recorded flow. The
// recorded raw dump of an HTTP/2 message is its header block as HPACK
// encoded on the source connection, unframed, then the DATA payloads,
// then the trailer block if any; each DATA payload is also its own
// h2-frame overlay row. So the DATA list is the overlay rows of dir in
// sequence order, and the header and trailer blocks are what surrounds
// their concatenation in raw. Both blocks decode with ONE HPACK decoder
// per connection and direction, fed that connection's flows in wire
// order: the trailer block may reference the dynamic table the head block
// filled, and a later flow's blocks the entries an earlier flow added
// (RFC 7541 §2.3.2). hdec is that decoder; nil means a fresh one, right
// for the first flow of a connection. The query(flow) header map is unordered, so it cannot be the
// source of the header order.
//
// When dir's semantic row carries http_anomaly_raw_body_truncated, the
// stored raw dump was cut at max_record_body_size
// (pipeline/record_step_stream.go finishStreamedFlow,
// pipeline/record_step.go readCappedWireBytes); the overlay rows hold up
// to max_record_body_size payload bytes (more than the dump keeps after
// its header block), the last one cut when that budget was crossed
// (allowH2OverlayByteCut): raw must then be the header block followed by
// a strict, non-empty prefix of the payloads. Without the flag a cut dump is a mismatch.
//
// The end is RST_STREAM (code 0: the recording keeps none) when the flow
// state is "error" and the row carries http_anomaly_truncated_body, and
// END_STREAM otherwise for a finished ("complete" / "error") flow.
//
// decoderLost is true when it returned before feeding every header block
// of dir to hdec (a dump it cannot split, or a block that fails to
// decode): a shared hdec's table is then unknown for later flows.
func rebuildH2Recorded(dir string, raw []byte, msgs []differentialMessage, state string, hdec *hpack.Decoder) (_ H2Message, _ []DifferentialMismatch, decoderLost bool) {
	var overlays []differentialMessage
	var meta map[string]string
	for _, m := range msgs {
		switch {
		case m.Direction != dir:
		case m.WireLevel == "h2-frame":
			overlays = append(overlays, m)
		case m.WireLevel == "" || m.WireLevel == "semantic":
			meta = m.Metadata
		}
	}
	sort.SliceStable(overlays, func(i, j int) bool { return overlays[i].Sequence < overlays[j].Sequence })

	var out H2Message
	var payload []byte
	for _, m := range overlays {
		out.Data = append(out.Data, m.RawBytes)
		payload = append(payload, m.RawBytes...)
	}
	_, truncated := meta[h2MetaTruncatedBody]
	switch {
	case state == "error" && truncated:
		out.End = H2StreamEnd{Kind: H2EndReset}
	case state == "complete" || state == "error":
		out.End = H2StreamEnd{Kind: H2EndStream}
	}
	fail := func(format string, args ...any) (H2Message, []DifferentialMismatch, bool) {
		return out, []DifferentialMismatch{{Invariant: "(iii)", Detail: fmt.Sprintf("recorded %s: ", dir) + fmt.Sprintf(format, args...)}}, true
	}

	head, trailer, why := splitH2RawDump(raw, payload, meta, len(overlays))
	if why != "" {
		return fail("%s", why)
	}
	hdec = orFreshH2Decoder(hdec)
	fields, err := hdec.DecodeFull(head)
	if err != nil {
		return fail("header block (%d bytes) does not HPACK-decode: %v", len(head), err)
	}
	out.Headers = toH2Fields(fields)
	if trailer != nil {
		if fields, err = hdec.DecodeFull(trailer); err != nil {
			return fail("trailer block (%d bytes) does not HPACK-decode: %v", len(trailer), err)
		}
		out.Trailers = toH2Fields(fields)
	}
	return out, nil, false
}

// orFreshH2Decoder returns d, or a fresh decoder (default 4096-byte
// table) when d is nil.
func orFreshH2Decoder(d *hpack.Decoder) *hpack.Decoder {
	if d == nil {
		return hpack.NewDecoder(4096, nil)
	}
	return d
}

// splitH2RawDump finds the header and trailer blocks around the DATA
// payloads in a recorded raw dump (see rebuildH2Recorded); why is
// non-empty when raw has no such shape.
func splitH2RawDump(raw, payload []byte, meta map[string]string, overlays int) (head, trailer []byte, why string) {
	if _, cut := meta[h2MetaRawBodyTruncated]; cut {
		k := h2CutHeadLen(raw, payload)
		if k < 0 {
			return nil, nil, fmt.Sprintf("raw dump (%d bytes) is marked %s but is not a header block followed by a strict, non-empty prefix of the %d h2-frame overlay payloads (%d bytes)",
				len(raw), h2MetaRawBodyTruncated, overlays, len(payload))
		}
		return raw[:k], nil, ""
	}
	if bytes.HasSuffix(raw, payload) {
		return raw[:len(raw)-len(payload)], nil, ""
	}
	k := bytes.Index(raw, payload)
	if len(payload) == 0 || k < 0 {
		return nil, nil, fmt.Sprintf("raw dump does not contain the %d h2-frame overlay payloads: suffix (got) vs payloads (want): %s",
			overlays, diffBytes(raw[max(len(raw)-len(payload), 0):], payload))
	}
	if k != bytes.LastIndex(raw, payload) {
		return nil, nil, fmt.Sprintf("raw dump contains the %d h2-frame overlay payloads more than once: the header / trailer boundary is ambiguous", overlays)
	}
	return raw[:k], raw[k+len(payload):], ""
}

// h2CutHeadLen returns the length of the header block of a raw dump cut
// inside its body: the smallest k >= 1 such that raw[k:] is a non-empty,
// strict prefix of payload and raw[:k] HPACK-decodes on its own. It
// returns -1 when there is none.
func h2CutHeadLen(raw, payload []byte) int {
	for k := 1; k < len(raw); k++ {
		rest := raw[k:]
		if len(rest) >= len(payload) || !bytes.HasPrefix(payload, rest) {
			continue
		}
		if _, err := decodeH2Block(raw[:k]); err == nil {
			return k
		}
	}
	return -1
}

// compareH2HeaderMap checks the query(flow) map view against the regular
// (non-pseudo) fields of want as a multiset: the map has no order, and
// the same name may appear more than once.
func compareH2HeaderMap(name string, got map[string][]string, want []H2Field) []DifferentialMismatch {
	wantMap := map[string][]string{}
	for _, f := range want {
		if !strings.HasPrefix(f.Name, ":") {
			wantMap[f.Name] = append(wantMap[f.Name], f.Value)
		}
	}
	norm := func(m map[string][]string) string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			vs := append([]string(nil), m[k]...)
			sort.Strings(vs)
			fmt.Fprintf(&b, "%q=%q ", k, vs)
		}
		return b.String()
	}
	if g, w := norm(got), norm(wantMap); g != w {
		return []DifferentialMismatch{{Invariant: "(iii)", Detail: fmt.Sprintf("query(flow) %s = %s, want %s", name, g, w)}}
	}
	return nil
}
