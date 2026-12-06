package mcptest

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// grpcWebWireLevelBase64 is the overlay row carrying a -text body as
// observed on the wire.
const grpcWebWireLevelBase64 = "grpcweb-base64"

// grpcWebRecordingWant is what (iii) expects the recording of one
// gRPC-Web call to hold, derived from the source messages.
type grpcWebRecordingWant struct {
	// Scheme is the flow scheme: "http" for the plain-HTTP forward proxy,
	// "https" for CONNECT + TLS.
	Scheme string
	// H2 says the call rode HTTP/2, so h2-frame overlay rows are expected.
	H2                bool
	Request, Response grpcWebDirWant
}

// grpcWebDirWant is one direction of grpcWebRecordingWant.
type grpcWebDirWant struct {
	// Body is the wire body (base64 text when Text).
	Body []byte
	Text bool
	// H2Data is the source DATA frames (HTTP/2 only).
	H2Data [][]byte

	// The structured head of the GRPCStart row: Method and URL on the
	// request, StatusCode on the response; Headers are the source headers
	// without pseudo-headers and the gRPC control headers the Start
	// strips (content-type, grpc-encoding, grpc-accept-encoding,
	// grpc-timeout); ContentType is the source content-type.
	Method      string
	URL         string
	StatusCode  int
	Headers     map[string][]string
	ContentType string

	// Timeout and AcceptEncoding are the source grpc-timeout /
	// grpc-accept-encoding values verbatim (the first occurrence, the one
	// the gRPC-Web Layer parses); empty when the source sent none. The
	// GRPCStart row records them as grpc_timeout / grpc_accept_encoding
	// (USK-1452).
	Timeout        string
	AcceptEncoding string
}

// grpcWebStartHeaders is the header map a GRPCStart row records for the
// source header list (name, value pairs in wire order).
func grpcWebStartHeaders(fields [][2]string) map[string][]string {
	var out map[string][]string
	for _, f := range fields {
		if strings.HasPrefix(f[0], ":") {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "content-type", "grpc-encoding", "grpc-accept-encoding", "grpc-timeout":
			continue
		}
		if out == nil {
			out = map[string][]string{}
		}
		out[f[0]] = append(out[f[0]], f[1])
	}
	return out
}

// grpcWebH1RecordingWant derives the expected recording of an HTTP/1.1
// call from the request the client wrote to the proxy (absolute-form)
// and the response the upstream wrote.
func grpcWebH1RecordingWant(req, resp []byte) (grpcWebRecordingWant, error) {
	rq, err := splitHTTP1Message(req)
	if err != nil {
		return grpcWebRecordingWant{}, fmt.Errorf("request: %w", err)
	}
	rs, err := splitHTTP1Message(resp)
	if err != nil {
		return grpcWebRecordingWant{}, fmt.Errorf("response: %w", err)
	}
	line := strings.SplitN(rq.StartLine, " ", 3)
	status := strings.SplitN(rs.StartLine, " ", 3)
	if len(line) != 3 || len(status) < 2 {
		return grpcWebRecordingWant{}, fmt.Errorf("malformed start lines %q / %q", rq.StartLine, rs.StartLine)
	}
	code, err := strconv.Atoi(status[1])
	if err != nil {
		return grpcWebRecordingWant{}, fmt.Errorf("status code %q: %w", status[1], err)
	}
	reqCT, respCT := firstOr(rq.header("Content-Type"), ""), firstOr(rs.header("Content-Type"), "")
	_, reqText := isGRPCWebContentType(reqCT)
	_, respText := isGRPCWebContentType(respCT)
	return grpcWebRecordingWant{
		Scheme: "http",
		Request: grpcWebDirWant{
			Body: rq.Body, Text: reqText,
			Method: line[0], URL: line[1],
			Headers: grpcWebStartHeaders(rq.Headers), ContentType: reqCT,
			Timeout:        firstOr(rq.header("grpc-timeout"), ""),
			AcceptEncoding: firstOr(rq.header("grpc-accept-encoding"), ""),
		},
		Response: grpcWebDirWant{
			Body: rs.Body, Text: respText,
			StatusCode: code,
			Headers:    grpcWebStartHeaders(rs.Headers), ContentType: respCT,
			Timeout:        firstOr(rs.header("grpc-timeout"), ""),
			AcceptEncoding: firstOr(rs.header("grpc-accept-encoding"), ""),
		},
	}, nil
}

// grpcWebH2RecordingWant derives the expected recording of an HTTP/2
// call from the source request and response streams.
func grpcWebH2RecordingWant(req, resp H2Message) grpcWebRecordingWant {
	pairs := func(fs []H2Field) [][2]string {
		out := make([][2]string, len(fs))
		for i, f := range fs {
			out[i] = [2]string{f.Name, f.Value}
		}
		return out
	}
	dir := func(m H2Message) grpcWebDirWant {
		ct := h2FieldValue(m.Headers, "content-type")
		_, text := isGRPCWebContentType(ct)
		return grpcWebDirWant{
			Body: bytes.Join(m.Data, nil), Text: text, H2Data: m.Data,
			Headers: grpcWebStartHeaders(pairs(m.Headers)), ContentType: ct,
			Timeout:        h2FieldValue(m.Headers, "grpc-timeout"),
			AcceptEncoding: h2FieldValue(m.Headers, "grpc-accept-encoding"),
		}
	}
	w := grpcWebRecordingWant{Scheme: "https", H2: true, Request: dir(req), Response: dir(resp)}
	w.Request.Method = h2FieldValue(req.Headers, ":method")
	w.Request.URL = "https://" + h2FieldValue(req.Headers, ":authority") + h2FieldValue(req.Headers, ":path")
	w.Response.StatusCode, _ = strconv.Atoi(h2FieldValue(resp.Headers, ":status"))
	return w
}

// compareDifferentialGRPCWebRecording checks (iii): the flow is one
// complete grpc-web stream without variants or anomalies, with only the
// overlay rows the transport and encoding produce, and per direction the
// recording rebuilds the source (rebuildGRPCWebRecorded). It returns the
// frames rebuilt per direction. The content of the -text overlay row is
// checked separately, by compareGRPCWebBase64Overlay. It is pure.
func compareDifferentialGRPCWebRecording(rec differentialGRPCRecording, want grpcWebRecordingWant) (reqFrames, respFrames []GRPCLPM, out []DifferentialMismatch) {
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf(format, args...)})
		}
	}
	addIf(rec.Protocol != "grpc-web", "flow protocol = %q, want grpc-web", rec.Protocol)
	addIf(rec.Scheme != want.Scheme, "flow scheme = %q, want %s", rec.Scheme, want.Scheme)
	addIf(rec.State != "complete", "flow state = %q, want complete", rec.State)
	addIf(rec.HasOriginalRequest, "original_request present: a request variant was recorded")
	addIf(rec.HasOriginalResponse, "original_response present: a response variant was recorded")
	for _, r := range rec.Rows {
		var text bool
		switch r.Direction {
		case "send":
			text = want.Request.Text
		case "receive":
			text = want.Response.Text
		default:
			addIf(true, "row with unknown direction %q (%s, sequence %d)", r.Direction, wireLevelName(r.WireLevel), r.Sequence)
			continue
		}
		switch r.WireLevel {
		case "", "semantic":
		case grpcWireLevelH2Frame:
			addIf(!want.H2, "unexpected h2-frame overlay row (%s, sequence %d) for a gRPC-Web call over HTTP/1.1", r.Direction, r.Sequence)
		case grpcWebWireLevelBase64:
			addIf(!text, "unexpected grpcweb-base64 overlay row (%s, sequence %d) for a binary gRPC-Web body", r.Direction, r.Sequence)
		default:
			addIf(true, "unexpected %s overlay row (%s, sequence %d) for a gRPC-Web call", r.WireLevel, r.Direction, r.Sequence)
		}
		addIf(r.Variant != "", "%s row (%s, sequence %d) carries variant %q", r.Direction, wireLevelName(r.WireLevel), r.Sequence, r.Variant)
		for k, v := range r.Metadata {
			addIf(strings.HasPrefix(k, "grpc_anomaly_"), "%s row (%s, sequence %d) carries anomaly %s = %q", r.Direction, wireLevelName(r.WireLevel), r.Sequence, k, v)
		}
	}

	var ms []DifferentialMismatch
	reqFrames, ms = rebuildGRPCWebRecorded("send", rec.Rows, want.Request, want.H2)
	out = append(out, ms...)
	respFrames, ms = rebuildGRPCWebRecorded("receive", rec.Rows, want.Response, want.H2)
	return reqFrames, respFrames, append(out, ms...)
}

// rebuildGRPCWebRecorded rebuilds one direction of the recorded call and
// checks it against d, the source:
//
//   - One GRPCStart row with the structured head of d.
//   - The GRPCData rows in sequence order, each row's raw bytes exactly
//     one data frame (base64-decoded first for -text, where the gRPC-Web
//     Layer stores each frame re-encoded on its own), cross-checked with
//     the row's grpc_compressed / grpc_wire_length metadata and body
//     (rebuildGRPCDataRows).
//   - One GRPCEnd row. On the request side it is the synthesized flush
//     sentinel: no raw bytes, grpc_status 0. On the response side its raw
//     bytes are the trailer frame and grpc_status is the frame's
//     grpc-status as parsed.
//   - The data frames, then the response trailer frame, concatenated are
//     the decoded source body byte for byte, and frame by frame.
//   - HTTP/2: the h2-frame rows are the source DATA frames one to one.
func rebuildGRPCWebRecorded(dir string, rows []differentialRawChunk, d grpcWebDirWant, h2 bool) ([]GRPCLPM, []DifferentialMismatch) {
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: "recorded " + dir + ": " + fmt.Sprintf(format, args...)})
		}
	}

	g := groupGRPCWebRows(dir, rows)
	for _, r := range g.unknown {
		addIf(true, "semantic row sequence %d has grpc_event %q, want start, data or end", r.Sequence, r.Metadata["grpc_event"])
	}
	starts, datas, ends := g.starts, g.datas, g.ends

	addIf(len(starts) != 1, "%d GRPCStart rows, want 1", len(starts))
	if len(starts) == 1 {
		out = append(out, compareGRPCWebStart(dir, starts[0], d)...)
	}

	// Data rows: decode -text raw bytes so rebuildGRPCDataRows sees the
	// binary frame.
	decoded := make([]differentialRawChunk, 0, len(datas))
	for _, r := range sortDifferentialRawChunks(datas) {
		if d.Text && len(r.Raw) > 0 {
			bin, err := base64.StdEncoding.Strict().DecodeString(string(r.Raw))
			addIf(err != nil, "GRPCData row sequence %d raw_bytes is not canonical base64: %v", r.Sequence, err)
			r.Raw = bin
		}
		decoded = append(decoded, r)
	}
	frames, markers, ms := rebuildGRPCDataRows(dir, decoded)
	out = append(out, ms...)
	addIf(markers != 0, "%d GRPCData rows without raw bytes, want 0", markers)
	rebuilt := bytes.Join(rawOf(decoded), nil)

	addIf(len(ends) != 1, "%d GRPCEnd rows, want 1", len(ends))
	if len(ends) == 1 {
		trailer, ms := checkGRPCWebEnd(dir, ends[0], d.Text)
		out = append(out, ms...)
		if trailer != nil {
			frames = append(frames, *trailer)
			rebuilt = append(rebuilt, GRPCLPMBytes(trailer.Flag, trailer.Payload)...)
		}
	}

	wantBin, err := decodeGRPCWebBody(d.Body, d.Text)
	addIf(err != nil, "source body does not decode: %v", err)
	addIf(err == nil && !bytes.Equal(rebuilt, wantBin), "frames rebuilt from the GRPCData / GRPCEnd raw bytes (got) vs decoded wire body (want): %s", diffBytes(rebuilt, wantBin))
	wantFrames, err := parseGRPCLPMs(wantBin)
	addIf(err != nil, "source body does not parse as frames: %v", err)
	out = append(out, compareGRPCLPMs("(iii)", "recorded "+dir+" frames (got) vs frames sent (want)", frames, wantFrames)...)

	if h2 {
		got := sortDifferentialRawChunks(g.h2Frames)
		addIf(len(got) != len(d.H2Data), "%d h2-frame rows, want %d (one per source DATA frame)", len(got), len(d.H2Data))
		for i := 0; i < min(len(got), len(d.H2Data)); i++ {
			addIf(!got[i].HasRaw, "h2-frame row sequence %d has no exported raw_bytes", got[i].Sequence)
			addIf(!bytes.Equal(got[i].Raw, d.H2Data[i]), "h2-frame row %d (got) vs source DATA frame %d (want): %s", i, i, diffBytes(got[i].Raw, d.H2Data[i]))
		}
	}
	return frames, out
}

// grpcWebRowGroups is dir's unmodified rows of one recorded call, by kind.
type grpcWebRowGroups struct {
	h2Frames, starts, datas, ends []differentialRawChunk
	// unknown is the semantic rows whose grpc_event is none of the three.
	unknown []differentialRawChunk
}

// groupGRPCWebRows sorts dir's rows without a variant into
// grpcWebRowGroups. grpcweb-base64 rows are left to
// compareGRPCWebBase64Overlay; other wire levels to
// compareDifferentialGRPCWebRecording.
func groupGRPCWebRows(dir string, rows []differentialRawChunk) grpcWebRowGroups {
	var g grpcWebRowGroups
	for _, r := range rows {
		if r.Direction != dir || r.Variant != "" {
			continue
		}
		switch r.WireLevel {
		case grpcWireLevelH2Frame:
			g.h2Frames = append(g.h2Frames, r)
		case "", "semantic":
			switch r.Metadata["grpc_event"] {
			case "start":
				g.starts = append(g.starts, r)
			case "data":
				g.datas = append(g.datas, r)
			case "end":
				g.ends = append(g.ends, r)
			default:
				g.unknown = append(g.unknown, r)
			}
		}
	}
	return g
}

// compareGRPCWebBase64Overlay checks the part of (iii) that lives in the
// -text overlay rows: for each -text direction, exactly one grpcweb-base64
// row in the call's flow, whose raw bytes are the wire body as observed.
// It is kept apart from compareDifferentialGRPCWebRecording because the
// placement of that row has its own product gap on HTTP/1.x (see
// runGRPCWebRecordingChecks). It is pure.
func compareGRPCWebBase64Overlay(rows []differentialRawChunk, want grpcWebRecordingWant) []DifferentialMismatch {
	var out []DifferentialMismatch
	for _, side := range []struct {
		dir string
		d   grpcWebDirWant
	}{{"send", want.Request}, {"receive", want.Response}} {
		if !side.d.Text {
			continue
		}
		addIf := func(bad bool, format string, args ...any) {
			if bad {
				out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: "recorded " + side.dir + ": " + fmt.Sprintf(format, args...)})
			}
		}
		var b64 []differentialRawChunk
		for _, r := range rows {
			if r.Direction == side.dir && r.Variant == "" && r.WireLevel == grpcWebWireLevelBase64 {
				b64 = append(b64, r)
			}
		}
		addIf(len(b64) != 1, "%d grpcweb-base64 rows, want 1", len(b64))
		if len(b64) == 1 {
			r := b64[0]
			addIf(!r.HasRaw, "grpcweb-base64 row sequence %d has no exported raw_bytes", r.Sequence)
			addIf(!bytes.Equal(r.Raw, side.d.Body), "grpcweb-base64 row raw_bytes (got) vs wire body (want): %s", diffBytes(r.Raw, side.d.Body))
		}
	}
	return out
}

// compareGRPCWebOverlayStreamRows checks the rows of the stray stream id
// the HTTP/1.x -text overlay rows are recorded on (USK-1218): it must hold
// grpcweb-base64 overlay rows only, none of them a variant. It is pure.
func compareGRPCWebOverlayStreamRows(id string, rows []differentialRawChunk) []DifferentialMismatch {
	var out []DifferentialMismatch
	for _, r := range rows {
		if r.WireLevel != grpcWebWireLevelBase64 || r.Variant != "" {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf("overlay stream %s holds a %s row (%s, sequence %d, variant %q); want grpcweb-base64 overlay rows only", id, wireLevelName(r.WireLevel), r.Direction, r.Sequence, r.Variant)})
		}
	}
	return out
}

// countGRPCWebBase64Rows counts the grpcweb-base64 overlay rows in rows.
func countGRPCWebBase64Rows(rows []differentialRawChunk) int {
	n := 0
	for _, r := range rows {
		if r.WireLevel == grpcWebWireLevelBase64 {
			n++
		}
	}
	return n
}

func rawOf(rows []differentialRawChunk) [][]byte {
	out := make([][]byte, len(rows))
	for i, r := range rows {
		out[i] = r.Raw
	}
	return out
}

// compareGRPCWebStart checks a GRPCStart row's structured head against d.
func compareGRPCWebStart(dir string, r differentialRawChunk, d grpcWebDirWant) []DifferentialMismatch {
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: "recorded " + dir + " GRPCStart: " + fmt.Sprintf(format, args...)})
		}
	}
	addIf(r.Method != d.Method, "method = %q, want %q", r.Method, d.Method)
	addIf(r.URL != d.URL, "url = %q, want %q", r.URL, d.URL)
	addIf(r.StatusCode != d.StatusCode, "status_code = %d, want %d", r.StatusCode, d.StatusCode)
	addIf(r.Metadata["grpc_content_type"] != d.ContentType, "grpc_content_type = %q, want %q", r.Metadata["grpc_content_type"], d.ContentType)
	addIf(!reflect.DeepEqual(nonEmptyHeaders(r.Headers), nonEmptyHeaders(d.Headers)), "headers = %v, want %v", r.Headers, d.Headers)
	return out
}

// compareGRPCWebControlHeaders checks that each direction's GRPCStart row
// records the source grpc-timeout / grpc-accept-encoding verbatim as
// grpc_timeout / grpc_accept_encoding, and records no such key when the
// source sent none (USK-1452). It is pure.
func compareGRPCWebControlHeaders(rows []differentialRawChunk, want grpcWebRecordingWant) []DifferentialMismatch {
	var out []DifferentialMismatch
	for _, side := range []struct {
		dir string
		d   grpcWebDirWant
	}{{"send", want.Request}, {"receive", want.Response}} {
		var starts []differentialRawChunk
		for _, r := range rows {
			if r.Direction == side.dir && (r.WireLevel == "" || r.WireLevel == "semantic") && r.Metadata["grpc_event"] == "start" {
				starts = append(starts, r)
			}
		}
		if len(starts) != 1 {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf("recorded %s: %d GRPCStart rows, want 1", side.dir, len(starts))})
			continue
		}
		out = append(out, compareGRPCControlHeaderKeys("recorded "+side.dir+" GRPCStart", starts[0].Metadata, side.d.Timeout, side.d.AcceptEncoding)...)
	}
	return out
}

// compareGRPCControlHeaderKeys checks a GRPCStart row's grpc_timeout and
// grpc_accept_encoding metadata against the source values verbatim (empty
// means the source sent none, so the key must be absent). USK-1452.
func compareGRPCControlHeaderKeys(at string, md map[string]string, timeout, acceptEncoding string) []DifferentialMismatch {
	var out []DifferentialMismatch
	for _, kv := range [][2]string{{"grpc_timeout", timeout}, {"grpc_accept_encoding", acceptEncoding}} {
		got, has := md[kv[0]]
		switch {
		case kv[1] == "" && has:
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf("%s: %s = %q, but the source sent no such header", at, kv[0], got)})
		case kv[1] != "" && (!has || got != kv[1]):
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: fmt.Sprintf("%s: %s = %q (present %v), want %q (the wire value)", at, kv[0], got, has, kv[1])})
		}
	}
	return out
}

func nonEmptyHeaders(h map[string][]string) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	return h
}

// checkGRPCWebEnd checks dir's GRPCEnd row and returns the trailer frame
// it carries (response side), or nil.
func checkGRPCWebEnd(dir string, r differentialRawChunk, text bool) (*GRPCLPM, []DifferentialMismatch) {
	var out []DifferentialMismatch
	addIf := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, DifferentialMismatch{Invariant: "(iii)", Detail: "recorded " + dir + " GRPCEnd: " + fmt.Sprintf(format, args...)})
		}
	}
	if dir == "send" {
		addIf(len(r.Raw) != 0, "the request flush sentinel carries %d raw bytes, want none", len(r.Raw))
		addIf(r.Metadata["grpc_status"] != "0", "grpc_status = %q, want \"0\" (the synthesized flush sentinel)", r.Metadata["grpc_status"])
		return nil, out
	}
	addIf(!r.HasRaw || len(r.Raw) == 0, "no raw trailer frame recorded")
	raw := r.Raw
	if text && len(raw) > 0 {
		bin, err := base64.StdEncoding.Strict().DecodeString(string(raw))
		addIf(err != nil, "raw_bytes is not canonical base64: %v", err)
		raw = bin
	}
	if len(raw) == 0 {
		return nil, out
	}
	one, err := parseGRPCLPMs(raw)
	if err != nil || len(one) != 1 || one[0].Flag != grpcWebTrailerFlag {
		addIf(true, "raw_bytes is not exactly one trailer frame (%d frames, err %v)", len(one), err)
		if len(one) == 0 {
			return nil, out
		}
	}
	tr := one[0]
	status, message := grpcWebTrailerFields(tr.Payload)
	if n, err := strconv.ParseUint(strings.TrimSpace(status), 10, 32); err == nil {
		addIf(r.Metadata["grpc_status"] != strconv.FormatUint(n, 10), "grpc_status = %q, want %q (the trailer frame's grpc-status)", r.Metadata["grpc_status"], strconv.FormatUint(n, 10))
	}
	if message != "" && isPlainASCII(message) {
		addIf(r.Metadata["grpc_message"] != message, "grpc_message = %q, want %q", r.Metadata["grpc_message"], message)
	}
	return &tr, out
}

// grpcWebTrailerFields returns the grpc-status and grpc-message values of
// a trailer frame payload (CRLF-separated "name: value" lines).
func grpcWebTrailerFields(payload []byte) (status, message string) {
	for _, line := range strings.Split(string(payload), "\r\n") {
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(name) {
		case "grpc-status":
			status = strings.TrimLeft(val, " ")
		case "grpc-message":
			message = strings.TrimLeft(val, " ")
		}
	}
	return status, message
}

// isPlainASCII reports whether s is printable ASCII without '%', so the
// recorded grpc_message (percent-decoded) equals the wire value.
func isPlainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e || s[i] == '%' {
			return false
		}
	}
	return true
}
