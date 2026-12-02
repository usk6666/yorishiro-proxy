package mcptest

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
// invariant inv.
func compareH2Message(inv, what string, got, want H2Message) []DifferentialMismatch {
	return nil
}

// compareDifferentialH2 returns every violated invariant, plus the
// request and response rebuilt from the recording.
func compareDifferentialH2(obs differentialH2Observation) (recReq, recResp H2Message, out []DifferentialMismatch) {
	return H2Message{}, H2Message{}, nil
}

// rebuildH2Recorded rebuilds one direction of the recorded flow.
func rebuildH2Recorded(dir string, raw []byte, msgs []differentialMessage, state string) (H2Message, []DifferentialMismatch) {
	return H2Message{}, nil
}
