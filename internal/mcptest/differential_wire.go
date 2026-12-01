package mcptest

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
	Direction string
	WireLevel string
	RawBytes  []byte
}

func applyForwardTransforms(req []byte) []byte { return req }

func validateDifferentialHTTP1Spec(req, resp []byte) error { return nil }

func compareDifferentialHTTP1(obs differentialHTTP1Observation) []DifferentialMismatch {
	return nil
}
