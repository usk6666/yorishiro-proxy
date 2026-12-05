package mcptest

// Scaffolding only (USK-1433): not implemented yet.

type differentialSSEObservation struct {
	Chunked       bool
	Stream        []byte
	UpstreamHead  []byte
	UpstreamBody  []byte
	ClientHead    []byte
	ClientBody    []byte
	UpstreamErr   string
	ClientErr     string
	UpstreamConns int
	Recorded      differentialSSERecording
}

type differentialSSERecording struct {
	Protocol            string
	State               string
	HasOriginalRequest  bool
	HasOriginalResponse bool
	NewFlows            int
	Rows                []differentialRawChunk
}

func compareDifferentialSSE(obs differentialSSEObservation) []DifferentialMismatch {
	return nil
}
