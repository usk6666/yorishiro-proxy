package mcptest

// Reference model of a Server-Sent Events stream for the SSE
// differential oracle (USK-1433). Scaffolding only: not implemented yet.

type differentialSSEEvent struct {
	Event string
	Data  string
	ID    string
	Retry string
}

type differentialSSEBlock struct {
	Raw   []byte
	Event *differentialSSEEvent
}

func parseDifferentialSSE(stream []byte) (blocks []differentialSSEBlock, rest []byte) {
	return nil, nil
}

func differentialSSEEmissions(blocks []differentialSSEBlock) (events []differentialSSEEvent, raw []byte) {
	return nil, nil
}
