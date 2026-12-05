package mcptest

// differentialGRPCObservation is the input of compareDifferentialGRPC.
type differentialGRPCObservation struct {
	// Response is Spec.Response, what the upstream wrote.
	Response H2Message
	Result   DifferentialGRPCResult
	Recorded differentialGRPCRecording
}

// differentialGRPCRecording is what the oracle read back for the proxied
// call: the flow metadata and every message row with its raw bytes.
type differentialGRPCRecording struct {
	Protocol            string
	Scheme              string
	State               string
	HasOriginalRequest  bool
	HasOriginalResponse bool
	// Rows are every query(messages, wire_level=all) row, in any order,
	// with Raw from manage export_flows.
	Rows []differentialRawChunk
}

// differentialGRPCRebuilt is what compareDifferentialGRPC rebuilt from
// the recording.
type differentialGRPCRebuilt struct {
	Request, Response         H2Message
	RequestLPMs, ResponseLPMs []GRPCLPM
}

// compareDifferentialGRPC returns every violated invariant, plus the
// call rebuilt from the recording. Not implemented yet.
func compareDifferentialGRPC(obs differentialGRPCObservation) (differentialGRPCRebuilt, []DifferentialMismatch) {
	return differentialGRPCRebuilt{}, nil
}

// grpcEndsWithEmptyData reports whether m's END_STREAM rides an empty
// DATA frame after its last LPM.
func grpcEndsWithEmptyData(m H2Message) bool {
	return len(m.Trailers) == 0 && len(m.Data) > 0 && len(m.Data[len(m.Data)-1]) == 0
}

// compareGRPCLPMs reports every difference between two LPM lists. Not
// implemented yet.
func compareGRPCLPMs(inv, what string, got, want []GRPCLPM) []DifferentialMismatch {
	return nil
}
