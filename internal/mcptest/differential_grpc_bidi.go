package mcptest

// DifferentialGRPCBidiStep is one step of an interleaved call.
type DifferentialGRPCBidiStep struct {
	RequestUnits, ResponseUnits int
}

func validateDifferentialGRPCBidiSpec(req, resp H2Message, steps []DifferentialGRPCBidiStep) error {
	return nil
}

func h2UnitsArrived(sent H2Message, units int, got H2Message) bool {
	return false
}
