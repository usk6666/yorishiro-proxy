package connector

// peekEnd tells a tunnel routing classifier whether more client bytes can
// still arrive.
type peekEnd int

const (
	// peekMore: more bytes may arrive; the classifier may stay undecided.
	peekMore peekEnd = iota
	// peekTimedOut: no more bytes will be waited for (deadline, EOF or
	// read error). The classifier must decide.
	peekTimedOut
	// peekWindowFull: the peek window is full. The classifier must decide.
	peekWindowFull
)

// requestTargetStarts are the request-target beginnings (ASCII
// case-insensitive) that make an unfinished first line HTTP/1.x.
var requestTargetStarts = []string{"/", "*", "http"}

// classifyTunnelRequestStart is not implemented yet.
func classifyTunnelRequestStart(b []byte, end peekEnd) (http1, decided bool) {
	return false, false
}

// classifyInnerBytes is not implemented yet.
func classifyInnerBytes(b []byte, end peekEnd) (InnerProtocolKind, bool) {
	return classifyInnerByte(b), true
}
