package mcptest

// DifferentialHTTP1Case is one upstream response of the diverse corpus.
type DifferentialHTTP1Case struct {
	Name       string
	Response   []byte
	SkipResend string
}

// DifferentialHTTP1Corpus returns the diverse upstream response corpus.
func DifferentialHTTP1Corpus() []DifferentialHTTP1Case {
	return nil
}

// Spec returns the differential spec for c.
func (c DifferentialHTTP1Case) Spec() DifferentialHTTP1Spec {
	return DifferentialHTTP1Spec{}
}
