package http2

// WriterDoneForTest exposes the channel closed when l's writer goroutine
// returns, for tests in package http2_test.
func WriterDoneForTest(l *Layer) <-chan struct{} { return l.writerDone }
