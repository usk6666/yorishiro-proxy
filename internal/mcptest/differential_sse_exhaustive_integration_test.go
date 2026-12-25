//go:build e2e && !e2e_smoke

package mcptest_test

// The SSE differential cases other than the smoke-tier
// representative, which stays in differential_sse_integration_test.go
// with the helpers these cases share. Everything here runs only in the
// full e2e tier (make test-e2e).

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// TestE2E_DifferentialSSE_ConnectionClose: "Connection: close" head, the
// body ends at the upstream's close.
func TestE2E_DifferentialSSE_ConnectionClose(t *testing.T) {
	runDiffSSECorpus(t, mcptest.DifferentialSSEConnectionClose, nil)
}

// TestE2E_DifferentialSSE_OpenEnded: an HTTP/1.1 head with no framing
// header at all; the body is read until close.
func TestE2E_DifferentialSSE_OpenEnded(t *testing.T) {
	runDiffSSECorpus(t, mcptest.DifferentialSSEOpenEnded, nil)
}

// TestE2E_DifferentialSSE_ChunkedExtensionsAndTrailers: the same corpus
// with a chunk extension on every size line (the last chunk's too) and a
// trailer section. Both reach the h1-chunk overlay verbatim; the client
// leg drops them (the only allowed difference).
func TestE2E_DifferentialSSE_ChunkedExtensionsAndTrailers(t *testing.T) {
	runDiffSSECorpus(t, mcptest.DifferentialSSEChunked, func(s *mcptest.DifferentialSSESpec) {
		s.ChunkExt = "name=\"quoted;value\""
		s.Trailers = "X-Checksum: abc\r\nx-trailer-two:  spaced \r\n"
	})
}
