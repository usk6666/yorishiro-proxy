package mcptest

import (
	"fmt"
	"testing"
)

// Differential oracle for Server-Sent Events over HTTP/1.1 (USK-1433).
// Scaffolding only: not implemented yet.

type DifferentialSSEFraming int

const (
	DifferentialSSEConnectionClose DifferentialSSEFraming = iota
	DifferentialSSEOpenEnded
	DifferentialSSEChunked
)

func (f DifferentialSSEFraming) String() string { return fmt.Sprintf("DifferentialSSEFraming(%d)", int(f)) }

type DifferentialSSESpec struct {
	Framing    DifferentialSSEFraming
	Body       []byte
	ChunkSizes []int
	ChunkExt   string
	Trailers   string
	MaxWrite   int
}

type DifferentialSSEResult struct {
	FlowID         string
	UpstreamWrote  []byte
	ClientReceived []byte
	EventRows      int
	ChunkRows      int
	WantEvents     int
	UpstreamConns  int
}

func (h *Harness) AssertDifferentialSSE(t *testing.T, proxyAddr string, spec DifferentialSSESpec) DifferentialSSEResult {
	t.Helper()
	return DifferentialSSEResult{}
}

func differentialSSEHead(f DifferentialSSEFraming) []byte {
	return []byte("HTTP/1.1 200 OK\r\nX-Stub: scaffolding\r\n\r\n")
}

func validateDifferentialSSESpec(spec DifferentialSSESpec) error { return nil }
