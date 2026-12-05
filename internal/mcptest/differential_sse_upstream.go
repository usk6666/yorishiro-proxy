package mcptest

import (
	"errors"
	"testing"
	"time"
)

// Scaffolding only (USK-1433): not implemented yet.

type differentialSSEUpstream struct{}

func startDifferentialSSEUpstream(t *testing.T, response []byte, maxWrite int, holdOpen bool, timeout time.Duration) *differentialSSEUpstream {
	return &differentialSSEUpstream{}
}

func (u *differentialSSEUpstream) addr() string { return "127.0.0.1:1" }

func (u *differentialSSEUpstream) release() {}

func (u *differentialSSEUpstream) wait(d time.Duration) (request, wrote []byte, err error) {
	return nil, nil, nil
}

func (u *differentialSSEUpstream) acceptCount() int { return 0 }

func frameDifferentialSSEChunked(body []byte, sizes []int, ext, trailers string) []byte {
	return nil
}

func dechunkDifferentialSSE(b []byte) (data []byte, n int, complete bool, err error) {
	return nil, 0, false, nil
}

func runDifferentialSSEClient(proxyAddr, target string, chunked bool, d time.Duration) ([]byte, error) {
	return nil, errors.New("not implemented")
}
