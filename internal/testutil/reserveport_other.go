//go:build !linux

package testutil

import (
	"net"
	"testing"
)

// ReservePort returns a 127.0.0.1 TCP port that was free a moment ago. Only
// Linux can hold a port in a way that still lets the code under test listen
// on it (see reserveport_linux.go), so here another process may take the
// port before the test uses it.
func ReservePort(t testing.TB) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
