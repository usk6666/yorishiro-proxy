package testutil

import (
	"syscall"
	"testing"
)

// ReservePort returns a free 127.0.0.1 TCP port that stays reserved until
// the test ends, for code under test that has to be told a port number and
// binds it later.
//
// The port is held by a socket bound with SO_REUSEADDR that never listens.
// While it is held, Linux does not hand the port out by itself, neither to
// a bind to port 0 nor as the source port of an outgoing connection, in any
// process. net.Listen also sets SO_REUSEADDR, so it can still listen on the
// port, close it and listen again; a second listener on it still fails with
// EADDRINUSE. While nobody listens, a dial to the port is refused.
func ReservePort(t testing.TB) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("reserve port: socket: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		t.Fatalf("reserve port: SO_REUSEADDR: %v", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatalf("reserve port: bind: %v", err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatalf("reserve port: getsockname: %v", err)
	}
	return sa.(*syscall.SockaddrInet4).Port
}
