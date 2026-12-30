package testutil

import (
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
)

// The port is held: a bind that does not opt in to sharing it with
// SO_REUSEADDR is refused, and so is a dial while nobody listens.
func TestReservePort_HoldsThePort(t *testing.T) {
	t.Parallel()
	port := ReservePort(t)

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer syscall.Close(fd)
	err = syscall.Bind(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}})
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Errorf("bind to the reserved port without SO_REUSEADDR: err = %v, want EADDRINUSE", err)
	}

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err == nil {
		_ = conn.Close()
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("dial the reserved port: err = %v, want ECONNREFUSED", err)
	}
}

// The code under test can listen on the port, and again after closing it.
// The reservation must not hide a listener that was left open: a second
// one on the same port still fails.
func TestReservePort_ListenCloseListen(t *testing.T) {
	t.Parallel()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ReservePort(t)))

	for i := range 2 {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("listen #%d on the reserved port: %v", i+1, err)
		}
		if second, err := net.Listen("tcp", addr); err == nil {
			_ = second.Close()
			t.Errorf("listen #%d: a second listener on %s succeeded, want EADDRINUSE", i+1, addr)
		} else if !errors.Is(err, syscall.EADDRINUSE) {
			t.Errorf("listen #%d: second listener err = %v, want EADDRINUSE", i+1, err)
		}
		if err := ln.Close(); err != nil {
			t.Fatalf("close #%d: %v", i+1, err)
		}
	}
}
