package connector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
)

// Own-listener dial guard (USK-1540).
//
// A plain-HTTP forward request or a listener h2c connection names its own
// upstream (absolute-form URI, Host, :authority). When that upstream is
// the listener that accepted the connection, dialing it makes the proxy
// connect to itself, which forwards to itself again, until the listener's
// connection cap is exhausted. The guard refuses such a dial before
// connect(2), comparing the resolved ip:port against the accepting
// listener's bound address.
//
// Only the two forward entry points opt in (contextWithOwnListenerGuard):
// the plain-HTTP forward, including its keep-alive switches and redials,
// and listener h2c. CONNECT, SOCKS5, tcp_forwards and transparent
// connections name their target out of band and are not guarded; a
// request inside such a tunnel that comes back to the listener arrives as
// a new forward connection and is refused there. Through an upstream
// proxy the guarded socket is the one to the proxy, so only an upstream
// proxy that is the listener itself is refused.

// OwnListenerFailureReason is the FailureReason of the Stream recorded for
// a forward whose upstream is the accepting listener itself.
const OwnListenerFailureReason = "upstream_is_own_listener"

// ownListenerResponseBody is the body of the 502 answering such a forward.
const ownListenerResponseBody = "yorishiro-proxy: target is this proxy's own listener"

// dialFailureDetail is the 502 body for a failed upstream dial: the
// own-listener text when the guard refused it, fallback otherwise.
func dialFailureDetail(err error, fallback string) string {
	if errors.Is(err, ErrDialOwnListener) {
		return ownListenerResponseBody
	}
	return fallback
}

// ownListenerError is the error type of ErrDialOwnListener.
type ownListenerError struct{}

func (*ownListenerError) Error() string { return "connector: target is this proxy's own listener" }

// FailureReason names the recorded Stream's failure reason.
func (*ownListenerError) FailureReason() string { return OwnListenerFailureReason }

// ErrDialOwnListener is returned (wrapped) by a guarded dial whose
// resolved destination is the accepting listener's own address.
var ErrDialOwnListener error = &ownListenerError{}

// ContextWithListenerAddr returns ctx carrying the accepting listener's
// bound address (net.Listener.Addr). FullListener sets it for every
// connection; by itself it changes nothing.
func ContextWithListenerAddr(ctx context.Context, addr net.Addr) context.Context {
	return context.WithValue(ctx, listenerAddrCtxKey{}, addr)
}

// ListenerAddrFromContext returns the address stored by
// ContextWithListenerAddr, or nil.
func ListenerAddrFromContext(ctx context.Context) net.Addr {
	if a, ok := ctx.Value(listenerAddrCtxKey{}).(net.Addr); ok {
		return a
	}
	return nil
}

type listenerAddrCtxKey struct{}

type ownListenerGuardCtxKey struct{}

// contextWithOwnListenerGuard opts the dials made with ctx into the
// own-listener guard. Without a listener address on ctx the guard has
// nothing to compare and does nothing.
func contextWithOwnListenerGuard(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownListenerGuardCtxKey{}, true)
}

// guardedListenerAddr returns the accepting listener's address as an
// AddrPort when ctx opted into the guard and carries one.
func guardedListenerAddr(ctx context.Context) (netip.AddrPort, bool) {
	if on, _ := ctx.Value(ownListenerGuardCtxKey{}).(bool); !on {
		return netip.AddrPort{}, false
	}
	switch a := ListenerAddrFromContext(ctx).(type) {
	case *net.TCPAddr:
		ap := a.AddrPort()
		return ap, ap.IsValid()
	case nil:
		return netip.AddrPort{}, false
	default:
		ap, err := netip.ParseAddrPort(a.String())
		return ap, err == nil
	}
}

// dialTCPGuarded dials network/addr with d. When guardCtx opted into the
// own-listener guard, every address the dial tries is checked before
// connect(2) and the accepting listener's own address is refused with
// ErrDialOwnListener. A name may resolve to several addresses and the
// dialer reports the first failure, so a refusal of any of them is
// remembered and named in the error when the dial fails overall; if
// another address connects, the dial succeeds.
func dialTCPGuarded(guardCtx, ctx context.Context, d *net.Dialer, network, addr string) (net.Conn, error) {
	bind, ok := guardedListenerAddr(guardCtx)
	if !ok {
		return d.DialContext(ctx, network, addr)
	}
	var hit atomic.Bool
	gd := *d
	inner := d.ControlContext
	gd.ControlContext = func(cctx context.Context, network, address string, c syscall.RawConn) error {
		if dst, err := netip.ParseAddrPort(address); err == nil && isOwnListenerAddr(bind, dst, localInterfaceAddrs) {
			hit.Store(true)
			return ErrDialOwnListener
		}
		if inner != nil {
			return inner(cctx, network, address, c)
		}
		return nil
	}
	conn, err := gd.DialContext(ctx, network, addr)
	if err != nil && hit.Load() && !errors.Is(err, ErrDialOwnListener) {
		err = fmt.Errorf("%w: %w", ErrDialOwnListener, err)
	}
	return conn, err
}

// localInterfaceAddrs lists the host's interface addresses, read at each
// call (interfaces change; the path is cold). An error yields none.
func localInterfaceAddrs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if na, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, na.Unmap())
		}
	}
	return out
}

// isOwnListenerAddr reports whether dst is the listener bound at bind.
// localAddrs lists the host's interface addresses; it is consulted only
// for an unspecified bind.
//
// The ports must be equal. A destination of 0.0.0.0 or :: is the
// loopback address of its family, where Linux connects it. A specific
// bind matches only its own address. 0.0.0.0 is an IPv4-only bind
// (ListenTCP uses tcp4 for it) and matches IPv4 loopback and local
// addresses; :: is dual-stack and matches loopback and local addresses
// of either family. Zones and IPv4-mapped forms are ignored.
func isOwnListenerAddr(bind, dst netip.AddrPort, localAddrs func() []netip.Addr) bool {
	if bind.Port() != dst.Port() {
		return false
	}
	b := bind.Addr().Unmap().WithZone("")
	d := dst.Addr().Unmap().WithZone("")
	if d.IsUnspecified() {
		if d.Is4() {
			d = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		} else {
			d = netip.IPv6Loopback()
		}
	}
	if !b.IsUnspecified() {
		return b == d
	}
	if b.Is4() && !d.Is4() {
		return false
	}
	if d.IsLoopback() {
		return true
	}
	if localAddrs == nil {
		return false
	}
	for _, a := range localAddrs() {
		if a.Unmap().WithZone("") == d {
			return true
		}
	}
	return false
}
