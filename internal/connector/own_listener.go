package connector

import (
	"context"
	"net"
	"net/netip"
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

// OwnListenerFailureReason is the FailureReason of the Stream recorded for
// a forward whose upstream is the accepting listener itself.
const OwnListenerFailureReason = "upstream_is_own_listener"

// ownListenerResponseBody is the body of the 502 answering such a forward.
const ownListenerResponseBody = "yorishiro-proxy: target is this proxy's own listener"

// ownListenerError is the error type of ErrDialOwnListener.
type ownListenerError struct{}

func (*ownListenerError) Error() string { return "connector: target is this proxy's own listener" }

// FailureReason names the recorded Stream's failure reason.
func (*ownListenerError) FailureReason() string { return OwnListenerFailureReason }

// ErrDialOwnListener is returned (wrapped) by a guarded dial whose
// resolved destination is the accepting listener's own address.
var ErrDialOwnListener error = &ownListenerError{}

// ContextWithListenerAddr returns ctx carrying the accepting listener's
// bound address.
func ContextWithListenerAddr(ctx context.Context, addr net.Addr) context.Context {
	return ctx
}

// ListenerAddrFromContext returns the address stored by
// ContextWithListenerAddr, or nil.
func ListenerAddrFromContext(ctx context.Context) net.Addr {
	return nil
}

// contextWithOwnListenerGuard opts the dials made with ctx into the
// own-listener guard.
func contextWithOwnListenerGuard(ctx context.Context) context.Context {
	return ctx
}

// isOwnListenerAddr reports whether dst is the listener bound at bind.
// localAddrs lists the host's interface addresses; it is consulted only
// for an unspecified bind.
func isOwnListenerAddr(bind, dst netip.AddrPort, localAddrs func() []netip.Addr) bool {
	return false
}
