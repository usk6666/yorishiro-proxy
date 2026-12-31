package connector

import (
	"context"
	"net"
)

// UpstreamDialFailureReason is the FailureReason of the Stream recorded for
// a plain (non-TLS) upstream dial that failed on the plain-HTTP forward,
// listener h2c, CONNECT / SOCKS5 inner plaintext or tcp_forwards path. The entry point is
// told apart by tags.via. It is not a policy refusal, so BlockedBy stays
// empty.
const UpstreamDialFailureReason = "upstream_dial_failed"

// UpstreamDialFailure describes a connection whose plain upstream dial
// failed before any Layer or Envelope existed. The client has already been
// answered (502, or the connection closed) when the callback runs.
type UpstreamDialFailure struct {
	// Via names the entry point: "http1-forward", "h2c-forward" (listener
	// h2c prior knowledge), "connect" or "socks5" (the LiveConns labels of
	// the same handlers).
	Via string
	// Target is the dial target host:port, verbatim.
	Target string
	// Host is Target's host (the literal target when it has no port).
	Host string
	// ClientAddr is the client's remote address.
	ClientAddr string
	// Protocol / Scheme are the recorded Stream's protocol family and
	// scheme: the protocol the client spoke ("http" / "http" for HTTP/1.x
	// and h2c, "raw" / "" for an opaque byte stream).
	Protocol string
	Scheme   string
	// Err is the dial error (or the upstream proxy rotation error that
	// prevented the dial), recorded verbatim in tags.error.
	Err error
}

// OnUpstreamDialFailureFunc is invoked once per connection whose plain
// upstream dial failed. Nil disables — the failure is only logged.
type OnUpstreamDialFailureFunc func(ctx context.Context, f UpstreamDialFailure)

// reportUpstreamDialFailure hands a failed plain upstream dial to fn. It is
// a no-op when fn is nil. clientAddr falls back to remote when ctx carries
// none.
func reportUpstreamDialFailure(ctx context.Context, fn OnUpstreamDialFailureFunc, via, target string, remote net.Addr, protocol, scheme string, err error) {
	if fn == nil {
		return
	}
	host, _, serr := net.SplitHostPort(target)
	if serr != nil {
		host = target
	}
	clientAddr := ClientAddrFromContext(ctx)
	if clientAddr == "" && remote != nil {
		clientAddr = remote.String()
	}
	fn(ctx, UpstreamDialFailure{
		Via:        via,
		Target:     target,
		Host:       host,
		ClientAddr: clientAddr,
		Protocol:   protocol,
		Scheme:     scheme,
		Err:        err,
	})
}
