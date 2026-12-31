package connector

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"
)

// Server-speaks-first services inside CONNECT / SOCKS5 tunnels (USK-1533).
//
// A tunnel's route used to be picked from the client's first bytes alone,
// so a service whose server speaks first (SMTP, FTP, POP3, IMAP, SSH, and
// their implicit-TLS variants) never got its greeting: the proxy waited
// for a client that was itself waiting. The rules below let whichever
// side speaks first pick the route, without changing anything for a
// client that speaks at once:
//
//   - Plaintext: the client gets innerClientFirstWait to speak. If it
//     does, its bytes are classified as before (one upstream dial, after
//     the first byte). If it stays silent, the upstream is dialed early
//     and both sides are raced for their first byte within the request
//     timeout: upstream first → bytechunk; client first → the usual
//     classification, reusing the early connection (TLS closes it and the
//     MITM path dials again — two upstream connections, by design).
//   - TLS whose client negotiated no ALPN: after both handshakes the
//     decrypted streams are raced the same way (no innerClientFirstWait
//     phase): upstream first, or client first with bytes that are not an
//     HTTP/1.x request line → bytechunk; a request line (any method
//     token, see classifyTunnelNoALPNClientBytes) → http1.
//
// Both silent until the deadline keeps today's routing (close for
// plaintext, http1 for TLS): a timeout alone never makes a relay raw.

// innerClientFirstWait is how long a plaintext tunnel waits for the client
// to speak before it dials the upstream early to see whether the server
// speaks first. Not configurable: it only has to cover a client that is
// about to speak, and it delays nothing else.
const innerClientFirstWait = 300 * time.Millisecond

// firstSpeaker is the outcome of raceFirstSpeaker.
type firstSpeaker int

const (
	// speakerNone: neither side sent a byte before the deadline (or ctx
	// was cancelled).
	speakerNone firstSpeaker = iota
	// speakerClient: the client sent a byte (preferred when both did).
	speakerClient
	// speakerUpstream: the upstream sent a byte and the client none.
	speakerUpstream
	// speakerClientGone: the client closed or failed without a byte.
	speakerClientGone
)

func (s firstSpeaker) String() string {
	switch s {
	case speakerClient:
		return "client"
	case speakerUpstream:
		return "upstream"
	case speakerClientGone:
		return "client_gone"
	default:
		return "none"
	}
}

// raceFirstSpeaker waits until client or upstream has a byte buffered,
// until deadline (zero: none), or until ctx is cancelled. It never writes
// and never consumes: the bytes stay in each PeekConn's buffer.
//
// One goroutine per side runs Peek(1) under a read deadline. A side that
// returns a byte ends the race by moving the other side's deadline to
// now; a client that closes or fails without a byte ends it too. An
// upstream that closes without a byte is not a first speaker: the race
// keeps waiting for the client. ctx cancellation moves both deadlines
// into the past. Both goroutines are joined and both deadlines cleared
// before raceFirstSpeaker returns.
func raceFirstSpeaker(ctx context.Context, client, upstream *PeekConn, deadline time.Time) firstSpeaker {
	if client.Buffered() > 0 {
		return speakerClient
	}
	if upstream.Buffered() > 0 {
		return speakerUpstream
	}
	_ = client.SetReadDeadline(deadline)
	_ = upstream.SetReadDeadline(deadline)

	past := time.Unix(1, 0)
	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		defer close(cancelDone)
		_ = client.SetReadDeadline(past)
		_ = upstream.SetReadDeadline(past)
	})

	var (
		wg        sync.WaitGroup
		clientErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, clientErr = client.Peek(1)
		// Got a byte, or the client is gone: either way the race is
		// over. A timeout means the deadline (or ctx) already ended it.
		if !isTimeout(clientErr) {
			_ = upstream.SetReadDeadline(past)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := upstream.Peek(1); err == nil {
			_ = client.SetReadDeadline(past)
		}
	}()
	wg.Wait()

	if !stopCancel() {
		// The cancel func started; wait for it so it cannot move a
		// deadline after the reset below.
		<-cancelDone
	}
	_ = client.SetReadDeadline(time.Time{})
	_ = upstream.SetReadDeadline(time.Time{})

	switch {
	case client.Buffered() > 0:
		return speakerClient
	case ctx.Err() != nil:
		return speakerNone
	case upstream.Buffered() > 0:
		return speakerUpstream
	case clientErr != nil && !isTimeout(clientErr):
		return speakerClientGone
	default:
		return speakerNone
	}
}

// isTimeout reports whether err is a read-deadline expiry.
func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// peekInnerClientFirst peeks the client's first inner bytes within wait.
// Unlike peekInnerProtocol it keeps the error, so the caller can tell a
// silent client (timeout) from one that closed (EOF / error).
func peekInnerClientFirst(pc *PeekConn, wait time.Duration) (InnerProtocolKind, []byte, error) {
	_ = pc.SetReadDeadline(time.Now().Add(wait))
	peek, err := pc.Peek(QuickPeekSize)
	_ = pc.SetReadDeadline(time.Time{})
	if len(peek) == 0 {
		return InnerUnknown, nil, err
	}
	peek = widenInnerPeek(pc, peek)
	return classifyInnerByte(peek), peek, nil
}

// widenInnerPeek returns up to PeekSize bytes already buffered in pc
// without blocking, or peek when nothing more is buffered.
func widenInnerPeek(pc *PeekConn, peek []byte) []byte {
	if buffered := pc.Buffered(); buffered > len(peek) {
		n := min(buffered, PeekSize)
		if wide, err := pc.Peek(n); err == nil && len(wide) > 0 {
			return wide
		}
	}
	return peek
}

// dispatchSilentClient handles a plaintext tunnel whose client sent
// nothing within innerClientFirstWait: dial the upstream now, race both
// sides for the first byte, and route by the winner. Returns true when the
// client spoke TLS (the caller runs the MITM path; the early upstream
// connection has been closed).
func dispatchSilentClient(
	ctx context.Context,
	pc *PeekConn,
	target string,
	cfg innerDispatchConfig,
	logger *slog.Logger,
) (handleAsTLS bool) {
	upstreamConn, err := dialPlainUpstream(ctx, target, cfg.BuildCfg)
	if err != nil {
		logger.Debug("inner early upstream dial failed",
			"target", target, "error", err)
		LogUpstreamProxyFailure(ctx, logger, cfg.BuildCfg, cfg.Via, err)
		remote := pc.RemoteAddr()
		_ = pc.Close()
		reportUpstreamDialFailure(ctx, cfg.OnUpstreamDialFailure, cfg.Via, target, remote,
			innerProtocolRaw.protocol, innerProtocolRaw.scheme, err)
		return false
	}
	up := NewPeekConn(upstreamConn)

	// The race window starts fresh: the request timeout bounds how long
	// the tunnel may stay idle once both legs exist.
	var deadline time.Time
	if d := resolveInnerPeekTimeout(cfg); d > 0 {
		deadline = time.Now().Add(d)
	}
	winner := raceFirstSpeaker(ctx, pc, up, deadline)
	logger.Debug("inner first speaker",
		"target", target, "first_speaker", winner.String())

	switch winner {
	case speakerUpstream:
		dispatchInnerBytechunk(ctx, pc, up, target, cfg, logger)
		return false
	case speakerClient:
		peek, _ := pc.Peek(QuickPeekSize)
		peek = widenInnerPeek(pc, peek)
		kind := classifyInnerByte(peek)
		logger.Debug("inner-byte peek classified",
			"target", target, "inner_kind", kind.String(), "peek_len", len(peek))
		if kind == InnerTLS {
			_ = up.Close()
			return true
		}
		routeInnerKind(ctx, pc, up, kind, target, cfg, logger)
		return false
	default:
		_ = up.Close()
		logger.Debug("inner tunnel silent on both sides; closing",
			"target", target, "first_speaker", winner.String())
		return false
	}
}

// contextKeyTunnelNoALPNRace marks a ctx whose TLS MITM runs inside a
// CONNECT / SOCKS5 tunnel, the only entry points whose no-ALPN TLS route
// is raced (USK-1533).
type contextKeyTunnelNoALPNRace struct{}

// contextWithTunnelNoALPNRace returns ctx marked for the no-ALPN race.
func contextWithTunnelNoALPNRace(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKeyTunnelNoALPNRace{}, true)
}

// tunnelNoALPNRace reports whether ctx was marked by
// contextWithTunnelNoALPNRace.
func tunnelNoALPNRace(ctx context.Context) bool {
	v, _ := ctx.Value(contextKeyTunnelNoALPNRace{}).(bool)
	return v
}

// raceTunnelNoALPNRoute picks the route of a CONNECT / SOCKS5 TLS MITM
// whose client negotiated no ALPN, from the decrypted streams. It wraps
// both conns in PeekConn (the returned conns must replace them) and races
// them within the client request-head bound: upstream first, or client
// first with anything but an HTTP/1.x request line → "bytechunk"; a
// request line or both silent → "http1" (the route before USK-1533). It
// never writes.
//
// The race and the http1 Layer's own request-head wait are separate: a
// client that stays silent is held for the race's request_timeout_ms and
// then for the http1 Layer's usual first-request wait.
func raceTunnelNoALPNRoute(
	ctx context.Context,
	clientTLSConn, upstreamConn net.Conn,
	cfg *BuildConfig,
	target, connID string,
) (route string, client, upstream net.Conn) {
	cpc := NewPeekConn(clientTLSConn)
	upc := NewPeekConn(upstreamConn)
	var deadline time.Time
	if d, ok := cfg.ClientRequestHeadDeadline(); ok {
		deadline = time.Now().Add(d)
	}
	winner := raceFirstSpeaker(ctx, cpc, upc, deadline)
	route = "http1"
	switch winner {
	case speakerUpstream:
		route = "bytechunk"
	case speakerClient:
		if peekClientRouteUntil(cpc, deadline) != TransparentRouteHTTP {
			route = "bytechunk"
		}
	}
	slog.Debug("connector: tunnel no-ALPN first speaker",
		"target", target, "conn_id", connID,
		"first_speaker", winner.String(), "route", route)
	return route, cpc, upc
}

// peekClientRouteUntil classifies the client's buffered first bytes with
// classifyTunnelNoALPNClientBytes, reading more until they decide or
// deadline (zero: none) passes. Bytes that never decide are
// TransparentRouteOpaque.
func peekClientRouteUntil(pc *PeekConn, deadline time.Time) TransparentRoute {
	_ = pc.SetReadDeadline(deadline)
	defer func() { _ = pc.SetReadDeadline(time.Time{}) }()
	for {
		n := pc.Buffered()
		if n > 0 {
			b, _ := pc.Peek(n)
			if route, ok := classifyTunnelNoALPNClientBytes(b, peekMore); ok {
				return route
			}
		}
		if _, err := pc.Peek(n + 1); err != nil {
			if b, _ := pc.Peek(pc.Buffered()); len(b) > 0 {
				if route, ok := classifyTunnelNoALPNClientBytes(b, peekTimedOut); ok {
					return route
				}
			}
			return TransparentRouteOpaque
		}
	}
}

// tunnelMethodTokenMax bounds the method token classifyTunnelNoALPNClientBytes
// accepts. It keeps the peek bounded: a longer token without SP decides
// opaque. Registered methods are far shorter (UPDATEREDIRECTREF is 17).
const tunnelMethodTokenMax = 32

// classifyTunnelNoALPNClientBytes classifies a CONNECT / SOCKS5 no-ALPN TLS
// client's first decrypted bytes. It differs from classifyTransparentBytes
// on purpose: any request-line-shaped prefix — an RFC 9110 token of up to
// tunnelMethodTokenMax characters (any case) followed by SP — is HTTP/1.x,
// as the http1 parser accepts any method and every such stream took the
// http1 route before USK-1533. A TLS record or the h2c preface keeps its
// classifyTransparentBytes route (not HTTP, so bytechunk). The transparent
// listener and plaintext CONNECT keep their own method lists.
func classifyTunnelNoALPNClientBytes(b []byte, _ peekEnd) (TransparentRoute, bool) {
	route, ok := classifyTransparentBytes(b)
	if !ok || route != TransparentRouteOpaque {
		return route, ok
	}
	for i, c := range b {
		switch {
		case c == ' ':
			if i == 0 {
				return TransparentRouteOpaque, true
			}
			return TransparentRouteHTTP, true
		case i >= tunnelMethodTokenMax || !isMethodTokenChar(c):
			return TransparentRouteOpaque, true
		}
	}
	return "", false
}

// isMethodTokenChar reports whether c is an RFC 9110 §5.6.2 tchar.
func isMethodTokenChar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}
