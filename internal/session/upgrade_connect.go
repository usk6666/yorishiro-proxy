package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/bytechunk"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// runUpgradeConnect turns an HTTP/1.x exchange whose CONNECT an upstream
// proxy answered 2xx into a byte tunnel (USK-1504, RFC 9110 §9.3.6). It
// is the WebSocket swap (runUpgradeWS) with bytechunk Layers: detach both
// HTTP/1 Layers — the client's buffered remainder and the upstream's
// bytes after the 2xx head stay in their readers — install a bytechunk
// Layer on each leg and relay through RunRawRelaySession, which checks
// the raw-relay admission gate before the first byte and reads both
// directions at once, so a server-first protocol's first bytes reach a
// silent client.
//
// The tunnel is recorded on the CONNECT's StreamID with Sequences from 2
// (0 and 1 are the CONNECT and its 2xx); RecordStep retags the Stream
// from http to raw on the first chunk.
func runUpgradeConnect(
	ctx context.Context,
	stack *connector.ConnectionStack,
	p *pipeline.Pipeline,
	userOpt SessionOptions,
	upstreamCh layer.Channel,
	connectReq *envelope.Envelope,
	connectResp envelope.EnvelopeContext,
) error {
	clientHTTP, ok := stack.ClientTopmost().(*http1.Layer)
	if !ok {
		return fmt.Errorf("session: CONNECT tunnel requires *http1.Layer client topmost, got %T", stack.ClientTopmost())
	}
	upstreamHTTP, ok := stack.UpstreamTopmost().(*http1.Layer)
	if !ok {
		return fmt.Errorf("session: CONNECT tunnel requires *http1.Layer upstream topmost, got %T", stack.UpstreamTopmost())
	}

	clientConn, err := detachedNetConn(clientHTTP)
	if err != nil {
		return fmt.Errorf("session: detach client http1: %w", err)
	}
	upConn, err := detachedNetConn(upstreamHTTP)
	if err != nil {
		return fmt.Errorf("session: detach upstream http1: %w", err)
	}
	// DetachStream transferred conn ownership; Close only marks the old
	// Layers' Channels terminated.
	_ = clientHTTP.Close()
	_ = upstreamHTTP.Close()
	// The HTTP/1 Layers may have left an idle or interrupt deadline on
	// the conns; the tunnel has its own lifetime.
	_ = clientConn.SetDeadline(time.Time{})
	_ = upConn.SetDeadline(time.Time{})

	streamID := upstreamCh.StreamID()
	var reqCtx envelope.EnvelopeContext
	if connectReq != nil {
		if connectReq.StreamID != "" {
			streamID = connectReq.StreamID
		}
		reqCtx = connectReq.Context
	}
	clientCtx := envelope.EnvelopeContext{
		ConnID:     reqCtx.ConnID,
		ClientAddr: reqCtx.ClientAddr,
		TargetHost: reqCtx.TargetHost,
		TLS:        reqCtx.TLS,
	}
	upCtx := envelope.EnvelopeContext{
		ConnID:     reqCtx.ConnID,
		ClientAddr: reqCtx.ClientAddr,
		TargetHost: reqCtx.TargetHost,
		TLS:        connectResp.TLS,
	}
	clientRaw := bytechunk.New(clientConn, streamID, envelope.Send,
		bytechunk.WithEnvelopeContext(clientCtx),
		bytechunk.WithInitialSequence(2),
		bytechunk.WithStateReleaser(userOpt.StateReleaser),
	)
	upstreamRaw := bytechunk.New(upConn, streamID, envelope.Receive,
		bytechunk.WithEnvelopeContext(connector.WithUpstreamPeer(upCtx, upConn)),
		bytechunk.WithInitialSequence(2),
	)
	stack.ReplaceClientTop(clientRaw)
	stack.ReplaceUpstreamTop(upstreamRaw)

	slog.Debug("session: CONNECT tunnel swapped to raw relay",
		"phase", "runUpgradeConnect", "streamID", streamID, "target", reqCtx.ConnectAuthority)

	// The relay session is a fresh one on the swapped stack.
	userOpt.preDialed = nil
	userOpt.onClientEnd = nil
	// The tunnel reaches the CONNECT's target as well as the proxy the
	// gate admitted: the raw-relay gate attaches the target's check to
	// the live connection so a policy change re-judges both (USK-1513).
	userOpt.tunnelTarget = reqCtx.ConnectAuthority
	userOpt.tunnelCheck = p.ConnectTunnelAdmit(ctx, connectReq)
	return RunRawRelaySession(ctx, stack, p, userOpt)
}

// detachedNetConn detaches l and returns its connection reading through
// the Layer's replay reader (bytes already buffered or captured past the
// last HTTP message come first).
func detachedNetConn(l *http1.Layer) (net.Conn, error) {
	r, w, _, err := l.DetachStream()
	if err != nil {
		return nil, err
	}
	conn, ok := w.(net.Conn)
	if !ok {
		return nil, fmt.Errorf("detached writer is %T, not a net.Conn", w)
	}
	return &replayConn{Conn: conn, r: r}, nil
}

// replayConn is a net.Conn whose reads come from r (the detached HTTP/1
// reader, which ends in conn) and everything else from conn. CloseWrite
// is forwarded so a half-close relays as one.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite half-closes the underlying connection when it supports it.
func (c *replayConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("session: connection does not support CloseWrite")
}

// RunRawRelaySession runs the pre-dialed session for a [bytechunk →
// bytechunk] raw relay and then releases the client Layer's plugin scopes
// once more (USK-1083 review S-2). The client Layer releases them on its
// first Close, but when the ctx-cancel watcher makes that Close, a
// PluginStep dispatch already in flight re-creates the (ConnID, client
// StreamID) scope, and the deferred stack.Close no longer reaches the
// Layers. Once RunPreDialedStackSession has returned no session goroutine
// can dispatch again, so this release is the last one.
//
// The client Layer is captured before the session runs: stack.Close
// clears the stack's Layer list, so ClientTopmost is nil afterwards.
//
// Before relaying anything it refuses a relay the target scope does not
// admit for raw bytes (RefuseRawRelay, USK-1130 review S-1). Used by the
// proxybuild raw relay routes and by the CONNECT tunnel swap (USK-1504).
func RunRawRelaySession(ctx context.Context, stack *connector.ConnectionStack, p *pipeline.Pipeline, opts SessionOptions) error {
	clientRaw, _ := stack.ClientTopmost().(*bytechunk.Layer)
	if clientRaw != nil && RefuseRawRelay(ctx, clientRaw.EnvelopeContext(), p, opts) {
		clientRaw.ReleaseState()
		return nil
	}
	// USK-1302: a raw relay has no lazy dial, so the upstream socket's
	// peer is recorded when the session ends — a Stream whose upstream
	// sent nothing gets it there; when upstream did send, the Receive
	// projection already wrote the same value and this is write-free.
	// Captured now: stack.Close clears the stack's Layer list.
	if upstreamRaw, ok := stack.UpstreamTopmost().(*bytechunk.Layer); ok {
		onComplete := opts.OnComplete
		opts.OnComplete = func(cbCtx context.Context, streamID string, err error) {
			p.RecordUpstreamPeer(cbCtx, streamID, upstreamRaw.EnvelopeContext())
			if onComplete != nil {
				onComplete(cbCtx, streamID, err)
			}
		}
	}
	err := RunPreDialedStackSession(ctx, stack, p, opts)
	if clientRaw != nil {
		clientRaw.ReleaseState()
	}
	return err
}

// RefuseRawRelay reports whether a raw relay must be refused before its
// first byte is relayed (USK-1130 review S-1). The connection gates admit
// a host that only a path-scoped allow names provisionally on routes that
// may still carry HTTP (tcp_forwards auto, CONNECT / SOCKS5 inner peek,
// TLS MITM, an HTTP/1 CONNECT relayed to an upstream proxy); a route that
// resolved to raw bytes never yields a request path, so U1(a)'s strict
// rule applies once the route is known:
//
//   - the admitting gate's check re-run strictly, with the gate's own
//     scheme (connector.LiveConnHandle.ResolveOpaque). It also marks the
//     live connection resolved, before the check and so before the relay
//     starts, so every later policy-change re-evaluation (Reconcile /
//     Settle) is strict too and narrowing the scope to a path-scoped
//     allow cuts the relay (USK-1283);
//   - for a CONNECT tunnel (USK-1513), the tunnel target's check
//     (SessionOptions.tunnelCheck), attached to the live connection the
//     same way so every later re-evaluation judges the tunnel target too
//     (LiveConnHandle.ResolveOpaqueWith);
//   - HostScopeStep's verdict on the first client chunk, evaluated now
//     rather than when the client first writes (Pipeline.AdmitsRawRelay),
//     since a server-first upstream would otherwise reach a silent client.
//
// A refusal is recorded as a payload-free audit Stream (blocked_by
// target_scope) through the session's OnPipelineDrop hook; the caller
// returns without relaying and its deferred stack.Close drops both legs.
func RefuseRawRelay(ctx context.Context, envCtx envelope.EnvelopeContext, p *pipeline.Pipeline, opts SessionOptions) bool {
	allowed, reason := connector.LiveConnFromContext(ctx).ResolveOpaqueWith(opts.tunnelTarget, opts.tunnelCheck)
	if allowed && p.AdmitsRawRelay(ctx, envCtx) {
		return false
	}
	if reason == "" {
		reason = "target scope does not admit a raw relay"
	}
	attrs := []any{"target", envCtx.TargetHost, "reason", reason}
	if opts.tunnelCheck != nil {
		attrs = append(attrs, "tunnel_target", opts.tunnelTarget)
	}
	connector.LoggerFromContext(ctx, slog.Default()).Info("raw relay target blocked by scope", attrs...)
	if opts.OnPipelineDrop != nil {
		opts.OnPipelineDrop(ctx, &envelope.Envelope{
			Direction: envelope.Send,
			Protocol:  envelope.ProtocolRaw,
			Context:   envCtx,
			Message:   &envelope.RawMessage{},
		}, pipeline.BlockedByTargetScope)
	}
	return true
}
