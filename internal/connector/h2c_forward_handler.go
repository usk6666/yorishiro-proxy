package connector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// h2cForwardVia labels the listener h2c path in logs and in the
// UpstreamDialFailure it reports.
const h2cForwardVia = "h2c-forward"

// h2cFirstChannelWait bounds how long the handler waits for the first
// stream's Channel after its HEADERS was decoded, and for the 502 to be
// written. The Channel is queued before its HEADERS block is decoded, so
// the wait only guards a Layer that shut down in between.
const h2cFirstChannelWait = 5 * time.Second

// h2cDialFailureBody is the body of the 502 answering the first stream when
// the upstream dial fails.
const h2cDialFailureBody = "yorishiro-proxy: upstream dial failed"

// H2CForwardHandlerConfig holds the dependencies of NewH2CForwardHandler.
type H2CForwardHandlerConfig struct {
	// BuildCfg supplies the body spill / size limits, plugin engine, H2
	// fingerprint, upstream proxy and client idle deadline of both Layers.
	// Nil uses a zero BuildConfig.
	BuildCfg *BuildConfig

	// OnHTTP2Stack receives the assembled stack (client ServerRole Layer +
	// upstream ClientRole Layer, both cleartext) and serves every stream.
	// Nil closes the stack immediately.
	OnHTTP2Stack OnHTTP2StackFunc

	// Scope validates the pinned target against policy rules, with the
	// plain-HTTP forward gate's check (forwardScopeCheck). Nil disables.
	Scope *TargetScope

	// RateLimiter checks the per-host rate limit once per connection,
	// keyed on the pinned target's host. Nil disables.
	RateLimiter *RateLimiter

	// LiveConns, when non-nil, tracks every admitted connection under its
	// pinned target so a policy change that no longer admits the target
	// closes it (USK-1160).
	LiveConns *LiveConns

	// OnGateRefusal is invoked after a connection the scope gate (or
	// LiveConns.Register's admission re-check) refused has been answered
	// 403, or one the rate-limit gate refused has been answered 429, on
	// its first stream (Via "h2c-forward"). Nil disables — the refusal is
	// only logged.
	OnGateRefusal OnGateRefusalFunc

	// OnUpstreamDialFailure records a connection whose upstream dial
	// failed (Via "h2c-forward"). Nil only logs.
	OnUpstreamDialFailure OnUpstreamDialFailureFunc

	// RequestTimeout, RequestTimeoutProvider and RequestTimeoutDisabled
	// bound the wait for the first HEADERS with the same tiers as the
	// plain-HTTP forward handler's request peek: disabled → no deadline,
	// then the provider, then the static value, then 30s.
	RequestTimeout         time.Duration
	RequestTimeoutProvider func() time.Duration
	RequestTimeoutDisabled func() bool

	// Logger for handler-level logging. Nil uses slog.Default().
	Logger *slog.Logger
}

// resolveH2CFirstHeadersTimeout returns the wait bound for the first
// HEADERS; zero means no deadline.
func resolveH2CFirstHeadersTimeout(cfg H2CForwardHandlerConfig) time.Duration {
	return resolveForwardPeekTimeout(HTTP1ForwardHandlerConfig{
		RequestTimeout:         cfg.RequestTimeout,
		RequestTimeoutProvider: cfg.RequestTimeoutProvider,
		RequestTimeoutDisabled: cfg.RequestTimeoutDisabled,
	})
}

// NewH2CForwardHandler returns the listener's handler for cleartext HTTP/2
// with prior knowledge (RFC 9113 §3.3): a connection that opens with the
// client preface instead of a CONNECT or a TLS ClientHello.
//
// The connection has no proxy-level target, so the handler learns it from
// the first stream:
//  1. Build the client ServerRole Layer; its SETTINGS go out at once.
//     ENABLE_CONNECT_PROTOCOL=1 is advertised (no upstream exists yet to
//     mirror).
//  2. Wait for the first peer HEADERS without consuming it
//     ([http2.Layer.FirstPeerHeaders]). Timeout, EOF or a reset first: log
//     at Debug, close (GOAWAY), record nothing.
//  3. Target = :authority, else the first host field, with port 80 by
//     default. No usable target (missing, invalid, userinfo, classic
//     CONNECT): RST_STREAM(PROTOCOL_ERROR) on the first stream, GOAWAY,
//     nothing recorded.
//  4. Stamp the target as TargetHost on every envelope and run the
//     plain-HTTP forward handler's entry gate on it (h2cAdmit): scope,
//     LiveConns registration, rate limit. A refusal answers the first
//     stream 403 or 429, reports a GateRefusal (Via "h2c-forward") and
//     closes (GOAWAY); nothing is dialed.
//  5. Dial the target as h2c prior knowledge. A failed dial answers the
//     first stream 502, reports an UpstreamDialFailure and closes.
//  6. Hand the stack to OnHTTP2Stack. Every stream of the connection goes
//     to this upstream whatever its :authority, which is relayed verbatim.
//     The target is pinned from the first stream regardless of :scheme;
//     the per-stream :scheme check lives in the OnHTTP2Stack callback.
func NewH2CForwardHandler(cfg H2CForwardHandlerConfig) HandlerFunc {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	bc := cfg.BuildCfg
	if bc == nil {
		bc = &BuildConfig{}
	}

	return func(ctx context.Context, pc *PeekConn) error {
		// Each stream names its own upstream: refuse dialing the listener
		// that accepted the connection, including the redials made under
		// this ctx (USK-1540).
		ctx = contextWithOwnListenerGuard(ctx)
		connLogger := LoggerFromContext(ctx, logger).With("via", h2cForwardVia)
		connID := ConnIDOrGenerate(ctx)

		clientLayer, err := http2.New(pc, connID+"/client", http2.ServerRole,
			clientH2ServerOptions(bc, "http", envelope.EnvelopeContext{ConnID: connID}, true)...)
		if err != nil {
			connLogger.Debug("h2c: client layer construction failed", "error", err)
			return nil
		}

		first, err := waitH2CFirstHeaders(ctx, clientLayer, resolveH2CFirstHeadersTimeout(cfg))
		if err != nil {
			connLogger.Debug("h2c: no first HEADERS", "error", err)
			_ = clientLayer.Close()
			return nil
		}

		target, terr := h2cPinTarget(first)
		if terr != nil {
			connLogger.Debug("h2c: first stream has no usable target", "error", terr)
			resetH2CFirstStream(ctx, clientLayer)
			_ = clientLayer.Close()
			return nil
		}
		connLogger = connLogger.With("target", target)
		clientLayer.SetTargetHost(target)

		ctx, release, admitted := h2cAdmit(ctx, cfg, clientLayer, pc.RemoteAddr(), target, connLogger)
		defer release()
		if !admitted {
			_ = clientLayer.Close()
			return nil
		}

		upstreamConn, derr := dialPlainUpstream(ctx, target, bc)
		if derr != nil {
			if errors.Is(derr, errUpstreamProxyRotation) {
				connLogger.Warn("h2c upstream proxy rotation failed; failing closed", "error", derr)
			} else {
				connLogger.Debug("h2c upstream dial failed", "error", derr)
				LogUpstreamProxyFailure(ctx, connLogger, bc, h2cForwardVia, derr)
			}
			answerH2CFirstStream(ctx, clientLayer, 502, dialFailureDetail(derr, h2cDialFailureBody))
			reportUpstreamDialFailure(ctx, cfg.OnUpstreamDialFailure, h2cForwardVia, target, pc.RemoteAddr(), innerProtocolHTTP.protocol, innerProtocolHTTP.scheme, derr)
			_ = clientLayer.Close()
			return nil
		}

		upstreamLayer, uerr := newPlainH2CUpstreamLayer(ctx, upstreamConn, connID, target, bc)
		if uerr != nil {
			connLogger.Warn("h2c stack build failed", "error", uerr)
			_ = clientLayer.Close()
			return nil
		}
		stack := NewConnectionStack(connID)
		stack.PushClient(clientLayer)
		stack.PushUpstream(upstreamLayer)
		connLogger.Debug("h2c stack built")

		// nil snapshots: no TLS handshake happened on either side
		// (RFC-001 §3.1).
		if cfg.OnHTTP2Stack != nil {
			cfg.OnHTTP2Stack(ctx, stack, upstreamLayer, nil, nil, target)
		}
		_ = stack.Close()
		return nil
	}
}

// waitH2CFirstHeaders waits up to timeout (zero: no deadline) for the first
// peer HEADERS on l.
func waitH2CFirstHeaders(ctx context.Context, l *http2.Layer, timeout time.Duration) (*envelope.Envelope, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return l.FirstPeerHeaders(ctx)
}

// h2cPinTarget resolves the upstream host:port from the first stream's
// HEADERS: :authority, else the first host field, port 80 by default.
// Userinfo is refused here rather than in validForwardTarget, whose other
// callers keep their own rules.
func h2cPinTarget(env *envelope.Envelope) (string, error) {
	evt, ok := env.Message.(*http2.H2HeadersEvent)
	if !ok {
		return "", fmt.Errorf("first message is %T, not HEADERS", env.Message)
	}
	if strings.EqualFold(evt.Method, "CONNECT") && evt.ConnectProtocol == "" {
		return "", errors.New("classic CONNECT cannot pin an upstream")
	}
	authority := evt.Authority
	if authority == "" {
		for _, kv := range evt.Headers {
			if strings.EqualFold(kv.Name, "host") {
				authority = kv.Value
				break
			}
		}
	}
	if authority == "" {
		return "", errors.New("no :authority and no host")
	}
	if strings.Contains(authority, "@") {
		return "", fmt.Errorf("authority %q carries userinfo", authority)
	}
	return validForwardTarget(JoinDefaultPort(authority, "80"))
}

// firstH2CChannel returns the first stream's Channel, or nil when the Layer
// yields none in time.
func firstH2CChannel(ctx context.Context, l *http2.Layer) layer.Channel {
	t := time.NewTimer(h2cFirstChannelWait)
	defer t.Stop()
	select {
	case ch, ok := <-l.Channels():
		if !ok {
			return nil
		}
		return ch
	case <-ctx.Done():
		return nil
	case <-t.C:
		return nil
	}
}

// resetH2CFirstStream resets the first stream with PROTOCOL_ERROR.
func resetH2CFirstStream(ctx context.Context, l *http2.Layer) {
	if ch := firstH2CChannel(ctx, l); ch != nil {
		if cc, ok := ch.(interface{ CloseWithCode(uint32) error }); ok {
			_ = cc.CloseWithCode(http2.ErrCodeProtocol)
		}
	}
}

// h2cScopeDenyBody is the body of the 403 answering the first stream of a
// connection whose pinned target the scope refused.
const h2cScopeDenyBody = "yorishiro-proxy: target blocked by scope"

// h2cAdmit runs the plain-HTTP forward handler's entry gate on the pinned
// target, in the same order: scope, LiveConns registration (whose
// admission re-check can still refuse), rate limit. One rate-limit token
// is spent per connection, never per stream. On admission it returns the
// registered ctx, which the dial and the OnHTTP2Stack session must use so
// a later policy change cuts the connection. On refusal the first stream
// has been answered and the refusal reported; the caller closes. The
// caller defers release either way.
//
// Only the target is checked here. Each stream's :authority and host are
// checked as name legs by the Pipeline's HTTPScopeStep, which the
// listener h2c session shares with every other HTTP route.
func h2cAdmit(ctx context.Context, cfg H2CForwardHandlerConfig, l *http2.Layer, remote net.Addr, target string, logger *slog.Logger) (context.Context, func(), bool) {
	noop := func() {}
	allowed, reason, splitErr := forwardScopeCheck(cfg.Scope, target)
	if splitErr != nil {
		// Unreachable: h2cPinTarget validated the target with the same
		// split. Fail closed without recording.
		logger.Debug("h2c: invalid target", "error", splitErr)
		resetH2CFirstStream(ctx, l)
		return ctx, noop, false
	}
	if !allowed {
		logger.Info("h2c target blocked by scope", "reason", reason)
		answerH2CFirstStream(ctx, l, 403, h2cScopeDenyBody)
		reportScopeRefusal(ctx, cfg.OnGateRefusal, h2cForwardVia, target, remote, nonEmptyScopeReason(reason))
		return ctx, noop, false
	}

	tctx, release, err := trackAdmitted(ctx, cfg.LiveConns, h2cForwardVia, target, func() (bool, string) {
		allowed, reason, _ := forwardScopeCheck(cfg.Scope, target)
		return allowed, reason
	}, nil, logger)
	if err != nil {
		answerH2CFirstStream(ctx, l, 403, h2cScopeDenyBody)
		reportScopeRefusal(ctx, cfg.OnGateRefusal, h2cForwardVia, target, remote, AdmissionRaceReason(err))
		return tctx, release, false
	}

	if cfg.RateLimiter != nil {
		host, _, _ := net.SplitHostPort(target)
		if denial := cfg.RateLimiter.Check(host); denial != nil {
			logger.Info("h2c target blocked by rate limit",
				"limit_type", denial.LimitType,
				"effective_rps", denial.EffectiveRPS)
			answerH2CFirstStream(tctx, l, 429, connectRateLimitDenyDetail)
			reportRateLimitRefusal(tctx, cfg.OnGateRefusal, h2cForwardVia, target, remote, denial)
			return tctx, release, false
		}
	}
	return tctx, release, true
}

// answerH2CFirstStream answers the first stream with status and a short
// text body (no trailing CRLF).
func answerH2CFirstStream(ctx context.Context, l *http2.Layer, status int, body string) {
	ch := firstH2CChannel(ctx, l)
	if ch == nil {
		return
	}
	sendCtx, cancel := context.WithTimeout(ctx, h2cFirstChannelWait)
	defer cancel()
	head := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message: &http2.H2HeadersEvent{
			Status: status,
			Headers: []envelope.KeyValue{
				{Name: "content-type", Value: "text/plain; charset=utf-8"},
			},
		},
	}
	if err := ch.Send(sendCtx, head); err != nil {
		return
	}
	_ = ch.Send(sendCtx, &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message: &http2.H2DataEvent{
			Payload:   []byte(body),
			EndStream: true,
		},
	})
}
