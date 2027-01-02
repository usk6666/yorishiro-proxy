package connector

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// transparentH2CRequest is what the pre-dial gate of the h2c route reads
// from the first stream's HEADERS.
type transparentH2CRequest struct {
	// ok is false when no HEADERS arrived within the bound (or the client
	// went away first).
	ok         bool
	authority  string
	path       string
	hostValues []string
	// scopePath is path prepared once (NewScopePath), shared by every
	// name leg of the request and by the admission re-check. Nil when the
	// request was built without it; checkH2CNames then prepares path once
	// per call.
	scopePath *ScopePath
}

// preparedPath returns the request path prepared for scope checks.
func (r transparentH2CRequest) preparedPath() *ScopePath {
	if r.scopePath != nil {
		return r.scopePath
	}
	return NewScopePath(r.path)
}

// names returns the name values the request carries: :authority (when
// present), then every host field value — the names HTTPScopeStep binds
// for an HTTP/2 stream.
func (r transparentH2CRequest) names() []string {
	var out []string
	if r.authority != "" {
		out = append(out, r.authority)
	}
	return append(out, r.hostValues...)
}

// readTransparentH2CRequest waits up to bound (zero: no deadline) for the
// first peer HEADERS on l, without consuming it.
func readTransparentH2CRequest(ctx context.Context, l *http2.Layer, bound time.Duration) transparentH2CRequest {
	env, err := waitH2CFirstHeaders(ctx, l, bound)
	if err != nil {
		return transparentH2CRequest{}
	}
	evt, ok := env.Message.(*http2.H2HeadersEvent)
	if !ok {
		return transparentH2CRequest{}
	}
	path := RequestScopePath(evt.Method, evt.Path)
	return transparentH2CRequest{
		ok:         true,
		authority:  evt.Authority,
		path:       path,
		hostValues: envelope.HostHeaderValues(evt.Headers),
		scopePath:  NewScopePath(path),
	}
}

// checkH2CNames runs :authority and every host value of req through the
// name legs HTTPScopeStep applies to the stream. When the original
// destination is admitted on its own the legs are deny-only; otherwise
// the names must also match an allow rule. No name is looked up here.
// The path is prepared once for every leg (USK-1131).
func (h *TransparentHandler) checkH2CNames(dst netip.AddrPort, req transparentH2CRequest) (bool, string) {
	sp := req.preparedPath()
	if req.authority != "" {
		if ok, r := h.cfg.Scope.CheckAuthorityPrepared("http", req.authority, sp, dst.String()); !ok {
			return false, r
		}
	}
	for _, v := range req.hostValues {
		if ok, r := h.cfg.Scope.CheckHostHeaderPrepared("http", v, sp, dst.String()); !ok {
			return false, r
		}
	}
	return true, ""
}

// scopeH2CNames is the h2c route's name gate for a destination no allow
// rule admits: every name must pass as an allow leg, and there must be at
// least one.
func (h *TransparentHandler) scopeH2CNames(dst netip.AddrPort, req transparentH2CRequest) transparentVerdict {
	if len(req.names()) == 0 {
		return refuseScope("original destination not in the allow list and no :authority to admit it")
	}
	if ok, r := h.checkH2CNames(dst, req); !ok {
		return refuseScope(r)
	}
	return transparentVerdict{allowed: true, needBinding: true}
}

// handleH2C runs the h2c (HTTP/2 prior knowledge) route (USK-1539): the
// client ServerRole Layer first, then the gate — the original destination,
// and the first stream's :authority / host as names, exactly as the HTTP
// route judges Host —, the rate limit, one dial to the original
// destination, and the L7 HTTP/2 session pinned to it (OnH2CStack). Every
// stream of the connection goes to the original destination whatever its
// :authority; HTTPScopeStep checks each stream's names against it. A
// refusal answers the first stream 403 (429 for the rate limit) and
// closes with GOAWAY; nothing is dialed.
func (h *TransparentHandler) handleH2C(ctx context.Context, pc *PeekConn, dst netip.AddrPort, logger *slog.Logger) error {
	bc := h.cfg.BuildCfg
	if bc == nil {
		bc = &BuildConfig{}
	}
	connID := ConnIDOrGenerate(ctx)
	target := dst.String()
	clientLayer, err := http2.New(pc, connID+"/client", http2.ServerRole,
		clientH2ServerOptions(bc, "http", envelope.EnvelopeContext{ConnID: connID, TargetHost: target}, true)...)
	if err != nil {
		logger.Debug("transparent h2c: client layer construction failed", "error", err)
		return nil
	}

	v, req := h.gateH2C(ctx, clientLayer, dst)
	name := strings.Join(req.names(), ",")
	if !v.allowed {
		h.refuseH2C(ctx, pc, clientLayer, dst, v, name, logger)
		return nil
	}
	if h.rateLimited(ctx, pc, dst, TransparentRouteH2C, name, ClientHelloPeek{}, logger) {
		answerH2CFirstStream(ctx, clientLayer, 429, connectRateLimitDenyDetail)
		_ = clientLayer.Close()
		return nil
	}
	admit := func() (bool, string) {
		full, denyOK, reason := h.dstCheck("http", dst, false)
		if !denyOK {
			return false, reason
		}
		if full {
			return true, ""
		}
		r := h.scopeH2CNames(dst, req)
		return r.allowed, r.reason
	}
	ctx, release, ok := h.register(ctx, dst, admit, nil, logger)
	defer release()
	if !ok {
		h.refuseH2C(ctx, pc, clientLayer, dst, refuseScope("policy changed during admission"), "", logger)
		return nil
	}
	up, ok := h.dial(ctx, pc, dst, TransparentRouteH2C, logger)
	if !ok {
		_ = clientLayer.Close()
		return nil
	}
	defer h.forgetDial(up)

	upstreamLayer, err := newPlainH2CUpstreamLayer(ctx, up, connID, target, bc)
	if err != nil {
		logger.Warn("transparent h2c stack build failed", "error", err)
		_ = clientLayer.Close()
		return nil
	}
	stack := NewConnectionStack(connID)
	stack.PushClient(clientLayer)
	stack.PushUpstream(upstreamLayer)
	logger.Debug("transparent h2c stack built")

	ctx = ContextWithTransparentScope(ctx, &TransparentScope{Dst: dst, Binder: h.binder})
	// A GOAWAY redial (to the original destination, plain h2c) registers
	// its socket in the loop registry like the first dial did.
	ctx, forget := h.trackOwnDials(ctx)
	defer forget()
	// nil snapshots: no TLS handshake happened on either side.
	if h.cfg.OnH2CStack != nil {
		h.cfg.OnH2CStack(ctx, stack, upstreamLayer, nil, nil, target)
	}
	_ = stack.Close()
	return nil
}

// gateH2C is the pre-dial scope decision of the h2c route: the original
// destination first; when no IP allow admits it, the first stream's
// :authority / host must admit it as names bound to it; when one does and
// the scope has rules, those names are deny-only. It returns the first
// stream's names it read (empty when it read none).
func (h *TransparentHandler) gateH2C(ctx context.Context, l *http2.Layer, dst netip.AddrPort) (transparentVerdict, transparentH2CRequest) {
	full, denyOK, reason := h.dstCheck("http", dst, false)
	var req transparentH2CRequest
	switch {
	case !denyOK:
		return refuseScope(reason), req
	case !full:
		req = readTransparentH2CRequest(ctx, l, h.headBound())
		v := h.scopeH2CNames(dst, req)
		if v.allowed {
			v = h.bindNames(ctx, dst, req.names())
		}
		return v, req
	case h.scopeHasRules():
		// Admitted by the destination itself: the names are deny-only
		// legs, but a denied name on the first stream must still not get
		// the target contacted. A first stream that does not arrive within
		// the bound is left to HTTPScopeStep, which checks every stream.
		req = readTransparentH2CRequest(ctx, l, h.headBound())
		if req.ok {
			if ok, r := h.checkH2CNames(dst, req); !ok {
				return refuseScope(r), req
			}
		}
	}
	return transparentVerdict{allowed: true}, req
}

// refuseH2C answers a refused h2c connection's first stream 403, closes
// the client Layer (GOAWAY) and records the refusal.
func (h *TransparentHandler) refuseH2C(ctx context.Context, pc *PeekConn, l *http2.Layer, dst netip.AddrPort, v transparentVerdict, name string, logger *slog.Logger) {
	answerH2CFirstStream(ctx, l, 403, h2cScopeDenyBody)
	_ = l.Close()
	h.refuse(ctx, pc, dst, TransparentRouteH2C, v, name, logger)
}
