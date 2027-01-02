package connector

import (
	"context"
	"fmt"
	"net"

	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// RedialUpstreamH2 establishes a fresh upstream HTTP/2 *Layer for ut,
// reusing the EnvelopeContext template carried by stale (so the new Layer
// stamps envelopes with the same ConnID / TargetHost / TLS reality the
// caller already recorded). The TLS knobs (per-host overlay, fingerprint,
// upstream proxy) are resolved through cfg the same way the original
// CONNECT path did — runtime-mutable overrides therefore reach the redial.
//
// generation identifies which step of the redial chain this dial is for
// (USK-991): generation==1 is the first redial off the pooled Layer
// (label suffix `/upstream-redial`, preserving the USK-816 wire log shape);
// generation>=2 appends `-N` (e.g. `/upstream-redial-2`) so subsequent
// chain steps are individually identifiable in flow / structured logs.
// Callers in proxybuild pass len(chain)+1 (where chain is the slice of
// prior fresh Layers).
//
// USK-816: invoked by proxybuild.buildOnHTTP2Stack at dial-closure time
// when the pooled upstreamH2 has gone stale during a long intercept hold
// (server sent GOAWAY, or upstream FIN closed the conn). The fresh Layer
// is owned by the caller — this helper does NOT insert it into HTTP2Pool
// because the per-CONNECT lifecycle owns the redial; reuse across
// CONNECTs is the pool's job and is opt-in via Pool.Put.
//
// USK-991: also invoked when a previously redialed Layer itself goes
// stale (recursive GOAWAY chain). Browser-equivalent semantics: every
// GOAWAY observed mid-CONNECT triggers a fresh dial transparently; no
// cap on chain length (the per-CONNECT lifecycle is the natural bound).
//
// Transport: the fresh conn matches the stale Layer's scheme, the same rule
// RedialUpstreamH1 applies. A stale Layer built with scheme "http" comes
// from BuildPlainH2CStack (cleartext h2c inside a plaintext CONNECT /
// SOCKS5 tunnel) and sits on plain TCP, so the redial is a plain dial via
// dialPlainUpstream — the first dial's own helper (upstream proxy, rate
// limit) — with no TLS, uTLS or ALPN, and the fresh Layer keeps scheme
// "http" for later chain generations (USK-1383). Inventing a TLS handshake
// the first connection never had would only fail against an h2c origin.
// Every other scheme (including a zero-value Layer's "") redials over TLS
// offering only h2.
//
// ut carries the stack's dial target / TLS authority split (USK-1315;
// UpstreamTargetOf): the fresh conn dials ut.Dial, sends the TLS authority's
// host as ServerName and resolves per-host TLS by it — the same routing
// BuildConnectionStack applied to the original dial.
//
// Returned errors are upstream dial / TLS / http2.New errors verbatim so
// the caller can wrap them via fmt.Errorf("dial: %w", ...) the same way
// the regular dial closure does, keeping ClassifyError taxonomy intact.
//
// Wire fidelity: the fresh Layer is constructed identically to the
// original buildH2Stack path (same options, same EnvelopeContext template),
// so envelopes flowing through it round-trip with the same wire shape.
//
// USK-992: the optional onGoAway callback is wired onto the fresh Layer
// via http2.WithGoAwayObserver so the caller can react to GOAWAY
// observation on this Layer (the proactive pre-warm worker uses this to
// tickle its wake channel). nil disables the hook. The callback must
// satisfy the WithGoAwayObserver non-blocking contract — see the godoc
// on http2.WithGoAwayObserver.
func RedialUpstreamH2(
	ctx context.Context,
	ut UpstreamTarget,
	stale *http2.Layer,
	cfg *BuildConfig,
	generation int,
	onGoAway func(),
) (*http2.Layer, error) {
	if cfg == nil {
		return nil, fmt.Errorf("connector: RedialUpstreamH2: cfg is nil")
	}
	if stale == nil {
		return nil, fmt.Errorf("connector: RedialUpstreamH2: stale is nil")
	}
	// USK-1124: one tls_fingerprint read for the TLS dial and the H2 shape.
	ctx = cfg.withTLSFingerprintStamp(ctx)

	target := ut.Dial
	if extractHost(target) == "" {
		return nil, fmt.Errorf("connector: RedialUpstreamH2: invalid target %q", target)
	}
	// Compare against "http" exactly (never `!= "https"`): only a Layer
	// built as cleartext h2c takes the plain path; anything else —
	// including a zero-value Layer — keeps the TLS dial.
	scheme := "https"
	var upstreamConn net.Conn
	if stale.Scheme() == "http" {
		scheme = "http"
		conn, err := dialPlainUpstream(ctx, target, cfg)
		if err != nil {
			return nil, err
		}
		upstreamConn = conn
	} else {
		conn, err := redialUpstreamH2TLS(ctx, ut, cfg)
		if err != nil {
			return nil, err
		}
		upstreamConn = conn
	}

	// Reuse the original Layer's EnvelopeContext template. The TLS snapshot
	// inside refers to the prior dial's handshake — strictly speaking the
	// fresh dial produced a new TLSSnapshot, but Pipeline / RecordStep
	// already snapshotted the original handshake on prior envelopes; using
	// the older template keeps the recorded story coherent for this
	// CONNECT's lifetime. A future enhancement could project the new snap
	// onto each envelope, but the immediate USK-816 fix is to land the
	// fresh stream on the wire — not to re-record TLS.
	// USK-1116: the copied template still names the stale socket's peer;
	// overwrite it with the fresh socket's.
	envCtx := WithUpstreamPeer(stale.EnvelopeContextTemplate(), upstreamConn)

	connID := redialConnIDLabel(envCtx.ConnID, generation)

	fresh, err := http2.New(upstreamConn, connID, http2.ClientRole,
		http2.WithScheme(scheme),
		http2.WithEnvelopeContext(envCtx),
		http2.WithBodySpillDir(cfg.BodySpillDir),
		http2.WithBodySpillThreshold(cfg.BodySpillThreshold),
		http2.WithMaxBodySize(cfg.MaxBodySize),
		http2.WithStateReleaser(cfg.PluginV2Engine),
		http2.WithGoAwayObserver(onGoAway),
		// USK-1007: preserve the Firefox-shaped upstream H2 fingerprint
		// across GOAWAY redials (USK-991 browser-parity north-star) —
		// no-op (Chrome shape) when tls_fingerprint is not firefox.
		http2.WithH2Fingerprint(cfg.EffectiveTLSFingerprintForCtx(ctx)),
	)
	if err != nil {
		return nil, fmt.Errorf("connector: redial h2 layer: %w", err)
	}

	return fresh, nil
}

// redialUpstreamH2TLS dials the TLS replacement conn for an "https" stack,
// resolving per-host TLS by ut's TLS authority and offering only h2 — by
// definition the prior negotiation produced h2 (the caller held a
// *http2.Layer). Re-negotiating to anything else would invalidate the
// per-stream layering already established on the client side of the stack.
func redialUpstreamH2TLS(ctx context.Context, ut UpstreamTarget, cfg *BuildConfig) (net.Conn, error) {
	host := ut.tlsHost()
	if host == "" {
		return nil, fmt.Errorf("connector: RedialUpstreamH2: invalid TLS authority %q", ut.tlsAuthority())
	}
	hostTLS, err := resolvePerHostTLS(ut.tlsAuthority(), cfg)
	if err != nil {
		return nil, err
	}
	conn, _, err := dialUpstreamWithALPN(ctx, ut.Dial, host,
		[]string{ALPNProtocolH2},
		hostTLS.insecureSkip, hostTLS.clientCert, hostTLS.rootCAs, cfg,
	)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// redialConnIDLabel composes the ConnID suffix for a fresh redial Layer.
// generation<=1 yields the historical `/upstream-redial` suffix (USK-816
// wire log shape); generation>=2 appends `-N` so each chain step in a
// multi-GOAWAY CONNECT (USK-991) is individually identifiable in flow
// records and structured logs. An empty incoming ConnID is replaced
// with the literal "redial" so the resulting label is never just
// `/upstream-redial` (which would be ambiguous across CONNECTs in log
// aggregators).
func redialConnIDLabel(baseConnID string, generation int) string {
	return RedialConnIDLabel(baseConnID, generation)
}

// RedialConnIDLabel is the exported form of the redial-step Layer label
// (`<connID>/upstream-redial[-N]`) so the tcp_forward h2 redial (USK-1165)
// labels its chain steps exactly like the CONNECT path does.
func RedialConnIDLabel(baseConnID string, generation int) string {
	if baseConnID == "" {
		baseConnID = "redial"
	}
	if generation <= 1 {
		return baseConnID + "/upstream-redial"
	}
	return fmt.Sprintf("%s/upstream-redial-%d", baseConnID, generation)
}
