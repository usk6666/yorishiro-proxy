package connector

import (
	"context"

	"github.com/usk6666/yorishiro-proxy/internal/config"
)

// tlsFingerprintStampKey carries the fingerprint identity resolved once for
// one dial / Layer unit (USK-1124). See withTLSFingerprintStamp.
type tlsFingerprintStampKey struct{}

// SetTLSFingerprintForListener installs the fingerprint identity for the
// named listener (USK-1124). It takes precedence over the global tier
// (SetTLSFingerprint / TLSFingerprint) for connections accepted on that
// listener. An empty identity deletes the entry so the listener follows the
// global value again; an empty name is DefaultListenerName. The identity is
// stored as given — the MCP layer validates and lowercases it first.
//
// Next-dial semantics: a connection already resolved its identity when its
// dial unit began (withTLSFingerprintStamp), so a change reaches only dial
// units that start afterwards.
func (c *BuildConfig) SetTLSFingerprintForListener(name, identity string) {
	if c == nil {
		return
	}
	if name == "" {
		name = DefaultListenerName
	}
	c.tlsFingerprintPerListenerMu.Lock()
	defer c.tlsFingerprintPerListenerMu.Unlock()
	if identity == "" {
		delete(c.tlsFingerprintPerListener, name)
		return
	}
	if c.tlsFingerprintPerListener == nil {
		c.tlsFingerprintPerListener = make(map[string]string)
	}
	c.tlsFingerprintPerListener[name] = identity
}

// TLSFingerprintForListener returns the listener's own fingerprint identity
// and true, or "" and false when the listener follows the global value. An
// empty name is DefaultListenerName.
func (c *BuildConfig) TLSFingerprintForListener(name string) (string, bool) {
	if c == nil {
		return "", false
	}
	if name == "" {
		name = DefaultListenerName
	}
	c.tlsFingerprintPerListenerMu.RLock()
	defer c.tlsFingerprintPerListenerMu.RUnlock()
	v, ok := c.tlsFingerprintPerListener[name]
	return v, ok
}

// EffectiveTLSFingerprintForCtx returns the fingerprint identity for a
// connection (USK-1124). Resolution order:
//
//  1. the identity stamped on ctx by withTLSFingerprintStamp, so every read
//     inside one dial unit (the pool key, the ALPN cache key, the TLS dial,
//     the HTTP/2 send-shape) sees the same value even if a configure call
//     lands mid-dial;
//  2. the own value of the listener named by ListenerNameFromContext;
//  3. the global tier, EffectiveTLSFingerprint.
//
// Like EffectiveTLSFingerprint it returns the identity, "none" verbatim;
// the dial value is EffectiveUTLSProfileForCtx.
func (c *BuildConfig) EffectiveTLSFingerprintForCtx(ctx context.Context) string {
	if c == nil {
		return ""
	}
	if ctx != nil {
		if v, ok := ctx.Value(tlsFingerprintStampKey{}).(string); ok {
			return v
		}
		if name := ListenerNameFromContext(ctx); name != "" {
			if v, ok := c.TLSFingerprintForListener(name); ok {
				return v
			}
		}
	}
	return c.EffectiveTLSFingerprint()
}

// EffectiveUTLSProfileForCtx is the dial value of
// EffectiveTLSFingerprintForCtx: the identity with the "none" sentinel
// resolved to "" (config.UTLSProfileFor). The EffectiveUTLSProfile cache-key
// invariant applies unchanged.
func (c *BuildConfig) EffectiveUTLSProfileForCtx(ctx context.Context) string {
	return config.UTLSProfileFor(c.EffectiveTLSFingerprintForCtx(ctx))
}

// withTLSFingerprintStamp resolves the fingerprint identity once and puts it
// on the returned ctx, so the rest of the dial unit reads the same value
// (USK-1124). A ctx that already carries a stamp is returned unchanged, so a
// nested unit keeps its outer unit's value.
func (c *BuildConfig) withTLSFingerprintStamp(ctx context.Context) context.Context {
	if c == nil || ctx == nil {
		return ctx
	}
	if _, ok := ctx.Value(tlsFingerprintStampKey{}).(string); ok {
		return ctx
	}
	return context.WithValue(ctx, tlsFingerprintStampKey{}, c.EffectiveTLSFingerprintForCtx(ctx))
}
