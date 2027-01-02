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
func (c *BuildConfig) SetTLSFingerprintForListener(name, identity string) {
	// Scaffolding (USK-1124 red commit): no behavior yet.
}

// TLSFingerprintForListener returns the listener's own fingerprint identity
// and true, or "" and false when the listener follows the global value. An
// empty name is DefaultListenerName.
func (c *BuildConfig) TLSFingerprintForListener(name string) (string, bool) {
	return "", false
}

// EffectiveTLSFingerprintForCtx returns the fingerprint identity for a
// connection whose ctx carries a listener name (USK-1124).
func (c *BuildConfig) EffectiveTLSFingerprintForCtx(ctx context.Context) string {
	return c.EffectiveTLSFingerprint()
}

// EffectiveUTLSProfileForCtx is the dial value of
// EffectiveTLSFingerprintForCtx: the identity with the "none" sentinel
// resolved to "" (config.UTLSProfileFor).
func (c *BuildConfig) EffectiveUTLSProfileForCtx(ctx context.Context) string {
	return config.UTLSProfileFor(c.EffectiveTLSFingerprintForCtx(ctx))
}

// withTLSFingerprintStamp resolves the fingerprint identity once and puts it
// on the returned ctx.
func (c *BuildConfig) withTLSFingerprintStamp(ctx context.Context) context.Context {
	return ctx
}
