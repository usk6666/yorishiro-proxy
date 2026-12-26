package connector

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// upstreamProxyWarnWindow is the minimum interval between two
// upstream-proxy hop failure Warns for one listener and target; failures in
// between are logged only at Debug by the dial site and counted in the next
// Warn's "suppressed" attribute (USK-1483). Same window as the capacity
// rejection Warn (rejectWarnWindow).
const upstreamProxyWarnWindow = 10 * time.Second

// upstreamProxyWarnMaxKeys caps the limiter's per-key state. Past the cap,
// expired keys are swept inline; if none expired, new keys share one
// overflow bucket, so the map never exceeds upstreamProxyWarnMaxKeys+1.
const upstreamProxyWarnMaxKeys = 1024

// upstreamProxyWarnOverflowKey is the shared bucket for keys arriving while
// the limiter is full. It cannot collide with a real key, which always
// contains a "\x00" between listener and a non-empty target.
const upstreamProxyWarnOverflowKey = "\x00overflow"

// upstreamProxyWarnMessage is the Warn every entry point logs for an
// upstream-proxy hop failure.
const upstreamProxyWarnMessage = "upstream proxy hop failed"

type upstreamProxyWarnEntry struct {
	lastWarn   time.Time
	suppressed int64
}

// upstreamProxyWarnLimiter rate-limits the upstream-proxy hop failure Warn
// per (listener, target). It holds no goroutine and is safe for concurrent
// use.
type upstreamProxyWarnLimiter struct {
	window  time.Duration
	maxKeys int
	// now is time.Now; package tests replace it before use.
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*upstreamProxyWarnEntry
}

func newUpstreamProxyWarnLimiter() *upstreamProxyWarnLimiter {
	return &upstreamProxyWarnLimiter{
		window:  upstreamProxyWarnWindow,
		maxKeys: upstreamProxyWarnMaxKeys,
		now:     time.Now,
		entries: make(map[string]*upstreamProxyWarnEntry),
	}
}

// observe records one failure for key and reports whether it should be
// logged at Warn, with the number of failures suppressed since the key's
// previous Warn.
func (l *upstreamProxyWarnLimiter) observe(key string) (warn bool, suppressed int64) {
	return true, 0 // USK-1483 red scaffold
}

// upstreamProxyWarnLimiter returns c's limiter, creating it on first use.
// A nil BuildConfig has none: every failure then warns.
func (c *BuildConfig) upstreamProxyWarnLimiter() *upstreamProxyWarnLimiter {
	if c == nil {
		return nil
	}
	if l := c.upstreamProxyWarn.Load(); l != nil {
		return l
	}
	c.upstreamProxyWarn.CompareAndSwap(nil, newUpstreamProxyWarnLimiter())
	return c.upstreamProxyWarn.Load()
}

// LogUpstreamProxyFailure logs err at Warn when it carries an
// *UpstreamProxyError, at most once per window per (listener, target)
// through buildCfg's limiter (USK-1483). It reports whether err carried
// one; for any other error it logs nothing, leaving the caller's own Debug
// line as the only record. via names the entry point and is omitted when
// empty (the logger already carries it).
func LogUpstreamProxyFailure(ctx context.Context, logger *slog.Logger, buildCfg *BuildConfig, via string, err error) bool {
	return false // USK-1483 red scaffold
}
