package connector

import (
	"context"
	"errors"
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
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= l.maxKeys {
			l.sweepLocked(now)
		}
		if len(l.entries) >= l.maxKeys {
			key = upstreamProxyWarnOverflowKey
			e, ok = l.entries[key]
		}
		if !ok {
			e = &upstreamProxyWarnEntry{}
			l.entries[key] = e
		}
	}
	if e.lastWarn.IsZero() || now.Sub(e.lastWarn) >= l.window {
		suppressed = e.suppressed
		e.lastWarn = now
		e.suppressed = 0
		return true, suppressed
	}
	e.suppressed++
	return false, 0
}

// sweepLocked drops every key whose window has passed. Its next failure
// warns as a first one; a suppressed count it still held is dropped with
// it (each suppressed failure already has its Debug line). l.mu is held.
func (l *upstreamProxyWarnLimiter) sweepLocked(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.lastWarn) >= l.window {
			delete(l.entries, k)
		}
	}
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
//
// A dial canceled by its context (client gone, listener stopping) is not
// reported; a timeout towards the proxy is.
func LogUpstreamProxyFailure(ctx context.Context, logger *slog.Logger, buildCfg *BuildConfig, via string, err error) bool {
	var pe *UpstreamProxyError
	if !errors.As(err, &pe) {
		return false
	}
	if logger == nil || errors.Is(err, context.Canceled) {
		return true
	}
	listener := ListenerNameFromContext(ctx)
	warn, suppressed := true, int64(0)
	if l := buildCfg.upstreamProxyWarnLimiter(); l != nil {
		warn, suppressed = l.observe(listener + "\x00" + pe.Target)
	}
	if !warn {
		return true
	}
	attrs := make([]any, 0, 14)
	attrs = append(attrs, "listener", listener)
	if via != "" {
		attrs = append(attrs, "via", via)
	}
	attrs = append(attrs,
		"target", pe.Target,
		"upstream_proxy", pe.Proxy,
		"error", err.Error(),
	)
	if pe.StatusCode != 0 {
		attrs = append(attrs, "status", pe.StatusCode)
	}
	attrs = append(attrs, "suppressed", suppressed)
	logger.Warn(upstreamProxyWarnMessage, attrs...)
	return true
}
