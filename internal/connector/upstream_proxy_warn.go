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

// upstreamProxyWarnMaxKeys caps the limiter's per-target state. Past the
// cap, expired keys are swept inline; if none expired, the failure folds
// into its listener's overflow bucket, so the map never exceeds
// upstreamProxyWarnMaxKeys.
const upstreamProxyWarnMaxKeys = 1024

// upstreamProxyWarnMaxTargetsPerListener caps the per-target Warns one
// listener logs per window (review S-1). The target comes from the client,
// so without it a client rotating distinct targets would get one Warn per
// target. Past the cap, failures to any target fold into the listener's
// overflow bucket: one Warn per window labelled overflow=true.
const upstreamProxyWarnMaxTargetsPerListener = 16

// upstreamProxyWarnMessage is the Warn every entry point logs for an
// upstream-proxy hop failure.
const upstreamProxyWarnMessage = "upstream proxy hop failed"

type upstreamProxyWarnEntry struct {
	lastWarn   time.Time
	suppressed int64
}

// take reports whether e may warn at now and, if so, starts its window and
// returns the failures suppressed since its previous Warn; otherwise it
// counts this failure as suppressed.
func (e *upstreamProxyWarnEntry) take(now time.Time, window time.Duration) (warn bool, suppressed int64) {
	if e.lastWarn.IsZero() || now.Sub(e.lastWarn) >= window {
		suppressed = e.suppressed
		e.lastWarn = now
		e.suppressed = 0
		return true, suppressed
	}
	e.suppressed++
	return false, 0
}

// upstreamProxyWarnBudget is one listener's per-target Warn budget for the
// current window, plus its overflow bucket.
type upstreamProxyWarnBudget struct {
	windowStart time.Time
	warns       int
	overflow    upstreamProxyWarnEntry
}

// upstreamProxyWarnLimiter rate-limits the upstream-proxy hop failure Warn
// per (listener, target), with at most maxTargets per-target Warns per
// listener per window. It holds no goroutine and is safe for concurrent
// use.
type upstreamProxyWarnLimiter struct {
	window     time.Duration
	maxKeys    int
	maxTargets int
	// now is time.Now; package tests replace it before use.
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*upstreamProxyWarnEntry
	// budgets is keyed by listener name. Names come from the operator's
	// config, so it is bounded by the number of listeners; past maxKeys
	// names (unreachable from config) every new one shares fallback.
	budgets  map[string]*upstreamProxyWarnBudget
	fallback upstreamProxyWarnBudget
}

func newUpstreamProxyWarnLimiter() *upstreamProxyWarnLimiter {
	return &upstreamProxyWarnLimiter{
		window:     upstreamProxyWarnWindow,
		maxKeys:    upstreamProxyWarnMaxKeys,
		maxTargets: upstreamProxyWarnMaxTargetsPerListener,
		now:        time.Now,
		entries:    make(map[string]*upstreamProxyWarnEntry),
		budgets:    make(map[string]*upstreamProxyWarnBudget),
	}
}

// observe records one failure to target on listener and reports whether
// it should be logged at Warn, with the number of failures suppressed
// since that bucket's previous Warn. overflow is true when the Warn comes
// from the listener's overflow bucket: its target is only the one that
// arrived, and suppressed counts failures to any target.
func (l *upstreamProxyWarnLimiter) observe(listener, target string) (warn bool, suppressed int64, overflow bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	key := listener + "\x00" + target
	e, ok := l.entries[key]
	if ok && now.Sub(e.lastWarn) < l.window {
		e.suppressed++
		return false, 0, false
	}
	b := l.budgetLocked(listener, now)
	if b.warns < l.maxTargets {
		if !ok {
			if len(l.entries) >= l.maxKeys {
				l.sweepLocked(now)
			}
			if len(l.entries) < l.maxKeys {
				e = &upstreamProxyWarnEntry{}
				l.entries[key] = e
				ok = true
			}
		}
		if ok {
			b.warns++
			warn, suppressed = e.take(now, l.window)
			return warn, suppressed, false
		}
	}
	warn, suppressed = b.overflow.take(now, l.window)
	return warn, suppressed, warn
}

// budgetLocked returns listener's budget, restarting its window when the
// previous one has passed. l.mu is held.
func (l *upstreamProxyWarnLimiter) budgetLocked(listener string, now time.Time) *upstreamProxyWarnBudget {
	b, ok := l.budgets[listener]
	if !ok {
		if len(l.budgets) >= l.maxKeys {
			b = &l.fallback
		} else {
			b = &upstreamProxyWarnBudget{}
			l.budgets[listener] = b
		}
	}
	if b.windowStart.IsZero() || now.Sub(b.windowStart) >= l.window {
		b.windowStart = now
		b.warns = 0
	}
	return b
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
// through buildCfg's limiter (USK-1483), and at most
// upstreamProxyWarnMaxTargetsPerListener targets per listener per window;
// failures past that cap share one Warn labelled overflow=true. It
// reports whether err carried one; for any other error it logs nothing,
// leaving the caller's own Debug line as the only record. via names the entry point and is omitted when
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
	warn, suppressed, overflow := true, int64(0), false
	if l := buildCfg.upstreamProxyWarnLimiter(); l != nil {
		warn, suppressed, overflow = l.observe(listener, pe.Target)
	}
	if !warn {
		return true
	}
	attrs := make([]any, 0, 16)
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
	if overflow {
		attrs = append(attrs, "overflow", true)
	}
	logger.Warn(upstreamProxyWarnMessage, attrs...)
	return true
}
