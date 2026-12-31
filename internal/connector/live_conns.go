package connector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
)

// Live-connection registry (USK-1160).
//
// The CONNECT, SOCKS5, plain-HTTP-forward and TCP forward (tcp_forwards,
// in internal/proxybuild, USK-1161) gates check TargetScope once, at
// admission. Some routes are never checked again — the TLS passthrough
// relay, the bytechunk (raw TCP) route, the server→client half of a MITM'd
// WebSocket / SSE / gRPC stream, idle upstream connections, the h2 pre-warm
// redial — so without this registry a policy change that denies a host
// would leave every connection already open to it running.
//
// Every connection a gate admits is registered with the predicate the gate
// used (the exact CheckTarget call, keyed on the CONNECT / SOCKS5 authority,
// the forward target or the tcp_forwards target — never on SNI). Reconcile re-evaluates every entry
// and cancels the context of each one that would not be admitted now; the
// handlers pass that context to the relay / stack / session, whose existing
// ctx watchers close both legs. The invariant is:
//
//	a live connection survives a policy change iff an identical new
//	connection would be admitted now.
//
// A path_prefix-only deny therefore never cuts a connection (the gates check
// path ""); per-request HTTPScopeStep covers those. TargetScope stays a pure
// engine: the writers of the scope (the policy reloader and the MCP
// security tool) call Reconcile after a successful write.
//
// A connection carrying intercept holds is revoked but not cut at once
// (USK-1192): cutting it would make each held request vanish without an
// answer or a record. The Pipeline pins the connection for every hold
// (LiveConnHandle.Pin, keyed through the Register context) and, when the
// hold resolves, hands the pin to the session relay loop that ran the pass
// (HoldPinHandoff, USK-1196), which keeps it until it dispatched the hold's
// Result; HostScopeStep blocks every new Send-direction envelope on a
// revoked connection; and the session settles the cut after the last
// hold's Result was dispatched (HoldPinHandoff.Release, then
// SettleLiveConn), so the release re-check's 403 target_scope reaches the
// client and the audit record first — even when a sibling stream of the
// same h2 connection Settles meanwhile. Receive-direction data from the
// denied host keeps flowing until then: bounded by the hold timeout plus
// however long the Result's client.Send stays parked (Pin refuses a
// revoke-pending connection, so no new hold extends the deferral; see the
// Reconcile note on a client that never reads).

// ErrTargetScopeRevoked is the context cancel cause of a live connection
// that a policy change no longer admits. Handlers and relays can test for
// it with errors.Is(context.Cause(ctx), ErrTargetScopeRevoked).
var ErrTargetScopeRevoked = errors.New("target scope no longer admits this connection")

// ScopeAdmissionError is the error Register returns when its admission
// re-check refuses the connection — a policy change landed between the
// gate's own check and the registration (USK-1403). It wraps
// ErrTargetScopeRevoked and carries the scope check's reason so the gate
// can record the refusal.
type ScopeAdmissionError struct {
	Reason string
}

// Error returns ErrTargetScopeRevoked's message followed by the reason.
func (e *ScopeAdmissionError) Error() string {
	return ErrTargetScopeRevoked.Error() + ": " + e.Reason
}

// Unwrap returns ErrTargetScopeRevoked.
func (e *ScopeAdmissionError) Unwrap() error { return ErrTargetScopeRevoked }

// admissionRaceReasonPrefix marks a recorded scope refusal that Register's
// re-check decided rather than the gate itself.
const admissionRaceReasonPrefix = "policy changed during admission: "

// AdmissionRaceReason is the reason a gate records for a connection
// Register refused with err (USK-1403): "policy changed during admission: "
// followed by the scope check's reason (err's text when err is not a
// *ScopeAdmissionError).
func AdmissionRaceReason(err error) string {
	var se *ScopeAdmissionError
	if errors.As(err, &se) {
		return admissionRaceReasonPrefix + nonEmptyScopeReason(se.Reason)
	}
	if err == nil {
		return admissionRaceReasonPrefix + fallbackScopeReason
	}
	return admissionRaceReasonPrefix + err.Error()
}

// LiveConnAdmitFunc re-runs the admission scope check of the gate that
// admitted a connection. It must be the same check the gate ran (same
// scheme literal, host, port and path ""), so a connection is kept iff an
// identical new one would be admitted.
type LiveConnAdmitFunc func() (allowed bool, reason string)

// LiveConn describes one connection admitted by a CONNECT / SOCKS5 /
// plain-HTTP-forward / TCP forward gate. ConnID, Listener, Via and Target are only used
// for logging.
type LiveConn struct {
	ConnID   string
	Listener string
	// Via names the gate: "connect", "socks5", "http1-forward" or
	// "tcp-forward".
	Via string
	// Target is the authority the gate admitted (host:port).
	Target string
	// Admit is the gate's admission check. A nil Admit is never cut.
	Admit LiveConnAdmitFunc
	// AdmitOpaque is the gate's check run strictly, as for a route that
	// never yields an HTTP request path (CheckOpaqueTarget, USK-1130).
	// A gate that admits path-scoped allows provisionally sets it so the
	// raw relay can refuse once the route resolves to raw bytes, and so
	// Reconcile / Settle re-evaluate the resolved relay strictly from then
	// on (see LiveConnHandle.ResolveOpaque, USK-1283). Nil means Admit is
	// already strict.
	AdmitOpaque LiveConnAdmitFunc
}

type liveConnEntry struct {
	// info is the registration. Replaced (never mutated) by
	// LiveConnHandle.Retarget under LiveConns.mu (USK-1410); read without
	// the lock by the predicates Reconcile / Settle evaluate and by logs.
	info   atomic.Pointer[LiveConn]
	cancel context.CancelCauseFunc
	// cut is set (under LiveConns.mu) once the entry was cancelled, so a
	// later Reconcile does not count or log it again before the handler
	// unwinds and releases it. Atomic so RevokePending reads it without
	// the lock. A cut entry keeps pending as it was.
	cut atomic.Bool
	// pins counts the intercept holds in flight on this connection
	// (LiveConnHandle.Pin / Unpin, USK-1192), including resolved holds
	// whose Result the session has not dispatched yet (HoldPinHandoff,
	// USK-1196). Guarded by LiveConns.mu.
	pins int
	// pending is set when Reconcile revoked the entry while pins > 0: the
	// cut is deferred until the last hold resolved and its Result was
	// dispatched (LiveConnHandle.Settle). Written only under
	// LiveConns.mu; atomic so the per-envelope RevokePending read on the
	// data path takes no lock.
	pending atomic.Bool
	// trigger labels the policy change that revoked a pending entry; the
	// deferred cut logs it. Guarded by LiveConns.mu.
	trigger string
	// opaque is set once the connection resolved to a route that never
	// yields an HTTP request path (LiveConnHandle.ResolveOpaque, USK-1283):
	// from then on admitFunc returns the strict AdmitOpaque check. Set from
	// the relay goroutine, read by Reconcile / Settle; never cleared.
	opaque atomic.Bool
	// tunnel is the check of the target a relayed HTTP/1 CONNECT opened a
	// tunnel to through an upstream proxy (LiveConnHandle.ResolveOpaqueWith,
	// USK-1513). Kept outside info so Retarget does not drop it. Set once
	// from the relay goroutine before the relay starts; never cleared.
	tunnel atomic.Pointer[liveConnTunnel]
}

// liveConnTunnel is a CONNECT tunnel's target and the check that admits it.
type liveConnTunnel struct {
	target string
	check  LiveConnAdmitFunc
}

// admitFunc returns the check that decides whether the connection is still
// admitted. The base check is the gate's strict AdmitOpaque once the route
// resolved to raw bytes (and the gate registered one), its Admit
// otherwise. When a CONNECT tunnel check is attached (USK-1513) both must
// pass: the base check runs first, so a denied gate target keeps its own
// reason, and the tunnel check after it. Nil means the connection is never
// cut.
func (e *liveConnEntry) admitFunc() LiveConnAdmitFunc {
	info := e.info.Load()
	base := info.Admit
	if e.opaque.Load() && info.AdmitOpaque != nil {
		base = info.AdmitOpaque
	}
	t := e.tunnel.Load()
	if t == nil {
		return base
	}
	if base == nil {
		return t.check
	}
	return func() (bool, string) {
		if allowed, reason := base(); !allowed {
			return false, reason
		}
		return t.check()
	}
}

// LiveConns is the process-wide registry of admitted live connections. The
// zero value is not usable; construct with NewLiveConns. A nil *LiveConns
// is valid and inert (Register tracks nothing, Reconcile closes nothing).
type LiveConns struct {
	logger *slog.Logger

	mu     sync.Mutex
	nextID uint64
	conns  map[uint64]*liveConnEntry
}

// NewLiveConns returns an empty registry. A nil logger uses slog.Default().
func NewLiveConns(logger *slog.Logger) *LiveConns {
	if logger == nil {
		logger = slog.Default()
	}
	return &LiveConns{logger: logger, conns: make(map[uint64]*liveConnEntry)}
}

// Register tracks an admitted connection. It returns a context derived
// from ctx that Reconcile cancels (cause wrapping ErrTargetScopeRevoked)
// once c.Admit fails, and a release function the handler must call when
// the connection ends (defer it). release is idempotent. The returned
// context carries the connection's *LiveConnHandle (LiveConnFromContext),
// through which the Pipeline defers the cut while an intercept hold is in
// flight (USK-1192).
//
// The entry is inserted first and c.Admit is then re-run once, so a policy
// change that lands between the gate's admission check and Register is
// never missed: either Reconcile sees the entry, or this re-check sees the
// new rules. When the re-check fails, nothing stays registered and an
// error wrapping ErrTargetScopeRevoked is returned; the caller must reject
// the connection.
//
// On a nil registry Register returns ctx unchanged and a no-op release.
func (r *LiveConns) Register(ctx context.Context, c LiveConn) (context.Context, func(), error) {
	if r == nil {
		return ctx, func() {}, nil
	}
	cctx, cancel := context.WithCancelCause(ctx)
	e := &liveConnEntry{cancel: cancel}
	e.info.Store(&c)

	r.mu.Lock()
	r.nextID++
	id := r.nextID
	r.conns[id] = e
	r.mu.Unlock()
	cctx = context.WithValue(cctx, liveConnKey{}, &LiveConnHandle{reg: r, e: e})

	var once sync.Once
	release := func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.conns, id)
			r.mu.Unlock()
			cancel(nil)
		})
	}

	if c.Admit != nil {
		if allowed, reason := c.Admit(); !allowed {
			err := &ScopeAdmissionError{Reason: reason}
			cancel(err)
			release()
			return cctx, release, err
		}
	}
	return cctx, release, nil
}

// Reconcile re-evaluates every live connection against the current scope
// and revokes each one that would not be admitted now. trigger labels the
// policy change in the log ("SIGHUP", "security_tool", ...). It returns the
// number of connections revoked by this call; a connection already revoked
// by an earlier Reconcile is not counted again. Widening or unchanged
// rules revoke nothing, so calling it after every write is safe.
//
// A revoked connection is cut (its context cancelled) at once, unless it
// has intercept holds in flight (LiveConnHandle.Pin, USK-1192): then the
// cut is deferred until the last hold resolved and its Result was
// dispatched (LiveConnHandle.Settle), so a held request is answered and
// recorded instead of vanishing with its connection. While deferred the
// connection is RevokePending and HostScopeStep blocks every new
// Send-direction envelope on it. A deferred connection whose target is
// admitted again by a later Reconcile (or by Settle's re-check) is no
// longer revoked.
//
// A resolved hold whose Result the session has not dispatched yet still
// counts as pinned (its pin was handed off to the session relay loop,
// HoldPinHandoff, USK-1196), so a second Reconcile landing in that gap
// defers like the first instead of cutting the connection under the
// Result. The pins == 0 branch below remains the backstop for a Settle
// that never runs.
//
// Deferred (USK-1196, owner USK-1182): a client that never reads now keeps
// the handed-off pin for as long as the Result's client.Send is parked on
// it, so the revoked connection is not cut until that Send fails or
// returns (before USK-1196 a second Reconcile could cut it). The denied
// upstream receives no Send-direction data meanwhile (HostScopeStep blocks
// it), but Receive-direction data keeps flowing. On HTTP/2 the client can
// stall only the held stream: withholding WINDOW_UPDATE for it parks the
// Result's DATA in the writer's flow-control scheduler (USK-1166), so the
// Send stays blocked while the client keeps reading the connection and
// already-open sibling streams (SSE, gRPC streaming) from the revoked host
// keep relaying with no time limit. Re-open trigger: M54 exposing the proxy
// listener to untrusted clients — bound the parked Result Send itself (a
// socket write deadline alone does not cover the h2 per-stream stall), per
// USK-1182.
func (r *LiveConns) Reconcile(trigger string) int {
	revoked, _ := r.ReconcileWithDeferred(trigger)
	return revoked
}

// ReconcileWithDeferred is Reconcile that also reports how many of the
// revoked connections had their cut deferred for in-flight intercept
// holds (deferred <= revoked).
func (r *LiveConns) ReconcileWithDeferred(trigger string) (revoked, deferred int) {
	if r == nil {
		return 0, 0
	}
	r.mu.Lock()
	snapshot := make([]*liveConnEntry, 0, len(r.conns))
	for _, e := range r.conns {
		if !e.cut.Load() && e.admitFunc() != nil {
			snapshot = append(snapshot, e)
		}
	}
	r.mu.Unlock()

	// The predicates take the TargetScope read lock; evaluate them outside
	// r.mu so a slow scope read never stalls Register / release / Pin.
	// admitFunc picks the strict check for a connection a raw relay
	// resolved (USK-1283) and adds a CONNECT tunnel's check (USK-1513).
	for _, e := range snapshot {
		admit := e.admitFunc()
		if admit == nil {
			continue // retargeted to a never-cut registration meanwhile
		}
		allowed, reason := admit()
		r.mu.Lock()
		if e.cut.Load() {
			r.mu.Unlock()
			continue // a concurrent Reconcile / Settle got there first
		}
		wasPending := e.pending.Load()
		if allowed {
			if wasPending {
				e.pending.Store(false)
				e.trigger = ""
			}
			r.mu.Unlock()
			if wasPending {
				r.logger.Info("live connection revocation withdrawn: target admitted again",
					r.logAttrs(e, "trigger", trigger)...)
			}
			continue
		}
		if e.pins > 0 {
			if !wasPending {
				e.pending.Store(true)
				e.trigger = trigger
			}
			holds := e.pins
			r.mu.Unlock()
			if !wasPending {
				revoked++
				deferred++
				r.logger.Info("live connection revoked: close deferred until intercept holds resolve",
					r.logAttrs(e, "reason", reason, "trigger", trigger, "holds", holds)...)
			}
			continue
		}
		// No hold in flight: cut now. A pending entry whose holds all
		// resolved without a Settle (backstop) was counted when it was
		// revoked.
		e.cut.Store(true)
		r.mu.Unlock()
		e.cancel(fmt.Errorf("%w: %s", ErrTargetScopeRevoked, reason))
		if !wasPending {
			revoked++
		}
		r.logger.Info("live connection closed: target no longer in scope",
			r.logAttrs(e, "reason", reason, "trigger", trigger, "deferred", wasPending)...)
	}
	return revoked, deferred
}

// logAttrs returns the per-connection log attributes followed by extra.
func (r *LiveConns) logAttrs(e *liveConnEntry, extra ...any) []any {
	info := e.info.Load()
	attrs := []any{
		"conn_id", info.ConnID,
		"listener", info.Listener,
		"via", info.Via,
		"target", info.Target,
	}
	if t := e.tunnel.Load(); t != nil {
		attrs = append(attrs, "tunnel_target", t.target)
	}
	return append(attrs, extra...)
}

// Len returns the number of registered live connections.
func (r *LiveConns) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

// trackAdmitted registers a connection a gate just admitted. A non-nil err
// (Register's *ScopeAdmissionError) means a policy change landed between
// the gate's check and the registration and the connection must be
// rejected (an Info line was logged); AdmissionRaceReason(err) is the
// reason to record (USK-1403). On nil the caller must use the returned
// ctx for everything that follows. The caller defers release either way.
//
// admitOpaque is the gate's strict check (LiveConn.AdmitOpaque); nil when
// admit is already strict.
func trackAdmitted(ctx context.Context, reg *LiveConns, via, target string, admit, admitOpaque LiveConnAdmitFunc, logger *slog.Logger) (context.Context, func(), error) {
	tctx, release, err := reg.Register(ctx, LiveConn{
		ConnID:      ConnIDFromContext(ctx),
		Listener:    ListenerNameFromContext(ctx),
		Via:         via,
		Target:      target,
		Admit:       admit,
		AdmitOpaque: admitOpaque,
	})
	if err != nil {
		logger.Info("target blocked by scope (policy changed during admission)",
			"via", via, "error", err)
		return tctx, release, err
	}
	return tctx, release, nil
}

// liveConnKey is the context key under which Register stores the
// connection's *LiveConnHandle.
type liveConnKey struct{}

// LiveConnHandle is the Pipeline's view of one registered live connection
// (USK-1192). Every method is nil-safe; a nil handle (a connection that no
// gate registered, or a nil registry) is inert: Pin succeeds, RevokePending
// is false, Unpin and Settle do nothing.
type LiveConnHandle struct {
	reg *LiveConns
	e   *liveConnEntry
}

// LiveConnFromContext returns the handle of the live connection whose
// Register context ctx derives from, or nil.
func LiveConnFromContext(ctx context.Context) *LiveConnHandle {
	if ctx == nil {
		return nil
	}
	h, _ := ctx.Value(liveConnKey{}).(*LiveConnHandle)
	return h
}

// SettleLiveConn settles the live connection carried by ctx (see
// LiveConnHandle.Settle). The session calls it after dispatching each
// Pipeline Result — right after releasing the pins handed off for that
// Result (HoldPinHandoff.Release) — so a deferred cut runs only once the
// Result of the last hold reached the wire. A ctx without a handle is a
// no-op.
func SettleLiveConn(ctx context.Context) {
	LiveConnFromContext(ctx).Settle()
}

// Pin records an intercept hold about to start on the connection, so a
// Reconcile that revokes the connection defers its cut. It reports false
// when the connection was already cut or is revoke-pending: the caller
// must not hold, and answers the envelope as a target scope block instead.
// Each successful Pin must be paired with exactly one Unpin — by the
// caller, or by the HoldPinHandoff it handed the pin to.
//
// Refusing while pending keeps the deferral bounded: only the holds that
// were in flight when the connection was revoked delay the cut. Otherwise
// concurrent long-lived streams (h2 gRPC / SSE with a Receive intercept
// rule) could chain new holds so the pin count never reaches 0 and the
// connection is never cut. While pending only Receive envelopes reach
// Pin — HostScopeStep blocks every Send first. A revocation withdrawn by
// a widening Reconcile / Settle clears pending, so Pin succeeds again.
func (h *LiveConnHandle) Pin() bool {
	if h == nil {
		return true
	}
	h.reg.mu.Lock()
	defer h.reg.mu.Unlock()
	if h.e.cut.Load() || h.e.pending.Load() {
		return false
	}
	h.e.pins++
	return true
}

// Unpin drops one pin. It never cuts the connection: Settle (called by the
// session after dispatch) decides the cut. Inside a session relay loop the
// InterceptStep does not Unpin at hold resolution but hands the pin off
// (HandOffHoldPin), and the loop Unpins it after dispatching the hold's
// Result (HoldPinHandoff.Release).
func (h *LiveConnHandle) Unpin() {
	if h == nil {
		return
	}
	h.reg.mu.Lock()
	if h.e.pins > 0 {
		h.e.pins--
	}
	h.reg.mu.Unlock()
}

// RevokePending reports whether the connection was revoked by a policy
// change — its cut is deferred for in-flight holds, or it was already cut.
// Lock-free; HostScopeStep calls it for every Send-direction envelope.
func (h *LiveConnHandle) RevokePending() bool {
	if h == nil {
		return false
	}
	if h.e.pending.Load() {
		return true
	}
	return h.e.cut.Load()
}

// ResolveOpaque marks the connection as resolved to a route that never
// yields an HTTP request path, and returns the admitting gate's scope
// check run strictly for such a route (USK-1130 review S-1). The raw relay
// calls it once before relaying: a gate admits a path-scoped allow
// provisionally on routes that may still carry HTTP, and a route that
// resolved to raw bytes must then be refused as the strict gate would have
// refused it.
//
// From then on every re-evaluation — Reconcile, ReconcileWithDeferred and
// Settle — runs the strict check too (USK-1283), so narrowing a host-only
// allow to a path-scoped one cuts the relay just as it refuses an
// identical new one. Without the mark the provisional check, which a
// path-scoped allow passes, kept the relay open.
//
// Ordering: the mark is stored before the strict check runs, and the relay
// starts only after this returns. A scope writer changes the rules and
// then calls Reconcile, which loads the mark per entry. Go's atomics and
// the scope's RWMutex are sequentially consistent, so either Reconcile's
// load sees the mark (and evaluates strictly), or it ran before the Store
// — and then the narrowed rules were already written when the strict check
// below reads them, so the relay is refused before it relays a byte. There
// is no window in which a relayed connection is re-evaluated
// provisionally after an admitting strict check.
//
// The check falls back to the gate's own check when the gate registered no
// strict variant (Admit is then already strict); a nil handle allows.
func (h *LiveConnHandle) ResolveOpaque() (allowed bool, reason string) {
	return h.ResolveOpaqueWith("", nil)
}

// ResolveOpaqueWith is ResolveOpaque for an HTTP/1 CONNECT that an
// upstream proxy answered 2xx (USK-1513). The relay then carries bytes to
// two targets: the proxy the gate admitted and tunnelTarget, the CONNECT's
// own target, which tunnel checks (HTTPScopeStep's CONNECT authority
// check). Both are re-evaluated from then on — Reconcile,
// ReconcileWithDeferred and Settle cut the tunnel when either fails — and
// the returned verdict is both checks run now (the gate's strictly).
//
// Ordering is ResolveOpaque's: the tunnel check and the opaque mark are
// both stored before the checks run, and the relay starts only after this
// returns. A scope writer changes the rules and then calls Reconcile, which
// loads both per entry; either its load sees them, or it ran before the
// stores — and then the narrowed rules were already written when the
// checks below read them, so the tunnel is refused before it relays a
// byte.
//
// A nil tunnel is ResolveOpaque. A nil handle runs tunnel alone (allows
// when tunnel is nil).
func (h *LiveConnHandle) ResolveOpaqueWith(tunnelTarget string, tunnel LiveConnAdmitFunc) (allowed bool, reason string) {
	if h == nil {
		if tunnel != nil {
			return tunnel()
		}
		return true, ""
	}
	if tunnel != nil {
		h.e.tunnel.Store(&liveConnTunnel{target: tunnelTarget, check: tunnel})
	}
	h.e.opaque.Store(true)
	if admit := h.e.admitFunc(); admit != nil {
		return admit()
	}
	return true, ""
}

// Settle cuts the connection iff it is revoke-pending, no hold is in
// flight, and its admission check still fails; if the check passes again
// (the scope was widened meanwhile) the revocation is withdrawn instead.
// The fast path (not pending) takes no lock.
func (h *LiveConnHandle) Settle() {
	if h == nil || !h.e.pending.Load() {
		return
	}
	r, e := h.reg, h.e
	r.mu.Lock()
	ready := !e.cut.Load() && e.pending.Load() && e.pins == 0
	r.mu.Unlock()
	if !ready {
		return
	}
	allowed, reason := true, ""
	if admit := e.admitFunc(); admit != nil {
		allowed, reason = admit()
	}

	r.mu.Lock()
	if e.cut.Load() || !e.pending.Load() || e.pins > 0 {
		// A concurrent Reconcile / Settle decided (a widening one may
		// also have let a new hold Pin since).
		r.mu.Unlock()
		return
	}
	trigger := e.trigger
	if allowed {
		e.pending.Store(false)
		e.trigger = ""
		r.mu.Unlock()
		r.logger.Info("live connection revocation withdrawn: target admitted again",
			r.logAttrs(e, "trigger", trigger)...)
		return
	}
	e.cut.Store(true)
	r.mu.Unlock()
	e.cancel(fmt.Errorf("%w: %s", ErrTargetScopeRevoked, reason))
	r.logger.Info("live connection closed: target no longer in scope",
		r.logAttrs(e, "reason", reason, "trigger", trigger, "deferred", true)...)
}

// Retarget moves the live connection's registration to a new target
// (USK-1410): the plain-HTTP forward proxy switches a keep-alive
// connection's upstream when a later request names another host, and from
// then on the connection survives a policy change iff an identical new
// connection to target would be admitted. admit / admitOpaque are the
// gate's checks for target (LiveConn.Admit / AdmitOpaque).
//
// Race semantics mirror Register: the registration is swapped first and
// admit is then re-run once, so a policy change that lands concurrently
// is seen either by Reconcile (judging target) or by this re-check. When
// the re-check fails the previous registration is restored — unless a
// concurrent Retarget replaced it — and a *ScopeAdmissionError wrapping
// ErrTargetScopeRevoked is returned; the caller must refuse the request.
// A connection already cut cannot be retargeted (an error wrapping
// ErrTargetScopeRevoked). A nil handle allows every retarget.
func (h *LiveConnHandle) Retarget(target string, admit, admitOpaque LiveConnAdmitFunc) error {
	if h == nil {
		return nil
	}
	r, e := h.reg, h.e
	r.mu.Lock()
	if e.cut.Load() {
		r.mu.Unlock()
		return fmt.Errorf("%w: connection already closed", ErrTargetScopeRevoked)
	}
	prev := e.info.Load()
	next := *prev
	next.Target = target
	next.Admit = admit
	next.AdmitOpaque = admitOpaque
	e.info.Store(&next)
	r.mu.Unlock()

	if admit == nil {
		return nil
	}
	if allowed, reason := admit(); !allowed {
		r.mu.Lock()
		e.info.CompareAndSwap(&next, prev)
		r.mu.Unlock()
		return &ScopeAdmissionError{Reason: reason}
	}
	return nil
}

// holdPinHandoffKey is the context key under which WithHoldPinHandoff
// stores its *HoldPinHandoff.
type holdPinHandoffKey struct{}

// HoldPinHandoff carries the live-connection pins of intercept holds that
// resolved during one Pipeline pass from the InterceptStep to the session
// relay loop that runs the pass (USK-1196). The hold's pin must outlive
// the hold itself: it is released only after the session dispatched the
// hold's Result (client.Send of the 403, the released frame / event, ...),
// so that a sibling stream's Settle — or a second Reconcile — cannot cut
// the shared connection while that Result is still on its way to the wire.
//
// One collector belongs to one relay-loop goroutine. The loop releases it
// before every Settle (loop top and exit), so each adopted pin is unpinned
// exactly once.
type HoldPinHandoff struct {
	// n mirrors len(pins) so Release with nothing adopted (every pass
	// without a hold) takes no lock.
	n    atomic.Int32
	mu   sync.Mutex
	pins []*LiveConnHandle
}

// WithHoldPinHandoff returns a context derived from ctx that carries a new
// HoldPinHandoff, and the collector itself. Pass the derived context only
// to the calls that run the Pipeline.
func WithHoldPinHandoff(ctx context.Context) (context.Context, *HoldPinHandoff) {
	c := &HoldPinHandoff{}
	return context.WithValue(ctx, holdPinHandoffKey{}, c), c
}

// HandOffHoldPin transfers ownership of one successful Pin of h to the
// HoldPinHandoff carried by ctx. It reports false — and the caller keeps
// the pin and must Unpin it — when h is nil or ctx carries no collector
// (a Pipeline run outside a session relay loop: MCP resend / fuzz,
// record-only pipelines).
func HandOffHoldPin(ctx context.Context, h *LiveConnHandle) bool {
	if h == nil || ctx == nil {
		return false
	}
	c, _ := ctx.Value(holdPinHandoffKey{}).(*HoldPinHandoff)
	if c == nil {
		return false
	}
	c.mu.Lock()
	c.pins = append(c.pins, h)
	c.n.Store(int32(len(c.pins)))
	c.mu.Unlock()
	return true
}

// Release unpins every pin handed off to c since the previous Release, so
// each adopted pin is unpinned exactly once. Call it before Settle, after
// the Result of the pass was dispatched. Idempotent; nil-safe.
func (c *HoldPinHandoff) Release() {
	if c == nil || c.n.Load() == 0 {
		return
	}
	c.mu.Lock()
	pins := c.pins
	c.pins = nil
	c.n.Store(0)
	c.mu.Unlock()
	for _, h := range pins {
		h.Unpin()
	}
}
