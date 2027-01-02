// Package mcp fuzz_http_helpers.go holds the building blocks used by
// fuzz_http.go: input validation, base-envelope construction (reusing
// resend_http helpers), variant enumeration (cartesian product with
// hard cap), per-variant payload application against the HTTPMessage
// envelope, the dial / pipeline factory (reused from resend_http), the
// per-variant run loop, and result formatting.
//
// # Payload passthrough — by design (MITM principle)
//
// Position payloads substituted into the HTTPMessage envelope via
// applyFuzzHTTPPosition / applyFuzzHTTPRoot are written verbatim,
// including CR/LF and other control characters. This is intentional:
// fuzz_http is the path most useful for request smuggling, header
// injection, URL/path injection, and CRLF-injection fuzzing. Adding a
// CRLF guard at substitution time would defeat the purpose of the tool.
//
// This is consistent with the project-wide MITM Implementation Principle
// "Do not normalize what the wire did not normalize" (CLAUDE.md). Note
// that this is asymmetric with the base-headers path: validateResendHTTPInput
// (called via fuzzHTTPInputToResendHTTP / validateHeaderKVList) does
// reject CR/LF in user-supplied *base* headers, but per-position
// payloads bypass that guard by design. Callers that need a strict
// (no-CRLF) mode should pre-filter their payload lists at the call
// site.
//
// SafetyFilter input gating still runs per-variant inside
// runFuzzHTTPSingleVariant (after position application, before the
// upstream dial), so the destructive-sql / destructive-os-command
// presets continue to apply to the substituted payload — fuzzing CRLF
// is allowed; sending `rm -rf /` is not, when the configured rules say
// so.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/macro"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
	"github.com/usk6666/yorishiro-proxy/internal/session"
)

// maxFuzzHTTPVariants caps the cartesian product across all positions.
// 1000 variants is a balance between meaningful synchronous fuzz runs
// and bounded server-side resource use; callers that need more should
// chain calls.
const maxFuzzHTTPVariants = 1000

// maxFuzzHTTPPositions caps the number of positions per call. With 1000
// total variants and 8 positions you have at most ~2.4 payloads per
// position, which is mostly useless — practical fuzz jobs use 1-3
// positions. The cap is generous (32) so it almost never bites.
const maxFuzzHTTPPositions = 32

// maxFuzzHTTPPayloadSize caps the *decoded* size of a single position
// payload. Without a cap, a 16 MiB payload * maxFuzzHTTPVariants (1000)
// would queue up 16 GiB of allocated payload bytes (sequential, not
// concurrent — but still a footgun). 1 MiB is generous for header /
// URL / body fuzz cases (resend_http itself caps user-supplied bodies
// at the same order of magnitude).
const maxFuzzHTTPPayloadSize = 1 << 20

// validFuzzHTTPRoots lists the HTTPMessage root field paths that
// fuzz_http accepts. headers[N].name and headers[N].value are matched
// separately via regex; this set covers the scalar fields.
var validFuzzHTTPRoots = map[string]bool{
	"method":    true,
	"scheme":    true,
	"authority": true,
	"path":      true,
	"raw_query": true,
	"body":      true,
}

// fuzzHTTPHeadersPathRE matches "headers[N].name" or "headers[N].value"
// where N is a non-negative decimal integer. Captures the index and
// the field name.
var fuzzHTTPHeadersPathRE = regexp.MustCompile(`^headers\[(\d+)\]\.(name|value)$`)

// validateFuzzHTTPInput rejects malformed inputs at the schema
// boundary before any expensive lookups (flow store, dial) run.
//
// Inherits all of resend_http's validation discipline (CRLF guards on
// user-supplied URL components via the underlying resend_http
// helpers); fuzz-specific validation is layered on top:
// - positions list non-empty and within the per-call cap
// - each path resolves to a known HTTPMessage field
// - each payloads list non-empty
// - cartesian product within maxFuzzHTTPVariants
func validateFuzzHTTPInput(input *fuzzHTTPInput) error {
	rh := fuzzHTTPInputToResendHTTP(input)
	if err := validateResendHTTPInput(&rh); err != nil {
		return err
	}
	if len(input.Positions) == 0 {
		return errors.New("positions must contain at least one entry")
	}
	if len(input.Positions) > maxFuzzHTTPPositions {
		return fmt.Errorf("positions has %d entries; max %d per call", len(input.Positions), maxFuzzHTTPPositions)
	}
	totalVariants := 1
	for i, p := range input.Positions {
		if err := validateFuzzHTTPPosition(i, p); err != nil {
			return err
		}
		totalVariants *= len(p.Payloads)
		if totalVariants > maxFuzzHTTPVariants {
			return fmt.Errorf("positions cartesian product exceeds %d variants (computed at position %d); reduce payload counts or split into multiple calls", maxFuzzHTTPVariants, i)
		}
	}
	if err := ValidateMacroConfig("pre_macro", input.PreMacro, true); err != nil {
		return err
	}
	if err := ValidateMacroConfig("post_macro", input.PostMacro, false); err != nil {
		return err
	}
	return nil
}

// validateFuzzHTTPPosition validates one position entry: the path must
// resolve to a known HTTPMessage field, the payloads list must be
// non-empty, and the encoding must be in the allowlist.
func validateFuzzHTTPPosition(index int, p fuzzHTTPPosition) error {
	if p.Path == "" {
		return fmt.Errorf("positions[%d]: path must not be empty", index)
	}
	if !isValidFuzzHTTPPath(p.Path) {
		return fmt.Errorf("positions[%d]: unsupported path %q (valid: method, scheme, authority, path, raw_query, body, headers[N].name, headers[N].value)", index, p.Path)
	}
	if len(p.Payloads) == 0 {
		return fmt.Errorf("positions[%d]: payloads must contain at least one element", index)
	}
	if p.Encoding != "" && p.Encoding != "text" && p.Encoding != "base64" {
		return fmt.Errorf("positions[%d]: unsupported encoding %q: must be text or base64", index, p.Encoding)
	}
	return nil
}

// isValidFuzzHTTPPath reports whether path resolves to a supported
// HTTPMessage field. Scalar paths are exact-match against
// validFuzzHTTPRoots; headers[N] paths are regex-matched.
func isValidFuzzHTTPPath(path string) bool {
	if validFuzzHTTPRoots[path] {
		return true
	}
	return fuzzHTTPHeadersPathRE.MatchString(path)
}

// fuzzHTTPInputToResendHTTP projects fuzz_http base fields onto a
// resendHTTPInput so we can reuse resend_http's validation and base-
// envelope helpers without copy-paste. Fuzz-specific fields
// (Positions, StopOn5xx) are not part of the projection.
func fuzzHTTPInputToResendHTTP(input *fuzzHTTPInput) resendHTTPInput {
	return resendHTTPInput{
		FlowID:         input.FlowID,
		Method:         input.Method,
		Scheme:         input.Scheme,
		Authority:      input.Authority,
		Path:           input.Path,
		RawQuery:       input.RawQuery,
		Headers:        input.Headers,
		Body:           input.Body,
		BodyEncoding:   input.BodyEncoding,
		BodySet:        input.BodySet,
		BodyPatches:    input.BodyPatches,
		OverrideHost:   input.OverrideHost,
		TLSFingerprint: input.TLSFingerprint,
		HTTPVersion:    input.HTTPVersion,
		TimeoutMs:      input.TimeoutMs,
		Tag:            input.Tag,
	}
}

// fuzzHTTPPlan is the resolved base envelope + variant enumeration.
//
// hostInjected and userHeaderCount carry the metadata produced by
// buildResendHTTPEnvelopeWithMeta so applyFuzzHTTPPosition can resolve
// `headers[N]` against the user-supplied input array rather than the
// post-injection envelope wire order (USK-830). When hostInjected is
// true, position index N maps to envelope index N+1 (skipping the
// synthetic `Host:` that ensureResendHTTPHostHeader prepends when the
// input array omits Host). userHeaderCount is the upper bound for
// valid `headers[N]` indexes — used to surface operator-visible bounds
// errors that match the input schema rather than the wire reality.
type fuzzHTTPPlan struct {
	baseEnv         *envelope.Envelope
	baseMsg         *envelope.HTTPMessage
	dialAddr        string
	useTLS          bool
	sni             string
	overrideHost    string
	positions       []fuzzHTTPPosition
	totalVariants   int
	hostInjected    bool
	userHeaderCount int
	// warnings is surfaced as fuzzHTTPResult.Warnings (USK-1400).
	warnings []string
}

// buildFuzzHTTPPlan resolves the base envelope (delegating to
// resend_http's buildResendHTTPEnvelopeWithMeta) and computes the dial
// target + total variant count. The metadata captures whether
// ensureResendHTTPHostHeader prepended a synthetic Host header, which
// applyFuzzHTTPPosition uses to align `headers[N]` indexes against the
// user-input array (USK-830).
func (s *Server) buildFuzzHTTPPlan(ctx context.Context, input *fuzzHTTPInput) (*fuzzHTTPPlan, error) {
	rh := fuzzHTTPInputToResendHTTP(input)
	baseEnv, meta, err := s.buildResendHTTPEnvelopeWithMeta(ctx, &rh)
	if err != nil {
		return nil, err
	}
	baseMsg, ok := baseEnv.Message.(*envelope.HTTPMessage)
	if !ok {
		return nil, fmt.Errorf("fuzz_http: base envelope has %T, expected *HTTPMessage", baseEnv.Message)
	}

	addr, useTLS, sni, err := resolveResendHTTPDial(baseMsg, input.OverrideHost, meta.TLSUpgraded)
	if err != nil {
		return nil, err
	}
	// USK-1167: Host values a position replaces, or that carry a §var§
	// placeholder, are not judged here: their sent form only exists per
	// variant, and checkFuzzHTTPVariantScope judges every variant's Host
	// values after positions and §var§ expansion, before send.
	// USK-1274: likewise the absolute-form request-target authority is
	// judged here only when no position and no §var§ rewrites the path.
	hostHeaders := fuzzHTTPPlanHostHeaders(baseMsg.Headers, input.Positions, meta.HostInjected)
	absAuthority := ""
	if !fuzzHTTPPlanPathVaries(baseMsg, input.Positions) {
		absAuthority = http1.SyntheticAbsoluteFormAuthority(baseMsg)
	}
	if err := s.checkResendHTTPScopeHostHeaders(baseMsg, addr, input.OverrideHost, useTLS, hostHeaders, absAuthority); err != nil {
		return nil, err
	}

	totalVariants := 1
	truncWarnings := meta.Warnings
	for _, p := range input.Positions {
		totalVariants *= len(p.Payloads)
		if p.Path == "body" {
			// Every variant replaces the whole body, so none sends the
			// truncated recording (USK-1400). The dial notes (USK-1064)
			// still apply to every variant.
			truncWarnings = nil
		}
	}
	var warnings []string
	warnings = append(warnings, meta.DialWarnings...)
	warnings = append(warnings, truncWarnings...)

	return &fuzzHTTPPlan{
		baseEnv:         baseEnv,
		baseMsg:         baseMsg,
		dialAddr:        addr,
		useTLS:          useTLS,
		sni:             sni,
		overrideHost:    input.OverrideHost,
		positions:       input.Positions,
		totalVariants:   totalVariants,
		hostInjected:    meta.HostInjected,
		userHeaderCount: meta.UserHeaderCount,
		warnings:        warnings,
	}, nil
}

// fuzzHTTPPlanHostHeaders returns the base headers whose Host value the
// plan-level scope check can judge: it drops every header a
// headers[N].name / .value position targets (the variant rewrites its
// name or value) and every header whose value contains a §var§ marker
// (expandFuzzHTTPEnvelope rewrites it per variant). Index mapping follows
// applyFuzzHTTPPosition: with hostInjected, user index N is envelope
// index N+1. The input slice is not modified.
func fuzzHTTPPlanHostHeaders(headers []envelope.KeyValue, positions []fuzzHTTPPosition, hostInjected bool) []envelope.KeyValue {
	targeted := make(map[int]bool)
	for _, p := range positions {
		m := fuzzHTTPHeadersPathRE.FindStringSubmatch(p.Path)
		if m == nil {
			continue
		}
		idx, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		if hostInjected {
			idx++
		}
		targeted[idx] = true
	}
	out := make([]envelope.KeyValue, 0, len(headers))
	for i, kv := range headers {
		if targeted[i] || strings.Contains(kv.Value, "§") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// fuzzHTTPPlanPathVaries reports whether a variant's request-target path
// can differ from the base message's: a `path` position replaces it, or it
// carries a §var§ placeholder. raw_query cannot move the authority of an
// absolute-form target (it is written after "?"), so it is not counted.
func fuzzHTTPPlanPathVaries(base *envelope.HTTPMessage, positions []fuzzHTTPPosition) bool {
	if strings.Contains(base.Path, "§") {
		return true
	}
	for _, p := range positions {
		if p.Path == "path" {
			return true
		}
	}
	return false
}

// runFuzzHTTPVariants iterates the cartesian product of all positions,
// running each variant through the resend_http pipeline + dial path.
// Returns the per-variant rows, the count of completed variants, and
// an optional stop reason ("" when all variants ran to completion).
//
// USK-827: persists one fuzz_results row per variant via
// FuzzStore.SaveFuzzResult so `query fuzz_results { fuzz_id }` is
// populated for both successful and error variants. Store-write
// failures are non-fatal (slog.Warn + continue) — the wire data is on
// disk via RecordStep and remains the source of truth.
//
// USK-961: scope="job" hooks fire exactly once outside the variant
// loop against a separate job-scoped kvStore that is merged into each
// iteration's per-variant store. pre-job runs between loop-state setup
// and the for-variant loop; post-job runs after the loop body exits
// (including the stop_on_5xx terminal path, but NOT on ctx cancel or
// pre-job abort).
func (s *Server) runFuzzHTTPVariants(ctx context.Context, plan *fuzzHTTPPlan, timeout time.Duration, stopOn5xx bool, tag, fuzzID string, upstreamProxy *UpstreamProxyConfig, preMacro, postMacro *MacroConfig) ([]fuzzHTTPVariantRow, int, string, error) {
	loop := buildFuzzHTTPVariantLoop(s, plan, timeout, stopOn5xx, tag, fuzzID, upstreamProxy, preMacro, postMacro)

	// USK-961 pre-job: fire once before the variant loop. Abort short-
	// circuits the whole job; skip returns success with stopped_reason;
	// continue records the error and proceeds with whatever jobKVStore
	// captured.
	if IsJobScope(preMacro) {
		jobAction, stopReason, retErr := loop.runPreJobMacro(ctx)
		if retErr != nil {
			return loop.rows, loop.completed, "", retErr
		}
		if jobAction == fuzzHTTPPreJobSkipAll {
			return loop.rows, loop.completed, stopReason, nil
		}
	}

	completedNormally, earlyStopReason, retErr := loop.runVariantLoop(ctx)
	if retErr != nil {
		return loop.rows, loop.completed, "", retErr
	}

	// USK-961 post-job: fire after the variant loop exits. Q5 rule —
	// post-job fires on natural exhaustion or stop_on_5xx exit, but NOT
	// on ctx cancel. completedNormally captures "we reached the
	// post-job firing path through a non-cancel exit".
	if completedNormally && IsJobScope(postMacro) {
		loop.runPostJobMacro(ctx)
	}

	return loop.rows, loop.completed, earlyStopReason, nil
}

// buildFuzzHTTPVariantLoop assembles the per-run state container shared
// by all variants. Split out of runFuzzHTTPVariants to keep that function
// below the gocyclo threshold; the construction logic is mechanical and
// has no branch fan-out outside the hook-config assembly.
func buildFuzzHTTPVariantLoop(s *Server, plan *fuzzHTTPPlan, timeout time.Duration, stopOn5xx bool, tag, fuzzID string, upstreamProxy *UpstreamProxyConfig, preMacro, postMacro *MacroConfig) *fuzzHTTPVariantLoop {
	loop := &fuzzHTTPVariantLoop{
		s:             s,
		plan:          plan,
		timeout:       timeout,
		stopOn5xx:     stopOn5xx,
		tag:           tag,
		fuzzID:        fuzzID,
		upstreamProxy: upstreamProxy,
		preMacro:      preMacro,
		postMacro:     postMacro,
		// The wire protocol is fixed for the whole run by the base plan
		// (USK-1198): every variant goes out over the same version, and
		// the encoder registry shared by PluginStepPost and RecordStep
		// matches it.
		encoders: resendHTTPEncoderRegistry(plan.baseMsg.HTTPVersion),
	}
	loop.pipe = s.buildFuzzHTTPPipeline(loop.encoders)
	loop.dial = buildResendHTTPDialFunc(resendHTTPDialConfig{
		transport:     s.connector.tlsTransport,
		addr:          plan.dialAddr,
		useTLS:        plan.useTLS,
		sni:           plan.sni,
		httpVersion:   plan.baseMsg.HTTPVersion,
		h2Fingerprint: s.currentTLSFingerprint(),
	})

	// Strip the port to align rate-limit bucket keys with the live data path
	// (connector/connect_handler.go, http1_forward_handler.go, socks5.go) and
	// with target_scope matching, both of which key on host only. Falling
	// back to the raw authority on SplitHostPort error mirrors the
	// connector's behaviour for entries without an explicit port.
	rateLimitHost, _, err := net.SplitHostPort(plan.baseMsg.Authority)
	if err != nil {
		rateLimitHost = plan.baseMsg.Authority
	}
	loop.rateLimitHost = rateLimitHost

	loop.hookExec = BuildIterationHookExecutor(s, preMacro, postMacro)
	loop.jobHookExec, loop.jobKVStore = BuildJobHookExecutor(s, preMacro, postMacro)

	loop.rows = make([]fuzzHTTPVariantRow, 0, plan.totalVariants)
	loop.indices = make([]int, len(plan.positions))

	return loop
}

// runVariantLoop drives the variant loop body and returns
// (completedNormally, earlyStopReason, retErr). completedNormally is
// true when the loop reached the post-job firing path (natural
// exhaustion or stop_on_5xx); it is false on ctx cancel. retErr
// non-nil signals an unrecoverable abort and post-job MUST NOT fire.
//
// USK-979: ctx-cancel detection bubbles up through retErr wrapped with
// %w so errors.Is(retErr, context.Canceled) / context.DeadlineExceeded
// drives the post-job gate. The ctx-cancel error is consumed here (NOT
// returned to the caller) so the run still reports success with a
// stopped_reason — preserving the pre-refactor in-band cancel semantics
// (Q23 / TestFuzzHTTP_FinalizesUnderCallerCancel).
func (l *fuzzHTTPVariantLoop) runVariantLoop(ctx context.Context) (bool, string, error) {
	for variantIdx := 0; variantIdx < l.plan.totalVariants; variantIdx++ {
		stop, retErr := l.runOne(ctx, variantIdx)
		if retErr != nil {
			if errors.Is(retErr, context.Canceled) || errors.Is(retErr, context.DeadlineExceeded) {
				// Q5: post-job does NOT fire on ctx cancel. Surface the
				// cancel reason via stopped_reason for parity with the
				// pre-USK-979 string-sentinel path; do NOT propagate as
				// retErr so the caller still finalizes the fuzz_jobs
				// row normally.
				return false, fmt.Sprintf("ctx cancelled: %v", retErr), nil
			}
			// pre-iteration abort or other unrecoverable error. Per
			// Q5: post-job does NOT fire on pre-iteration abort.
			return false, "", retErr
		}
		if stop == "" {
			continue
		}
		// stop_on_5xx reaches here. Per Q5: post-job fires on stop_on_5xx.
		return true, stop, nil
	}
	return true, "", nil
}

// fuzzHTTPVariantLoop bundles the per-run state shared across iterations
// so the inner loop body (runOne) is a method on a small struct instead
// of an 11-argument free function. The split keeps cyclomatic complexity
// per method below the project threshold without changing semantics.
//
// USK-961 adds jobKVStore + jobHookExec for scope="job" hooks. The two
// kvStores (per-iteration + job) are deliberately separate: per-iteration
// reserved keys (§__iteration§ / §__nonce§ / __response_*) overwrite any
// conflicting keys from the job store at iteration start ("iteration
// wins" — matches the existing "caller wins" precedent in
// executePreMacro / executePostMacro's vars-merge dance).
type fuzzHTTPVariantLoop struct {
	s             *Server
	plan          *fuzzHTTPPlan
	timeout       time.Duration
	stopOn5xx     bool
	tag           string
	fuzzID        string
	upstreamProxy *UpstreamProxyConfig
	preMacro      *MacroConfig
	postMacro     *MacroConfig
	encoders      *pipeline.WireEncoderRegistry
	pipe          *pipeline.Pipeline
	dial          session.DialFunc
	hookExec      *hookExecutor
	// jobHookExec is the executor for scope="job" hooks. Distinct from
	// hookExec so the iteration-side hookState.preMacroExecuted state is
	// not flipped by the job-side single-fire call. Nil when no hook is
	// scope="job".
	jobHookExec *hookExecutor
	// jobKVStore is the kvStore shared across all variants for scope="job"
	// hooks. pre-job extracts land here; iteration runs copy this into a
	// fresh per-iteration kvStore before seeding reserved keys; post-job
	// reads back what pre-job wrote. Nil when no hook is scope="job".
	jobKVStore    map[string]string
	rateLimitHost string

	rows      []fuzzHTTPVariantRow
	indices   []int
	completed int
}

// runOne executes a single iteration of the variant loop. Returns
// (stopReason, retErr): stopReason "" means continue; non-empty means
// stop with that reason (e.g., stop_on_5xx); retErr propagates an
// abort up the call stack. ctx cancel is surfaced via retErr wrapped
// with %w so the caller can distinguish via errors.Is(context.Canceled)
// / errors.Is(context.DeadlineExceeded) instead of string-matching the
// stop reason (USK-979). The branching is by design: upstream resolution
// / pre macro / template expansion each have their own short-circuit
// semantics, and a single return type would conflate them.
func (l *fuzzHTTPVariantLoop) runOne(ctx context.Context, variantIdx int) (string, error) {
	select {
	case <-ctx.Done():
		return "", fmt.Errorf("variant %d: %w", variantIdx, ctx.Err())
	default:
	}

	payloads, err := decodeFuzzHTTPPayloads(l.plan.positions, l.indices)
	if err != nil {
		return "", fmt.Errorf("variant %d: decode payloads: %w", variantIdx, err)
	}

	prep, stopReason, retErr := l.prepareIteration(ctx, variantIdx, payloads)
	if retErr != nil {
		return "", retErr
	}
	if stopReason != "" {
		return stopReason, nil
	}
	if prep.skipped {
		// USK-981: bump the iteration counter even on skip so RunInterval
		// engine gates (every_n) treat skipped iterations as consuming
		// their slot. Without this, on iteration 3 the gate would still
		// see requestCount=0 from the iter-0 skip and re-fire pre_macro
		// on every subsequent iteration.
		//
		// USK-982: stay on counter-only Bump here — the skip path never
		// reached the wire so there is no wire result to record. The
		// previous wire-completed iteration's lastStatusCode / lastError
		// remain in place, so an on_error gate on the next iteration
		// still reacts to the most recent real outcome.
		BumpHookIterationCount(l.hookExec)
		nextIndices(l.indices, l.plan.positions)
		return "", nil
	}
	iterCtx := prep.iterCtx
	kvStore := prep.kvStore

	if err := l.s.waitRateLimit(ctx, l.rateLimitHost); err != nil {
		return fmt.Sprintf("rate limit: %v", err), nil
	}

	// Capture unresolved-token list AFTER kvStore is populated with
	// pre_macro extracts but BEFORE the variant fires.
	unresolved := collectUnresolvedFuzzTokens(l.plan.positions, payloads, kvStore)

	expandedPayloads, expandErr := expandFuzzHTTPPayloads(payloads, kvStore)
	if expandErr != nil {
		l.recordVariantError(ctx, variantIdx, payloads, fmt.Sprintf("template expansion: %v", expandErr))
		// USK-982: counter-only bump — like prep.skipped, template-
		// expansion failures never reached the wire, so lastStatusCode /
		// lastError carry over from the previous wire-completed iter.
		BumpHookIterationCount(l.hookExec)
		nextIndices(l.indices, l.plan.positions)
		return "", nil
	}

	variantStart := time.Now()
	row, statusCode, runErr := l.s.runFuzzHTTPSingleVariant(iterCtx, l.plan, l.pipe, l.dial, l.timeout, variantIdx, expandedPayloads, l.tag, kvStore)
	row.DurationMs = time.Since(variantStart).Milliseconds()
	// USK-960: keep row.Payloads aligned with what saveFuzzHTTPResult
	// persists to fuzz_results.payloads — the operator-supplied (un-
	// expanded) payload map, NOT the post-template-expansion form.
	// Rationale: fuzz_results.payloads is the replay-input view (re-run
	// this row with a different kvStore); the wire-actual bytes are
	// already preserved via the per-variant Flow rows under row.StreamID.
	// Without this assignment the in-memory MCP response and the
	// persisted row diverged whenever any §var§ resolved.
	row.Payloads = payloads
	if runErr != nil {
		row.Error = runErr.Error()
	}
	if len(unresolved) > 0 {
		diag := fmt.Sprintf("unresolved-tokens: [%s]", strings.Join(unresolved, ", "))
		if row.Error == "" {
			row.Error = diag
		} else {
			row.Error = row.Error + "; " + diag
		}
	}
	l.rows = append(l.rows, row)
	l.completed++
	l.s.saveFuzzHTTPResult(ctx, l.fuzzID, variantIdx, row, payloads)

	// pre_macro outcome is guaranteed != fuzzHTTPPreSkipped here (the
	// skip branch above already short-circuited in prepareIteration via
	// the prep.skipped path).
	// USK-961: gate post-iteration on scope="iteration" (or empty —
	// defaults to iteration). scope="job" post runs once after the
	// variant loop completes.
	if IsIterationScope(l.postMacro) {
		l.runPostMacro(ctx, iterCtx, variantIdx, row, kvStore)
	}

	// USK-981 / USK-982: record the iteration's wire result so the next
	// runOne call's shouldRunPreMacro sees the correct lastStatusCode /
	// lastError for the on_error gate, AND advance the iteration counter
	// for the every_n gate. updateState bumps requestCount and records
	// (statusCode, runErr != nil) atomically — replacing the counter-
	// only BumpHookIterationCount used during USK-981.
	//
	// Note the per-call-site distinction: only this normal-path branch
	// has wire-result information. The pre-wire abort branches above
	// (prep.skipped, template-expansion error) keep BumpHookIterationCount
	// since they never reached the wire and have no wire result to
	// record — leaving lastStatusCode / lastError unchanged so the
	// previous wire-completed iteration's outcome carries over to the
	// next on_error evaluation.
	l.hookExec.updateState(statusCode, runErr != nil)

	nextIndices(l.indices, l.plan.positions)

	if l.stopOn5xx && statusCode >= 500 && statusCode < 600 {
		return fmt.Sprintf("stop_on_5xx: variant %d returned %d", variantIdx, statusCode), nil
	}
	return "", nil
}

// fuzzHTTPIterationPrep holds the per-iteration state produced by
// prepareIteration: the kvStore (merged from jobKVStore + reserved
// iteration keys), the iteration-scoped context (carrying upstream-proxy
// rotation), and the skipped flag set when pre-iteration's on_error=skip
// short-circuited the variant.
type fuzzHTTPIterationPrep struct {
	kvStore map[string]string
	iterCtx context.Context //nolint:containedctx // iterCtx is plumbed downstream as the per-variant ctx; carrying it on a value struct keeps the prepareIteration signature tractable
	skipped bool
}

// prepareIteration handles the per-variant kvStore setup, upstream-proxy
// resolution, and pre-iteration hook dispatch. Returns
// (prep, stopReason, retErr): stopReason "" + retErr nil means continue
// with prep; stopReason non-empty signals a non-fatal early stop
// (e.g. ctx cancel); retErr non-nil aborts the run; prep.skipped means
// the iteration was short-circuited and the caller should advance
// indices and continue to the next variant.
//
// Split out of runOne to keep that function below the gocyclo threshold.
func (l *fuzzHTTPVariantLoop) prepareIteration(ctx context.Context, variantIdx int, payloads map[string]string) (fuzzHTTPIterationPrep, string, error) {
	// Per-iteration kvStore — canonical state container for this variant.
	// USK-961 mix-scope path: copy job-scope extracts into the iteration
	// store BEFORE seeding reserved keys, so pre=job extracts flow into
	// every variant's template expansion AND per-iteration reserved keys
	// (§__iteration§, §__nonce§) overwrite any conflicting job-store keys
	// ("iteration wins" — matches the "caller wins" precedent in
	// executePreMacro). Seeded with §__iteration§ / §__nonce§ via
	// ResolveForIterationWithKV (or SeedIterationKV when no upstream
	// rotation is configured).
	//
	// USK-981 Vars injection order:
	//   1. jobKVStore copy (job-scope extracts and job-scope Vars)
	//   2. iteration-scope Vars (operator-supplied static overrides)
	//   3. SeedIterationKV (per-iteration reserved keys: __iteration,
	//      __nonce, and any upstream-proxy rotation extracts)
	//
	// The order matters: per-iteration reserved keys must be the last
	// writer so they win on collision, and Vars must be injected with
	// reserved-key silent-drop (USK-981 Q2) so a Vars entry like
	// {"__iteration":"override"} is dropped at injection rather than
	// shadowing the value the iteration loop will seed.
	//
	// USK-983: the build sequence is shared with fuzz_ws / fuzz_grpc /
	// fuzz_raw via PrepareIteration in fuzz_macro_common.go.
	kvStore := PrepareIteration(l.jobKVStore, l.preMacro, l.postMacro, variantIdx)

	iterCtx, ipErr := l.upstreamProxy.ResolveForIterationWithKV(ctx, variantIdx, kvStore)
	if ipErr != nil {
		l.recordVariantError(ctx, variantIdx, payloads, ipErr.Error())
		return fuzzHTTPIterationPrep{skipped: true}, "", nil
	}

	// USK-961: pre-iteration only fires when pre is configured at
	// scope="iteration" (empty defaults to iteration). When pre is
	// scope="job", the executor was invoked once outside the loop.
	if !IsIterationScope(l.preMacro) {
		return fuzzHTTPIterationPrep{kvStore: kvStore, iterCtx: iterCtx}, "", nil
	}
	preState, retErr := l.runPreMacro(ctx, iterCtx, variantIdx, payloads, kvStore)
	if retErr != nil {
		return fuzzHTTPIterationPrep{}, "", retErr
	}
	if preState == fuzzHTTPPreSkipped {
		return fuzzHTTPIterationPrep{skipped: true}, "", nil
	}
	return fuzzHTTPIterationPrep{kvStore: kvStore, iterCtx: iterCtx}, "", nil
}

// fuzzHTTPPreMacroOutcome marks whether the variant loop should proceed
// with the upstream send after pre_macro resolution.
type fuzzHTTPPreMacroOutcome int

const (
	// fuzzHTTPPreOK = pre macro ran successfully, or was not configured;
	// continue to body send.
	fuzzHTTPPreOK fuzzHTTPPreMacroOutcome = iota
	// fuzzHTTPPreSkipped = pre macro failed under on_error=skip; the
	// caller has already recorded the skipped row, do NOT send the
	// variant, do NOT fire post_macro.
	fuzzHTTPPreSkipped
)

// runPreMacro dispatches the pre_macro hook for this iteration and
// translates the OnError policy into a pre-macro outcome. Returns
// (outcome, retErr): retErr non-nil aborts the whole fuzz run; outcome
// drives the caller's decision to send or short-circuit.
func (l *fuzzHTTPVariantLoop) runPreMacro(ctx context.Context, iterCtx context.Context, variantIdx int, payloads map[string]string, kvStore map[string]string) (fuzzHTTPPreMacroOutcome, error) {
	if l.preMacro == nil {
		return fuzzHTTPPreOK, nil
	}
	_, hookErr := l.hookExec.executePreMacro(iterCtx, kvStore)
	if hookErr == nil {
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, variantIdx, "pre", "", "ok", 0, "")
		return fuzzHTTPPreOK, nil
	}
	policy := l.preMacro.OnError
	if policy == "" {
		policy = "skip"
	}
	switch policy {
	case "abort":
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, variantIdx, "pre", "", "error", 0, hookErr.Error())
		return fuzzHTTPPreOK, fmt.Errorf("variant %d pre_macro hook abort: %w", variantIdx, hookErr)
	case "continue":
		slog.WarnContext(ctx, "fuzz_http: pre_macro hook error (on_error=continue)",
			"fuzz_id", l.fuzzID, "variant", variantIdx, "error", hookErr)
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, variantIdx, "pre", "", "error", 0, hookErr.Error())
		return fuzzHTTPPreOK, nil
	default: // skip
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, variantIdx, "pre", "", "skipped", 0, hookErr.Error())
		row := fuzzHTTPVariantRow{
			Index:    variantIdx,
			Payloads: payloads,
			Error:    fmt.Sprintf("pre_macro hook failed (on_error=skip): %v", hookErr),
		}
		l.rows = append(l.rows, row)
		l.completed++
		l.s.saveFuzzHTTPResult(ctx, l.fuzzID, variantIdx, row, payloads)
		return fuzzHTTPPreSkipped, nil
	}
}

// runPostMacro fires the post_macro hook against the same kvStore that
// pre_macro and the upstream-proxy expansion shared. Post failures
// NEVER abort the run — record a fuzz_macro_results row and return.
func (l *fuzzHTTPVariantLoop) runPostMacro(ctx context.Context, iterCtx context.Context, variantIdx int, row fuzzHTTPVariantRow, kvStore map[string]string) {
	responseStatus := row.StatusCode
	responseBody, responseHeaders := l.s.fetchFuzzVariantResponse(ctx, row.StreamID)
	hookErr := l.hookExec.executePostMacro(iterCtx, responseStatus, responseBody, responseHeaders, kvStore)
	if hookErr != nil {
		slog.WarnContext(ctx, "fuzz_http: post_macro hook error",
			"fuzz_id", l.fuzzID, "variant", variantIdx, "error", hookErr)
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, variantIdx, "post", "", "error", responseStatus, hookErr.Error())
		return
	}
	l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, variantIdx, "post", "", "ok", responseStatus, "")
}

// fuzzHTTPJobPreOutcome marks the pre-job hook's effect on the
// surrounding job loop.
type fuzzHTTPJobPreOutcome int

const (
	// fuzzHTTPPreJobOK = pre-job ran successfully (or under
	// on_error=continue): proceed with the variant loop.
	fuzzHTTPPreJobOK fuzzHTTPJobPreOutcome = iota
	// fuzzHTTPPreJobSkipAll = pre-job failed under on_error=skip: skip
	// the entire job. fuzz_http returns a successful result with
	// CompletedVariants=0 and stopped_reason set (U1 user-confirmed).
	fuzzHTTPPreJobSkipAll
)

// runPreJobMacro fires the pre_macro hook ONCE outside the variant loop
// (scope="job"). Behavior on failure follows the OnError policy:
//
//   - abort: return a wrapped error that aborts the whole job before any
//     variant runs (caller propagates as retErr).
//   - continue: log warn, record a fuzz_macro_results row at
//     index_num=-1, status="error"; proceed with whatever jobKVStore
//     captured.
//   - skip: record a fuzz_macro_results row at index_num=-1,
//     status="skipped"; return fuzzHTTPPreJobSkipAll so the caller
//     short-circuits the whole job with a stopped_reason (U1).
//
// fuzz_macro_results.index_num=-1 is the documented sentinel for
// job-scope hook rows (see FuzzMacroResult.IndexNum doc comment).
func (l *fuzzHTTPVariantLoop) runPreJobMacro(ctx context.Context) (fuzzHTTPJobPreOutcome, string, error) {
	if l.jobHookExec == nil || l.preMacro == nil || !IsJobScope(l.preMacro) {
		return fuzzHTTPPreJobOK, "", nil
	}
	_, hookErr := l.jobHookExec.executePreMacro(ctx, l.jobKVStore)
	if hookErr == nil {
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, jobScopeIndexNumSentinel, "pre", "", "ok", 0, "")
		return fuzzHTTPPreJobOK, "", nil
	}
	policy := l.preMacro.OnError
	if policy == "" {
		policy = "skip"
	}
	switch policy {
	case "abort":
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, jobScopeIndexNumSentinel, "pre", "", "error", 0, hookErr.Error())
		return fuzzHTTPPreJobOK, "", fmt.Errorf("pre_macro hook abort (scope=job): %w", hookErr)
	case "continue":
		slog.WarnContext(ctx, "fuzz_http: pre_macro hook error (scope=job, on_error=continue)",
			"fuzz_id", l.fuzzID, "error", hookErr)
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, jobScopeIndexNumSentinel, "pre", "", "error", 0, hookErr.Error())
		return fuzzHTTPPreJobOK, "", nil
	default: // skip — short-circuit the whole job with stopped_reason (U1)
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, jobScopeIndexNumSentinel, "pre", "", "skipped", 0, hookErr.Error())
		stopReason := fmt.Sprintf("pre_macro hook skipped (scope=job, on_error=skip): %v", hookErr)
		return fuzzHTTPPreJobSkipAll, stopReason, nil
	}
}

// runPostJobMacro fires the post_macro hook ONCE after the variant loop
// completes (scope="job"). Q5 rule: post-job fires on natural
// exhaustion or stop_on_5xx, but NOT on ctx cancel (the caller gates
// the call on completedNormally). Q21: post-job sees only the
// jobKVStore — per-iteration response keys (__response_*) are NOT
// available because each iteration's kvStore was discarded.
//
// Failures NEVER abort the run (the loop already completed); record a
// fuzz_macro_results row at index_num=-1 and return. Matches
// per-iteration post precedent (post failures don't escalate to retErr).
func (l *fuzzHTTPVariantLoop) runPostJobMacro(ctx context.Context) {
	if l.jobHookExec == nil || l.postMacro == nil || !IsJobScope(l.postMacro) {
		return
	}
	// Post-job has no per-iteration response to inject. Pass zero values
	// for status / body / headers so executePostMacro's PassResponse
	// branch is a no-op (we deliberately leave PassResponse=false in the
	// jobHookExec.hooks.PostMacro config — but defensively pass zero
	// values anyway so a future enable wouldn't leak stale data).
	hookErr := l.jobHookExec.executePostMacro(ctx, 0, nil, nil, l.jobKVStore)
	if hookErr != nil {
		slog.WarnContext(ctx, "fuzz_http: post_macro hook error (scope=job)",
			"fuzz_id", l.fuzzID, "error", hookErr)
		l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, jobScopeIndexNumSentinel, "post", "", "error", 0, hookErr.Error())
		return
	}
	l.s.saveFuzzMacroHookResult(ctx, l.fuzzID, jobScopeIndexNumSentinel, "post", "", "ok", 0, "")
}

// jobScopeIndexNumSentinel is the fuzz_macro_results.index_num value
// recorded for scope="job" hook outcomes. Per-iteration rows use the
// 0-based variant index; job-scope rows use -1 so the row keys
// (fuzz_id, index_num, hook_name) remain unique without a schema
// migration (USK-961 Q7). The schema column is INTEGER NOT NULL — -1
// is a legal value, NULL is not. There are no external consumers of
// fuzz_macro_results today, so the sentinel is structurally invisible.
const jobScopeIndexNumSentinel = -1

// recordVariantError appends a synthetic error-row to the variant rows
// (no upstream send happened) and persists the matching fuzz_results
// row. Used by short-circuit paths (upstream proxy expansion failure,
// template expansion failure) where the variant never reached
// runFuzzHTTPSingleVariant.
func (l *fuzzHTTPVariantLoop) recordVariantError(ctx context.Context, variantIdx int, payloads map[string]string, msg string) {
	row := fuzzHTTPVariantRow{
		Index:    variantIdx,
		Payloads: payloads,
		Error:    msg,
	}
	l.rows = append(l.rows, row)
	l.completed++
	l.s.saveFuzzHTTPResult(ctx, l.fuzzID, variantIdx, row, payloads)
}

// expandFuzzHTTPEnvelope rewrites the HTTPMessage's templated fields
// (Path / RawQuery / header values / Body) by running each through
// macro.ExpandTemplate against kvStore. Unknown §var§ tokens are left
// literal so the wire still sees them under on_error=continue — the
// caller's collectUnresolvedFuzzTokens surfaces them as diagnostics on
// the variant row.
//
// CRLF guard: expanded values are NOT checked for CR/LF here. The base-
// header CRLF guard runs in validateResendHTTPInput on the user input
// at fuzz_http call time. Template-substituted values reached via a
// pre_macro extract are operator-controlled (the macro must be defined
// to extract them) and the fuzz_http tool is the protocol smuggling
// fuzzer — see the package-level "Payload passthrough" note. Callers
// needing strict-no-CRLF mode should sanitise their macro extracts at
// the source.
func expandFuzzHTTPEnvelope(msg *envelope.HTTPMessage, kvStore map[string]string) error {
	expand := func(in string) (string, error) {
		if in == "" {
			return in, nil
		}
		return macro.ExpandTemplate(in, kvStore)
	}
	var err error
	if msg.Path, err = expand(msg.Path); err != nil {
		return fmt.Errorf("path: %w", err)
	}
	if msg.RawQuery, err = expand(msg.RawQuery); err != nil {
		return fmt.Errorf("raw_query: %w", err)
	}
	for i := range msg.Headers {
		v, err := expand(msg.Headers[i].Value)
		if err != nil {
			return fmt.Errorf("header[%d] value: %w", i, err)
		}
		msg.Headers[i].Value = v
	}
	if len(msg.Body) > 0 {
		expanded, err := expand(string(msg.Body))
		if err != nil {
			return fmt.Errorf("body: %w", err)
		}
		msg.Body = []byte(expanded)
	}
	return nil
}

// expandFuzzHTTPPayloads applies macro.ExpandTemplate to each per-position
// payload against the shared per-iteration kvStore. Unknown §var§ tokens
// are left literal (ExpandTemplate's natural behaviour); the caller
// surfaces them via collectUnresolvedFuzzTokens. Returns a new map; does
// NOT mutate the input.
func expandFuzzHTTPPayloads(payloads map[string]string, kvStore map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(payloads))
	for path, payload := range payloads {
		expanded, err := macro.ExpandTemplate(payload, kvStore)
		if err != nil {
			return nil, fmt.Errorf("position %q: %w", path, err)
		}
		out[path] = expanded
	}
	return out, nil
}

// collectUnresolvedFuzzTokens scans each position payload for §var§
// tokens that do not resolve in kvStore. Returns the sorted union of
// distinct unresolved variable names so the row diagnostic is stable
// across runs (sorted) and free of duplicates (set semantics).
//
// The per-payload scan is delegated to macro.UnresolvedVars, which mirrors
// macro.ExpandTemplate's pairing semantics by construction. Keeping a second
// private copy of that loop here would let the two drift (USK-1035).
func collectUnresolvedFuzzTokens(positions []fuzzHTTPPosition, payloads map[string]string, kvStore map[string]string) []string {
	seen := make(map[string]struct{})
	for _, pos := range positions {
		payload, ok := payloads[pos.Path]
		if !ok {
			continue
		}
		for _, name := range macro.UnresolvedVars(payload, kvStore) {
			seen[name] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// fetchFuzzVariantResponse reads the recorded receive flow for the
// variant's stream so executePostMacro can inject __response_body and
// __response_headers__<lower(name)>__ reserved keys into the shared
// kvStore. Returns nil body + nil headers on any lookup failure — the
// post macro then sees an empty body / no header keys, which matches the
// "no response captured" semantics for the on_error=continue path where
// the upstream may not have answered.
func (s *Server) fetchFuzzVariantResponse(ctx context.Context, streamID string) ([]byte, map[string][]string) {
	if streamID == "" || s.flowStore.store == nil {
		return nil, nil
	}
	flows, err := s.flowStore.store.GetFlows(ctx, streamID, flow.FlowListOptions{Direction: "receive"})
	if err != nil || len(flows) == 0 {
		return nil, nil
	}
	last := flows[len(flows)-1]
	return last.Body, last.Headers
}

// saveFuzzMacroHookResult persists a single per-iteration pre/post macro
// hook outcome. Store-write failures are logged at slog.Warn and ignored
// — the fuzz_results / wire data on disk remain the source of truth.
func (s *Server) saveFuzzMacroHookResult(ctx context.Context, fuzzID string, indexNum int, hookName, streamID, status string, statusCode int, errMsg string) {
	if s.jobRunner == nil || s.jobRunner.fuzzStore == nil {
		return
	}
	r := &flow.FuzzMacroResult{
		FuzzID:     fuzzID,
		IndexNum:   indexNum,
		HookName:   hookName,
		StreamID:   streamID,
		Status:     status,
		StatusCode: statusCode,
		Error:      errMsg,
	}
	if err := s.jobRunner.fuzzStore.SaveFuzzMacroResult(ctx, r); err != nil {
		slog.WarnContext(ctx, "fuzz_http: save fuzz_macro_results row failed",
			"fuzz_id", fuzzID,
			"variant", indexNum,
			"hook", hookName,
			"error", err,
		)
	}
}

// fuzzHTTPJobConfig is the JSON payload persisted to fuzz_jobs.config.
// Intentionally records only structural metadata: position paths,
// payload counts, encoding labels, and the stop_on_5xx flag. Raw
// payload values are deliberately excluded — they can be re-derived
// from each Stream's recorded Flow, and including them here would
// inflate the row by O(positions × payloads × payload-size) and
// surface potentially-sensitive payloads (auth tokens, PII used in
// fuzzing) in the aggregation table.
type fuzzHTTPJobConfig struct {
	Positions     []fuzzHTTPJobPosition `json:"positions"`
	StopOn5xx     bool                  `json:"stop_on_5xx"`
	TotalVariants int                   `json:"total_variants"`
}

// fuzzHTTPJobPosition is one position entry inside fuzz_jobs.config.
// Only structural metadata is recorded — see fuzzHTTPJobConfig for the
// payload-omission rationale.
type fuzzHTTPJobPosition struct {
	Path         string `json:"path"`
	PayloadCount int    `json:"payload_count"`
	Encoding     string `json:"encoding,omitempty"`
}

// saveFuzzHTTPJob persists the initial fuzz_jobs row at status="running".
// Called once before the variant loop starts. Store-write failures are
// logged at slog.Warn and ignored — the fuzz run itself is not blocked
// because aggregation persistence is best-effort.
//
// fuzz_jobs.stream_id is set from input.FlowID when the caller seeded
// the run from a recorded flow; otherwise it is left empty.
func (s *Server) saveFuzzHTTPJob(ctx context.Context, fuzzID string, input *fuzzHTTPInput, plan *fuzzHTTPPlan) {
	if s.jobRunner == nil || s.jobRunner.fuzzStore == nil {
		return
	}

	cfg := fuzzHTTPJobConfig{
		Positions:     make([]fuzzHTTPJobPosition, 0, len(input.Positions)),
		StopOn5xx:     input.StopOn5xx,
		TotalVariants: plan.totalVariants,
	}
	for _, p := range input.Positions {
		cfg.Positions = append(cfg.Positions, fuzzHTTPJobPosition{
			Path:         p.Path,
			PayloadCount: len(p.Payloads),
			Encoding:     p.Encoding,
		})
	}
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		// Should never fail for this structure; degrade to a minimal payload
		// so the row still inserts rather than blocking the run.
		cfgJSON = []byte("{}")
	}

	job := &flow.FuzzJob{
		ID:             fuzzID,
		StreamID:       input.FlowID, // seed stream when replaying a recorded flow
		Config:         string(cfgJSON),
		Status:         "running",
		Tag:            input.Tag,
		CreatedAt:      time.Now().UTC(),
		Total:          plan.totalVariants,
		CompletedCount: 0,
		ErrorCount:     0,
	}
	if err := s.jobRunner.fuzzStore.SaveFuzzJob(ctx, job); err != nil {
		slog.WarnContext(ctx, "fuzz_http: save fuzz_jobs row failed",
			"fuzz_id", fuzzID,
			"error", err,
		)
	}
}

// finalizeFuzzHTTPJob updates the fuzz_jobs row at end of run with the
// final status / completed_at / counts. Called with a fresh background
// context so caller-side ctx cancel does not prevent the closing
// UPDATE from landing.
//
// Status rule (USK-827): "completed" when the variant loop ran to
// natural exhaustion OR when stop_on_5xx triggered (a documented
// exit, not a failure). "error" only when the run aborted before
// completion due to a non-stop_on_5xx runErr.
//
// error_count counts per-variant errors observed in the rows
// (row.Error != ""); store-write failures intentionally do NOT bump
// this counter — they are observability gaps, not request failures.
func (s *Server) finalizeFuzzHTTPJob(ctx context.Context, fuzzID string, rows []fuzzHTTPVariantRow, completed int, stopReason string, runErr error) {
	if s.jobRunner == nil || s.jobRunner.fuzzStore == nil {
		return
	}

	now := time.Now().UTC()
	errorCount := 0
	for _, r := range rows {
		if r.Error != "" {
			errorCount++
		}
	}

	status := "completed"
	if runErr != nil {
		status = "error"
	}

	// UpdateFuzzJob's SQL overwrites total / completed_count / error_count
	// (config / created_at / tag / stream_id are preserved by WHERE id = ?).
	// Fetch the existing row first so we preserve the planned Total when
	// stop_on_5xx aborts early (completed < total).
	existing, err := s.jobRunner.fuzzStore.GetFuzzJob(ctx, fuzzID)
	if err != nil {
		slog.WarnContext(ctx, "fuzz_http: load fuzz_jobs row for finalize failed",
			"fuzz_id", fuzzID,
			"error", err,
		)
		return
	}
	existing.Status = status
	existing.CompletedAt = &now
	existing.CompletedCount = completed
	existing.ErrorCount = errorCount
	if err := s.jobRunner.fuzzStore.UpdateFuzzJob(ctx, existing); err != nil {
		slog.WarnContext(ctx, "fuzz_http: update fuzz_jobs row failed",
			"fuzz_id", fuzzID,
			"status", status,
			"error", err,
		)
	}
	_ = stopReason // stop_reason is recorded in the response payload; no fuzz_jobs column today
}

// saveFuzzHTTPResult persists a single per-variant fuzz_results row.
// Called from the variant loop after each variant completes (success
// or error). Save failures are logged at slog.Warn and ignored — the
// per-variant Flow rows persisted via RecordStep are the source of
// truth for forensic drill-down.
//
// Error variants are recorded with status_code=0 + error=<msg>; this
// matches the in-memory variants[] list which already surfaces error
// variants to the caller. Without this, the aggregation table would
// under-count by exactly the error-variant population.
func (s *Server) saveFuzzHTTPResult(ctx context.Context, fuzzID string, index int, row fuzzHTTPVariantRow, payloads map[string]string) {
	if s.jobRunner == nil || s.jobRunner.fuzzStore == nil {
		return
	}
	result := &flow.FuzzResult{
		FuzzID:         fuzzID,
		IndexNum:       index,
		StreamID:       row.StreamID,
		Payloads:       flow.PayloadsToJSON(payloads),
		StatusCode:     row.StatusCode,
		ResponseLength: row.BodySize,
		DurationMs:     int(row.DurationMs),
		Error:          row.Error,
	}
	if err := s.jobRunner.fuzzStore.SaveFuzzResult(ctx, result); err != nil {
		slog.WarnContext(ctx, "fuzz_http: save fuzz_results row failed",
			"fuzz_id", fuzzID,
			"index", index,
			"stream_id", row.StreamID,
			"error", err,
		)
	}
}

// buildFuzzHTTPPipeline constructs the per-variant pipeline shared
// across the fuzz run. PluginStepPost + RecordStep — same as
// resend_http per RFC §9.3 D1.
//
// USK-827: variant Streams are stamped with flow.OriginFuzz so
// `query flows { filter.origin: "fuzz" }` filters fuzz-originated
// traffic away from live capture views (parity with resend_http's
// OriginResend stamping).
func (s *Server) buildFuzzHTTPPipeline(encoders *pipeline.WireEncoderRegistry) *pipeline.Pipeline {
	steps := []pipeline.Step{
		// USK-818: BudgetStep at position #1 — each fuzz variant Send
		// counts toward the budget; over-budget variants short-circuit
		// before dial. The inline drop recorder in
		// runFuzzHTTPSingleExchange writes the audit Stream.
		pipeline.NewBudgetStep(s.misc.budgetManager),
		pipeline.NewPluginStepPost(pluginEngineForResend(s), encoders, slog.Default()),
		pipeline.NewRecordStep(
			s.flowStore.store,
			slog.Default(),
			pipeline.WithWireEncoderRegistry(encoders),
			pipeline.WithOrigin(flow.OriginFuzz),
		),
	}
	return pipeline.New(steps...)
}

// runFuzzHTTPSingleVariant executes one variant: clones the base
// envelope, applies all position payloads, runs through the pipeline,
// dials, sends, receives, runs response through the pipeline, returns
// the row.
//
// Per-variant SafetyFilter input gating runs after position application
// and before the upstream dial. On a violation the variant is recorded
// with row.Error set and returns statusCode=0 — the caller continues
// iterating; a single blocked variant does not abort the whole run. A
// per-variant TargetScope re-check (checkFuzzHTTPVariantScope, USK-1158)
// runs just before it with the same recording semantics.
func (s *Server) runFuzzHTTPSingleVariant(ctx context.Context, plan *fuzzHTTPPlan, p *pipeline.Pipeline, dial session.DialFunc, timeout time.Duration, variantIdx int, payloads map[string]string, tag string, kvStore map[string]string) (fuzzHTTPVariantRow, int, error) {
	row := fuzzHTTPVariantRow{
		Index:    variantIdx,
		Payloads: payloads,
	}

	variantEnv := cloneFuzzHTTPEnvelope(plan.baseEnv)
	variantEnv.StreamID = uuid.NewString()
	variantMsg, ok := variantEnv.Message.(*envelope.HTTPMessage)
	if !ok {
		return row, 0, fmt.Errorf("variant envelope has %T, expected *HTTPMessage", variantEnv.Message)
	}

	// USK-960: expand §var§ templates on the base envelope fields against
	// the per-iteration kvStore. This runs BEFORE position application so
	// per-position payloads (which substitute directly via assignment)
	// take precedence — a fuzz position is the canonical override, the
	// template is the macro-driven backstop. Unknown vars are left as
	// literals (ExpandTemplate's natural behaviour); the caller's
	// collectUnresolvedFuzzTokens surfaces them to fuzz_results.error.
	if len(kvStore) > 0 {
		if err := expandFuzzHTTPEnvelope(variantMsg, kvStore); err != nil {
			return row, 0, fmt.Errorf("expand variant envelope: %w", err)
		}
	}

	for _, pos := range plan.positions {
		payload, ok := payloads[pos.Path]
		if !ok {
			continue
		}
		if err := applyFuzzHTTPPosition(variantMsg, pos.Path, payload, plan.hostInjected, plan.userHeaderCount); err != nil {
			return row, 0, fmt.Errorf("apply position %q: %w", pos.Path, err)
		}
	}

	// USK-1158: per-variant TargetScope re-check, Scope → Safety like the
	// Pipeline. Recorded exactly like a safety violation below.
	row.StreamID = variantEnv.StreamID
	if err := s.checkFuzzHTTPVariantScope(plan, variantMsg); err != nil {
		row.Error = err.Error()
		// USK-1371: leave a metadata-only blocked_by audit Stream so
		// row.StreamID names a Stream, like the live HTTPScopeStep Drop.
		row.StreamID = s.recordFuzzBlockedVariant(ctx, variantEnv, pipeline.BlockedByTargetScope, tag, err)
		return row, 0, nil
	}

	// SafetyFilter input gating: run AFTER position application so the
	// destructive-sql / destructive-os-command presets see the substituted
	// payload (matches fuzz_tool.go per-payload semantics). On a violation
	// we record the variant with row.Error and return statusCode=0 — the
	// run loop continues to the next variant.
	if v := s.checkSafetyInput(variantMsg.Body, resendHTTPRequestURL(variantMsg), variantMsg.Headers); v != nil {
		row.Error = safetyViolationError(v)
		row.StreamID = s.recordFuzzBlockedVariant(ctx, variantEnv, pipeline.BlockedBySafetyFilter, tag, errors.New(row.Error))
		return row, 0, nil
	}

	rtCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	respEnv, release, err := s.runFuzzHTTPSingleExchange(rtCtx, variantEnv, dial, p)
	// USK-1428: free the response's spilled buffers once the row is built.
	defer release()
	// USK-1393: a plugin Drop / Respond on the Send side is recorded by
	// the pipeline, so row.StreamID names a Stream on every path.
	// USK-832 (parity with USK-789 for resend_http): fuzz_http bypasses
	// session.RunSession so the proxy-path's OnComplete-driven Stream
	// finalisation never fires. Without this, the per-variant Stream
	// created by RecordStep stays pinned at State="active" forever.
	// Use the parent ctx (not rtCtx) so the terminal UPDATE — State,
	// Duration, and the user tag (USK-1362) — lands even when the
	// per-variant request timeout expired, on success and error alike.
	finalizeResendStream(ctx, s.flowStore.store, row.StreamID, tag, err)
	if err != nil {
		return row, 0, err
	}
	if respMsg, ok := respEnv.Message.(*envelope.HTTPMessage); ok {
		row.StatusCode = respMsg.Status
		row.BodySize = len(respMsg.Body)
	}
	return row, row.StatusCode, nil
}

// checkFuzzHTTPVariantScope re-runs the plan-time TargetScope check for one
// variant, immediately before it is sent (USK-1158). Two reasons it cannot
// rely on the check buildFuzzHTTPPlan made once:
//
//   - The scope engine is live: a policy reload (SIGHUP) or an agent
//     `security` change during the run must apply to every variant not yet
//     sent. A variant already in flight is left to finish.
//   - authority / scheme / path / raw_query positions and §var§ expansion
//     rewrite the very fields the scope engine matches on, after the plan
//     check saw the base message.
//
// Two legs, both must pass:
//
//   - Canonical leg: the variant's own URL (scheme, authority, path) —
//     what the request claims to address.
//   - Wire leg: what is actually put on the wire. The fuzz connection was
//     fixed at plan time from the BASE message: plan.dialAddr (base
//     authority, or override_host) and plan.useTLS (base scheme). The
//     HTTP/1 encoder writes the variant's path as the request target and
//     never writes msg.Authority / msg.Scheme to the wire (the Host header
//     is whatever msg.Headers carries). So the leg is judged on the
//     connection scheme derived from plan.useTLS — never the mutated
//     variant scheme — the dialled address, and the variant's
//     post-mutation path. variantMsg.Path is wire form (USK-1139), the
//     same form the live HTTPScopeStep hands CheckTarget; never pass the
//     decoded URL.Path of resendHTTPRequestURL here.
//
// checkResendHTTPScope is deliberately not reused for the variant: its
// override leg takes the scheme from the message, which for a `scheme`
// position is not the scheme the connection uses (wrongly allowing a
// plaintext dial a plaintext-only deny forbids, or wrongly denying a TLS
// one). Judging the variant path on the wire leg makes path_prefix rules
// apply to the host that receives the request: an authority or scheme
// move cannot carry a denied path past a deny on the dial target, a
// path_prefix allow on the dial target is not false-denied, and a variant
// whose path moved away from a denied prefix is not blocked.
func (s *Server) checkFuzzHTTPVariantScope(plan *fuzzHTTPPlan, variantMsg *envelope.HTTPMessage) error {
	if err := s.checkTargetScopeURL(resendHTTPRequestURL(variantMsg)); err != nil {
		return err
	}
	connScheme := "http"
	if plan.useTLS {
		connScheme = "https"
	}
	// An empty variant path is sent as "/", so it is judged as "/". One
	// prepared path serves every leg below (USK-1131).
	path := connector.NewScopePath(connector.RequestScopePath(variantMsg.Method, variantMsg.Path))
	if err := s.checkTargetScopeAddrPath(connScheme, plan.dialAddr, path); err != nil {
		return err
	}
	if err := checkAuthorityNameLeg(s.connector.targetScope, connScheme, variantMsg.Authority, path, plan.dialAddr); err != nil {
		return err
	}
	// USK-1167: the encoder writes the variant's Host header lines, so each
	// value — after headers[N].value / .name positions and §var§ expansion —
	// is judged against the dialled address on the connection scheme.
	if err := checkHostHeaderLegs(s.connector.targetScope, connScheme, variantMsg.Headers, path, plan.dialAddr); err != nil {
		return err
	}
	// USK-1274: the variant's path is written verbatim as the
	// request-target; in absolute form its authority is a name leg.
	return checkAbsoluteFormPathLeg(s.connector.targetScope, connScheme, http1.SyntheticAbsoluteFormAuthority(variantMsg), path, plan.dialAddr)
}

// runFuzzHTTPSingleExchange runs one variant's send/receive cycle and
// returns the response envelope. Mirrors runResendHTTP but takes the
// already-cloned send envelope and uses the per-variant pipeline. release
// frees the response's spilled buffers, as for runResendHTTP.
//
// A plugin Drop / Respond on the Send side is recorded by the pipeline
// itself (USK-1393; see runResendHTTP).
func (s *Server) runFuzzHTTPSingleExchange(ctx context.Context, sendEnv *envelope.Envelope, dial session.DialFunc, p *pipeline.Pipeline) (respEnv *envelope.Envelope, release func(), err error) {
	// The variant is fully expanded (positions, §var§) by now.
	s.fillResendHTTPSendRaw(ctx, sendEnv)
	postSend, action, custom, blockedBy := p.RunWithBlockedBy(ctx, sendEnv)
	switch action {
	case pipeline.Drop:
		return nil, noopRelease, s.resendSendDropError(ctx, postSend, sendEnv.StreamID, blockedBy, flow.OriginFuzz)
	case pipeline.Respond:
		if custom == nil {
			return nil, noopRelease, errors.New("pipeline returned Respond with nil response envelope")
		}
		return custom, noopRelease, nil
	}

	ch, err := dial(ctx, postSend)
	if err != nil {
		return nil, noopRelease, fmt.Errorf("dial: %w", err)
	}
	defer ch.Close()

	if err := ch.Send(ctx, postSend); err != nil {
		return nil, noopRelease, fmt.Errorf("upstream send: %w", err)
	}
	return receiveResendHTTPResponse(ctx, ch, p, postSend.StreamID)
}

// nextIndices increments the variant index counter. Treats
// indices[i] like a digit in a mixed-radix counter where the radix at
// position i is len(positions[i].Payloads). Position 0 is the
// least-significant digit; carries propagate upward.
func nextIndices(indices []int, positions []fuzzHTTPPosition) {
	for i := 0; i < len(indices); i++ {
		indices[i]++
		if indices[i] < len(positions[i].Payloads) {
			return
		}
		indices[i] = 0
	}
}

// decodeFuzzHTTPPayloads materialises the per-position payload values
// for the current variant index combination into a path → decoded
// payload string map. Decoding follows the position's encoding
// ("text" or "base64").
//
// Each decoded payload is rejected if it exceeds maxFuzzHTTPPayloadSize
// — see the constant doc for the rationale. The cap applies post-decode
// so a 1.4 MiB base64 string that decodes to 1 MiB is allowed.
func decodeFuzzHTTPPayloads(positions []fuzzHTTPPosition, indices []int) (map[string]string, error) {
	out := make(map[string]string, len(positions))
	for i, pos := range positions {
		raw := pos.Payloads[indices[i]]
		decoded, err := decodeBodyEncoded(raw, pos.Encoding, fmt.Sprintf("positions[%d].payloads[%d]", i, indices[i]))
		if err != nil {
			return nil, err
		}
		if len(decoded) > maxFuzzHTTPPayloadSize {
			return nil, fmt.Errorf("positions[%d].payloads[%d]: decoded length %d exceeds %d byte cap", i, indices[i], len(decoded), maxFuzzHTTPPayloadSize)
		}
		out[pos.Path] = string(decoded)
	}
	return out, nil
}

// applyFuzzHTTPPosition writes payload at the given typed path on
// msg. Unknown paths are rejected (validation runs upfront, so this
// is a defensive catch — should never fire in practice).
//
// USK-830: `headers[N]` resolves against the user-supplied input array,
// not the post-injection envelope. When hostInjected is true (i.e.,
// ensureResendHTTPHostHeader prepended a synthetic `Host:` because the
// input array omitted Host), the user-visible index N maps to envelope
// index N+1 — Host from `authority` is intentionally not addressable
// via `headers[N]`; callers must fuzz Host via the `authority` path.
// userHeaderCount is the operator-visible upper bound for valid `N`,
// surfaced in bounds-check errors so the message references the input
// array length, not the wire envelope length.
func applyFuzzHTTPPosition(msg *envelope.HTTPMessage, path, payload string, hostInjected bool, userHeaderCount int) error {
	if validFuzzHTTPRoots[path] {
		applyFuzzHTTPRoot(msg, path, payload)
		return nil
	}
	if matches := fuzzHTTPHeadersPathRE.FindStringSubmatch(path); matches != nil {
		userIdx, err := strconv.Atoi(matches[1])
		if err != nil {
			return fmt.Errorf("invalid header index %q", matches[1])
		}
		if userIdx < 0 || userIdx >= userHeaderCount {
			return fmt.Errorf("headers index %d out of range [0, %d)", userIdx, userHeaderCount)
		}
		envIdx := userIdx
		if hostInjected {
			envIdx = userIdx + 1
		}
		// Defensive: envIdx must address into msg.Headers. If this fails
		// the plan is inconsistent with the envelope (programmer error,
		// not user input).
		if envIdx < 0 || envIdx >= len(msg.Headers) {
			return fmt.Errorf("internal: resolved envelope index %d out of range [0, %d) for headers[%d]", envIdx, len(msg.Headers), userIdx)
		}
		switch matches[2] {
		case "name":
			msg.Headers[envIdx].Name = payload
		case "value":
			msg.Headers[envIdx].Value = payload
		}
		return nil
	}
	return fmt.Errorf("unsupported path %q", path)
}

// applyFuzzHTTPRoot writes payload at a scalar root path on msg.
// Caller has already validated the path via validFuzzHTTPRoots.
//
// All scalar substitutions (method/scheme/authority/path/raw_query/body)
// pass through verbatim — see the package-level "Payload passthrough"
// note for the rationale (CRLF / smuggling fuzz is the point).
//
// For the body case, msg.BodyBuffer is also cleared to enforce the
// HTTPMessage invariant "at most one of Body/BodyBuffer is non-nil".
// flow_id seeding currently only populates Body, so this is dormant
// today, but enforcing it here keeps the invariant honest if a future
// caller surfaces a BodyBuffer.
func applyFuzzHTTPRoot(msg *envelope.HTTPMessage, path, payload string) {
	switch path {
	case "method":
		msg.Method = payload
	case "scheme":
		msg.Scheme = payload
	case "authority":
		msg.Authority = payload
	case "path":
		msg.Path = payload
	case "raw_query":
		msg.RawQuery = payload
	case "body":
		msg.Body = []byte(payload)
		msg.BodyBuffer = nil
	}
}

// cloneFuzzHTTPEnvelope returns a deep copy of env suitable for per-
// variant mutation. Delegates the deep-copy semantics (Message subtree
// via CloneMessage, Raw cloned, Opaque intentionally dropped) to
// envelope.Envelope.Clone() so the invariants are enforced rather than
// relied upon. FlowID is regenerated so each variant gets a unique
// Send Flow row; StreamID is left empty for the caller to stamp; Raw
// is dropped because the base's bytes are not the variant's: once the
// variant is expanded, runFuzzHTTPSingleExchange fills Raw with what the
// variant puts on the wire (fillResendHTTPSendRaw, USK-1454) — the
// pipeline records Raw as given and does not encode an unmodified send.
func cloneFuzzHTTPEnvelope(env *envelope.Envelope) *envelope.Envelope {
	out := env.Clone()
	out.FlowID = uuid.NewString()
	out.StreamID = ""
	out.Raw = nil
	return out
}
