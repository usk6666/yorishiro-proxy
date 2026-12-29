// Package mcp fuzz_grpc.go implements the protocol-typed fuzz_grpc MCP
// tool. Builds on top of resend_grpc: the same validation / plan / dial /
// pipeline machinery, iterated N times with per-position payload
// substitution against the GRPCStart / GRPCData envelopes that compose
// one gRPC unary RPC. Each variant becomes one independent gRPC stream —
// fresh ConnID, fresh StreamID, fresh dial — so per-variant state observed
// by analysts (Stream rows, PluginStepPost firing) is symmetric with the
// resend_grpc surface.
//
// Pipeline placement (RFC §9.3 D1): each variant traverses
//
//	PluginStepPost → RecordStep
//
// — same self-contained pipeline as resend_grpc. PluginStepPre and
// InterceptStep are excluded so signing and last-mile post-mutation
// hooks fire exactly once per Start + per Data envelope while
// pre_pipeline annotation hooks (which observe pristine wire-fresh
// data) stay quiet on fuzzed variants.
//
// Position path syntax (typed reference into the GRPCStart + GRPCData
// envelope shape):
//
//	"service"                                → GRPCStartMessage.Service
//	"method"                                 → GRPCStartMessage.Method
//	"metadata[N].name"                       → GRPCStartMessage.Metadata[N].Name
//	"metadata[N].value"                      → GRPCStartMessage.Metadata[N].Value
//	"messages[N].payload"                    → GRPCDataMessage.Payload (variant N) — raw bytes
//	"messages[N].payload.<FFFF:OOOO:type>"   → one scalar field inside the proto-schemaless-json
//	                                           source for messages[N] (USK-925). The targeted
//	                                           message must have been supplied with
//	                                           body_encoding="proto-schemaless-json"; supported
//	                                           wire types are String / Varint / 32-bit / 64-bit / bytes.
//
// scheme / target_addr / encoding are intentionally NOT fuzz positions —
// they affect connection setup and would change the dial target rather
// than the on-wire envelope content. Callers that need to fuzz across
// schemes should issue separate fuzz_grpc calls.
//
// A bytes-level messages[N].payload position and a JSON-path
// messages[N].payload.<key> position cannot coexist for the same N —
// the bytes form would silently overwrite the JSON-mutation result.
// Pick one.
//
// Variant generation: cartesian product across positions (full N-way
// product). Total variant count is capped at maxFuzzGRPCVariants=1000
// to keep the synchronous tool bounded.
//
// AC#5: PluginStepPost fires per Start + per Data envelope per variant.
// End is observation-only — the surface table marks
// ("grpc","on_end") = PhaseSupportNone (RFC §9.3).
package mcp

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/google/uuid"
)

// fuzzGRPCInput is the typed input for the fuzz_grpc tool.
//
// flow_id behaves identically to resend_grpc: when set, the recorded
// Send-direction GRPCStart Flow seeds the per-variant base envelope;
// user-supplied fields override before any positions apply. When
// flow_id is empty, target_addr + service + method are required
// up-front and no encoding state is inherited.
//
// positions is REQUIRED and must contain at least one entry. Each
// position has a typed path into the GRPCStart / GRPCData shape and a
// list of payloads. The cartesian product of all positions × payloads
// produces the variant sequence; total variant count is capped at
// maxFuzzGRPCVariants.
type fuzzGRPCInput struct {
	// Inherits resend_grpc fields verbatim. Documented inline rather than
	// embedded so the JSON schema stays explicit at the boundary.

	FlowID          string           `json:"flow_id,omitempty" jsonschema:"recorded gRPC stream id; when set, omitted Start fields, the encoding hint and content_type are inherited from the original RPC"`
	TargetAddr      string           `json:"target_addr,omitempty" jsonschema:"upstream host:port. Required when flow_id is empty"`
	Scheme          string           `json:"scheme,omitempty" jsonschema:"http or https; defaults to https. http selects plaintext h2c. With flow_id the recorded (client-declared) :scheme is used, except that a recovered http is dialled over TLS when the proxy observed a TLS upstream for that stream; an explicit http here always forces cleartext"`
	Service         string           `json:"service,omitempty" jsonschema:"gRPC service name (e.g. pkg.Greeter); required when flow_id is empty"`
	Method          string           `json:"method,omitempty" jsonschema:"gRPC method name (e.g. SayHello); required when flow_id is empty"`
	Metadata        []headerKV       `json:"metadata,omitempty" jsonschema:"ordered metadata list; preserves wire case, order and duplicates"`
	Encoding        string           `json:"encoding,omitempty" jsonschema:"grpc-encoding for outgoing messages (identity or gzip)"`
	AcceptEncoding  []string         `json:"accept_encoding,omitempty" jsonschema:"grpc-accept-encoding list (e.g. [\"gzip\",\"identity\"])"`
	ContentType     string           `json:"content_type,omitempty" jsonschema:"content-type header sent verbatim on every variant (e.g. application/grpc+json). With flow_id the recorded value is inherited; defaults to application/grpc+proto. Not a fuzz position"`
	Messages        []resendGRPCData `json:"messages" jsonschema:"request-side LPM list; at least one element required, also with flow_id (recorded messages are not inherited; positions can target messages[N].payload)"`
	TrailerMetadata []headerKV       `json:"trailer_metadata,omitempty" jsonschema:"optional Send-direction trailer HEADERS; when supplied, the request terminates via a trailer frame instead of END_STREAM on the last DATA"`
	TimeoutMs       *int             `json:"timeout_ms,omitempty" jsonschema:"per-variant timeout in milliseconds covering dial+handshake+send+receive; default 30000"`
	TLSFingerprint  string           `json:"tls_fingerprint,omitempty" jsonschema:"informational v1; per-call selection deferred"`
	Tag             string           `json:"tag,omitempty" jsonschema:"tag stored on every variant Stream's Tags map"`

	// Fuzz-specific fields below.

	Positions   []fuzzGRPCPosition `json:"positions" jsonschema:"REQUIRED ordered position list; each describes a typed path into the GRPCStart/GRPCData shape and the payloads to substitute"`
	StopOnNonOK bool               `json:"stop_on_non_ok,omitempty" jsonschema:"when true, abort the remaining variants once any variant returns a non-OK gRPC status (or terminates without a trailer)"`

	// PreMacro / PostMacro: pre/post macro hooks (USK-985 — gRPC sibling
	// of USK-960/USK-961/USK-981 on fuzz_http). scope="iteration" (default)
	// shares a per-variant KV Store with the variant's pipeline so reserved
	// keys §__iteration§ / §__nonce§, pre extracts, and (for post) reserved
	// __response_* keys are visible to template expansion. scope="job"
	// runs the hook exactly once outside the variant loop against a
	// job-scoped KV Store that is merged into each iteration's store
	// before per-iteration reserved keys are seeded — so pre=job extracts
	// flow into every variant's request templating. mix-scope (pre and
	// post with independent scope) is supported.
	//
	// gRPC-specific status domain: __response_status carries the gRPC
	// status code (0 = OK, 1..16 = canonical gRPC error codes per
	// google.golang.org/grpc/codes), NOT an HTTP status. RunInterval
	// on_status matches against this domain — see docs/help/fuzz_grpc.md for
	// the canonical code-to-name mapping.
	PreMacro  *MacroConfig `json:"pre_macro,omitempty" jsonschema:"pre macro hook executed before a variant's dial. scope=iteration (default; fires once per variant) | job (fires once before the variant loop; extracts shared with every variant). on_error: skip|abort|continue (default skip). For scope=job, skip returns a successful job result with completed_variants=0 and stopped_reason set"`
	PostMacro *MacroConfig `json:"post_macro,omitempty" jsonschema:"post macro hook executed after a variant's end-trailer is received. scope=iteration (default; fires once per variant against gRPC-specific __response_* reserved keys: __response_status (gRPC 0-16 domain), __response_status_message, __response_body (capped 64KiB), __response_message_count, __response_total_bytes) | job (fires once after the variant loop completes; no __response_* keys, since there is no single response). on_error: skip|abort|continue (default skip)"`
}

// fuzzGRPCPosition describes one fuzz position. Path is a typed
// reference into the GRPCStart / GRPCData envelope shape (see
// file-level comment for the supported syntax). Payloads is the list
// of values to substitute at this position; the cartesian product
// across all positions yields the variant sequence.
//
// Encoding: each payload is interpreted per encoding ("text" or
// "base64"); defaults to "text".
type fuzzGRPCPosition struct {
	Path     string   `json:"path" jsonschema:"typed path: service | method | metadata[N].name | metadata[N].value | messages[N].payload | messages[N].payload.<FFFF:OOOO:type> (JSON-path against a proto-schemaless-json message; supported wire types: String, Varint, 32-bit, 64-bit, bytes)"`
	Payloads []string `json:"payloads" jsonschema:"REQUIRED list of payload values to substitute at this path; at least one element"`
	Encoding string   `json:"encoding,omitempty" jsonschema:"text|base64 — applies to every payload; default text"`
}

// fuzzGRPCResult is the structured response of the fuzz_grpc tool.
//
// fuzz_id is the UUID PK of the corresponding fuzz_jobs row (USK-831,
// mirrors USK-827). AI agents chain this with
// `query { resource: "fuzz_results", filter: { fuzz_id: ..., outliers_only:
// true } }` to surface per-run outlier variants without re-running the
// fuzz job.
type fuzzGRPCResult struct {
	FuzzID            string               `json:"fuzz_id"`
	TotalVariants     int                  `json:"total_variants"`
	CompletedVariants int                  `json:"completed_variants"`
	StoppedReason     string               `json:"stopped_reason,omitempty"`
	Variants          []fuzzGRPCVariantRow `json:"variants"`
	DurationMs        int64                `json:"duration_ms"`
	Tag               string               `json:"tag,omitempty"`
	// Warnings carries the base plan's non-fatal dial advisories, mirroring
	// resendGRPCResult.Warnings (USK-1056). They matter more here than on a
	// single resend: the dial-provenance notice says an N-variant campaign
	// is aimed at a client-declared host, and the TLS-upgrade notice
	// explains a transport that contradicts the :scheme every recorded
	// variant shows. They are resolved once on the base plan, so they
	// describe the whole run rather than any one variant.
	Warnings []string `json:"warnings,omitempty"`
}

// fuzzGRPCVariantRow is one variant's compact result row. Status is
// the gRPC status code (0 = OK); StatusMessage carries the gRPC
// status message when non-empty. ResponseMessages / ResponseTotalBytes
// summarise the receive-direction Data envelopes without ferrying full
// response payloads into the result (analyst can fetch them via the
// query tool keyed by stream_id).
type fuzzGRPCVariantRow struct {
	Index                int               `json:"index"`
	StreamID             string            `json:"stream_id"`
	Status               uint32            `json:"status"`
	StatusMessage        string            `json:"status_message,omitempty"`
	ResponseMessageCount int               `json:"response_message_count,omitempty"`
	ResponseTotalBytes   int               `json:"response_total_bytes,omitempty"`
	Payloads             map[string]string `json:"payloads"`
	Error                string            `json:"error,omitempty"`
	DurationMs           int64             `json:"duration_ms"`
}

// registerFuzzGRPC wires the fuzz_grpc tool into the MCP server.
func (s *Server) registerFuzzGRPC() {
	addTool(s, &gomcp.Tool{
		Name: "fuzz_grpc",
		Description: "Synchronously fuzz a gRPC unary RPC. Schema mirrors resend_grpc plus a positions[] list — " +
			"each position is a typed path (service | method | metadata[N].name | metadata[N].value | " +
			"messages[N].payload | messages[N].payload.<FFFF:OOOO:type>) with payloads[]. The JSON-path form " +
			"mutates one scalar field inside a proto-schemaless-json payload (USK-925). The cartesian product " +
			"of positions yields the variant sequence (capped at 1000 per call). Each variant runs on an " +
			"independent stream; content_type (inherited with flow_id, default application/grpc+proto) is a base field, not a position. stop_on_non_ok aborts on the first non-OK gRPC status. Full reference: call docs(topic=\"fuzz_grpc\").",
	}, s.handleFuzzGRPC)
}

// handleFuzzGRPC is the top-level handler. It coordinates: input
// validation → base plan resolution (delegates to resend_grpc helpers)
// → variant enumeration (cartesian product, capped) → per-variant
// pipeline execution with per-variant fresh stream → result aggregation.
func (s *Server) handleFuzzGRPC(ctx context.Context, _ *gomcp.CallToolRequest, input fuzzGRPCInput) (*gomcp.CallToolResult, *fuzzGRPCResult, error) {
	start := time.Now()
	fuzzID := uuid.NewString()
	slog.DebugContext(ctx, "MCP tool invoked",
		"tool", "fuzz_grpc",
		"flow_id", input.FlowID,
		"fuzz_id", fuzzID,
		"target_addr", input.TargetAddr,
		"service", input.Service,
		"method", input.Method,
		"messages", len(input.Messages),
		"positions", len(input.Positions),
	)
	defer func() {
		slog.DebugContext(ctx, "MCP tool completed",
			"tool", "fuzz_grpc",
			"fuzz_id", fuzzID,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	}()

	if err := validateFuzzGRPCInput(&input); err != nil {
		return nil, nil, err
	}

	plan, err := s.buildFuzzGRPCPlan(ctx, &input)
	if err != nil {
		return nil, nil, err
	}
	if err := s.checkResendGRPCScope(plan.basePlan); err != nil {
		return nil, nil, err
	}

	if input.TLSFingerprint != "" {
		// U2 deferral: per-call fingerprint isn't wired in v1. Mirrors
		// resend_grpc U2 / fuzz_http behavior.
		slog.WarnContext(ctx, "fuzz_grpc: tls_fingerprint is informational v1; using server-configured fingerprint",
			"supplied", input.TLSFingerprint)
	}

	timeout := defaultReplayTimeout
	if input.TimeoutMs != nil && *input.TimeoutMs > 0 {
		timeout = time.Duration(*input.TimeoutMs) * time.Millisecond
	}

	// Insert the fuzz_jobs row at status="running" BEFORE the variant
	// loop so any concurrent `query fuzz_jobs` observes the run.
	//
	// Use a fresh background context so a caller-side cancel landing
	// AFTER plan-build but BEFORE the first variant cannot prevent the
	// row from being created — the finalize UPDATE below relies on this
	// row existing. Mirrors USK-827 / fuzz_http precedent.
	s.saveFuzzGRPCJob(context.Background(), fuzzID, &input, plan)

	rows, completed, stopReason, runErr := s.runFuzzGRPCVariants(ctx, plan, timeout, input.StopOnNonOK, input.Tag, fuzzID, input.PreMacro, input.PostMacro)

	// Use a fresh background ctx so the closing UPDATE always lands,
	// even on caller-side ctx cancel. The store-write is best-effort:
	// the per-variant Flow rows persisted via RecordStep are the source
	// of truth; fuzz_jobs is the aggregation layer.
	s.finalizeFuzzGRPCJob(context.Background(), fuzzID, rows, completed, stopReason, runErr)

	if runErr != nil {
		return nil, nil, fmt.Errorf("fuzz_grpc: %w", runErr)
	}

	duration := time.Since(start)
	return nil, &fuzzGRPCResult{
		FuzzID:            fuzzID,
		TotalVariants:     plan.totalVariants,
		CompletedVariants: completed,
		StoppedReason:     stopReason,
		Variants:          rows,
		DurationMs:        duration.Milliseconds(),
		Tag:               input.Tag,
		// USK-1056: surface the base plan's dial advisories, mirroring
		// handleResendGRPC. Copied rather than aliased so the result cannot
		// share a backing array with a plan the variant loop may still hold.
		Warnings: append([]string(nil), plan.basePlan.warnings...),
	}, nil
}
