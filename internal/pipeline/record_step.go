package pipeline

import (
	"bytes"
	"container/list"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
)

// defaultRecordCacheCapacity bounds RecordStep's per-Stream
// recording-decision cache. The cache exists so that streams whose
// recording decision was made on first-Send (with full HTTP method/path
// context) carry that decision through to subsequent envelopes that lack
// HTTP-typed context (WS frames, gRPC data messages, SSE events). 10000
// matches the magnitude of RetentionMaxSessions and bounds memory under
// any realistic concurrent-stream load. See WithRecordScope.
const defaultRecordCacheCapacity = 10000

// defaultCountCacheCapacity bounds RecordStep's per-Stream record-count
// cache used for the gRPC / SSE per-stream record caps (USK-802). It mirrors
// defaultRecordCacheCapacity for symmetry — both caches are LRU-bounded to
// the same magnitude so memory is bounded under realistic concurrent-stream
// load. On eviction, a subsequent envelope on the evicted Stream restarts
// the count from zero (acknowledged trade-off; see countCache.put).
const defaultCountCacheCapacity = 10000

// recordsTruncatedReason is the canonical AppendTags value the RecordStep
// stamps on a Stream the first time its per-protocol record cap is reached.
// MCP query consumers (and the WebUI) read this tag to surface a "records
// truncated" badge on streams whose Flow row count is bounded by the cap
// rather than by the actual envelope count on the wire.
const recordsTruncatedReason = "per_stream_cap_reached"

// WireEncoder re-encodes an Envelope's post-mutation Message into wire-form
// bytes. It is used by RecordStep when recording the "modified" variant of
// an intercepted envelope: env.Raw captures the ingress wire bytes and must
// not be rewritten when a Pipeline Step mutates env.Message, so RecordStep
// calls a per-protocol WireEncoder to render the post-mutation wire bytes
// into flow.Flow.RawBytes of the modified variant only.
//
// Implementations must be pure: they must not mutate env or env.Message and
// must not perform network IO. Returning ErrPartialWireBytes together with a
// non-nil byte slice signals that re-encoding was only partially possible
// (for example, headers were re-serialized but a passthrough body could not
// be replayed). RecordStep tags the flow's Metadata["wire_bytes"] with
// "partial" in that case and still stores the returned header-only bytes.
//
// Returning any other non-nil error — or a nil byte slice — causes
// RecordStep to keep env.Raw as the modified variant's RawBytes and tag
// Metadata["wire_bytes"] = "unavailable".
type WireEncoder func(env *envelope.Envelope) ([]byte, error)

// ErrPartialWireBytes is an alias for envelope.ErrPartialWireBytes. It is
// re-exported here so tests and callers that live in the pipeline package
// can use errors.Is without importing envelope directly. See
// envelope.ErrPartialWireBytes for the contract.
var ErrPartialWireBytes = envelope.ErrPartialWireBytes

// RecordStep is an Envelope-only Pipeline Step that records Envelope data to
// the Flow Store. It runs last in the Pipeline (after all transformations)
// and never modifies the Envelope.
//
// On the first Send (Sequence==0): creates a Stream (state="active") and
// records a send Flow.
// On subsequent Sends (Sequence>0): records a send Flow only.
// On Receive: records a receive Flow only.
//
// RecordStep does NOT manage Stream state transitions (complete/error).
// That is Session's responsibility via OnComplete.
//
// If preceding Steps modified the Envelope (detected by comparing with the
// snapshot stored in context), both the original and modified variants are
// recorded. When a per-protocol WireEncoder is registered via
// WithWireEncoder, the modified variant's flow.Flow.RawBytes is overwritten
// with the encoder's output so the recorded bytes reflect what the proxy
// would emit on the wire after the mutation, rather than the ingress Raw.
type RecordStep struct {
	store    flow.Writer
	logger   *slog.Logger
	encoders *WireEncoderRegistry
	// maxBodySize is the record cap (max_record_body_size). It bounds the
	// recorded copy only: an HTTP flow.Flow.Body (in-memory Body or a
	// materialized BodyBuffer; Flow.BodyTruncated is set on a cut) and the
	// HTTP flow.Flow.RawBytes (in-memory Raw, spilled Raw + RawBuffer, and
	// the modified variant's re-encoded bytes; a cut is marked with
	// http_anomaly_raw_body_truncated). Zero means config.MaxBodySize,
	// so a cap always applies. See recordCap. It is also the per-(Stream,
	// direction) budget for the payload bytes recorded across h2-frame
	// overlay rows (USK-1427, see overlayByteBudget). A streamed body's
	// copies are captured up to it but held in memory only up to
	// spillThreshold each (USK-1494).
	maxBodySize int64
	// spillDir and spillThreshold place the copies a streamed HTTP body's
	// record keeps while it is forwarded (USK-1494): each copy (decoded
	// body, raw wire bytes) stays in memory up to spillThreshold and moves
	// to a temp file in spillDir past it. Empty spillDir means
	// os.TempDir; spillThreshold <= 0 means config.DefaultBodySpillThreshold.
	// See WithBodySpillDir / WithBodySpillThreshold.
	spillDir       string
	spillThreshold int64
	// protocolRetagged tracks streamIDs whose Stream.Protocol has already
	// been updated past the initial createStream value. Used by the
	// upgrade path retag (USK-781): when a non-HTTP envelope arrives on
	// a stream that was created from a pre-swap HTTPMessage (CONNECT
	// request), the first such envelope triggers a single
	// store.UpdateStream(Protocol=…) call and stamps the streamID here
	// so subsequent envelopes do not re-issue the same write.
	//
	// sync.Map suits the keys-set-once pattern (LoadOrStore is the
	// hot-path operation); the map is bounded by the number of streams
	// that survive an upgrade per process lifetime, which is the same
	// bound the rest of the recorder already accepts (no eviction).
	protocolRetagged sync.Map

	// streamCreated tracks streamIDs whose Stream row has already been
	// created by RecordStep. Used to short-circuit duplicate createStream
	// calls when multiple wire_level envelopes share the same StreamID
	// (USK-908). Native gRPC streams emit three wire_level envelopes per
	// direction (semantic + grpc-lpm-frame + h2-frame, USK-899) sharing
	// the same StreamID; aggregator-path h2 streams emit two (h2-frame +
	// semantic HTTPMessage from httpaggregator, USK-897). All such
	// envelopes arrive at RecordStep with Direction=Send, Sequence=0 and
	// would each trigger SaveStream without this guard, causing UNIQUE
	// constraint failures on streams.id.
	//
	// Whichever envelope arrives first wins createStream; subsequent
	// envelopes on the same StreamID are short-circuited. SaveFlow
	// continues to fire for every wire_level envelope so wire-record
	// persistence (MITM Principle 3) is preserved — only the duplicate
	// SaveStream call is suppressed. When a wire-level overlay wins, the
	// Stream row is created without a Scheme (overlays carry no
	// Message); schemeBackfillPending lets the later semantic envelope
	// fill it in (USK-1197).
	//
	// sync.Map suits the keys-set-once pattern (LoadOrStore is the
	// hot-path operation); same bounded-by-per-process-stream-count
	// rationale as protocolRetagged above (no eviction).
	streamCreated sync.Map

	// schemeBackfillPending tracks streamIDs whose Stream row was created
	// by a wire-level overlay envelope (Message=nil, e.g. the aggregator
	// h2-frame or grpcweb-base64 record) and therefore persisted an empty
	// Scheme (USK-1197). The first semantic Send/Seq0 envelope on such a
	// stream that carries a scheme issues one UpdateStream{Scheme} and
	// removes the entry (LoadAndDelete), so semantic-first streams never
	// pay an extra write and each overlay-first stream pays at most one.
	// Entries for streams that never see a semantic envelope remain, with
	// the same bounded-by-stream-count rationale as streamCreated.
	schemeBackfillPending sync.Map

	// annotationWritten records which (streamID, tag key, tag value)
	// triples appendAnnotations has already written (USK-1109 review
	// F-3 / CWE-400). A log_only match on every frame of a WS / gRPC
	// flood would otherwise issue one synchronous read-merge-write
	// UpdateStream per frame on the single SQLite writer, even after the
	// per-Stream record cap. Only unseen triples are written; a failed
	// write forgets its triples so a later envelope retries. Same
	// no-eviction, bounded-by-stream-count rationale as protocolRetagged
	// (a Stream contributes at most one entry per matching rule).
	annotationWritten sync.Map

	// scope filters which envelopes are recorded. nil = capture all
	// (current behaviour). When non-nil, ShouldRecord is consulted for
	// every envelope and the result is cached per StreamID in
	// decisionCache so non-HTTP frames inherit the decision made at the
	// stream's first Send (where method/path were observable).
	scope         *flow.RecordScope
	decisionCache *recordDecisionCache

	// origin stamps Stream.Origin on every Stream created by this Step
	// (USK-785). Defaults to OriginProxy for the live MITM data path; the
	// resend MCP tools opt into OriginResend via WithOrigin so resend-
	// originated Streams can be filtered out of "live capture" views.
	// OriginFuzz is reserved as an enum value but is not yet stamped from
	// any production code path.
	origin flow.Origin

	// listenerName stamps Stream.ListenerName on every Stream created by
	// this Step. Construction-time only (WithListenerName) so the value is
	// always operator configuration, never wire data. Empty for Steps not
	// bound to a listener (resend / fuzz pipelines).
	listenerName string

	// serverAddrProjected maps a streamID to the ConnInfo.ServerAddr /
	// UpstreamProxy pair last written for it (upstreamPeerKey), whether
	// stamped when the Stream was handed to an upstream socket
	// (Pipeline.RecordUpstreamPeer) or projected from a Receive envelope.
	// A write happens only when the pair differs from the last one, so a
	// normal Stream costs one UpdateStream and a Stream moved to another
	// socket (h1 stale-conn replay) is corrected. Same no-eviction,
	// bounded-by-stream-count rationale as protocolRetagged.
	serverAddrProjected sync.Map

	// USK-802 per-Stream record caps. grpcMaxPerStream gates
	// *envelope.GRPCDataMessage envelopes; sseMaxPerStream gates
	// *envelope.SSEMessage envelopes. Zero (the zero value of the field
	// when no Option is applied) means "unlimited" — RecordStep records
	// every envelope. The proxy_start MCP path resolves to the package
	// default (config.MaxGRPCMessagesPerStream / config.MaxSSEEventsPerStream)
	// before reaching this Step, so production traffic always observes a
	// positive cap; the zero meaning is reserved for synthetic test stacks
	// that explicitly opt out.
	grpcMaxPerStream int
	sseMaxPerStream  int
	// USK-889 per-Stream frame-level record cap. Gates envelopes whose
	// EnvelopeContext.WireLevel is flow.WireLevelH2Frame (frame envelopes
	// produced by the per-stream sub-stack overlay on the WS-over-h2 /
	// SSE-over-h2 detach paths). Zero means "unlimited" with the same
	// rationale as the USK-802 cap fields: the production wiring resolves
	// to config.MaxHTTP2FrameRecordsPerStream so the zero meaning is
	// reserved for synthetic test stacks.
	h2FrameMaxPerStream int
	// USK-895 per-Stream chunk-level record cap. Gates envelopes whose
	// EnvelopeContext.WireLevel is flow.WireLevelHTTP1Chunk (chunk-boundary
	// envelopes produced on the SSE-over-h1-chunked streaming detach path).
	// Zero means "unlimited" with the same rationale as the USK-802 and
	// USK-889 cap fields: the production wiring resolves to
	// config.MaxHTTP1ChunkRecordsPerStream so the zero meaning is reserved
	// for synthetic test stacks.
	h1ChunkMaxPerStream int
	// USK-896 per-Stream LPM-level record cap. Gates envelopes whose
	// EnvelopeContext.WireLevel is flow.WireLevelGRPCLPMFrame (gRPC
	// Length-Prefixed Message envelopes produced by the grpc Layer's
	// per-LPM record callback). Zero means "unlimited" with the same
	// rationale as the USK-802 / USK-889 / USK-895 cap fields: the
	// production wiring resolves to config.MaxGRPCLPMFrameRecordsPerStream
	// so the zero meaning is reserved for synthetic test stacks.
	grpcLPMFrameMaxPerStream int
	// USK-898 per-Stream base64-body record cap. Gates envelopes whose
	// EnvelopeContext.WireLevel is flow.WireLevelGRPCWebBase64 (gRPC-Web
	// text-variant body envelopes produced by the grpcweb Layer's
	// per-body record callback). Zero means "unlimited" with the same
	// rationale as the USK-802 / USK-889 / USK-895 / USK-896 cap fields:
	// the production wiring resolves to
	// config.MaxGRPCWebBase64RecordsPerStream so the zero meaning is
	// reserved for synthetic test stacks.
	grpcWebBase64MaxPerStream int
	// countCache is the per-StreamID record-count LRU. Allocated lazily on
	// first per-stream gating need (i.e. when any cap Option resolves to
	// a positive value). Concurrent access is bound by countCache.mu — see
	// recordCountCache for the contract.
	countCache *recordCountCache
	// byteCache is the per-StreamID overlay byte-budget LRU (USK-1427).
	// Allocated lazily by byteCacheOnce on the first gated overlay
	// envelope, independently of countCache: the byte budget applies even
	// when every row-count cap is zero.
	byteCacheOnce sync.Once
	byteCache     *recordByteCache
}

// Option configures a RecordStep.
type Option func(*RecordStep)

// WithWireEncoder registers a per-protocol WireEncoder used when recording
// the "modified" variant of an intercepted envelope. The encoder is invoked
// only for envelopes whose Protocol matches proto. See WireEncoder for the
// contract on return values.
//
// Passing a nil fn removes any previously-registered encoder for proto.
//
// Internally registers into the RecordStep's WireEncoderRegistry, which is
// also accessible via WithWireEncoderRegistry for the case where the same
// registry is shared with PluginStepPost.
func WithWireEncoder(proto envelope.Protocol, fn WireEncoder) Option {
	return func(s *RecordStep) {
		if s.encoders == nil {
			s.encoders = NewWireEncoderRegistry()
		}
		s.encoders.Register(proto, fn)
	}
}

// WithWireEncoderRegistry attaches a pre-built WireEncoderRegistry to the
// RecordStep. Use this when the same registry is shared with PluginStepPost
// so both Steps see the same encoder map. If both this Option and
// WithWireEncoder are applied, the explicit registry wins (the per-protocol
// Options are no-ops because they would re-register into the wrong map).
func WithWireEncoderRegistry(reg *WireEncoderRegistry) Option {
	return func(s *RecordStep) {
		s.encoders = reg
	}
}

// WithRecordScope attaches a recording-only observability filter to the
// RecordStep (USK-776). When the scope is non-empty, RecordStep evaluates
// ShouldRecord against the first Send envelope of each stream, caches
// the decision keyed by StreamID, and applies it to every subsequent
// envelope on the same stream — including non-HTTP frames (WS / gRPC /
// SSE) whose Message types do not carry method/path context.
//
// A nil scope is permitted and means "capture all" (current default
// behaviour). The same pointer is shared between MCP tools (writers)
// and the live data-path RecordStep (reader); flow.RecordScope's
// internal RWMutex coordinates concurrent access.
//
// The decision cache is bounded at defaultRecordCacheCapacity (10000
// entries). On cache eviction a subsequent non-first-Send envelope on
// the evicted stream defaults to NOT-recorded, which prevents flow rows
// from being inserted without their parent Stream row (the foreign-key
// guard in internal/flow/schema.go). The bound is large enough that
// realistic concurrent-stream load never trips eviction; under a sustained
// burst above the bound, the proxy under-records rather than crashing.
func WithRecordScope(scope *flow.RecordScope) Option {
	return func(s *RecordStep) {
		s.scope = scope
		if scope != nil && s.decisionCache == nil {
			s.decisionCache = newRecordDecisionCache(defaultRecordCacheCapacity)
		}
	}
}

// WithMaxBodySize sets the record cap (max_record_body_size): the number of
// bytes of an HTTP message recorded into flow.Flow.Body (from an in-memory
// Body or a BodyBuffer; flow.Flow.BodyTruncated is set on a cut) and into
// flow.Flow.RawBytes (in-memory Raw, spilled RawBuffer, and the modified
// variant's re-encoded bytes; a cut is marked with
// http_anomaly_raw_body_truncated). Only the recorded copy is cut; the
// wire is never affected. n <= 0 is ignored, leaving the default
// config.MaxBodySize in force — a cap always applies.
//
// The same n also bounds the payload bytes recorded across a Stream's
// h2-frame overlay rows, per direction (USK-1427): the frame that crosses
// it keeps its leading bytes and is marked http_anomaly_raw_body_truncated,
// later frames in that direction get no row, and the Stream is tagged
// records_truncated = recordsTruncatedReason. See overlayByteBudget.
func WithMaxBodySize(n int64) Option {
	return func(s *RecordStep) {
		if n > 0 {
			s.maxBodySize = n
		}
	}
}

// WithBodySpillDir sets the directory for the temp files a streamed HTTP
// body's record copies move to once they pass the spill threshold
// (body_spill_dir, USK-1494). Empty means os.TempDir.
func WithBodySpillDir(dir string) Option {
	return func(s *RecordStep) {
		s.spillDir = dir
	}
}

// WithBodySpillThreshold sets the size above which each record copy of a
// streamed HTTP body (decoded body, raw wire bytes) moves from memory to a
// temp file (body_spill_threshold, USK-1494). n <= 0 leaves
// config.DefaultBodySpillThreshold in force; zero does not turn spilling
// off. A threshold at or above max_record_body_size never spills.
func WithBodySpillThreshold(n int64) Option {
	return func(s *RecordStep) {
		if n > 0 {
			s.spillThreshold = n
		}
	}
}

// WithOrigin sets the Stream.Origin value stamped onto every Stream the
// RecordStep creates (USK-785). The default (no option, or empty value)
// is flow.OriginProxy, which matches the live MITM data path. The resend
// MCP tools pass flow.OriginResend so resend-recorded streams can be
// filtered apart from live captures by the query tool.
//
// An empty Origin argument is treated as "use default" (OriginProxy) so
// callers can pass through a config-provided value without an explicit
// nil-check.
func WithOrigin(origin flow.Origin) Option {
	return func(s *RecordStep) {
		s.origin = origin
	}
}

// WithListenerName stamps Stream.ListenerName on every Stream this
// RecordStep creates. The live data path passes the listener's normalized
// name (proxy_start "name" or "default"); tcp_forwards share their parent
// listener's RecordStep and therefore its name. Empty leaves the column
// empty (resend / fuzz pipelines).
func WithListenerName(name string) Option {
	return func(s *RecordStep) {
		s.listenerName = name
	}
}

// WithGRPCMaxMessagesPerStream caps the number of *envelope.GRPCDataMessage
// envelopes RecordStep persists per Stream (USK-802). Once the cap is
// reached, further GRPCDataMessage envelopes pass through the Pipeline
// untouched (the wire-forwarding path runs in
// session.dispatchClientAction → upstream.Send unaffected) but are not
// written to the flow store. GRPCStartMessage and GRPCEndMessage envelopes
// are bounded ≤2 per Stream and always recorded.
//
// On the first cap-hit per Stream, RecordStep stamps
// AppendTags["records_truncated"]=recordsTruncatedReason and emits a
// single slog.Debug ("flow record dropped: per-stream cap reached") so the
// truncation is operator-visible via the query MCP tool without flooding
// the log on every subsequent over-cap envelope.
//
// Zero (or negative) means "unlimited" — the cap gate is bypassed entirely
// for gRPC envelopes. This matches the zero-means-default convention used
// by other RecordStep Options (e.g. WithMaxBodySize). The production wiring
// in mcpserver/init.go always resolves to a positive default through
// config.ResolveGRPCMaxMessagesPerStream, so the zero meaning only applies
// to synthetic test constructions.
func WithGRPCMaxMessagesPerStream(n int) Option {
	return func(s *RecordStep) {
		if n > 0 {
			s.grpcMaxPerStream = n
		}
	}
}

// WithSSEMaxEventsPerStream caps the number of *envelope.SSEMessage
// envelopes RecordStep persists per Stream (USK-802). Same wire-passthrough
// contract as WithGRPCMaxMessagesPerStream — the SSE Channel TeeReader
// continues to relay every event byte to the client; only the persisted
// flow rows are bounded.
//
// The pre-event firstEnv (HTTP response shell, *envelope.HTTPMessage) does
// NOT count toward the cap; only per-event SSEMessage envelopes are gated.
// This keeps the operator's mental model "the cap counts events" intact.
//
// Zero (or negative) means "unlimited"; see WithGRPCMaxMessagesPerStream
// for the rationale.
func WithSSEMaxEventsPerStream(n int) Option {
	return func(s *RecordStep) {
		if n > 0 {
			s.sseMaxPerStream = n
		}
	}
}

// WithHTTP2FrameMaxPerStream caps the number of frame-level envelopes
// (EnvelopeContext.WireLevel = flow.WireLevelH2Frame) RecordStep persists
// per Stream (USK-889). Once the cap is reached, further frame envelopes
// pass through the record-only Pipeline untouched but are not written to
// the flow store.
//
// Wire forwarding is unaffected because the frame-record callback that
// the http2.Layer.DetachStream orchestrators install runs BEFORE
// pipe.Write inside runDetachDrain; this cap only suppresses the
// downstream RecordStep dispatch, never the io.Pipe relay carrying the
// payload to the WS / SSE Layer.
//
// The cap is keyed on the same per-Stream LRU as the USK-802 gRPC / SSE
// caps; the cache entry's count is bumped for every gated envelope so
// the invariant "len(SaveFlow calls for frame envelopes, stream S) ≤
// cap" holds even under parallel observation. On the first cap-hit per
// Stream RecordStep stamps AppendTags["records_truncated"] =
// recordsTruncatedReason exactly as it does for gRPC / SSE.
//
// Shared-counter caveat (SSE-over-h2 only): recordCountCache.bumpAndCheck
// keys on streamID alone, so semantic SSEMessage envelopes (gated by
// WithSSEMaxEventsPerStream) and h2-frame envelopes on the same Stream
// share one counter. A single SSE-over-h2 Stream that records N SSE
// events and M frames hits its first cap-hit when N+M crosses the
// smaller of the two caps, NOT when either kind individually exceeds
// its own cap. WS-over-h2 is unaffected (semantic WSMessage envelopes
// fall through recordCapForEnvelope with cap=0 and never bump the
// counter). With both production defaults at 10000 the practical
// threshold is N+M > 10000 per Stream, which only matters for very
// long-lived SSE-over-h2 streams; the operator-visible
// records_truncated tag surfaces the truncation either way. Splitting
// the counter axis (per-kind keying) is deferred to a follow-up Issue
// if production data shows premature truncation.
//
// The cap counts rows, not bytes. The payload bytes those rows carry are
// bounded separately by the record cap (WithMaxBodySize, USK-1427); the
// count gate runs first, so a row it drops consumes no byte budget.
//
// Zero (or negative) means "unlimited"; see WithGRPCMaxMessagesPerStream
// for the rationale.
func WithHTTP2FrameMaxPerStream(n int) Option {
	return func(s *RecordStep) {
		if n > 0 {
			s.h2FrameMaxPerStream = n
		}
	}
}

// WithHTTP1ChunkMaxPerStream caps the number of chunk-boundary envelopes
// (EnvelopeContext.WireLevel = flow.WireLevelHTTP1Chunk) RecordStep
// persists per Stream (USK-895). Once the cap is reached, further chunk
// envelopes pass through the record-only Pipeline untouched but are not
// written to the flow store.
//
// Wire forwarding is unaffected because the chunk-record callback runs
// inside the parser's chunked-decode loop BEFORE the dechunked payload is
// forwarded to the consumer; this cap only suppresses the downstream
// RecordStep dispatch, never the streaming body relay carrying the
// payload to the SSE event-boundary reader.
//
// The cap is keyed on the same per-Stream LRU as the USK-802 gRPC / SSE
// and USK-889 h2-frame caps. The shared-counter caveat documented on
// WithHTTP2FrameMaxPerStream applies analogously to h1-chunk on
// SSE-over-h1-chunked: semantic SSEMessage envelopes and h1-chunk
// envelopes on the same Stream share one counter. With both production
// defaults at 10000 the practical threshold is N+M > 10000 per Stream;
// the operator-visible records_truncated tag surfaces the truncation
// either way. Splitting the counter axis (per-kind keying) is deferred to
// a follow-up Issue if production data shows premature truncation.
//
// Zero (or negative) means "unlimited"; see WithGRPCMaxMessagesPerStream
// for the rationale.
func WithHTTP1ChunkMaxPerStream(n int) Option {
	return func(s *RecordStep) {
		if n > 0 {
			s.h1ChunkMaxPerStream = n
		}
	}
}

// WithGRPCLPMFrameMaxPerStream caps the number of gRPC LPM (Length-Prefixed
// Message) wire envelopes (EnvelopeContext.WireLevel =
// flow.WireLevelGRPCLPMFrame) RecordStep persists per Stream (USK-896).
// Once the cap is reached, further LPM envelopes pass through the
// record-only Pipeline untouched but are not written to the flow store.
//
// Wire forwarding is unaffected because the per-LPM record callback runs
// inside grpcChannel.absorbData BEFORE the semantic GRPCDataMessage
// envelope is queued for emission to the Pipeline (and BEFORE the inner
// HTTP/2 channel's payload bytes are relayed further); this cap only
// suppresses the downstream RecordStep dispatch.
//
// The cap is keyed on the same per-Stream LRU as the USK-802 gRPC / SSE
// and USK-889 / USK-895 frame / chunk caps. The shared-counter caveat
// documented on WithHTTP2FrameMaxPerStream applies analogously: semantic
// GRPCDataMessage envelopes (gated by WithGRPCMaxMessagesPerStream) and
// grpc-lpm-frame envelopes on the same Stream share one counter. With
// both production defaults at 10000 the practical threshold is N+M >
// 10000 per Stream; the operator-visible records_truncated tag surfaces
// the truncation either way. Splitting the counter axis (per-kind keying)
// is deferred to a follow-up Issue if production data shows premature
// truncation.
//
// Zero (or negative) means "unlimited"; see WithGRPCMaxMessagesPerStream
// for the rationale.
func WithGRPCLPMFrameMaxPerStream(n int) Option {
	return func(s *RecordStep) {
		if n > 0 {
			s.grpcLPMFrameMaxPerStream = n
		}
	}
}

// WithGRPCWebBase64MaxPerStream caps the number of gRPC-Web text-variant
// body wire envelopes (EnvelopeContext.WireLevel =
// flow.WireLevelGRPCWebBase64) RecordStep persists per Stream (USK-898).
// Once the cap is reached, further base64 wire envelopes pass through the
// record-only Pipeline untouched but are not written to the flow store.
//
// Wire forwarding is unaffected because the per-body record callback
// runs inside grpcweb.channel.refillFromHTTPMessage BEFORE the in-place
// base64 decode + LPM parse — this cap only suppresses the downstream
// RecordStep dispatch, never the semantic envelope emission carrying
// the decoded LPM payload to consumers.
//
// The cap is keyed on the same per-Stream LRU as the USK-802 / USK-889 /
// USK-895 / USK-896 caps. The shared-counter caveat documented on
// WithHTTP2FrameMaxPerStream applies analogously: every wire_level and
// semantic envelope on the same Stream shares one counter. With every
// production default at 10000 the practical threshold is the aggregate
// envelope count > 10000 per Stream; the operator-visible
// records_truncated tag surfaces the truncation either way.
//
// Zero (or negative) means "unlimited"; see WithGRPCMaxMessagesPerStream
// for the rationale.
func WithGRPCWebBase64MaxPerStream(n int) Option {
	return func(s *RecordStep) {
		if n > 0 {
			s.grpcWebBase64MaxPerStream = n
		}
	}
}

// NewRecordStep creates a RecordStep with the given flow.Writer.
// If store is nil, Process returns immediately with no side effects.
//
// Additional configuration (per-protocol wire encoders, etc.) may be
// supplied via functional Options.
func NewRecordStep(store flow.Writer, logger *slog.Logger, opts ...Option) *RecordStep {
	if logger == nil {
		logger = slog.Default()
	}
	s := &RecordStep{store: store, logger: logger}
	for _, opt := range opts {
		opt(s)
	}
	if s.maxBodySize <= 0 {
		s.maxBodySize = config.MaxBodySize
	}
	// USK-785: live data path defaults to OriginProxy so callers do not
	// have to thread the value explicitly. Resend pipelines override via
	// WithOrigin(flow.OriginResend).
	if s.origin == "" {
		s.origin = flow.OriginProxy
	}
	// USK-802 / USK-889 / USK-895 / USK-896 / USK-898: lazily allocate the
	// per-Stream record-count LRU when at least one cap Option resolved to
	// a positive value. Synthetic test stacks that omit every Option skip
	// the allocation entirely.
	if (s.grpcMaxPerStream > 0 || s.sseMaxPerStream > 0 || s.h2FrameMaxPerStream > 0 || s.h1ChunkMaxPerStream > 0 || s.grpcLPMFrameMaxPerStream > 0 || s.grpcWebBase64MaxPerStream > 0) && s.countCache == nil {
		s.countCache = newRecordCountCache(defaultCountCacheCapacity)
	}
	return s
}

// Process records the Envelope to the Flow Store. It always returns a zero
// Result (Action=Continue, Envelope=nil) because RecordStep never modifies
// the Envelope or interrupts the Pipeline.
func (s *RecordStep) Process(ctx context.Context, env *envelope.Envelope) Result {
	if s.store == nil {
		return Result{}
	}

	// USK-841 milestone (f): every envelope as it enters RecordStep.Process.
	// Live SQLite ground truth on 2026-05-12 showed no post-101 ws Stream
	// in the user's flow.db while in-process trace shows wsChannel.Next
	// fires successfully — the gap is downstream of the WS Layer. This
	// trace reveals whether ws envelopes reach RecordStep at all (H6 vs
	// downstream of Process entry).
	rawLen := 0
	if env != nil {
		rawLen = len(env.Raw)
	}
	s.logger.DebugContext(ctx, "record: step entry",
		"phase", "recordstep-entry",
		"streamID", env.StreamID,
		"connID", env.Context.ConnID,
		"protocol", string(env.Protocol),
		"direction", env.Direction.String(),
		"sequence", env.Sequence,
		"bytes", rawLen,
	)

	// USK-776: capture-scope filter gate. When the scope filters out this
	// envelope (or its parent stream), skip both Stream creation and Flow
	// recording. Wire transmission is unaffected — the Pipeline returns
	// Continue/no-mutation as usual; only persistence is suppressed.
	if !s.shouldRecord(env) {
		s.logger.DebugContext(ctx, "record: out-of-scope; flow not captured",
			"stream_id", env.StreamID,
			"flow_id", env.FlowID,
			"direction", env.Direction.String(),
			"sequence", env.Sequence,
			"protocol", string(env.Protocol),
		)
		s.logger.DebugContext(ctx, "record: savestream skipped",
			"phase", "recordstep-savestream-skip",
			"streamID", env.StreamID,
			"connID", env.Context.ConnID,
			"protocol", string(env.Protocol),
			"reason", "out-of-scope",
		)
		return Result{}
	}

	// Create Stream on first Send (Sequence==0). Whichever wire_level
	// envelope arrives first wins (USK-908). Native gRPC emits semantic
	// first; aggregator-path h2 emits wire-level h2-frame first, in
	// which case the Stream is created without a Scheme and the later
	// semantic envelope backfills it (USK-1197, backfillScheme).
	// Subsequent first-Send envelopes on the same StreamID are
	// short-circuited by streamCreated to avoid duplicate SaveStream
	// calls (and the resulting UNIQUE constraint failures on
	// streams.id). SaveFlow at the bottom of Process still fires for
	// every wire_level envelope so wire-record persistence is preserved.
	//
	// USK-1216: a raw stream is opened by its first envelope in EITHER
	// direction — a server-speaks-first protocol (SMTP / MySQL / FTP
	// banner) delivers Receive seq 0 before the client sends anything.
	// ensureStream makes a concurrent opener wait for the row to exist.
	if opensStream(env) {
		if !s.ensureStream(ctx, env) {
			s.backfillScheme(ctx, env)
			s.logger.DebugContext(ctx, "record: savestream skipped",
				"phase", "recordstep-savestream-skip",
				"streamID", env.StreamID,
				"connID", env.Context.ConnID,
				"protocol", string(env.Protocol),
				"wireLevel", env.Context.WireLevel,
				"reason", "stream-already-created",
			)
		}
	} else {
		// USK-841 milestone (g, skip path): SaveStream was not invoked
		// because the envelope is not a first-Send. Reveals whether the
		// post-swap ws Stream is missing because the first ws envelope
		// arrived with Sequence != 0 or Direction != Send (H7 / driver
		// artifact) versus because Process never observed it at all
		// (H6: chain broken).
		s.logger.DebugContext(ctx, "record: savestream skipped",
			"phase", "recordstep-savestream-skip",
			"streamID", env.StreamID,
			"connID", env.Context.ConnID,
			"protocol", string(env.Protocol),
			"direction", env.Direction.String(),
			"sequence", env.Sequence,
			"reason", "not-first-send",
		)
	}

	// USK-781: retag the Stream's Protocol when an envelope on a non-
	// HTTP protocol arrives on a Stream that was created from a pre-
	// swap HTTPMessage. This handles wss-over-h2 where the pre-swap
	// CONNECT request creates the Stream as Protocol="http"; the post-
	// swap WS frames carry Protocol="websocket" and the analyst
	// expects to see the upgraded protocol in the query("flows") view.
	// One UpdateStream per Stream — gated by the protocolRetagged
	// LoadOrStore so subsequent WS frames are write-free.
	s.maybeRetagProtocol(ctx, env)

	// USK-1109: append the Run's Result.Annotations (e.g. SafetyStep
	// log_only observations) to the Stream's tags. Runs after the
	// ensureStream block above so the row exists even when the annotated
	// envelope is the stream's first Send, and before the per-Stream
	// record cap gate so a capped streaming envelope still leaves its
	// observation on the Stream.
	s.appendAnnotations(ctx, env)

	// On Receive, project the upstream leg's reality onto Stream.ConnInfo.
	// A Synthetic envelope never came from the upstream leg: a plugin
	// RESPOND response (USK-1393) carries the client-facing Send Context,
	// whose TLS snapshot is the client leg's, so projecting it would write
	// a TLS session (and socket) the upstream never had.
	if env.Direction == envelope.Receive && !env.Context.Synthetic {
		s.projectUpstreamConnInfo(ctx, env)
	}

	// USK-1015: project the client's ClientHello JA3/JA4 into ConnInfo. These
	// live on the CLIENT-facing MITM snapshot, which is stamped on Send
	// envelopes (the upstream Receive snapshot never carries them), so the
	// projection is gated on the fingerprint fields being present rather than
	// on direction. Idempotent — repeated Send envelopes rewrite the same
	// two columns without clobbering the upstream TLS columns (empty fields
	// are skipped by buildStreamUpdateSets).
	if env.Context.TLS != nil && (env.Context.TLS.ClientJA3 != "" || env.Context.TLS.ClientJA4 != "") {
		s.updateStreamClientFingerprint(ctx, env)
	}

	// USK-802: per-Stream record cap gate for streaming protocols
	// (gRPC GRPCDataMessage / SSE SSEMessage). Wire forwarding has
	// already happened by the time this Step runs in the Pipeline; the
	// gate only suppresses the SaveFlow / variant-record persistence
	// path. Other protocols and bounded gRPC Start/End envelopes pass
	// through unchanged. Stream-level UpdateStream calls (TLS, retag)
	// above are intentionally outside the gate so the Stream metadata
	// stays consistent with the wire.
	if !s.allowFlowRecord(ctx, env) {
		return Result{}
	}

	// USK-1427: per-(Stream, direction) byte budget for the overlay rows.
	// Runs after the row-count gate, so a row that gate dropped consumes
	// no bytes.
	room, ok := s.overlayByteBudget(ctx, env)
	if !ok {
		return Result{}
	}
	if room < int64(len(env.Raw)) {
		s.recordOverlayFlowCut(ctx, env, room)
		return Result{}
	}

	// Record Flow for every Envelope (Send or Receive).
	s.recordEnvelopeFlows(ctx, env)
	return Result{}
}

// overlayByteBudgeted reports whether envelopes at wireLevel are bounded by
// the per-(Stream, direction) overlay byte budget. Only h2-frame is today
// (USK-1427); another overlay opts in by adding its arm here.
func overlayByteBudgeted(wireLevel string) bool {
	switch wireLevel {
	case flow.WireLevelH2Frame:
		return true
	default:
		return false
	}
}

// overlayByteBudget applies the record cap (recordCap, max_record_body_size)
// to the payload bytes of env's overlay rows, per (StreamID, Direction).
// It returns how many leading bytes of env.Raw may be recorded and whether
// env should be recorded at all. Envelopes outside overlayByteBudgeted
// wire levels, and envelopes without a StreamID, are not gated (room =
// len(env.Raw), ok = true).
//
// The frame that crosses the budget is recorded with room < len(env.Raw);
// once the budget is crossed every later envelope in that direction is
// dropped (ok = false), including zero-length frames. A frame arriving
// when the budget is exactly used up but not yet crossed is dropped too
// unless it is empty — no zero-length row ever stands in for a dropped
// frame. The crossing stamps records_truncated on the Stream once per
// direction.
func (s *RecordStep) overlayByteBudget(ctx context.Context, env *envelope.Envelope) (room int64, ok bool) {
	n := int64(len(env.Raw))
	if !overlayByteBudgeted(env.Context.WireLevel) || env.StreamID == "" {
		return n, true
	}
	s.byteCacheOnce.Do(func() {
		s.byteCache = newRecordByteCache(defaultCountCacheCapacity)
	})
	limit := s.recordCap()
	room, firstHit := s.byteCache.consume(env.StreamID, env.Direction, n, limit)
	if firstHit {
		s.markStreamBytesTruncated(ctx, env, limit)
	}
	if room < 0 || (room == 0 && n > 0) {
		return 0, false
	}
	return room, true
}

// recordOverlayFlowCut saves env's overlay row with RawBytes cut to its
// leading room bytes and marked http_anomaly_raw_body_truncated. The cut
// is a capacity-bounded sub-slice of the Flow's projection, so env.Raw —
// the wire bytes — is never modified.
func (s *RecordStep) recordOverlayFlowCut(ctx context.Context, env *envelope.Envelope, room int64) {
	fl := s.envelopeToFlow(ctx, env)
	if int64(len(fl.RawBytes)) > room {
		fl.RawBytes = fl.RawBytes[:room:room]
	}
	limit := s.recordCap()
	s.logRawTruncated(env, limit)
	markRecordRawTruncated(fl, limit)
	if err := s.store.SaveFlow(ctx, fl); err != nil {
		s.logger.Error("record step: flow save failed",
			"stream_id", env.StreamID,
			"flow_id", env.FlowID,
			"direction", env.Direction.String(),
			"error", err,
		)
	}
}

// recordEnvelopeFlows saves env's Flow row(s): both variants when a Step
// modified it, one row otherwise. A message whose body is still being
// forwarded (USK-1409 BodyStream) is saved once the body ended.
func (s *RecordStep) recordEnvelopeFlows(ctx context.Context, env *envelope.Envelope) {
	snap := SnapshotFromContext(ctx)
	if m, ok := env.Message.(*envelope.HTTPMessage); ok && m.BodyStream != nil {
		s.recordStreamedHTTP(ctx, snap, env, m.BodyStream)
		return
	}
	if snap != nil && envelopeModified(snap, env) {
		s.recordVariantFlows(ctx, snap, env)
	} else {
		s.recordFlow(ctx, env)
	}
}

// allowFlowRecord reports whether env passes the per-Stream record cap
// gate (USK-802). It returns true for any envelope outside the gated
// protocols (gRPC data / SSE) and for envelopes whose StreamID is empty
// (synthetic test stacks). For gated envelopes it consults the
// per-StreamID record-count cache; the first envelope to push the count
// past the cap stamps the Stream's tags via AppendTags["records_truncated"]
// = recordsTruncatedReason and emits a single slog.Debug.
//
// Counting policy: the counter is incremented on every gated envelope
// observation including those that get dropped, so the cap is a
// "records persisted" budget — once N envelopes have been written, the
// (N+1)th drops. This produces the cleaner invariant
// "len(SaveFlow calls for protocol P, stream S) ≤ cap" than incrementing
// only on persist (where a parallel reader could observe a partial state
// where the count exceeds cap). The drop / latch decision derives from
// the post-increment count, not the pre-increment count.
func (s *RecordStep) allowFlowRecord(ctx context.Context, env *envelope.Envelope) bool {
	cap := s.recordCapForEnvelope(env)
	if cap <= 0 {
		return true
	}
	streamID := env.StreamID
	if streamID == "" {
		// No stable cache key. Synthetic test stacks omit StreamID; do not
		// gate (matches the shouldRecord fallback for the same case).
		return true
	}
	if s.countCache == nil {
		// Defensive: a positive cap implies countCache was allocated in
		// NewRecordStep, but if a caller assembled a RecordStep through
		// some other path we degrade to "do not gate" rather than crash.
		return true
	}
	count, firstHit := s.countCache.bumpAndCheck(streamID, cap)
	if count <= cap {
		return true
	}
	if firstHit {
		s.markStreamTruncated(ctx, env)
	}
	return false
}

// recordCapForEnvelope returns the active per-Stream record cap for env's
// protocol/message combination, or 0 (= "do not gate") for envelopes that
// fall outside the gated protocols. The decision is intentionally split on
// the Message type rather than the Protocol alone so gRPC Start/End
// envelopes (which are bounded ≤2 per Stream and always recorded) bypass
// the gate cleanly.
//
// USK-889 / USK-895 / USK-896 / USK-898: non-semantic wire_level envelopes
// are gated by a per-wire_level cap. The switch dispatches on
// env.Context.WireLevel BEFORE the Message-type switch so non-semantic
// envelopes are always treated as their wire_level rather than as the
// (unrelated) typed Message they happen to carry. Unknown non-semantic
// wire_level values fall through to cap=0 (do not gate) — the value-set
// is closed at compile time today (h2-frame / h1-chunk / grpc-lpm-frame
// / grpcweb-base64) and a future addition that should be gated must wire
// its own arm and Option.
func (s *RecordStep) recordCapForEnvelope(env *envelope.Envelope) int {
	if env == nil {
		return 0
	}
	switch env.Context.WireLevel {
	case "", flow.WireLevelSemantic:
		// Fall through to the per-Message-type switch below.
	case flow.WireLevelH2Frame:
		return s.h2FrameMaxPerStream
	case flow.WireLevelHTTP1Chunk:
		return s.h1ChunkMaxPerStream
	case flow.WireLevelGRPCLPMFrame:
		return s.grpcLPMFrameMaxPerStream
	case flow.WireLevelGRPCWebBase64:
		return s.grpcWebBase64MaxPerStream
	default:
		// Unknown non-semantic wire_level: do not gate (defensive — keeps
		// new wire_level values recording until they get their own gate
		// Option). Unit tests cover this branch so a regression that
		// accidentally folds an unknown value into one of the existing
		// caps surfaces immediately.
		return 0
	}
	if env.Message == nil {
		return 0
	}
	switch env.Message.(type) {
	case *envelope.GRPCDataMessage:
		return s.grpcMaxPerStream
	case *envelope.SSEMessage:
		return s.sseMaxPerStream
	default:
		return 0
	}
}

// markStreamTruncated stamps the Stream's tags with the truncation reason
// (operator visibility via the query MCP tool) and emits the one-shot
// debug log. Both side-effects are gated upstream by countCache.firstHit
// so a cap-saturated stream produces exactly one tag write and one log
// line per process lifetime regardless of how many over-cap envelopes
// arrive afterward.
func (s *RecordStep) markStreamTruncated(ctx context.Context, env *envelope.Envelope) {
	s.logger.DebugContext(ctx, "flow record dropped: per-stream cap reached",
		"stream_id", env.StreamID,
		"protocol", string(env.Protocol),
		"cap", s.recordCapForEnvelope(env),
	)
	s.writeTruncatedTag(ctx, env)
}

// markStreamBytesTruncated is markStreamTruncated for the overlay byte
// budget (USK-1427): it logs the byte limit and the direction instead of
// the row-count cap, and writes the same records_truncated tag. Gated
// upstream by the byte cache's per-direction latch.
func (s *RecordStep) markStreamBytesTruncated(ctx context.Context, env *envelope.Envelope, limit int64) {
	s.logger.DebugContext(ctx, "flow record cut: per-stream overlay byte budget reached",
		"stream_id", env.StreamID,
		"protocol", string(env.Protocol),
		"wire_level", env.Context.WireLevel,
		"direction", env.Direction.String(),
		"max_record_body_size", limit,
	)
	s.writeTruncatedTag(ctx, env)
}

// writeTruncatedTag stamps AppendTags["records_truncated"] =
// recordsTruncatedReason on env's Stream. Idempotent: a repeat write
// rewrites the same value.
func (s *RecordStep) writeTruncatedTag(ctx context.Context, env *envelope.Envelope) {
	if err := s.store.UpdateStream(ctx, env.StreamID, flow.StreamUpdate{
		AppendTags: map[string]string{"records_truncated": recordsTruncatedReason},
	}); err != nil {
		s.logger.Error("record step: truncated tag update failed",
			"stream_id", env.StreamID,
			"error", err,
		)
	}
}

// appendAnnotations writes the Run's merged Result.Annotations onto env's
// Stream via AppendTags, so tags written earlier (TLS metadata, cap
// markers, other annotations) are preserved. No-op without annotations or
// without a StreamID, and when every (key, value) was already written for
// this Stream (annotationWritten).
func (s *RecordStep) appendAnnotations(ctx context.Context, env *envelope.Envelope) {
	tags := annotationsFromContext(ctx)
	if len(tags) == 0 || env.StreamID == "" {
		return
	}
	var appendTags map[string]string
	var claimed []annotationWriteKey
	for k, v := range tags {
		key := annotationWriteKey{streamID: env.StreamID, tag: k, value: v}
		if _, seen := s.annotationWritten.LoadOrStore(key, struct{}{}); seen {
			continue
		}
		if appendTags == nil {
			appendTags = make(map[string]string, len(tags))
		}
		appendTags[k] = v
		claimed = append(claimed, key)
	}
	if len(appendTags) == 0 {
		return
	}
	if err := s.store.UpdateStream(ctx, env.StreamID, flow.StreamUpdate{AppendTags: appendTags}); err != nil {
		for _, key := range claimed {
			s.annotationWritten.Delete(key)
		}
		s.logger.Error("record step: annotation tag update failed",
			"stream_id", env.StreamID,
			"error", err,
		)
	}
}

// annotationWriteKey is the RecordStep.annotationWritten dedupe key.
type annotationWriteKey struct {
	streamID, tag, value string
}

// updateStreamTLS projects env.Context.TLS into Stream.ConnInfo via
// UpdateStream. Fires on every Receive envelope with a non-nil TLS
// snapshot.
//
// The per-Receive invocation is intentional: it keeps RecordStep
// protocol-agnostic (no per-stream sync.Map state) and idempotent on
// the same row — repeated Receive envelopes on the same stream rewrite
// the same values. For N6 HTTP/2 complete-message aggregation this is
// exactly one UpdateStream per Stream, so the cost is negligible.
//
// Future consideration (N7 streaming protocols — gRPC / WebSocket /
// SSE): this fires once per received envelope, which could produce N
// redundant UpdateStream calls per Stream where only the first is
// meaningful (TLS snapshot is set-once per connection). If that
// becomes a bottleneck, replace with a first-Receive gate then.
func (s *RecordStep) updateStreamTLS(ctx context.Context, env *envelope.Envelope) {
	tls := env.Context.TLS
	update := flow.StreamUpdate{
		TLSVersion:           tls.VersionName(),
		TLSCipher:            tls.CipherName(),
		TLSALPN:              tls.ALPN,
		TLSServerCertSubject: tls.PeerCertSubject(),
	}
	if update.TLSVersion == "" && update.TLSCipher == "" && update.TLSALPN == "" && update.TLSServerCertSubject == "" {
		// No data worth writing.
		return
	}
	if err := s.store.UpdateStream(ctx, env.StreamID, update); err != nil {
		s.logger.Error("record step: TLS snapshot update failed",
			"stream_id", env.StreamID,
			"error", err,
		)
	}
}

// projectUpstreamConnInfo projects the upstream leg's connection metadata
// carried by a Receive envelope onto Stream.ConnInfo:
//
//   - the upstream TLS snapshot (if present). The Send side carries the
//     synthetic MITM cert we presented to the client; Receive carries the
//     real upstream TLS reality that analysts actually need.
//     UpdateStream is idempotent — repeated Receive envelopes on the same
//     stream rewrite the same values.
//   - USK-1116: the upstream socket's peer and the upstream proxy it was
//     dialed through, if any. Only upstream-leg Layer templates carry
//     ServerAddr. Usually already written when the Stream was handed to
//     its upstream socket (Pipeline.RecordUpstreamPeer, USK-1302); the
//     Receive projection then writes only if the socket differs.
func (s *RecordStep) projectUpstreamConnInfo(ctx context.Context, env *envelope.Envelope) {
	if env.Context.TLS != nil {
		s.updateStreamTLS(ctx, env)
	}
	if env.Context.ServerAddr != nil {
		s.updateStreamServerAddr(ctx, env.StreamID, env.Context.ServerAddr, env.Context.UpstreamProxy)
	}
}

// RecordUpstreamPeer records the upstream socket a Stream has been handed
// to — envCtx.ServerAddr (the socket peer) and envCtx.UpstreamProxy, taken
// from the chosen upstream Layer's envelope context template — on the
// Stream's ConnInfo, independently of whether anything is ever received
// on it (USK-1302). The live data path calls it from each lazy upstream
// dial once the upstream Layer is picked, right before the first Send
// goes upstream; the raw relay calls it when its session ends.
//
// It is a no-op for a nil Pipeline, a Pipeline without a RecordStep (or
// whose RecordStep has no store), an empty streamID and a nil ServerAddr
// — a Stream that never reached an upstream socket keeps both fields
// empty. Like AdmitsRawRelay it runs only the RecordStep, never the other
// Steps.
func (p *Pipeline) RecordUpstreamPeer(ctx context.Context, streamID string, envCtx envelope.EnvelopeContext) {
	if p == nil || streamID == "" || envCtx.ServerAddr == nil {
		return
	}
	for _, step := range p.steps {
		if rs, ok := step.(*RecordStep); ok && rs.store != nil {
			rs.updateStreamServerAddr(ctx, streamID, envCtx.ServerAddr, envCtx.UpstreamProxy)
		}
	}
}

// updateStreamServerAddr writes serverAddr / upstreamProxy into the
// Stream's ConnInfo (USK-1116, USK-1302) when the pair differs from the
// one last written for streamID (serverAddrProjected), so repeated
// projections of the same socket — every Receive envelope carries it —
// are write-free while a Stream moved to another socket is corrected.
// Overlay envelopes built without the upstream template carry no
// ServerAddr and never reach here. A failed write forgets the pair so a
// later projection retries. The store cannot clear a column, so an
// UpstreamProxy written once is not removed by a later direct socket.
func (s *RecordStep) updateStreamServerAddr(ctx context.Context, streamID string, serverAddr net.Addr, upstreamProxy string) {
	if streamID == "" || serverAddr == nil {
		return
	}
	update := flow.StreamUpdate{
		ServerAddr:    serverAddr.String(),
		UpstreamProxy: upstreamProxy,
	}
	key := update.ServerAddr + "\x00" + update.UpstreamProxy
	if prev, loaded := s.serverAddrProjected.Swap(streamID, key); loaded && prev == key {
		return
	}
	if err := s.store.UpdateStream(ctx, streamID, update); err != nil {
		s.serverAddrProjected.CompareAndDelete(streamID, key)
		s.logger.Error("record step: server address update failed",
			"stream_id", streamID,
			"error", err,
		)
	}
}

// updateStreamClientFingerprint projects the client's ClientHello JA3/JA4
// fingerprints (USK-1015) from env.Context.TLS into Stream.ConnInfo. Fires
// on any envelope whose snapshot carries a non-empty fingerprint — in
// practice the Send-direction client-facing snapshot. Only the two
// tls_client_ja* columns are set so the per-Receive upstream TLS projection
// is never clobbered (empty StreamUpdate fields are skipped downstream).
func (s *RecordStep) updateStreamClientFingerprint(ctx context.Context, env *envelope.Envelope) {
	tls := env.Context.TLS
	update := flow.StreamUpdate{
		TLSClientJA3: tls.ClientJA3,
		TLSClientJA4: tls.ClientJA4,
	}
	if err := s.store.UpdateStream(ctx, env.StreamID, update); err != nil {
		s.logger.Error("record step: client fingerprint update failed",
			"stream_id", env.StreamID,
			"error", err,
		)
	}
}

// maybeRetagProtocol updates the Stream's Protocol when env carries a
// non-HTTP Protocol but the Stream was already created (so we cannot
// rewrite Protocol via createStream). Fires at most once per StreamID
// per process lifetime — gated by the protocolRetagged sync.Map.
//
// Skipped on:
//   - Empty / unset Protocol (no information to retag with).
//   - HTTP-family envelopes (the createStream path already covers them
//     and a same-value rewrite is wasteful).
//   - Empty StreamID (defensive — the LoadOrStore key would alias).
func (s *RecordStep) maybeRetagProtocol(ctx context.Context, env *envelope.Envelope) {
	if env == nil || env.StreamID == "" {
		return
	}
	if env.Protocol == "" || env.Protocol == envelope.ProtocolHTTP {
		return
	}
	if _, loaded := s.protocolRetagged.LoadOrStore(env.StreamID, struct{}{}); loaded {
		return
	}
	if err := s.store.UpdateStream(ctx, env.StreamID, flow.StreamUpdate{Protocol: string(env.Protocol)}); err != nil {
		s.logger.Error("record step: protocol retag update failed",
			"stream_id", env.StreamID,
			"protocol", string(env.Protocol),
			"error", err,
		)
	}
}

// semanticScheme derives Stream.Scheme from the envelope's Message. Only
// request-side HTTPMessage and GRPCStartMessage carry a scheme; every
// other Message (and the Message-less wire-level overlays) yields "".
func semanticScheme(env *envelope.Envelope) string {
	switch msg := env.Message.(type) {
	case *envelope.HTTPMessage:
		return msg.Scheme
	case *envelope.GRPCStartMessage:
		// USK-920: project the request-side :scheme onto Stream.Scheme so
		// listener-captured gRPC streams record the handshake transport
		// the same way HTTPMessage does. Response-side Start envelopes
		// carry Scheme="" and are no-ops.
		return msg.Scheme
	}
	return ""
}

// isWireLevelOverlay reports whether env is a diagnostic wire-level
// overlay (h2-frame, h1-chunk, grpc-lpm-frame, grpcweb-base64) rather
// than a canonical semantic envelope.
func isWireLevelOverlay(env *envelope.Envelope) bool {
	wl := env.Context.WireLevel
	return wl != "" && wl != flow.WireLevelSemantic
}

// backfillScheme writes the semantic envelope's scheme onto a Stream that
// a wire-level overlay created with an empty Scheme (USK-1197). Called
// only for Send/Seq0 envelopes whose StreamID was already created. The
// pending entry is consumed only when env actually carries a scheme, so
// a further overlay arriving first does not disarm the backfill. It
// writes the value createStream would have used had env arrived first,
// so Stream.Scheme semantics are unchanged (client-declared :scheme for
// h2, Layer-configured scheme for HTTP/1.x; see USK-1067).
func (s *RecordStep) backfillScheme(ctx context.Context, env *envelope.Envelope) {
	scheme := semanticScheme(env)
	if scheme == "" {
		return
	}
	if _, pending := s.schemeBackfillPending.LoadAndDelete(env.StreamID); !pending {
		return
	}
	if err := s.store.UpdateStream(ctx, env.StreamID, flow.StreamUpdate{Scheme: scheme}); err != nil {
		s.logger.Error("record step: stream scheme backfill failed",
			"stream_id", env.StreamID,
			"scheme", scheme,
			"error", err,
		)
	}
}

// opensStream reports whether env may create its Stream row. For every
// protocol the first client Send (Sequence 0) does. For raw TCP any
// envelope does (USK-1216): the byte stream has no request/response
// shape, and a server-speaks-first protocol's first envelope is the
// upstream's Receive seq 0. Non-raw Receive envelopes never create a
// Stream — an HTTP response without its request is not a stream opener.
func opensStream(env *envelope.Envelope) bool {
	if env.Protocol == envelope.ProtocolRaw {
		return true
	}
	return env.Direction == envelope.Send && env.Sequence == 0
}

// streamCreateGate serialises Stream creation for one StreamID. The first
// opener runs createStream inside once.Do; every concurrent opener on the
// same StreamID blocks in once.Do until SaveStream has returned, so no
// Flow on that stream is saved before its Stream row exists (USK-1216:
// on a raw relay the client's Send seq 0 and the upstream's Receive
// seq 0 race from the session's two goroutines).
type streamCreateGate struct {
	once sync.Once
}

// ensureStream creates env's Stream row exactly once per StreamID and
// reports whether THIS call created it. It returns only after the row
// was written (or the write failed), whichever caller ran createStream.
func (s *RecordStep) ensureStream(ctx context.Context, env *envelope.Envelope) bool {
	v, ok := s.streamCreated.Load(env.StreamID)
	if !ok {
		v, _ = s.streamCreated.LoadOrStore(env.StreamID, &streamCreateGate{})
	}
	created := false
	v.(*streamCreateGate).once.Do(func() {
		created = true
		s.createStream(ctx, env)
	})
	return created
}

// createStream creates a new Stream record from the Envelope.
func (s *RecordStep) createStream(ctx context.Context, env *envelope.Envelope) {
	st := &flow.Stream{
		ID:        env.StreamID,
		ConnID:    env.Context.ConnID,
		Protocol:  string(env.Protocol),
		State:     "active",
		Timestamp: time.Now(),
		Origin:    s.origin,
		// USK-1116: listener name is construction-time configuration
		// (WithListenerName), never wire data.
		ListenerName: s.listenerName,
	}
	// USK-1116: the accepted client socket's peer, stamped on ctx by the
	// listener (FullListener.handleConn / tcp_forward handlers) for every
	// live entry path. Resend / fuzz pipelines carry none and leave
	// ConnInfo nil.
	if clientAddr := connector.ClientAddrFromContext(ctx); clientAddr != "" {
		st.ConnInfo = &flow.ConnectionInfo{ClientAddr: clientAddr}
	}
	// USK-1317 (owner decision U3): a transparent TLS MITM Stream keeps the
	// client's SNI. TargetHost is the original destination IP:port there,
	// so the name the client asked for is otherwise visible only in the
	// TLS snapshot. Only transparent connections carry a TransparentScope.
	// USK-1318: every transparent Stream also records the original
	// destination — ServerAddr is the upstream proxy when one is used.
	if connector.TransparentScopeFromContext(ctx) != nil {
		tags := map[string]string{}
		if originalDst := connector.TransparentOriginalDst(ctx); originalDst != "" {
			tags[connector.TagOriginalDst] = originalDst
		}
		if env.Context.TLS != nil && env.Context.TLS.SNI != "" {
			tags["sni"] = env.Context.TLS.SNI
		}
		if len(tags) > 0 {
			st.Tags = tags
		}
	}

	st.Scheme = semanticScheme(env)
	if st.Scheme == "" && isWireLevelOverlay(env) {
		// USK-1197: an overlay (no Message) won createStream; arm the
		// one-shot backfill for the semantic envelope that follows.
		s.schemeBackfillPending.Store(env.StreamID, struct{}{})
	}

	// USK-841 milestone (g): SaveStream call decision. Reveals which Stream
	// fields are about to land in SQLite — particularly streamID + connID +
	// protocol — so a live trace with no ws-Stream row can be correlated to
	// either H7 (empty streamID) or H8 (empty connID from missing
	// WithEnvelopeContext) at the call site.
	s.logger.DebugContext(ctx, "record: savestream invoking",
		"phase", "recordstep-savestream",
		"streamID", st.ID,
		"connID", st.ConnID,
		"protocol", st.Protocol,
		"origin", string(st.Origin),
	)

	err := s.store.SaveStream(ctx, st)

	// USK-841 milestone (g, result): SaveStream return. Distinguishes "the
	// call fired and wrote (or silently no-oped on FK)" from "the call
	// returned an error the operator never sees because the original log
	// is Error-only on a path the user's debug-level capture may filter".
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	s.logger.DebugContext(ctx, "record: savestream returned",
		"phase", "recordstep-savestream-result",
		"streamID", st.ID,
		"err", errStr,
	)

	if err != nil {
		s.logger.Error("record step: stream save failed",
			"stream_id", env.StreamID,
			"error", err,
		)
	}
}

// recordFlow records a single Flow from the Envelope.
func (s *RecordStep) recordFlow(ctx context.Context, env *envelope.Envelope) {
	fl := s.envelopeToFlow(ctx, env)
	if err := s.store.SaveFlow(ctx, fl); err != nil {
		s.logger.Error("record step: flow save failed",
			"stream_id", env.StreamID,
			"flow_id", env.FlowID,
			"direction", env.Direction.String(),
			"error", err,
		)
	}
}

// recordVariantFlows records both the original (from snapshot) and the
// modified (current) Envelope as separate flows with variant metadata.
//
// The original variant's RawBytes reflect the ingress wire bytes (snap.Raw).
// The modified variant's RawBytes are replaced with the output of the
// protocol-specific WireEncoder (if any) so the recorded bytes reflect the
// post-mutation wire representation instead of the ingress bytes. When no
// encoder is registered or the encoder fails, the modified flow keeps
// current.Raw and Metadata["wire_bytes"] is tagged "unavailable"; on
// ErrPartialWireBytes the returned bytes are stored and the tag is
// "partial". env.Raw itself is never mutated.
func (s *RecordStep) recordVariantFlows(ctx context.Context, snap, current *envelope.Envelope) {
	// envelopeToFlow always initializes Metadata with {"protocol": ...}, so
	// no nil-check is needed before assigning the "variant" entry.
	origFlow := s.envelopeToFlow(ctx, snap)
	// origFlow.ID keeps the wire-observed FlowID (a UUID produced by the
	// Layer). The variant pair is disambiguated at the SQL layer by the
	// schemaV11 `variant` column (projected from Metadata["variant"]) and
	// at the MCP query layer by resolveHeadPair, neither of which
	// depend on the FlowID string shape.
	origFlow.Metadata["variant"] = "original"
	if err := s.store.SaveFlow(ctx, origFlow); err != nil {
		s.logger.Error("record step: original variant save failed",
			"stream_id", current.StreamID,
			"flow_id", origFlow.ID,
			"error", err,
		)
	}

	modFlow := s.envelopeToFlow(ctx, current)
	// USK-878: the modified-variant row needs an `id` distinct from the
	// original-variant row so the flows table's PRIMARY KEY accepts both.
	// We mint a fresh UUID rather than reusing the suffix scheme
	// ("<base-uuid>-modified") that was used pre-USK-878, because
	// `manage import_flows` strict-validates flow UUIDs and the suffix
	// caused the importer to reject the entire ExportRecord — silently
	// dropping every intercept-touched stream on round-trip. The variant
	// pair stays linkable via Metadata["base_flow_id"] (pointing back at
	// the snapshot's FlowID); SQL UNIQUE(stream_id, sequence, direction,
	// variant) already keeps the rows from colliding on identity.
	modFlow.ID = uuid.NewString()
	modFlow.Metadata["variant"] = "modified"
	modFlow.Metadata["base_flow_id"] = current.FlowID
	s.applyWireEncode(ctx, current, modFlow)
	if err := s.store.SaveFlow(ctx, modFlow); err != nil {
		s.logger.Error("record step: modified variant save failed",
			"stream_id", current.StreamID,
			"flow_id", modFlow.ID,
			"error", err,
		)
	}
}

// applyWireEncode consults the registered WireEncoder for current.Protocol
// and, if present, rewrites modFlow.RawBytes with the post-mutation wire
// representation. The Metadata["wire_bytes"] tag follows this decision table:
//
//   - No encoders registered at all, or no encoder registered for
//     current.Protocol: the call is skipped entirely. Metadata is untouched
//     (kept silent for protocols that have no wire-encoding notion, e.g. raw).
//   - Encoder succeeds and returns non-nil bytes: RawBytes is overwritten, tag
//     is not set.
//   - Encoder succeeds but returns nil bytes: RawBytes keeps env.Raw, tag is
//     set to "unavailable".
//   - Encoder returns ErrPartialWireBytes with non-nil bytes: partial bytes
//     are stored in RawBytes, tag is set to "partial".
//   - Encoder returns ErrPartialWireBytes with nil bytes: RawBytes keeps
//     env.Raw, tag is set to "unavailable" (the contract requires bytes
//     alongside the partial sentinel; a nil return is treated the same as an
//     encoder failure).
//   - Encoder returns any other non-nil error: RawBytes keeps env.Raw, tag
//     is set to "unavailable" and the error is logged.
func (s *RecordStep) applyWireEncode(ctx context.Context, current *envelope.Envelope, modFlow *flow.Flow) {
	if s.encoders == nil || s.encoders.Len() == 0 {
		return
	}
	// Skip the encoder when current.Raw already matches the desired
	// record bytes: a preceding Step rendered it via the same encoder
	// (USK-684), or it is plugin-injected verbatim bytes that the Layer
	// writes as-is (RFC §9.3 D4 raw-wins, USK-686 / USK-1079). Fail-soft
	// / partial / no-encoder paths leave both signals clear, so they
	// still fall through to the call below and tag modFlow's
	// Metadata["wire_bytes"] correctly.
	if shouldSkipEncoder(ctx, current) {
		return
	}
	enc, ok := s.encoders.Lookup(current.Protocol)
	if !ok {
		return
	}
	bytesOut, err := enc(current)
	switch {
	case err == nil:
		if bytesOut != nil {
			s.setEncodedRawBytes(current, modFlow, bytesOut)
		} else {
			modFlow.Metadata["wire_bytes"] = "unavailable"
		}
	case errors.Is(err, ErrPartialWireBytes):
		if bytesOut != nil {
			s.setEncodedRawBytes(current, modFlow, bytesOut)
			modFlow.Metadata["wire_bytes"] = "partial"
		} else {
			// Partial sentinel with no bytes violates the WireEncoder
			// contract; treat as unavailable rather than misrepresent the
			// stored ingress Raw as a partial re-encode.
			modFlow.Metadata["wire_bytes"] = "unavailable"
		}
	default:
		modFlow.Metadata["wire_bytes"] = "unavailable"
		s.logger.Warn("record step: wire encoder failed",
			"stream_id", current.StreamID,
			"flow_id", modFlow.ID,
			"protocol", string(current.Protocol),
			"error", err,
		)
	}
}

// setEncodedRawBytes stores the WireEncoder output b as the modified
// variant's RawBytes. For an HTTPMessage the stored copy is bounded by the
// record cap (USK-1408) exactly like envelopeToFlow's projection, and the
// http_anomaly_raw_body_truncated mark is recomputed for the stored bytes:
// the parser-side detail carried by the message is kept, and the record-cap
// note is present only when b itself was cut. b is the record copy only —
// the bytes sent on the wire are produced independently and never cut.
func (s *RecordStep) setEncodedRawBytes(current *envelope.Envelope, fl *flow.Flow, b []byte) {
	m, isHTTP := current.Message.(*envelope.HTTPMessage)
	if !isHTTP {
		fl.RawBytes = b
		return
	}
	limit := s.recordCap()
	cut := int64(len(b)) > limit
	if cut {
		b = b[:limit:limit]
	}
	fl.RawBytes = b
	delete(fl.Metadata, rawTruncatedMetadataKey)
	for _, a := range m.Anomalies {
		if a.Type == envelope.AnomalyRawBodyTruncated {
			fl.Metadata[rawTruncatedMetadataKey] = a.Detail
		}
	}
	if cut {
		markRecordRawTruncated(fl, limit)
	}
}

// envelopeToFlow converts an Envelope to a flow.Flow.
// Protocol-specific fields (Method, URL, StatusCode, Headers) are populated
// from the Message when it is an HTTPMessage. For RawMessage, Body is set
// to the raw bytes.
//
// Flow.Body is projected from HTTPMessage.Body, or, when Body is nil, from
// BodyBuffer materialized via Bytes(ctx). Either way a body over the
// record cap (recordCap: s.maxBodySize, defaulting to config.MaxBodySize)
// is cut to its leading bytes and Flow.BodyTruncated is set.
// Materialization errors are logged at Warn (operator-visible data loss)
// and Flow.Body is left nil.
//
// RecordStep never Releases the BodyBuffer — terminal release is owned by
// the Session OnComplete backstop (USK-634). Snapshot and current each hold
// independent Retain counts from CloneMessage().
//
// USK-772: when env.RawBuffer is non-nil (disk-spilled wire body), RawBytes
// is read from env.Raw plus at most the record cap's worth of RawBuffer
// bytes, and capped at the record cap. The cap intentionally differs from the network passthrough — the
// relayed wire bytes are always complete (the Channel send path streams
// from the buffer); only the BLOB-projected snapshot is truncated.
//
// USK-1408: the same record cap (max_record_body_size) also bounds an
// HTTPMessage's in-memory Raw. Whenever RawBytes is cut it keeps the
// leading bytes and the flow carries metadata
// http_anomaly_raw_body_truncated, so a truncated recording is never
// mistaken for the complete wire image.
func (s *RecordStep) envelopeToFlow(ctx context.Context, env *envelope.Envelope) *flow.Flow {
	rawBytes, rawCut := s.projectRawBytes(ctx, env)
	fl := &flow.Flow{
		ID:        env.FlowID,
		StreamID:  env.StreamID,
		Sequence:  env.Sequence,
		Direction: env.Direction.String(),
		Timestamp: time.Now(),
		RawBytes:  rawBytes,
		Metadata:  baseFlowMetadata(env),
		// USK-889: project EnvelopeContext.WireLevel onto the persisted
		// Flow so the schemaV14 wire_level column distinguishes the
		// frame-level overlay envelopes (h2-frame) from the canonical
		// semantic envelopes. An empty context value reads back as
		// WireLevelSemantic via SQLiteStore.saveFlowSync's empty-string
		// backstop, so existing semantic-only producers do not need to
		// thread the constant explicitly.
		WireLevel: env.Context.WireLevel,
	}

	switch m := env.Message.(type) {
	case *envelope.HTTPMessage:
		s.projectHTTPMessage(ctx, env, m, fl, rawCut)
	case *envelope.RawMessage:
		fl.Body = m.Bytes
	case *envelope.WSMessage:
		projectWSMessage(m, fl)
	case *envelope.GRPCStartMessage:
		projectGRPCStart(env.Protocol, m, fl)
	case *envelope.GRPCDataMessage:
		projectGRPCData(m, fl)
	case *envelope.GRPCEndMessage:
		projectGRPCEnd(m, fl)
	case *envelope.SSEMessage:
		projectSSE(m, fl)
	case *envelope.TLSHandshakeMessage:
		projectTLSHandshake(m, fl)
	}

	return fl
}

// baseFlowMetadata returns the protocol-independent Flow.Metadata every
// recorded envelope starts with: "protocol", plus "synthetic"="true" for
// a proxy-synthesized envelope (EnvelopeContext.Synthetic — today a plugin
// RESPOND response, USK-1393; the WS hold keepalive Ping is not recorded)
// so it is never mistaken for wire-observed data.
func baseFlowMetadata(env *envelope.Envelope) map[string]string {
	md := map[string]string{"protocol": string(env.Protocol)}
	if env.Context.Synthetic {
		md["synthetic"] = "true"
	}
	return md
}

// projectTLSHandshake projects a TLSHandshakeMessage (USK-790 passthrough
// audit-trail meta flow) into Flow.Metadata. Snake_case keys per the
// CLAUDE.md naming convention. Empty fields are intentionally omitted so
// MCP consumers can distinguish "the proxy did not observe this" (key
// absent) from "the proxy observed an empty value" — though for this
// message family every populated field carries non-empty data by
// construction.
func projectTLSHandshake(m *envelope.TLSHandshakeMessage, fl *flow.Flow) {
	if m.SNI != "" {
		fl.Metadata["sni"] = m.SNI
	}
	if m.ClientJA3 != "" {
		fl.Metadata["client_ja3"] = m.ClientJA3
	}
	if m.ClientJA4 != "" {
		fl.Metadata["client_ja4"] = m.ClientJA4
	}
	if m.LocalAddr != "" {
		fl.Metadata["local_addr"] = m.LocalAddr
	}
	if m.RemoteAddr != "" {
		fl.Metadata["remote_addr"] = m.RemoteAddr
	}
	if m.UpstreamAddr != "" {
		fl.Metadata["upstream_addr"] = m.UpstreamAddr
	}
	fl.Metadata["bytes_client_to_upstream"] = strconv.FormatInt(m.BytesClientToUpstream, 10)
	fl.Metadata["bytes_upstream_to_client"] = strconv.FormatInt(m.BytesUpstreamToClient, 10)
	if m.Outcome != "" {
		fl.Metadata["outcome"] = m.Outcome
	}
	if m.ErrorReason != "" {
		fl.Metadata["error"] = m.ErrorReason
	}
}

// projectHTTPMessage projects an HTTPMessage onto fl. rawCut reports
// whether projectRawBytes cut fl.RawBytes at the record cap.
func (s *RecordStep) projectHTTPMessage(ctx context.Context, env *envelope.Envelope, m *envelope.HTTPMessage, fl *flow.Flow, rawCut bool) {
	fl.Method = m.Method
	fl.StatusCode = m.Status
	// USK-788: project the HTTPMessage's wire-version (set by the
	// producing Layer — http1.channel for HTTP/1.x, httpaggregator
	// for HTTP/2) onto the persisted Flow so MCP query consumers and
	// downstream filters (USK-792) can branch on the canonical value
	// without re-parsing raw bytes or guessing from ALPN.
	fl.HTTPVersion = m.HTTPVersion
	s.projectHTTPBody(ctx, env, m, fl)

	if m.Path != "" || m.Authority != "" {
		// USK-1139: m.Path is the wire-form path on every protocol;
		// URLFromWirePath keeps those bytes verbatim in Flow.URL
		// (a plain &url.URL{Path: ...} would re-escape them).
		fl.URL = envelope.URLFromWirePath(m.Scheme, m.Authority, m.Path, m.RawQuery)
	}

	if hdrs := keyValuesToMap(m.Headers); hdrs != nil {
		fl.Headers = hdrs
	}
	if trlrs := keyValuesToMap(m.Trailers); trlrs != nil {
		fl.Trailers = trlrs
	}
	// USK-849: project HTTPMessage.Anomalies into per-type Metadata
	// keys so MCP `query flow` analysts can see typed protocol
	// anomalies (HTTP/1.x parser anomalies, HTTP/2 receive-side
	// non-conformance, HTTP/2 send-side strips from USK-840).
	// Mirrors the gRPC/SSE projection (USK-659 / USK-656). The
	// helper returns "" for an unknown AnomalyType so callers know
	// to fall back to a stable namespaced default — never silently
	// drop, since future producers must still be observable.
	for _, a := range m.Anomalies {
		key := httpAnomalyMetadataKey(a.Type)
		if key == "" {
			continue
		}
		fl.Metadata[key] = a.Detail
	}
	// USK-1408: mark a record-cap cut of the raw bytes (after the parser
	// anomalies, so a parser-side capture cut under the same key is kept).
	if rawCut {
		markRecordRawTruncated(fl, s.recordCap())
	}
}

// projectRawBytes returns the wire bytes for the Flow.RawBytes BLOB
// projection. When env.RawBuffer is nil this is env.Raw (zero-copy; a cut
// is a prefix slice).
// When env.RawBuffer is non-nil (USK-772 disk-spill path) the helper
// stitches header (Raw) + body (RawBuffer) via readCappedWireBytes, which
// reads at most the record cap's worth of RawBuffer bytes so a small
// max_record_body_size also bounds RecordStep's temporary memory. For an
// HTTPMessage the in-memory env.Raw is capped too (USK-1408), so
// max_record_body_size bounds the recorded raw bytes on both paths; other
// protocols' in-memory Raw is left as-is (their bodies are not bounded by
// this knob either). The cut keeps the leading bytes and reports
// truncated=true so envelopeToFlow can mark the flow; the wire passthrough
// is unaffected (the Channel write path never reads this projection).
func (s *RecordStep) projectRawBytes(ctx context.Context, env *envelope.Envelope) (raw []byte, truncated bool) {
	if env == nil {
		return nil, false
	}
	limit := s.recordCap()
	if env.RawBuffer != nil {
		wire, cut, err := readCappedWireBytes(ctx, env, limit)
		if err != nil {
			s.logger.Warn("record step: read wire bytes from RawBuffer failed",
				"stream_id", env.StreamID,
				"flow_id", env.FlowID,
				"protocol", string(env.Protocol),
				"error", err,
			)
			return nil, false
		}
		if cut {
			s.logRawTruncated(env, limit)
		}
		return wire, cut
	}
	if _, isHTTP := env.Message.(*envelope.HTTPMessage); !isHTTP {
		return env.Raw, false
	}
	if int64(len(env.Raw)) <= limit {
		return env.Raw, false
	}
	s.logRawTruncated(env, limit)
	return env.Raw[:limit], true
}

// logRawTruncated logs a record-cap cut of the raw-bytes projection.
func (s *RecordStep) logRawTruncated(env *envelope.Envelope, limit int64) {
	s.logger.Debug("record step: wire bytes BLOB truncated for flow projection",
		"stream_id", env.StreamID,
		"flow_id", env.FlowID,
		"protocol", string(env.Protocol),
		"cap", limit,
	)
}

// readCappedWireBytes returns the leading limit bytes of env.Raw followed
// by env.RawBuffer — byte-identical to the prefix of env.WireBytes — and
// whether the full wire image is longer than limit. Unlike WireBytes it
// never reads more than limit+1 RawBuffer bytes, so the spilled body is
// not materialized in full just to be cut. The RawBuffer reader is closed
// before returning; the buffer itself is never Released (ownership stays
// with the Session OnComplete backstop).
func readCappedWireBytes(ctx context.Context, env *envelope.Envelope, limit int64) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	header := env.Raw
	if int64(len(header)) >= limit {
		cut := int64(len(header)) > limit || env.RawBuffer.Len() > 0
		return header[:limit:limit], cut, nil
	}
	remain := limit - int64(len(header))
	r, err := env.RawBuffer.Reader()
	if err != nil {
		return nil, false, fmt.Errorf("open RawBuffer: %w", err)
	}
	defer r.Close()
	// Read one byte past the remaining budget to learn whether the body
	// continues beyond the cap without reading the rest of it.
	body, err := io.ReadAll(io.LimitReader(ctxReader{ctx: ctx, r: r}, remain+1))
	if err != nil {
		return nil, false, fmt.Errorf("read RawBuffer: %w", err)
	}
	cut := int64(len(body)) > remain
	if cut {
		body = body[:remain]
	}
	if len(header) == 0 {
		return body, cut, nil
	}
	return append(append([]byte(nil), header...), body...), cut, nil
}

// ctxReader aborts a Read once ctx is done, so a large bounded read of a
// spilled RawBuffer still honors cancellation between chunks.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// recordCap returns the effective record cap: maxBodySize, or
// config.MaxBodySize when unset.
func (s *RecordStep) recordCap() int64 {
	if s.maxBodySize > 0 {
		return s.maxBodySize
	}
	return config.MaxBodySize
}

// rawTruncatedMetadataKey is the flow Metadata key under which an HTTP
// raw-bytes truncation is recorded — the parser's capture cap
// (AnomalyRawBodyTruncated) and the RecordStep's record cap share it.
var rawTruncatedMetadataKey = httpAnomalyKeys[envelope.AnomalyRawBodyTruncated]

// markRecordRawTruncated records that RecordStep cut fl.RawBytes at cap
// (USK-1408). A parser-side capture truncation already recorded under the
// same key is kept, with the record-cap note appended.
func markRecordRawTruncated(fl *flow.Flow, cap int64) {
	detail := "recorded raw bytes capped at " + strconv.FormatInt(cap, 10) + " bytes (max_record_body_size)"
	if prev := fl.Metadata[rawTruncatedMetadataKey]; prev != "" {
		detail = prev + "; " + detail
	}
	fl.Metadata[rawTruncatedMetadataKey] = detail
}

// keyValuesToMap projects an ordered KeyValue slice into the flow.Flow
// multimap shape. Duplicate-name order is preserved via append; inter-name
// order lives in flow.Flow.RawBytes (map iteration is undefined). Returns
// nil for an empty input so callers can leave Flow.Headers/Trailers nil.
func keyValuesToMap(kvs []envelope.KeyValue) map[string][]string {
	if len(kvs) == 0 {
		return nil
	}
	out := make(map[string][]string, len(kvs))
	for _, kv := range kvs {
		out[kv.Name] = append(out[kv.Name], kv.Value)
	}
	return out
}

// projectWSMessage projects a WSMessage into fl.Body and fl.Metadata.
//
// Sentinel keys ws_opcode / ws_fin / ws_compressed are always present —
// they identify the WS frame event. ws_close_code and ws_close_reason
// are emitted only for Close frames; populating them on non-Close
// frames would fabricate fields the wire never sent (MITM wire
// fidelity). Mask and Masked are wire-level masking artifacts; they
// are not projected because the unmasked Payload is the analyst's view
// and Mask is regenerated on Send.
func projectWSMessage(m *envelope.WSMessage, fl *flow.Flow) {
	fl.Body = m.Payload
	fl.Metadata["ws_opcode"] = strconv.FormatUint(uint64(m.Opcode), 10)
	fl.Metadata["ws_fin"] = strconv.FormatBool(m.Fin)
	fl.Metadata["ws_compressed"] = strconv.FormatBool(m.Compressed)
	if m.Opcode == envelope.WSClose {
		fl.Metadata["ws_close_code"] = strconv.FormatUint(uint64(m.CloseCode), 10)
		fl.Metadata["ws_close_reason"] = m.CloseReason
	}
	// Layer-detected anomalies project into stable ws_anomaly_* keys
	// (USK-1321), mirroring projectSSE. A message truncated at the WS
	// Layer's decompression cap also sets BodyTruncated: Body is the
	// first cap bytes while RawBytes holds the complete wire frame.
	for _, a := range m.Anomalies {
		key := wsAnomalyMetadataKey(a.Type)
		if key == "" {
			continue
		}
		fl.Metadata[key] = a.Detail
		if a.Type == envelope.AnomalyWSDecompressedTooLarge {
			fl.BodyTruncated = true
		}
	}
}

// wsAnomalyMetadataKey returns the stable Metadata key under which a WS
// anomaly's Detail is recorded. Returns empty for unknown / non-WS
// anomaly types so projection silently drops them (sseAnomalyMetadataKey
// precedent).
func wsAnomalyMetadataKey(t envelope.AnomalyType) string {
	switch t {
	case envelope.AnomalyWSDecompressedTooLarge:
		return "ws_anomaly_decompressed_too_large"
	default:
		return ""
	}
}

// projectGRPCStart projects a GRPCStartMessage. grpc_event / grpc_service /
// grpc_method are always present (RPC identity); content_type and encoding
// are conditional on non-empty values to avoid fabricating wire fields.
// Metadata KeyValues project to Flow.Headers via the same multimap shape
// as HTTPMessage. Parser-detected Anomalies project into stable per-type
// grpc_anomaly_* keys (USK-659); stream-terminating problems surface as
// *layer.StreamError elsewhere and never reach this slice.
//
// USK-1452: grpc-timeout and grpc-accept-encoding, which the Layers strip
// from Metadata, are recorded as grpc_timeout / grpc_accept_encoding
// (grpcStartTimeoutValue / grpcStartAcceptEncodingValue), on both the
// request and the response Start. They go to Flow.Metadata, not
// Flow.Headers, so resend_grpc's metadata replay does not pick them up.
func projectGRPCStart(proto envelope.Protocol, m *envelope.GRPCStartMessage, fl *flow.Flow) {
	fl.Metadata["grpc_event"] = "start"
	fl.Metadata["grpc_service"] = m.Service
	fl.Metadata["grpc_method"] = m.Method
	if m.ContentType != "" {
		fl.Metadata["grpc_content_type"] = m.ContentType
	}
	if m.Encoding != "" {
		fl.Metadata["grpc_encoding"] = m.Encoding
	}
	if v, ok := grpcStartTimeoutValue(proto, m); ok {
		fl.Metadata["grpc_timeout"] = v
	}
	if v, ok := grpcStartAcceptEncodingValue(m); ok {
		fl.Metadata["grpc_accept_encoding"] = v
	}
	// USK-1219: the gRPC-Web response-side Start carries the upstream HTTP
	// status; record it so the Receive start flow matches the wire. Zero
	// (request side, native gRPC) leaves StatusCode unset.
	if m.HTTPStatus != 0 {
		fl.StatusCode = m.HTTPStatus
	}
	// USK-1252: the gRPC-Web request-side Start carries the client's
	// observed HTTP request method; record it verbatim so the Send start
	// flow matches the wire (query summary, filter.method, HAR export).
	// Empty (response side, native gRPC, synthetic producers) leaves
	// Method unset.
	if m.HTTPMethod != "" {
		fl.Method = m.HTTPMethod
	}
	// USK-920: project the request-side pseudo-headers (:authority,
	// :scheme, :path) into Flow.URL so resend_grpc { flow_id } can
	// recover the RPC target without manual overrides — mirroring the
	// HTTPMessage projection in envelopeToFlow. Response-side Start
	// envelopes (Authority=="" && Scheme=="") leave Flow.URL nil because
	// fl.URL on the receive direction is not used by recovery.
	if m.Authority != "" || m.Scheme != "" {
		path := m.Path
		if path == "" && (m.Service != "" || m.Method != "") {
			// Defensive: a missing :path with non-empty Service/Method
			// would mean buildStartMessage was bypassed; reconstruct so
			// the URL is still well-formed for downstream consumers.
			path = "/" + m.Service + "/" + m.Method
		}
		// USK-1053: the query component has a home on GRPCStartMessage,
		// so a query-bearing RPC target survives into Flow.URL.
		// resend_grpc's flow-recovery splits only the path
		// (resend_grpc_helpers.go), so it is unaffected. USK-1139: path is
		// the wire :path, kept verbatim.
		fl.URL = envelope.URLFromWirePath(m.Scheme, m.Authority, path, m.RawQuery)
	}
	if hdrs := keyValuesToMap(m.Metadata); hdrs != nil {
		fl.Headers = hdrs
	}
	for _, a := range m.Anomalies {
		key := grpcAnomalyMetadataKey(a.Type)
		if key == "" {
			continue
		}
		fl.Metadata[key] = a.Detail
	}
}

// grpcStartTimeoutValue is the grpc_timeout value recorded for a Start:
// the wire value verbatim when the Layer observed one (RawTimeout, kept
// even when unparseable). Without one — a plugin edited Timeout, which
// clears RawTimeout, or a synthetic producer set only Timeout — it renders
// Timeout the way that protocol's Layer sends it on the wire: whole
// milliseconds for gRPC-Web, the largest exact unit for native gRPC.
// ok is false when neither is set (the key is then omitted); a header
// observed with an empty value (RawTimeoutPresent) is recorded as "".
func grpcStartTimeoutValue(proto envelope.Protocol, m *envelope.GRPCStartMessage) (string, bool) {
	if m.RawTimeout != "" || m.RawTimeoutPresent {
		return m.RawTimeout, true
	}
	v := envelope.FormatGRPCTimeoutLargestUnit(m.Timeout)
	if proto == envelope.ProtocolGRPCWeb {
		v = envelope.FormatGRPCTimeoutMillis(m.Timeout)
	}
	return v, v != ""
}

// grpcStartAcceptEncodingValue is the grpc_accept_encoding value recorded
// for a Start: the wire value verbatim (RawAcceptEncoding), else the
// parsed list joined with "," — how both Layers emit an edited list.
// ok follows the same rules as grpcStartTimeoutValue.
func grpcStartAcceptEncodingValue(m *envelope.GRPCStartMessage) (string, bool) {
	if m.RawAcceptEncoding != "" || m.RawAcceptEncodingPresent {
		return m.RawAcceptEncoding, true
	}
	v := strings.Join(m.AcceptEncoding, ",")
	return v, v != ""
}

// grpcAnomalyMetadataKey returns the stable Metadata key under which a
// gRPC-Web anomaly's Detail is recorded. Returns empty for unknown / non-
// gRPC anomaly types so projection silently drops them.
func grpcAnomalyMetadataKey(t envelope.AnomalyType) string {
	switch t {
	case envelope.AnomalyMalformedGRPCWebBase64:
		return "grpc_anomaly_malformed_base64"
	case envelope.AnomalyMalformedGRPCWebLPM:
		return "grpc_anomaly_malformed_lpm"
	case envelope.AnomalyMalformedGRPCWebTrailer:
		return "grpc_anomaly_malformed_trailer"
	case envelope.AnomalyMissingGRPCWebTrailer:
		return "grpc_anomaly_missing_trailer"
	case envelope.AnomalyUnexpectedGRPCWebRequestTrailer:
		return "grpc_anomaly_unexpected_request_trailer"
	case envelope.AnomalyGRPCLPMTooLarge:
		return "grpc_anomaly_lpm_too_large"
	case envelope.AnomalyGRPCLPMTruncated:
		return "grpc_anomaly_lpm_truncated"
	case envelope.AnomalyGRPCMissingStatus:
		return "grpc_anomaly_missing_status"
	case envelope.AnomalyGRPCInvalidStatus:
		return "grpc_anomaly_invalid_status"
	case envelope.AnomalyGRPCDuplicateControlHeader:
		return "grpc_anomaly_duplicate_control_header"
	default:
		return ""
	}
}

// projectGRPCData projects a GRPCDataMessage. Body holds the decompressed
// payload; RawBytes (set by envelopeToFlow) holds the wire form (5-byte
// LPM prefix + compressed payload).
//
// USK-1254: the partial-LPM overlay row (wire_level=grpc-lpm-frame, an LPM
// the gRPC Layer could not complete) carries Anomalies, projected into
// grpc_anomaly_* keys. When its prefix itself was truncated (fewer than 5
// observed bytes) the flag and length were never on the wire, so
// grpc_compressed / grpc_wire_length are omitted instead of recording
// fabricated zeros.
func projectGRPCData(m *envelope.GRPCDataMessage, fl *flow.Flow) {
	fl.Body = m.Payload
	fl.Metadata["grpc_event"] = "data"
	fl.Metadata["grpc_service"] = m.Service
	fl.Metadata["grpc_method"] = m.Method
	if !grpcLPMPrefixTruncated(m, fl.RawBytes) {
		fl.Metadata["grpc_compressed"] = strconv.FormatBool(m.Compressed)
		fl.Metadata["grpc_wire_length"] = strconv.FormatUint(uint64(m.WireLength), 10)
	}
	fl.Metadata["grpc_end_stream"] = strconv.FormatBool(m.EndStream)
	for _, a := range m.Anomalies {
		key := grpcAnomalyMetadataKey(a.Type)
		if key == "" {
			continue
		}
		fl.Metadata[key] = a.Detail
	}
}

// grpcLPMPrefixTruncated reports whether m is a partial-LPM row whose
// 5-byte prefix was cut short (USK-1254): it carries
// AnomalyGRPCLPMTruncated and fewer than 5 raw bytes were observed.
func grpcLPMPrefixTruncated(m *envelope.GRPCDataMessage, raw []byte) bool {
	if len(raw) >= 5 {
		return false
	}
	for _, a := range m.Anomalies {
		if a.Type == envelope.AnomalyGRPCLPMTruncated {
			return true
		}
	}
	return false
}

// projectGRPCEnd projects a GRPCEndMessage. grpc_status (RPC outcome
// identity) is present except when Status is 0 and the End carries
// AnomalyGRPCMissingStatus or AnomalyGRPCInvalidStatus: there Status 0
// means "no valid grpc-status on the wire", and recording "0" would read as
// a successful RPC (USK-1459); the anomaly key records what was seen. An
// edited Status is recorded as usual. grpc_message and
// grpc_status_details_bin are conditional on non-empty values. Trailers
// project via the multimap shape. Parser-detected Anomalies project into
// stable per-type grpc_anomaly_* keys (USK-660 missing-trailer /
// unexpected-request-trailer); stream-terminating problems surface as
// *layer.StreamError elsewhere and never reach this slice.
func projectGRPCEnd(m *envelope.GRPCEndMessage, fl *flow.Flow) {
	fl.Metadata["grpc_event"] = "end"
	if m.Status != 0 || !hasGRPCStatusAnomaly(m.Anomalies) {
		fl.Metadata["grpc_status"] = strconv.FormatUint(uint64(m.Status), 10)
	}
	if m.Message != "" {
		fl.Metadata["grpc_message"] = m.Message
	}
	if len(m.StatusDetails) > 0 {
		fl.Metadata["grpc_status_details_bin"] = base64.StdEncoding.EncodeToString(m.StatusDetails)
	}
	if trlrs := keyValuesToMap(m.Trailers); trlrs != nil {
		fl.Trailers = trlrs
	}
	for _, a := range m.Anomalies {
		key := grpcAnomalyMetadataKey(a.Type)
		if key == "" {
			continue
		}
		fl.Metadata[key] = a.Detail
	}
}

// hasGRPCStatusAnomaly reports whether as marks the End's grpc-status as
// missing or invalid.
func hasGRPCStatusAnomaly(as []envelope.Anomaly) bool {
	for _, a := range as {
		if a.Type == envelope.AnomalyGRPCMissingStatus || a.Type == envelope.AnomalyGRPCInvalidStatus {
			return true
		}
	}
	return false
}

// projectSSE projects an SSEMessage. SSE event fields are independently
// optional on the wire; emit only when non-empty / non-zero so analysts can
// distinguish "wire didn't send this field" from "field was empty". Parser-
// detected Anomalies project into stable per-type sse_anomaly_* keys (USK-656);
// stream-terminating problems surface as *layer.StreamError elsewhere and
// never reach this slice.
func projectSSE(m *envelope.SSEMessage, fl *flow.Flow) {
	fl.Body = []byte(m.Data)
	if m.Event != "" {
		fl.Metadata["sse_event"] = m.Event
	}
	if m.ID != "" {
		fl.Metadata["sse_id"] = m.ID
	}
	if m.Retry > 0 {
		fl.Metadata["sse_retry_ms"] = strconv.FormatInt(m.Retry.Milliseconds(), 10)
	}
	for _, a := range m.Anomalies {
		key := sseAnomalyMetadataKey(a.Type)
		if key == "" {
			continue
		}
		fl.Metadata[key] = a.Detail
	}
}

// sseAnomalyMetadataKey returns the stable Metadata key under which an SSE
// anomaly's Detail is recorded. Returns empty for unknown / non-SSE anomaly
// types so projection silently drops them.
func sseAnomalyMetadataKey(t envelope.AnomalyType) string {
	switch t {
	case envelope.AnomalySSEMissingData:
		return "sse_anomaly_missing_data"
	case envelope.AnomalySSETruncated:
		return "sse_anomaly_truncated"
	case envelope.AnomalySSEDuplicateID:
		return "sse_anomaly_duplicate_id"
	case envelope.AnomalySSEProxyEventTooLarge:
		return "sse_anomaly_proxy_event_too_large"
	case envelope.AnomalySSEIgnoredID:
		return "sse_anomaly_ignored_id"
	case envelope.AnomalySSEInvalidRetry:
		return "sse_anomaly_invalid_retry"
	default:
		return ""
	}
}

// httpAnomalyKeys is the closed AnomalyType → stable Metadata key map
// for HTTP/1.x and HTTP/2 anomalies (USK-849). Each entry yields a
// snake_case column name so reviewers can grep for a stable schema
// across SQLite rows. Mirrors the gRPC/SSE precedent (USK-659 /
// USK-656). A map (vs switch) keeps gocyclo under threshold while
// preserving a single-source-of-truth table — adding a new AnomalyType
// is a one-line append.
var httpAnomalyKeys = map[envelope.AnomalyType]string{
	// HTTP/1.x parser-detected anomalies (parser.Anomaly*).
	envelope.AnomalyCLTE:                  "http_anomaly_cl_te",
	envelope.AnomalyDuplicateCL:           "http_anomaly_duplicate_cl",
	envelope.AnomalyInvalidTE:             "http_anomaly_invalid_te",
	envelope.AnomalyHeaderInjection:       "http_anomaly_header_injection",
	envelope.AnomalyAmbiguousTE:           "http_anomaly_ambiguous_te",
	envelope.AnomalyObsFold:               "http_anomaly_obs_fold",
	envelope.AnomalyTrailerPseudoHeader:   "http_anomaly_trailer_pseudo_header",
	envelope.AnomalyTrailerForbidden:      "http_anomaly_trailer_forbidden",
	envelope.AnomalyTrailersInPassthrough: "http_anomaly_trailers_in_passthrough",
	envelope.AnomalyRawBodyTruncated:      "http_anomaly_raw_body_truncated",
	envelope.AnomalyTruncatedBody:         "http_anomaly_truncated_body",
	envelope.AnomalyRawHeaderTruncated:    "http_anomaly_raw_header_truncated",
	envelope.AnomalyBodyTooLarge:          "http_anomaly_body_too_large",
	envelope.AnomalyProxyContinue:         "http_anomaly_proxy_continue",
	envelope.AnomalyLeadingEmptyLines:     "http_anomaly_leading_empty_lines",
	envelope.AnomalyRequestLineWhitespace: "http_anomaly_request_line_whitespace",
	// HTTP/2 receive-side anomalies emitted by the aggregator on parse.
	envelope.H2DuplicatePseudoHeader:    "http_anomaly_h2_duplicate_pseudo_header",
	envelope.H2PseudoHeaderAfterRegular: "http_anomaly_h2_pseudo_header_after_regular",
	envelope.H2InvalidPseudoHeader:      "http_anomaly_h2_invalid_pseudo_header",
	envelope.H2UppercaseHeaderName:      "http_anomaly_h2_uppercase_header_name",
	envelope.H2ConnectionSpecificHeader: "http_anomaly_h2_connection_specific_header",
	// HTTP/2 send-side strip mirror (USK-840).
	envelope.H2ConnectionSpecificHeaderStrippedOnSend: "http_anomaly_h2_connection_specific_header_stripped_on_send",
	envelope.H2TrailersAfterPassthrough:               "http_anomaly_h2_trailers_after_passthrough",
	envelope.H2PushPromise:                            "http_anomaly_h2_push_promise",
	envelope.H2UnsupportedConnectProtocol:             "http_anomaly_h2_unsupported_connect_protocol",
}

// HTTPAnomalyMetadataKeys returns a copy of the closed HTTP AnomalyType →
// flow Metadata key table RecordStep projects with. The MCP query tool
// decodes those keys with its own reverse table
// (internal/mcp flowMetadataAnomalyKeyToType); this accessor lets a test
// there fail when the two diverge (USK-1229 review F-3).
func HTTPAnomalyMetadataKeys() map[envelope.AnomalyType]string {
	out := make(map[envelope.AnomalyType]string, len(httpAnomalyKeys))
	for k, v := range httpAnomalyKeys {
		out[k] = v
	}
	return out
}

// HTTPAnomalyMetadataKey returns the flow Metadata key RecordStep records
// an HTTP anomaly of type t under, including the namespaced fallback for
// an unknown type. Recorders that build HTTP flows outside the Pipeline
// (the proxy-closed request recorder, USK-1422) use it so their keys match.
func HTTPAnomalyMetadataKey(t envelope.AnomalyType) string {
	return httpAnomalyMetadataKey(t)
}

// httpAnomalyMetadataKey returns the stable Metadata key under which an
// HTTP anomaly's Detail is recorded (USK-849). Unknown types are
// surfaced under a stable `http_anomaly_unknown_<lowercased-type>`
// prefix so future producers that add a new AnomalyType become visible
// without requiring a synchronous patch (Principle #5 — surface, don't
// drop). The per-protocol helper mirrors grpcAnomalyMetadataKey /
// sseAnomalyMetadataKey; CLAUDE.md DRY policy explicitly allows the
// duplication because each protocol owns its anomaly vocabulary
// (Principle #2 — do not unify across protocols).
func httpAnomalyMetadataKey(t envelope.AnomalyType) string {
	if k, ok := httpAnomalyKeys[t]; ok {
		return k
	}
	// Stable namespaced fallback. Lowercased for grep-friendliness; the
	// raw AnomalyType value (already snake-style for H2*) is appended
	// verbatim minus case-folding.
	return "http_anomaly_unknown_" + strings.ToLower(string(t))
}

// projectHTTPBody populates fl.Body (and BodyTruncated) from m.Body or
// m.BodyBuffer, applying the record cap to both (USK-1408: an in-memory
// Body over max_record_body_size is cut too). The cut keeps the leading
// bytes; the live message is never modified.
func (s *RecordStep) projectHTTPBody(ctx context.Context, env *envelope.Envelope, m *envelope.HTTPMessage, fl *flow.Flow) {
	if m.Body != nil {
		if cap := s.recordCap(); int64(len(m.Body)) > cap {
			fl.Body = m.Body[:cap:cap]
			fl.BodyTruncated = true
			return
		}
		fl.Body = m.Body
		return
	}
	if m.BodyBuffer == nil {
		return
	}
	b, err := m.BodyBuffer.Bytes(ctx)
	if err != nil {
		// Flow body data loss — operator-visible event.
		s.logger.WarnContext(ctx, "record: materialize body failed",
			"stream_id", env.StreamID,
			"flow_id", env.FlowID,
			"err", err,
		)
		return
	}
	if cap := s.recordCap(); int64(len(b)) > cap {
		fl.Body = b[:cap]
		fl.BodyTruncated = true
		return
	}
	fl.Body = b
}

// envelopeModified reports whether the current Envelope differs from the
// snapshot in Raw bytes or Message content.
func envelopeModified(snap, current *envelope.Envelope) bool {
	if !bytes.Equal(snap.Raw, current.Raw) {
		return true
	}
	return messageModified(snap.Message, current.Message)
}

// messageModified reports whether two Messages differ in their protocol-
// specific content. This is a type-switch dispatch; each protocol checks
// its own fields.
func messageModified(a, b envelope.Message) bool {
	if a == nil && b == nil {
		return false
	}
	if a == nil || b == nil {
		return true
	}

	switch ma := a.(type) {
	case *envelope.RawMessage:
		mb, ok := b.(*envelope.RawMessage)
		if !ok {
			return true
		}
		return !bytes.Equal(ma.Bytes, mb.Bytes)
	case *envelope.HTTPMessage:
		mb, ok := b.(*envelope.HTTPMessage)
		if !ok {
			return true
		}
		return httpMessageModified(ma, mb)
	default:
		return appMessageModified(a, b)
	}
}

// appMessageModified is the application-layer dispatch for messageModified —
// it handles the N7 Message types (WS, gRPC Start/Data/End, SSE) so the
// outer messageModified stays under gocyclo's threshold. Returns false for
// any unrecognized type (unknown Message means "not modified" to avoid
// false-positive variant recordings).
func appMessageModified(a, b envelope.Message) bool {
	switch ma := a.(type) {
	case *envelope.WSMessage:
		mb, ok := b.(*envelope.WSMessage)
		if !ok {
			return true
		}
		return wsMessageModified(ma, mb)
	case *envelope.GRPCStartMessage:
		mb, ok := b.(*envelope.GRPCStartMessage)
		if !ok {
			return true
		}
		return grpcStartModified(ma, mb)
	case *envelope.GRPCDataMessage:
		mb, ok := b.(*envelope.GRPCDataMessage)
		if !ok {
			return true
		}
		return grpcDataModified(ma, mb)
	case *envelope.GRPCEndMessage:
		mb, ok := b.(*envelope.GRPCEndMessage)
		if !ok {
			return true
		}
		return grpcEndModified(ma, mb)
	case *envelope.SSEMessage:
		mb, ok := b.(*envelope.SSEMessage)
		if !ok {
			return true
		}
		return sseMessageModified(ma, mb)
	default:
		return false
	}
}

// httpMessageModified reports whether two HTTPMessages differ in their
// content fields (headers, trailers, body). No normalization is applied
// (MITM wire fidelity).
//
// Body detection prefers BodyBuffer pointer identity over byte compare:
//   - If a.BodyBuffer != b.BodyBuffer, the body changed. This catches the
//     common Transform commit path where BodyBuffer→Body materialization
//     sets the snapshot's BodyBuffer!=nil and the current's BodyBuffer==nil.
//   - If both BodyBuffer pointers match (including both nil), fall back to
//     bytes.Equal(a.Body, b.Body) for the memory-backed path.
//
// Follows the USK-631 `isBodyChanged` precedent in
// internal/layer/http1/channel.go.
func httpMessageModified(a, b *envelope.HTTPMessage) bool {
	if a.Method != b.Method || a.Status != b.Status || a.StatusReason != b.StatusReason {
		return true
	}
	// USK-1148: RawQuery is part of the request line a plugin can rewrite
	// on its own; without it a query-only rewrite records no variant.
	if a.Path != b.Path || a.RawQuery != b.RawQuery || a.Authority != b.Authority || a.Scheme != b.Scheme {
		return true
	}
	if !keyValuesEqual(a.Headers, b.Headers) {
		return true
	}
	if !keyValuesEqual(a.Trailers, b.Trailers) {
		return true
	}
	// BodyBuffer pointer inequality = modified. Transform Releases+nils the
	// BodyBuffer on commit, so snapshot retains the original pointer and
	// current is nil — a cheap pointer compare catches this without
	// materializing either side.
	if a.BodyBuffer != b.BodyBuffer {
		return true
	}
	// BodyBuffer pointers equal (both nil or same pointer) — compare Body
	// bytes. In the same-pointer case Body is expected to be nil on both
	// sides; bytes.Equal(nil, nil) == true keeps that as "unchanged".
	if !bytes.Equal(a.Body, b.Body) {
		return true
	}
	return false
}

// keyValuesEqual reports whether two KeyValue slices are identical in order,
// name, and value. No normalization is applied (MITM wire fidelity).
func keyValuesEqual(a, b []envelope.KeyValue) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Value != b[i].Value {
			return false
		}
	}
	return true
}

// stringSliceEqual reports whether two string slices are identical in length,
// order, and value.
func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// wsMessageModified reports whether two WSMessages differ in observable
// content. Mask and Masked are excluded — wire-level masking is regenerated
// on Send and treating it as observable would produce false-positive
// variants for every client→server frame after re-masking.
func wsMessageModified(a, b *envelope.WSMessage) bool {
	if a.Opcode != b.Opcode || a.Fin != b.Fin || a.Compressed != b.Compressed {
		return true
	}
	if a.CloseCode != b.CloseCode || a.CloseReason != b.CloseReason {
		return true
	}
	return !bytes.Equal(a.Payload, b.Payload)
}

// grpcStartModified reports whether two GRPCStartMessages differ. All mutable
// fields are compared; Metadata uses keyValuesEqual (order/case strict, no
// normalization).
func grpcStartModified(a, b *envelope.GRPCStartMessage) bool {
	if a.Service != b.Service || a.Method != b.Method {
		return true
	}
	if a.Timeout != b.Timeout || a.ContentType != b.ContentType || a.Encoding != b.Encoding {
		return true
	}
	if !stringSliceEqual(a.AcceptEncoding, b.AcceptEncoding) {
		return true
	}
	return !keyValuesEqual(a.Metadata, b.Metadata)
}

// grpcDataModified reports whether two GRPCDataMessages differ. Service and
// Method are denormalized read-only from the associated GRPCStartMessage,
// but defensively compared so an errant Step that mutates them produces a
// recorded variant.
func grpcDataModified(a, b *envelope.GRPCDataMessage) bool {
	if a.Service != b.Service || a.Method != b.Method {
		return true
	}
	if a.Compressed != b.Compressed || a.WireLength != b.WireLength {
		return true
	}
	if a.EndStream != b.EndStream {
		return true
	}
	return !bytes.Equal(a.Payload, b.Payload)
}

// grpcEndModified reports whether two GRPCEndMessages differ. Anomalies are
// intentionally excluded — they are parser-derived state observed on the
// wire, not user-mutable, so they must not produce variant rows.
func grpcEndModified(a, b *envelope.GRPCEndMessage) bool {
	if a.Status != b.Status || a.Message != b.Message {
		return true
	}
	if !bytes.Equal(a.StatusDetails, b.StatusDetails) {
		return true
	}
	return !keyValuesEqual(a.Trailers, b.Trailers)
}

// sseMessageModified reports whether two SSEMessages differ.
func sseMessageModified(a, b *envelope.SSEMessage) bool {
	return a.Event != b.Event || a.Data != b.Data || a.ID != b.ID || a.Retry != b.Retry
}

// shouldRecord reports whether env passes the capture-scope filter and
// must therefore be persisted.
//
// The decision is cached per StreamID so streams whose recording status
// was decided on first Send (where method/path are observable) carry
// that decision through every subsequent envelope — including non-HTTP
// frames whose Message types do not carry HTTP fields. This keeps the
// flows.stream_id foreign-key invariant intact: filtered streams never
// get a Stream row, so any Flow that survives the gate must arrive on a
// Stream that does exist.
//
// The first Send envelope may be a Message-less wire_level overlay
// (h2-frame on the aggregator path, grpcweb-base64) that precedes the
// semantic envelope. Its producers stamp the stream's wire-observed
// request head on EnvelopeContext (RequestMethod / RequestPath /
// RequestAuthority) and flow.RecordScope reads it for overlays, so the
// cached decision equals the semantic envelope's (USK-1199).
//
// The fallback for cache misses on non-first-Send envelopes is
// "do not record". Under realistic load (concurrent stream count well
// below cache capacity) misses do not occur. Above capacity the proxy
// trades a small amount of under-recording for foreign-key safety.
func (s *RecordStep) shouldRecord(env *envelope.Envelope) bool {
	if s.scope == nil || s.scope.IsEmpty() {
		return true
	}
	streamID := env.StreamID
	if streamID == "" {
		// No stable cache key. Evaluate per envelope; this only fires
		// for synthetic test stacks that omit StreamID.
		return s.scope.ShouldRecord(env)
	}
	if s.decisionCache != nil {
		if decision, ok := s.decisionCache.get(streamID); ok {
			return decision
		}
	}
	// The decision is made on the envelope that opens the stream: the
	// first Send, or — for raw TCP — any envelope (USK-1216). A raw
	// envelope carries no method / path and bytechunk stamps no
	// TargetHost / SNI, so the decision is identical in both directions;
	// and since any raw envelope may create the Stream row (opensStream),
	// deciding on a Receive-first envelope cannot strand a Flow.
	if opensStream(env) {
		decision := s.scope.ShouldRecord(env)
		if s.decisionCache != nil {
			s.decisionCache.put(streamID, decision)
		}
		return decision
	}
	// Cache miss on a non-first-Send envelope. We cannot recover the
	// stream's recording status from the envelope alone (later WS / gRPC
	// frames carry no method or path), so fail closed to keep the FK
	// invariant on flows.stream_id intact. Document this in the
	// WithRecordScope option doc.
	return false
}

// recordDecisionCache is a small bounded LRU keyed by StreamID. It is
// safe for concurrent use; RecordStep.Process is invoked from many
// goroutines (one per active stream + per envelope direction).
type recordDecisionCache struct {
	mu       sync.Mutex
	capacity int
	items    map[string]*list.Element
	lru      *list.List
}

// recordDecisionEntry is the value type stored in recordDecisionCache.
// It is referenced from both the lookup map and the LRU list.
type recordDecisionEntry struct {
	streamID string
	record   bool
}

// newRecordDecisionCache returns a cache with the given fixed capacity.
// A capacity of zero or negative degenerates to a no-op cache (every
// access misses); RecordStep guards capacity via the WithRecordScope
// option which always uses defaultRecordCacheCapacity.
func newRecordDecisionCache(capacity int) *recordDecisionCache {
	if capacity <= 0 {
		capacity = defaultRecordCacheCapacity
	}
	return &recordDecisionCache{
		capacity: capacity,
		items:    make(map[string]*list.Element, capacity),
		lru:      list.New(),
	}
}

// get returns the cached recording decision for streamID, or false +
// ok=false on miss. A hit refreshes the entry's LRU position.
func (c *recordDecisionCache) get(streamID string) (bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[streamID]; ok {
		c.lru.MoveToFront(e)
		return e.Value.(*recordDecisionEntry).record, true
	}
	return false, false
}

// put inserts or updates the recording decision for streamID. If the
// cache is at capacity, the least-recently-used entry is evicted.
func (c *recordDecisionCache) put(streamID string, record bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[streamID]; ok {
		e.Value.(*recordDecisionEntry).record = record
		c.lru.MoveToFront(e)
		return
	}
	e := c.lru.PushFront(&recordDecisionEntry{streamID: streamID, record: record})
	c.items[streamID] = e
	if c.lru.Len() > c.capacity {
		oldest := c.lru.Back()
		if oldest != nil {
			c.lru.Remove(oldest)
			delete(c.items, oldest.Value.(*recordDecisionEntry).streamID)
		}
	}
}

// len reports the current number of cached entries. Test-only helper.
func (c *recordDecisionCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

// recordCountCache is the per-StreamID record-count LRU used by RecordStep
// to enforce the gRPC / SSE per-stream record caps (USK-802). It mirrors
// recordDecisionCache's shape — bounded LRU keyed by StreamID, single mutex
// per cache — so the two caches share an internal-quality bar even though
// they store different value types.
//
// The "truncated" latch on each entry is a one-shot bool: the first
// over-cap observation flips it true and the caller knows to perform the
// AppendTags + slog.Debug side-effects exactly once per Stream. Subsequent
// over-cap observations on the same Stream see truncated=true and skip
// the side-effect path. Cache eviction resets the latch alongside the
// counter (both are part of the discarded entry); a Stream that gets
// re-discovered after eviction will re-stamp its tag, which is the
// acknowledged trade-off for bounding cache memory.
type recordCountCache struct {
	mu       sync.Mutex
	capacity int
	items    map[string]*list.Element
	lru      *list.List
}

// recordCountEntry is the value type stored in recordCountCache. count
// tracks total observed gated envelopes for the Stream; truncated is the
// one-shot latch that flips on the first over-cap observation.
type recordCountEntry struct {
	streamID  string
	count     int
	truncated bool
}

// newRecordCountCache returns a cache with the given fixed capacity.
// Capacity zero or negative degenerates to defaultCountCacheCapacity so
// the cache always has a sensible bound — RecordStep never exposes the
// raw constructor.
func newRecordCountCache(capacity int) *recordCountCache {
	if capacity <= 0 {
		capacity = defaultCountCacheCapacity
	}
	return &recordCountCache{
		capacity: capacity,
		items:    make(map[string]*list.Element, capacity),
		lru:      list.New(),
	}
}

// bumpAndCheck records one observed envelope for streamID and returns the
// post-increment count plus a one-shot firstHit flag that is true exactly
// when this call is the first to push the count past cap.
//
// The cap argument is taken per-call rather than stored on the entry
// because the cache holds entries for both gRPC and SSE streams in the
// same map and the two protocols may carry different caps. Caller is
// responsible for routing the right cap.
//
// On first insertion at capacity the LRU evicts the least-recently-used
// entry, which discards both its counter and its truncated latch. A
// re-discovered Stream past eviction restarts at count=1; if it again
// exceeds the cap the firstHit flag fires again. This produces a
// duplicate AppendTags / slog.Debug pair under sustained churn above
// defaultCountCacheCapacity concurrent gated streams. The trade-off is
// preferred over an unbounded cache because the operator-observable
// surface (AppendTags = "per_stream_cap_reached") is idempotent — the
// second tag write rewrites the same value.
func (c *recordCountCache) bumpAndCheck(streamID string, cap int) (count int, firstHit bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[streamID]; ok {
		entry := e.Value.(*recordCountEntry)
		entry.count++
		c.lru.MoveToFront(e)
		// firstHit fires only on the transition from "within cap" to
		// "over cap" — i.e. when count crosses cap+1 for the first time.
		// Subsequent over-cap envelopes set the truncated latch and
		// return firstHit=false so the caller's stamp/log fires once.
		if !entry.truncated && entry.count > cap {
			entry.truncated = true
			return entry.count, true
		}
		return entry.count, false
	}
	entry := &recordCountEntry{streamID: streamID, count: 1}
	if cap < 1 {
		// Defensive: a 0/negative cap should be filtered upstream by
		// recordCapForEnvelope, but if we somehow land here the entry
		// records the observation and triggers firstHit immediately so
		// the truncation tag still surfaces.
		entry.truncated = true
	}
	e := c.lru.PushFront(entry)
	c.items[streamID] = e
	if c.lru.Len() > c.capacity {
		oldest := c.lru.Back()
		if oldest != nil {
			c.lru.Remove(oldest)
			delete(c.items, oldest.Value.(*recordCountEntry).streamID)
		}
	}
	if entry.truncated {
		return entry.count, true
	}
	return entry.count, false
}

// len reports the current number of cached entries. Test-only helper.
func (c *recordCountCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

// recordByteCache is the per-StreamID LRU behind the overlay byte budget
// (USK-1427). Each entry holds, per direction, the payload bytes recorded
// so far and a one-shot latch that flips when the budget is crossed. It
// has the same shape and capacity as recordCountCache and the same
// eviction trade-off: an evicted Stream restarts its budget from zero and
// may write its (idempotent) records_truncated tag again.
type recordByteCache struct {
	mu       sync.Mutex
	capacity int
	items    map[string]*list.Element
	lru      *list.List
}

// recordByteEntry is the value type stored in recordByteCache, indexed by
// envelope.Direction (Send = 0, Receive = 1).
type recordByteEntry struct {
	streamID string
	used     [2]int64
	latched  [2]bool
}

// newRecordByteCache returns a cache with the given fixed capacity.
// Capacity zero or negative degenerates to defaultCountCacheCapacity.
func newRecordByteCache(capacity int) *recordByteCache {
	if capacity <= 0 {
		capacity = defaultCountCacheCapacity
	}
	return &recordByteCache{
		capacity: capacity,
		items:    make(map[string]*list.Element, capacity),
		lru:      list.New(),
	}
}

// consume charges n payload bytes to (streamID, dir) against limit. It
// returns room, the number of the n bytes that may be recorded (room < 0
// once the budget has been crossed earlier: record nothing), and firstHit,
// true exactly when this call crossed the budget.
func (c *recordByteCache) consume(streamID string, dir envelope.Direction, n, limit int64) (room int64, firstHit bool) {
	d := 0
	if dir == envelope.Receive {
		d = 1
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var entry *recordByteEntry
	if e, ok := c.items[streamID]; ok {
		entry = e.Value.(*recordByteEntry)
		c.lru.MoveToFront(e)
	} else {
		entry = &recordByteEntry{streamID: streamID}
		c.items[streamID] = c.lru.PushFront(entry)
		if c.lru.Len() > c.capacity {
			if oldest := c.lru.Back(); oldest != nil {
				c.lru.Remove(oldest)
				delete(c.items, oldest.Value.(*recordByteEntry).streamID)
			}
		}
	}
	if entry.latched[d] {
		return -1, false
	}
	left := limit - entry.used[d]
	if left < 0 {
		left = 0
	}
	if n <= left {
		entry.used[d] += n
		return n, false
	}
	entry.used[d] = limit
	entry.latched[d] = true
	return left, true
}
