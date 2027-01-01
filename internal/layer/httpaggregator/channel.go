package httpaggregator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// aggregatorPhase tracks the progress of a single in-flight HTTPMessage
// reconstruction.
type aggregatorPhase uint8

const (
	// phaseIdle is between messages (or before the first one).
	phaseIdle aggregatorPhase = iota
	// phaseCollectingBody has absorbed initial HEADERS; accumulating DATA.
	phaseCollectingBody
	// phaseTerminated is the terminal state (body size exceeded, stream
	// error, etc.) — Next returns the stored terminal error.
	phaseTerminated
	// phaseStreamingBody: the head was emitted with a BodyStream (USK-1401);
	// the consumer reads the body from the stream until it ended. Next
	// settles the body before it reads any further event (settleStream).
	phaseStreamingBody
)

// aggregatorChannel implements layer.Channel by wrapping an event-granular
// HTTP/2 Channel and folding H2HeadersEvent / H2DataEvent / H2TrailersEvent
// into aggregated *envelope.HTTPMessage envelopes.
type aggregatorChannel struct {
	inner  layer.Channel
	role   Role
	opts   WrapOptions
	peeked *envelope.Envelope // from Wrap(..., firstHeaders)

	mu          sync.Mutex
	phase       aggregatorPhase
	inflight    *envelope.Envelope
	inflightMsg *envelope.HTTPMessage
	bodyBuf     *bodybuf.BodyBuffer
	bodyLen     int64
	termErr     error // set when phase == phaseTerminated

	// emittedFlowIDs records the FlowID of every HTTPMessage envelope this
	// aggregator emitted, so Close can release each corresponding
	// ctx.transaction_state scope. The slice is bounded by the number of
	// keep-alive messages on the underlying Channel; for HTTP/2 (one
	// stream = one exchange) it carries at most one entry per direction.
	emittedFlowIDs []string

	// connID captures EnvelopeContext.ConnID from the first emitted
	// envelope so Close can issue ReleaseTransaction with the same key
	// the engine used at NewCtx time. Empty until the first emission.
	connID string

	closeOnce sync.Once
	closed    bool
	recvDone  chan struct{}

	// tunnelled records whether a Send-side extended-CONNECT request
	// (RFC 8441: :method=CONNECT + non-empty :protocol) has been observed
	// on this stream. The flag is sticky for the lifetime of the
	// aggregator and tells absorbHeaders to short-circuit the matching
	// 2xx response HEADERS even though it does not carry END_STREAM.
	// USK-775.
	tunnelled bool

	// tunnelExchangeDone latches once the receive-side 2xx accept has
	// been emitted on a tunnelled stream. After it flips, Next() parks
	// on ctx.Done() instead of pulling further events — the post-swap
	// wire (WebSocket-over-h2 frames, etc.) is opaque to the aggregator
	// and the upgrade orchestrator (USK-765 runUpgradeWSOverH2) detaches
	// the stream from the connection-level h2 Layer; subsequent events
	// belong to the post-swap wrapper. USK-775.
	tunnelExchangeDone bool

	// USK-833: pairedRequestPath/Method/RawQuery capture the wire-observed
	// request line fields from the Send-direction HEADERS so the matching
	// Receive-direction response envelope can carry them on
	// EnvelopeContext.RequestPath/RequestMethod/RequestRawQuery for
	// direction:"both" rule matching. One aggregator wraps one HTTP/2
	// stream, which is one HTTP transaction by spec — single-writer.
	pairedRequestPath     string
	pairedRequestMethod   string
	pairedRequestRawQuery string
	// USK-1199: pairedRequestAuthority is the request's wire :authority,
	// carried the same way as the fields above (EnvelopeContext.
	// RequestAuthority) for capture_scope hostname matching on overlays.
	pairedRequestAuthority string

	// h2FrameCB is the optional synchronous per-H2DataEvent wire-record
	// callback installed via WithH2FrameRecordCallback (USK-897). When
	// non-nil, the aggregator fires it from absorbData BEFORE the DATA
	// payload is appended to the body buffer. See
	// WithH2FrameRecordCallback for the contract.
	h2FrameCB func(*envelope.Envelope)
	// refusedCB / refusal: the refused-request record callback
	// (WithRefusedRequestRecordCallback) and a refusal absorbData detected
	// for collect to answer (USK-1485).
	refusedCB func(req, resp *envelope.Envelope)
	refusal   *pendingRefusal

	// USK-1401 body streaming. stream is the body of the head emitted in
	// phaseStreamingBody (nil once Next settled it). probing / probeLimit /
	// probeLens: a BufferUpTo probe in phaseCollectingBody — the limit and
	// the length of every DATA event absorbed so far, so a body that
	// outgrows the limit is replayed at its original DATA boundaries.
	stream     *h2BodySource
	probing    bool
	probeLimit int64
	probeLens  []int
	// reqBodyAbandoned: a streamed request body was closed before its end
	// without being read (a Pipeline Respond / Drop). responseEnded: Send
	// put END_STREAM on a final response. Together they make Close reset
	// the request half with NO_ERROR (U2, RFC 9113 §8.1).
	reqBodyAbandoned bool
	responseEnded    atomic.Bool

	// U1: a buffered message's body wire bytes (DATA payloads + trailer
	// block) go to rawBuf — memory up to body_spill_threshold, then a file
	// — capped at max_record_body_size (rawCut marks the cut) and become
	// Envelope.RawBuffer; Envelope.Raw stays the HEADERS block.
	rawBuf *bodybuf.BodyBuffer
	rawLen int64
	rawCut bool
}

// StreamID delegates to the underlying Channel.
func (a *aggregatorChannel) StreamID() string {
	return a.inner.StreamID()
}

// H2StreamID returns the underlying h2 stream id when the aggregator
// wraps an *http2.channel; returns 0 when the inner Channel does not
// expose an h2 stream id (e.g. tests using a fake Channel). Used by
// the upgrade orchestrator (USK-765) to call
// http2.Layer.DetachStream(streamID) on the right wire id without
// reaching past the aggregator's encapsulation boundary.
func (a *aggregatorChannel) H2StreamID() uint32 {
	type h2StreamIDer interface{ H2StreamID() uint32 }
	if v, ok := a.inner.(h2StreamIDer); ok {
		return v.H2StreamID()
	}
	return 0
}

// H2Layer returns the *http2.Layer that owns the underlying h2 stream when
// the aggregator wraps an *http2.channel; returns nil otherwise. Paired
// with H2StreamID: the upgrade orchestrator must DetachStream on the Layer
// that owns the stream, not on a stack-level pooled Layer, because after a
// GOAWAY redial streams of one CONNECT live on different connections
// (USK-1164).
func (a *aggregatorChannel) H2Layer() *http2.Layer {
	type h2LayerOwner interface{ H2Layer() *http2.Layer }
	if v, ok := a.inner.(h2LayerOwner); ok {
		return v.H2Layer()
	}
	return nil
}

// Closed returns the underlying Channel's Closed signal. Aggregator does
// not add its own Closed signal — terminal events (EOF, StreamError) are
// surfaced through Next per the Channel contract.
func (a *aggregatorChannel) Closed() <-chan struct{} {
	return a.inner.Closed()
}

// Err returns the underlying Channel's Err.
func (a *aggregatorChannel) Err() error {
	return a.inner.Err()
}

// Close closes the aggregator wrapper and cascades to the underlying Channel.
//
// Cascade rationale: Session treats the aggregator as its sole Channel handle
// (no separate reference to the inner Channel exists in Session). When Session's
// defer client.Close() fires after an abnormal termination (e.g. upstream
// MaxBodySize error), the inner channel's RST_STREAM emission (driven by
// USK-618 logic in http2.channel.Close) is what signals the peer. Not
// cascading would leak per-stream state in the inner Layer and leave the
// peer waiting on an unterminated stream.
//
// Close also fires pluginv2.ReleaseTransaction for every FlowID this
// aggregator emitted, so any ctx.transaction_state stashed against those
// scopes is GC'd. The release runs AFTER the inner Channel cascades
// closed so a USK-671 dispatch path watching the inner Closed() signal
// has already run any terminal-event hook before the dict is cleared.
func (a *aggregatorChannel) Close() error {
	a.closeWith(func() error {
		if a.noErrorResetApplies() {
			if cc, ok := a.inner.(interface{ CloseWithCode(uint32) error }); ok {
				return cc.CloseWithCode(http2.ErrCodeNo)
			}
		}
		return a.inner.Close()
	})
	return nil
}

// noErrorResetApplies reports whether Close should reset the stream with
// NO_ERROR instead of CANCEL (U2): a server-side aggregator that sent a
// complete response (END_STREAM) while the client's streamed request body
// was abandoned unread. RFC 9113 §8.1: a server that responds before the
// request is complete asks the client to stop sending with
// RST_STREAM(NO_ERROR); the response stays valid. Scoped to exactly that
// case — every other abnormal close keeps CANCEL.
func (a *aggregatorChannel) noErrorResetApplies() bool {
	if a.role != RoleServer || !a.responseEnded.Load() {
		return false
	}
	a.mu.Lock()
	abandoned := a.reqBodyAbandoned
	src := a.stream
	a.mu.Unlock()
	if !abandoned && src != nil {
		if res, done := src.bs.Result(); done && errors.Is(res.Err, envelope.ErrBodyStreamClosed) {
			abandoned = true
		} else if !done && !src.started.Load() {
			// Never read and not ended yet: closing it now abandons it.
			abandoned = true
		}
	}
	return abandoned
}

// CloseWithCode is Close with the RST_STREAM error code the session wants
// the client to see: the upstream's own reset code (USK-1269) or
// REFUSED_STREAM for an upstream refusal (USK-1157). It runs the same
// aggregator teardown and cascades to the inner Channel's CloseWithCode when
// it has one (the HTTP/2 stream applies the code subject to its wire state),
// else to its Close. Shares Close's sync.Once.
func (a *aggregatorChannel) CloseWithCode(code uint32) error {
	a.closeWith(func() error {
		if cc, ok := a.inner.(interface{ CloseWithCode(uint32) error }); ok {
			return cc.CloseWithCode(code)
		}
		return a.inner.Close()
	})
	return nil
}

// closeWith is the single teardown path behind Close and CloseWithCode;
// closeInner cascades to the inner Channel.
func (a *aggregatorChannel) closeWith(closeInner func() error) {
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		// Release any in-flight BodyBuffer. Once the aggregator closes,
		// no aggregated HTTPMessage will ever be emitted for this partial
		// stream, so the single refcount on bodyBuf is orphaned here.
		if a.bodyBuf != nil {
			_ = a.bodyBuf.Release()
			a.bodyBuf = nil
		}
		a.releaseRawLocked()
		src := a.stream
		flows := a.emittedFlowIDs
		connID := a.connID
		a.emittedFlowIDs = nil
		a.mu.Unlock()
		close(a.recvDone)
		_ = closeInner()
		// A streamed body still open ends here (the inner Channel is
		// closed, so a Read in flight returns): its producer's resources
		// are released and its completion callbacks (RecordStep) run.
		if src != nil {
			_ = src.bs.Close()
		}
		a.releaseTransactionStates(connID, flows)
	})
}

// releaseTransactionStates fires ReleaseTransaction for every FlowID the
// aggregator emitted, using the ConnID captured at first emit. No-op
// when no releaser was configured (legacy parallel) or when the ConnID
// is empty (aggregator never emitted, or template lacked one).
func (a *aggregatorChannel) releaseTransactionStates(connID string, flowIDs []string) {
	if a.opts.StateReleaser == nil || connID == "" {
		return
	}
	for _, id := range flowIDs {
		if id == "" {
			continue
		}
		a.opts.StateReleaser.ReleaseTransaction(connID, id)
	}
}

// recordEmittedLocked stamps the emitted envelope's FlowID onto the
// release queue and captures ConnID on first call. Caller must hold a.mu.
func (a *aggregatorChannel) recordEmittedLocked(env *envelope.Envelope) {
	if env == nil {
		return
	}
	if a.connID == "" {
		a.connID = env.Context.ConnID
	}
	if env.FlowID != "" {
		a.emittedFlowIDs = append(a.emittedFlowIDs, env.FlowID)
	}
}

// Next reads events from the underlying Channel until a complete
// HTTPMessage is aggregated (or a terminal error occurs), then returns
// the aggregated envelope.
//
// USK-775: once an extended-CONNECT bootstrap exchange has been emitted
// (request HEADERS via the Send-side short-circuit, response HEADERS via
// the matching receive-side short-circuit), Next() must NOT consume any
// further events from the underlying Channel. The follow-on DATA frames
// belong to the post-swap ws.Layer (via http2.Layer.DetachStream's drain
// of the same recv queue) — pulling them into the aggregator here would
// either drop them (with no DATA-bearing END_STREAM there is no place to
// put them) or surface as a "DATA in phase 0" protocol violation. Park
// on ctx.Done() instead so the upgrade orchestrator's
// errgroup-cancellation reaches us and cleanly returns control to
// runUpgradeWSOverH2.
func (a *aggregatorChannel) Next(ctx context.Context) (*envelope.Envelope, error) {
	a.mu.Lock()
	if a.phase == phaseStreamingBody {
		src := a.stream
		a.mu.Unlock()
		if stop, err := a.settleStream(ctx, src); stop {
			return nil, err
		}
		a.mu.Lock()
	}
	if a.phase == phaseTerminated {
		err := a.termErr
		a.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, io.EOF
	}
	// Park policy on a tunnelled stream depends on the aggregator role:
	//   - RoleServer (client-side, Next=>Send/requests): once the bootstrap
	//     CONNECT request HEADERS has been emitted (a.tunnelled=true), no
	//     further request envelopes belong here — the post-swap ws.Layer
	//     drives client→upstream WS frames.
	//   - RoleClient (upstream-side, Next=>Receive/responses): the 2xx
	//     accept is the only response that flows; we can safely keep
	//     reading until that arrives, then park (tunnelExchangeDone=true).
	park := a.phase == phaseIdle && ((a.role == RoleServer && a.tunnelled) || a.tunnelExchangeDone)
	a.mu.Unlock()

	if park {
		// Park until the orchestrator cancels ctx (errgroup-driven). No
		// more aggregator-shaped envelopes are coming on this stream:
		// the post-swap wire is opaque to the http aggregator.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-a.recvDone:
			// Close was called; honour it as graceful EOF.
			return nil, io.EOF
		}
	}

	return a.collect(ctx)
}

// collect reads events until one complete HTTPMessage is aggregated or a
// terminal error occurs.
func (a *aggregatorChannel) collect(ctx context.Context) (*envelope.Envelope, error) {
	for {
		ev, err := a.nextEvent(ctx)
		if err != nil {
			if out := a.emitTruncated(ctx, err); out != nil {
				return out, nil
			}
			return nil, err
		}
		out, done, aggErr := a.absorb(ctx, ev)
		if aggErr != nil {
			a.mu.Lock()
			r := a.takeRefusalLocked()
			a.mu.Unlock()
			if r != nil {
				return nil, a.refuse(ctx, r)
			}
			return nil, aggErr
		}
		if done {
			return out, nil
		}
	}
}

// settleStream ends the streamed body of the last emitted head before Next
// reads anything else (USK-1401 R6); the aggregator never reads the stream
// while the body's source may. stop reports that Next returns err:
//
//   - the body ended cleanly: stop=false — Next continues with the stream
//     (whose next event is io.EOF after END_STREAM);
//   - nobody read the body (the Pipeline answered or dropped the message):
//     it is closed as abandoned and Next returns io.EOF;
//   - a consumer is reading it (defensive; the session reads and calls Next
//     on one goroutine): wait for its end, ctx or Close;
//   - the body ended with an error (a reset, a cut): Next returns it, so
//     the session sees the peer's wire code.
func (a *aggregatorChannel) settleStream(ctx context.Context, src *h2BodySource) (stop bool, err error) {
	bs := src.bs
	select {
	case <-bs.Done():
	default:
		if src.started.Load() {
			select {
			case <-bs.Done():
			case <-ctx.Done():
				return true, ctx.Err()
			case <-a.recvDone:
				return true, io.EOF
			}
		} else {
			_ = bs.Close()
		}
	}
	res, _ := bs.Result()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stream == src {
		a.stream = nil
	}
	switch {
	case res.Err == nil:
		a.phase = phaseIdle
		return false, nil
	case errors.Is(res.Err, envelope.ErrBodyStreamClosed):
		a.reqBodyAbandoned = a.role == RoleServer
		a.phase = phaseTerminated
		a.termErr = nil
		return true, io.EOF
	default:
		a.phase = phaseTerminated
		a.termErr = res.Err
		return true, res.Err
	}
}

// emitTruncated handles a buffered response whose upstream ended the stream
// before END_STREAM (USK-1424): an RST_STREAM — NO_ERROR (io.EOF) or any
// other code (*layer.StreamError) — or a dropped connection (io.EOF). The
// partial message is emitted with AnomalyTruncatedBody, its body and raw
// capture as collected so far, so RecordStep records the Receive Flow; the
// aggregator terminates and its next Next returns the terminal error
// (classifyBodyEnd), so the session ends the Stream in error and resets the
// client with the upstream's code. The client-facing aggregator withholds
// the truncated message (see Send).
//
// It returns nil — Next returns err unchanged — outside that case: on the
// request side (RoleServer), with no body being collected, and when the
// proxy ended the read itself (ctx cancelled, the aggregator closed), which
// is not a truncation.
func (a *aggregatorChannel) emitTruncated(ctx context.Context, err error) *envelope.Envelope {
	if ctx.Err() != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.role != RoleClient || a.phase != phaseCollectingBody || a.inflight == nil {
		return nil
	}
	detail, truncated, endErr := classifyBodyEnd(err)
	if !truncated {
		return nil
	}
	a.inflightMsg.Anomalies = append(a.inflightMsg.Anomalies, envelope.Anomaly{Type: envelope.AnomalyTruncatedBody, Detail: detail})
	// The body and raw capture move to the emitted envelope.
	a.finalizeBodyLocked()
	out := a.inflight
	a.recordEmittedLocked(out)
	a.resetLocked()
	a.phase = phaseTerminated
	a.termErr = endErr
	return out
}

// nextEvent reads the next event envelope from the underlying Channel,
// consuming the peeked first envelope (if any) before delegating.
func (a *aggregatorChannel) nextEvent(ctx context.Context) (*envelope.Envelope, error) {
	a.mu.Lock()
	if a.peeked != nil {
		env := a.peeked
		a.peeked = nil
		a.mu.Unlock()
		return env, nil
	}
	a.mu.Unlock()

	return a.inner.Next(ctx)
}

// absorb folds one event envelope into the in-flight HTTPMessage. Returns
// (out, done, err): out is non-nil and done is true when a complete
// HTTPMessage has been aggregated; err is non-nil on terminal error (body
// size exceeded, protocol violation).
func (a *aggregatorChannel) absorb(ctx context.Context, ev *envelope.Envelope) (*envelope.Envelope, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	switch m := ev.Message.(type) {
	case *http2.H2HeadersEvent:
		return a.absorbHeaders(ctx, ev, m)
	case *http2.H2DataEvent:
		return a.absorbData(ctx, ev, m)
	case *http2.H2TrailersEvent:
		return a.absorbTrailers(ev, m)
	default:
		// Unknown event type — log but do not terminate. Defensive; the
		// Layer only emits the three known types.
		slog.Debug("httpaggregator: unknown event type, skipping",
			"type", fmt.Sprintf("%T", ev.Message),
			"stream_id", ev.StreamID,
		)
		return nil, false, nil
	}
}

// absorbHeaders consumes an H2HeadersEvent. If the event carries
// EndStream=true, an HTTPMessage envelope is emitted immediately (bodyless
// message). Otherwise the aggregator transitions to phaseCollectingBody.
//
// USK-721: 1xx informational responses (100 Continue, 102 Processing, 103
// Early Hints; RFC 9110 §15.2) precede the actual final response on the
// same stream and never carry a body. They are emitted immediately as
// bodyless complete messages and the aggregator stays in phaseIdle so the
// subsequent HEADERS (which may be another 1xx, or the final response) is
// absorbed as a new initial HEADERS.
func (a *aggregatorChannel) absorbHeaders(ctx context.Context, env *envelope.Envelope, evt *http2.H2HeadersEvent) (*envelope.Envelope, bool, error) {
	if a.phase == phaseCollectingBody {
		// Trailers path should not come through H2HeadersEvent — the Layer
		// emits H2TrailersEvent for HEADERS-after-DATA. Treat as protocol
		// violation.
		return nil, false, fmt.Errorf("httpaggregator: unexpected H2HeadersEvent in phaseCollectingBody (stream %s)", env.StreamID)
	}

	msg := &envelope.HTTPMessage{
		Method:          evt.Method,
		Scheme:          evt.Scheme,
		Authority:       evt.Authority,
		Path:            evt.Path,
		RawQuery:        evt.RawQuery,
		ConnectProtocol: evt.ConnectProtocol,
		// USK-1438: keep the wire pseudo-header order so the send path
		// can replay it under the "none" fingerprint.
		PseudoHeaderOrder: append([]string(nil), evt.PseudoOrder...),
		// USK-788: stamp the canonical HTTP/2 wire-version. The HTTP/2 Layer
		// is constructed with WithScheme("http") only by the h2c handler
		// (internal/connector/h2c_handler.go); every other producer uses
		// WithScheme("https"). Reading evt.Scheme keeps the version source
		// co-located with the rest of the pseudo-header projection.
		HTTPVersion:  envelope.HTTPVersionFromH2Scheme(evt.Scheme),
		Status:       evt.Status,
		StatusReason: evt.StatusReason,
		Headers:      cloneKVs(evt.Headers),
		Anomalies:    cloneAnomalies(evt.Anomalies),
	}

	outCtx := env.Context
	// USK-833: stamp the paired request's path/method/query onto Receive
	// envelopes for direction:"both" rule matching. On Send, capture the
	// wire-observed fields onto the aggregator so the matching Receive
	// envelope can carry them forward. Order matters: Send-direction
	// envelopes carry their own Path/Method already in HTTPMessage, so we
	// only need to mirror them onto Context for symmetry with HTTP/1.x.
	if env.Direction == envelope.Send {
		a.pairedRequestPath = msg.Path
		a.pairedRequestMethod = msg.Method
		a.pairedRequestRawQuery = msg.RawQuery
		a.pairedRequestAuthority = msg.Authority
		outCtx.RequestPath = msg.Path
		outCtx.RequestMethod = msg.Method
		outCtx.RequestRawQuery = msg.RawQuery
		outCtx.RequestAuthority = msg.Authority
	} else if env.Direction == envelope.Receive {
		outCtx.RequestPath = a.pairedRequestPath
		outCtx.RequestMethod = a.pairedRequestMethod
		outCtx.RequestRawQuery = a.pairedRequestRawQuery
		outCtx.RequestAuthority = a.pairedRequestAuthority
	}

	outEnv := &envelope.Envelope{
		StreamID:  env.StreamID,
		FlowID:    flowIDOr(env.FlowID),
		Sequence:  env.Sequence,
		Direction: env.Direction,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       cloneBytes(env.Raw),
		Message:   msg,
		Context:   outCtx,
	}

	// 1xx informational: emit as complete bodyless message and stay in
	// phaseIdle so the next HEADERS is treated as a fresh initial block.
	// Direction == Receive guards request HEADERS (Status == 0 there).
	if env.Direction == envelope.Receive && isInformationalStatus(evt.Status) {
		a.recordEmittedLocked(outEnv)
		a.resetLocked()
		return outEnv, true, nil
	}

	// USK-775: extended CONNECT (RFC 8441) opens a bidirectional stream
	// that carries the negotiated protocol's frames as DATA. Neither the
	// request HEADERS nor the 2xx response HEADERS carry END_STREAM —
	// the stream stays open for the protocol frames. Without this
	// short-circuit the aggregator would park in phaseCollectingBody
	// waiting for an END_STREAM that will never arrive, blocking the
	// session-side upgrade detection (UpgradeStep + runUpgradeWSOverH2,
	// USK-765) from ever firing.
	//
	//   - Send-side: discriminator is :method=CONNECT plus a non-empty
	//     :protocol pseudo-header (parsed into evt.ConnectProtocol by
	//     USK-764). Mark the stream as tunnelled so the matching
	//     response HEADERS short-circuits too.
	//   - Receive-side: a 2xx response on a tunnelled stream is the
	//     upgrade accept. Emit immediately so UpgradeStep flips
	//     Pending=UpgradeWSOverH2 and the orchestrator detaches the
	//     stream before any DATA reaches this aggregator.
	//
	// Aggregator state is reset to phaseIdle after the emit so an
	// unforeseen post-swap event lands in a coherent state. The DATA
	// frames that follow (WS frames) are NOT consumed here — the upgrade
	// orchestrator detaches the stream from the connection-level h2
	// Layer before any DATA is read by this aggregator.
	if isExtendedConnectRequest(env, evt) {
		a.tunnelled = true
		a.recordEmittedLocked(outEnv)
		a.resetLocked()
		return outEnv, true, nil
	}
	if a.tunnelled && env.Direction == envelope.Receive && evt.Status >= 200 && evt.Status < 300 {
		a.tunnelExchangeDone = true
		a.recordEmittedLocked(outEnv)
		a.resetLocked()
		return outEnv, true, nil
	}
	// USK-888: SSE-over-h2 detection. A Receive-side 2xx HEADERS whose
	// Content-Type media type is text/event-stream opens a long-lived
	// server→client byte stream (RFC 8895). If we left the aggregator
	// in phaseCollectingBody waiting for END_STREAM the wire would
	// either park indefinitely or trip MaxBodySize after enough event
	// payload accumulated — and no SSE Envelope would ever surface to
	// the Pipeline because aggregator commits one HTTPMessage per
	// exchange. Emit the HEADERS as a complete HTTPMessage immediately
	// and mark the aggregator as tunnel-done so subsequent DATA frames
	// on this stream are NOT consumed here. The post-emit
	// runUpgradeSSEOverH2 orchestrator calls http2.Layer.DetachStream
	// against the same stream id and the DATA payloads are surfaced as
	// an opaque byte stream to sse.Wrap.
	//
	// Same shape as the extended-CONNECT short-circuit (line 398-409):
	// emit + resetLocked + tunnelExchangeDone so Next() parks on
	// ctx.Done after this single envelope flows.
	if isSSEResponseHeaders(env, evt) {
		a.tunnelExchangeDone = true
		a.recordEmittedLocked(outEnv)
		a.resetLocked()
		return outEnv, true, nil
	}

	if evt.EndStream {
		// Complete bodyless message. Reset phase so subsequent events
		// (a second request-response on the same channel) can be
		// absorbed.
		a.recordEmittedLocked(outEnv)
		a.resetLocked()
		return outEnv, true, nil
	}

	// USK-1401: the body-mode predicate decides here — and only here, where
	// a body would be collected (1xx, extended CONNECT, SSE 2xx and
	// END_STREAM HEADERS returned above keep their own handling).
	return a.openBodyLocked(ctx, outEnv, msg)
}

// openBodyLocked handles a head whose body follows: the body is buffered
// (phaseCollectingBody), streamed, or probed up to a limit, as the body-mode
// predicate decides. The predicate sees exactly the Envelope and head-only
// Message emitted. Must hold a.mu.
func (a *aggregatorChannel) openBodyLocked(ctx context.Context, outEnv *envelope.Envelope, msg *envelope.HTTPMessage) (*envelope.Envelope, bool, error) {
	mode := a.bodyModeLocked(outEnv, msg)
	switch mode.Kind {
	case layer.BodyStream:
		return a.startStreamLocked(ctx, outEnv, msg), true, nil
	case layer.BodyBufferUpTo:
		// The probe buffers at most limit+1 bytes into the body buffer,
		// which max_body_size bounds: clamp so a body over the plugin
		// limit is streamed, never refused (mirrors HTTP/1.x).
		limit := min(mode.Limit, a.effectiveMaxBody()-1)
		if limit < 0 {
			limit = 0
		}
		if n, ok := declaredContentLength(msg.Headers); ok && n > limit {
			return a.startStreamLocked(ctx, outEnv, msg), true, nil
		}
		a.probing = true
		a.probeLimit = limit
		a.probeLens = nil
	}

	// Transition to collecting body. Envelope.Raw stays the HEADERS block;
	// the body's wire bytes go to rawBuf (U1).
	a.inflight = outEnv
	a.inflightMsg = msg
	a.phase = phaseCollectingBody
	return nil, false, nil
}

// bodyModeLocked consults the body-mode predicate for a head that opens a
// body. A classic (non-extended) CONNECT request carries tunnel bytes as
// its body and is always buffered, as before (R4).
func (a *aggregatorChannel) bodyModeLocked(env *envelope.Envelope, msg *envelope.HTTPMessage) layer.BodyMode {
	if a.opts.BodyMode == nil {
		return layer.Buffer()
	}
	if env.Direction == envelope.Send && msg.Method == "CONNECT" {
		return layer.Buffer()
	}
	return a.opts.BodyMode(env, msg)
}

// startStreamLocked emits outEnv with a BodyStream reading the rest of the
// stream (USK-1401). The source's read context derives from the Next that
// emitted the head; its Finish cancels it. Must hold a.mu.
func (a *aggregatorChannel) startStreamLocked(ctx context.Context, outEnv *envelope.Envelope, msg *envelope.HTTPMessage) *envelope.Envelope {
	sctx, cancel := context.WithCancel(ctx)
	src := &h2BodySource{
		inner:   a.inner,
		ctx:     sctx,
		cancel:  cancel,
		cb:      a.h2FrameCB,
		headCtx: outEnv.Context,
	}
	src.bs = envelope.NewBodyStream(src)
	msg.BodyStream = src.bs
	msg.Body = nil
	msg.BodyBuffer = nil
	a.stream = src
	a.phase = phaseStreamingBody
	a.recordEmittedLocked(outEnv)
	return outEnv
}

// streamFromProbeLocked turns a BufferUpTo probe that outgrew its limit
// into a streamed body: the head is emitted now, the probed DATA payloads
// are replayed at their recorded lengths, then pending (the event that took
// the probe over the limit), then the live stream. The probe's body buffer
// moves to the source; its raw capture is dropped (the replay reports the
// same bytes). Must hold a.mu.
func (a *aggregatorChannel) streamFromProbeLocked(ctx context.Context, pending *envelope.Envelope) *envelope.Envelope {
	out, msg := a.inflight, a.inflightMsg
	prefix, lens := a.bodyBuf, a.probeLens
	a.bodyBuf, a.bodyLen = nil, 0
	a.probing, a.probeLens = false, nil
	a.releaseRawLocked()
	a.inflight, a.inflightMsg = nil, nil
	a.startStreamLocked(ctx, out, msg)
	a.stream.prefixBuf = prefix
	a.stream.prefixLens = lens
	a.stream.pendingEv = pending
	return out
}

// isInformationalStatus reports whether code is a 1xx informational status
// per RFC 9110 §15.2. Mirror of http2.isInformationalStatus, kept private
// here so the aggregator does not depend on http2 internal helpers.
func isInformationalStatus(code int) bool {
	return code >= 100 && code < 200
}

// isExtendedConnectRequest reports whether the supplied HEADERS event is a
// Send-side RFC 8441 extended CONNECT request bootstrapping a non-HTTP
// protocol (websocket today; webtransport / etc. forward-compat). The
// discriminator is :method=CONNECT plus a non-empty :protocol pseudo-
// header (parsed into evt.ConnectProtocol by USK-764). USK-775 uses this
// to short-circuit the request HEADERS so the aggregator does not park
// in phaseCollectingBody waiting for an END_STREAM that the wire will
// never deliver — the stream stays open for the negotiated protocol's
// frames.
func isExtendedConnectRequest(env *envelope.Envelope, evt *http2.H2HeadersEvent) bool {
	if env == nil || evt == nil {
		return false
	}
	if env.Direction != envelope.Send {
		return false
	}
	return evt.Method == "CONNECT" && evt.ConnectProtocol != ""
}

// isSSEResponseHeaders reports whether the supplied HEADERS event is a
// Receive-side 2xx response whose Content-Type media type is
// text/event-stream. USK-888 uses this to short-circuit the response
// HEADERS so the aggregator emits the HTTPMessage immediately and does
// NOT enter phaseCollectingBody. The post-HEADERS DATA frames on this
// stream are routed to the SSE Layer by session.runUpgradeSSEOverH2 via
// http2.Layer.DetachStream.
//
// Status is constrained to 2xx because servers occasionally use 200, 201,
// 206 etc. for streamed responses and the wire-fidelity principle
// (CLAUDE.md MITM Principle #1) says the proxy reports what the server
// sent. The Content-Type token compare is case-insensitive and strips
// parameters (`;charset=utf-8`) before comparison.
func isSSEResponseHeaders(env *envelope.Envelope, evt *http2.H2HeadersEvent) bool {
	if env == nil || evt == nil {
		return false
	}
	if env.Direction != envelope.Receive {
		return false
	}
	if evt.Status < 200 || evt.Status >= 300 {
		return false
	}
	ct := ""
	for _, kv := range evt.Headers {
		if strings.EqualFold(kv.Name, "content-type") {
			ct = kv.Value
			break
		}
	}
	if ct == "" {
		return false
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.TrimSpace(ct)
	return strings.EqualFold(ct, "text/event-stream")
}

// absorbData consumes an H2DataEvent. Payload is appended to the in-flight
// BodyBuffer (lazily allocated, promoted to file at BodySpillThreshold).
// MaxBodySize enforcement happens here; exceeding the cap terminates the
// aggregator with a *layer.StreamError and RST_STREAMs the underlying
// stream.
//
// USK-897: when WithH2FrameRecordCallback is installed, fire the callback
// BEFORE the DATA payload reaches the body buffer. The callback observes
// the raw DATA frame envelope (one per H2DataEvent) so per-frame
// boundaries survive aggregator folding — closing the wire-fidelity gap
// on the aggregator path symmetrically with the USK-889 detach-path
// coverage. Ordering matters: CLAUDE.md MITM Principle 3 — wire-record
// fires first, body-buffer mutation second. The callback fires for every
// H2DataEvent (including empty END_STREAM frames) regardless of whether
// the payload length triggers the MaxBodySize gate; the wire envelope is
// always recorded.
func (a *aggregatorChannel) absorbData(ctx context.Context, env *envelope.Envelope, evt *http2.H2DataEvent) (*envelope.Envelope, bool, error) {
	if a.phase != phaseCollectingBody || a.inflight == nil {
		if len(evt.Payload) == 0 && evt.EndStream {
			// Defensive: an empty END_STREAM DATA with no prior HEADERS is
			// a protocol violation but can arrive as a peer stress test.
			// Surface as an error so the session terminates this stream.
			return nil, false, fmt.Errorf("httpaggregator: DATA without HEADERS (stream %s)", env.StreamID)
		}
		return nil, false, fmt.Errorf("httpaggregator: DATA in phase %d (stream %s)", a.phase, env.StreamID)
	}

	// USK-1401 R21: a BufferUpTo probe that this event would take over its
	// limit becomes a streamed body; the event is delivered by the source
	// (which fires its overlay row), so it is not absorbed here.
	if a.probing && a.bodyLen+int64(len(evt.Payload)) > a.probeLimit {
		return a.streamFromProbeLocked(ctx, env), true, nil
	}

	// USK-897: fire the per-H2DataEvent wire-record callback BEFORE any
	// body-buffer mutation. The envelope passed to the callback is a
	// fresh struct with a defensive copy of the DATA payload so the
	// callback may retain the slice across return without interfering
	// with the aggregator's own raw-bytes capture (rawBuf).
	if a.h2FrameCB != nil {
		a.h2FrameCB(buildH2FrameWireEnvelope(env, evt, &a.inflight.Context))
	}

	maxBody := a.effectiveMaxBody()
	if len(evt.Payload) > 0 {
		newLen := a.bodyLen + int64(len(evt.Payload))
		if maxBody > 0 && newLen > maxBody {
			return a.tripMaxBodyLocked(evt.Payload, maxBody)
		}
		if err := a.appendBodyLocked(evt.Payload); err != nil {
			a.terminateLocked(err)
			return nil, false, err
		}
		a.bodyLen = newLen
	}
	if a.probing {
		a.probeLens = append(a.probeLens, len(evt.Payload))
	}

	// Raw bytes recording (RFC-001 MITM wire fidelity: DATA payloads must be
	// recorded for analysts reconstructing the wire). U1: they go to the
	// raw capture buffer — spilled past body_spill_threshold and capped at
	// max_record_body_size — not to Envelope.Raw, so a large body is not
	// held twice in RAM.
	a.appendRawLocked(evt.Payload)

	if evt.EndStream {
		// Finalize body onto HTTPMessage: memory mode → msg.Body,
		// file mode → msg.BodyBuffer.
		a.finalizeBodyLocked()
		out := a.inflight
		a.recordEmittedLocked(out)
		a.resetLocked()
		return out, true, nil
	}

	return nil, false, nil
}

// tripMaxBodyLocked handles a DATA payload that takes the buffered body
// over maxBody. The message is finalized (emitOverMaxLocked) with the
// leading maxBody body bytes — the tripping payload split — the whole
// payload in the raw capture (wire-observed bytes are never trimmed) and
// AnomalyBodyTooLarge, and the aggregator terminates.
//
// On the response side (RoleClient, USK-1486) the underlying stream is
// reset with INTERNAL_ERROR and the message is emitted, so RecordStep
// records the Receive Flow; the next Next returns an internal
// *layer.StreamError. The client-facing aggregator withholds it (see
// withholdIncomplete in Send).
//
// On the request side (RoleServer, USK-1485) the request is never emitted:
// it is left pending for collect, which answers 413 and hands it to the
// refused-request callback after the mutex is released (refuse); Next
// returns *RequestBodyTooLargeError. Must hold a.mu.
func (a *aggregatorChannel) tripMaxBodyLocked(payload []byte, maxBody int64) (*envelope.Envelope, bool, error) {
	if a.role == RoleServer {
		head := a.inflight
		req := a.emitOverMaxLocked(payload, maxBody)
		tl := &RequestBodyTooLargeError{Max: maxBody}
		a.terminateLocked(tl)
		a.refusal = &pendingRefusal{req: req, head: head, err: tl}
		return nil, false, tl
	}
	se := &layer.StreamError{
		Code:   layer.ErrorInternalError,
		Reason: "http2: body exceeds max size",
	}
	out := a.emitOverMaxLocked(payload, maxBody)
	a.terminateLocked(se)
	if rstCh, ok := a.inner.(interface {
		MarkTerminatedWithRST(code uint32, err error)
	}); ok {
		rstCh.MarkTerminatedWithRST(http2.ErrCodeInternal, se)
	}
	if out == nil {
		return nil, false, se
	}
	return out, true, nil
}

// emitOverMaxLocked finalizes the in-flight message with the leading
// maxBody body bytes and the whole tripping payload in its raw capture
// (tripMaxBodyLocked). Returns nil — the caller then surfaces the error
// alone — if the body buffer write fails. Must hold a.mu.
func (a *aggregatorChannel) emitOverMaxLocked(payload []byte, maxBody int64) *envelope.Envelope {
	if keep := maxBody - a.bodyLen; keep > 0 {
		if err := a.appendBodyLocked(payload[:keep]); err != nil {
			slog.Debug("httpaggregator: keeping the leading body bytes of an over-max message failed",
				"stream_id", a.inflight.StreamID, "err", err)
			return nil
		}
		a.bodyLen = maxBody
	}
	a.appendRawLocked(payload)
	a.inflightMsg.Anomalies = append(a.inflightMsg.Anomalies, envelope.Anomaly{
		Type:   envelope.AnomalyBodyTooLarge,
		Detail: fmt.Sprintf("max_body_size=%d", maxBody),
	})
	// The body and raw capture move to the emitted envelope.
	a.finalizeBodyLocked()
	out := a.inflight
	a.recordEmittedLocked(out)
	a.resetLocked()
	return out
}

// absorbTrailers consumes an H2TrailersEvent. The trailers are attached to
// the in-flight HTTPMessage and the aggregated envelope is emitted
// (trailer HEADERS always carries END_STREAM per RFC 9113 §8.1).
func (a *aggregatorChannel) absorbTrailers(env *envelope.Envelope, evt *http2.H2TrailersEvent) (*envelope.Envelope, bool, error) {
	if a.phase != phaseCollectingBody || a.inflight == nil {
		return nil, false, fmt.Errorf("httpaggregator: Trailers in phase %d (stream %s)", a.phase, env.StreamID)
	}

	if len(evt.Trailers) > 0 {
		a.inflightMsg.Trailers = cloneKVs(evt.Trailers)
	}
	if len(evt.Anomalies) > 0 {
		a.inflightMsg.Anomalies = append(a.inflightMsg.Anomalies, cloneAnomalies(evt.Anomalies)...)
	}
	a.appendRawLocked(env.Raw)
	a.finalizeBodyLocked()
	out := a.inflight
	a.recordEmittedLocked(out)
	a.resetLocked()
	return out, true, nil
}

// effectiveMaxBody returns the aggregator's MaxBodySize, falling back to
// the package default.
func (a *aggregatorChannel) effectiveMaxBody() int64 {
	if a.opts.MaxBodySize > 0 {
		return a.opts.MaxBodySize
	}
	return config.MaxBodySize
}

// effectiveSpillThreshold returns the aggregator's BodySpillThreshold,
// falling back to the package default.
func (a *aggregatorChannel) effectiveSpillThreshold() int64 {
	if a.opts.BodySpillThreshold > 0 {
		return a.opts.BodySpillThreshold
	}
	return config.DefaultBodySpillThreshold
}

// appendBodyLocked appends payload to the aggregator's BodyBuffer (lazily
// allocated, promoted to file once cumulative size exceeds the spill
// threshold). Must hold a.mu.
func (a *aggregatorChannel) appendBodyLocked(payload []byte) error {
	if a.bodyBuf == nil {
		a.bodyBuf = bodybuf.NewMemory(nil)
	}
	if _, werr := a.bodyBuf.Write(payload); werr != nil {
		if errors.Is(werr, bodybuf.ErrMaxSizeExceeded) {
			_ = a.bodyBuf.Release()
			a.bodyBuf = nil
			return &layer.StreamError{
				Code:   layer.ErrorInternalError,
				Reason: "http2: body exceeds max size",
			}
		}
		return fmt.Errorf("httpaggregator: body write: %w", werr)
	}
	// Promote to file-backed once memory size crosses the threshold.
	if !a.bodyBuf.IsFileBacked() && a.bodyBuf.Len() > a.effectiveSpillThreshold() {
		if perr := a.bodyBuf.PromoteToFile(a.opts.BodySpillDir, config.BodySpillPrefix, a.effectiveMaxBody()); perr != nil {
			slog.Warn("httpaggregator: promote body to file failed; staying in memory",
				"stream_id", a.inflight.StreamID, "err", perr)
		}
	}
	return nil
}

// finalizeBodyLocked projects the accumulated BodyBuffer onto the
// inflight HTTPMessage per the standard contract (empty → nil, memory →
// Body, file → BodyBuffer). Must hold a.mu.
func (a *aggregatorChannel) finalizeBodyLocked() {
	a.finalizeRawLocked()
	msg := a.inflightMsg
	if a.bodyBuf == nil {
		msg.Body = nil
		msg.BodyBuffer = nil
		return
	}
	if a.bodyBuf.Len() == 0 {
		_ = a.bodyBuf.Release()
		a.bodyBuf = nil
		msg.Body = nil
		msg.BodyBuffer = nil
		return
	}
	if a.bodyBuf.IsFileBacked() {
		msg.Body = nil
		msg.BodyBuffer = a.bodyBuf
		a.bodyBuf = nil
		return
	}
	// Memory-backed: materialize onto msg.Body (HTTP/1.x parity for small
	// bodies — downstream Pipeline Steps use the familiar []byte shape).
	b, err := a.bodyBuf.Bytes(context.Background())
	if err != nil {
		msg.Body = nil
		msg.BodyBuffer = a.bodyBuf
		a.bodyBuf = nil
		return
	}
	_ = a.bodyBuf.Release()
	a.bodyBuf = nil
	msg.Body = b
	msg.BodyBuffer = nil
}

// resetLocked returns the aggregator to phaseIdle for the next message.
// Must hold a.mu.
func (a *aggregatorChannel) resetLocked() {
	a.phase = phaseIdle
	a.inflight = nil
	a.inflightMsg = nil
	a.bodyBuf = nil
	a.bodyLen = 0
	a.probing = false
	a.probeLens = nil
	a.releaseRawLocked()
}

// rawCap is the raw capture bound (max_record_body_size).
func (a *aggregatorChannel) rawCap() int64 {
	if a.opts.MaxRecordBodySize > 0 {
		return a.opts.MaxRecordBodySize
	}
	return config.MaxBodySize
}

// appendRawLocked adds wire bytes of the in-flight body to the raw capture
// (U1): memory up to body_spill_threshold, then a spill file; at most rawCap
// bytes are kept (the leading ones) and a cut is remembered for
// AnomalyRawBodyTruncated. Forwarding never depends on it. Must hold a.mu.
func (a *aggregatorChannel) appendRawLocked(p []byte) {
	if a.rawCut || len(p) == 0 {
		return
	}
	room := a.rawCap() - a.rawLen
	if int64(len(p)) > room {
		if room < 0 {
			room = 0
		}
		p = p[:room]
		a.rawCut = true
	}
	if len(p) == 0 {
		return
	}
	if a.rawBuf == nil {
		a.rawBuf = bodybuf.NewMemory(nil)
	}
	if _, err := a.rawBuf.Write(p); err != nil {
		slog.Warn("httpaggregator: raw body capture write failed; recording is cut here",
			"stream_id", a.inner.StreamID(), "err", err)
		a.rawCut = true
		return
	}
	a.rawLen += int64(len(p))
	if !a.rawBuf.IsFileBacked() && a.rawBuf.Len() > a.effectiveSpillThreshold() {
		if err := a.rawBuf.PromoteToFile(a.opts.BodySpillDir, config.BodySpillPrefix, 0); err != nil {
			slog.Warn("httpaggregator: promote raw body capture to file failed; staying in memory",
				"stream_id", a.inner.StreamID(), "err", err)
		}
	}
}

// finalizeRawLocked moves the raw capture onto the in-flight envelope as
// Envelope.RawBuffer (the Layer-owned reference the session backstop
// releases) and marks a capture cut. Must hold a.mu.
func (a *aggregatorChannel) finalizeRawLocked() {
	if a.rawBuf != nil {
		if a.rawBuf.Len() > 0 && a.inflight != nil {
			a.inflight.RawBuffer = a.rawBuf
		} else {
			_ = a.rawBuf.Release()
		}
		a.rawBuf = nil
	}
	if a.rawCut && a.inflightMsg != nil {
		a.inflightMsg.Anomalies = append(a.inflightMsg.Anomalies, envelope.Anomaly{
			Type:   envelope.AnomalyRawBodyTruncated,
			Detail: fmt.Sprintf("RawBody capped at %d bytes", a.rawCap()),
		})
	}
	a.rawLen, a.rawCut = 0, false
}

// releaseRawLocked drops an unfinished raw capture. Must hold a.mu.
func (a *aggregatorChannel) releaseRawLocked() {
	if a.rawBuf != nil {
		_ = a.rawBuf.Release()
		a.rawBuf = nil
	}
	a.rawLen, a.rawCut = 0, false
}

// terminateLocked transitions to phaseTerminated with err as the terminal
// error. Subsequent Next calls return err.
func (a *aggregatorChannel) terminateLocked(err error) {
	a.phase = phaseTerminated
	a.termErr = err
	if a.bodyBuf != nil {
		_ = a.bodyBuf.Release()
		a.bodyBuf = nil
	}
	a.releaseRawLocked()
	a.probing, a.probeLens = false, nil
	a.inflight = nil
	a.inflightMsg = nil
}

// flowIDOr returns id if non-empty, otherwise a fresh UUID.
func flowIDOr(id string) string {
	if id != "" {
		return id
	}
	return uuid.New().String()
}

// cloneKVs returns a deep copy of a KeyValue slice.
func cloneKVs(in []envelope.KeyValue) []envelope.KeyValue {
	if in == nil {
		return nil
	}
	out := make([]envelope.KeyValue, len(in))
	copy(out, in)
	return out
}

// cloneAnomalies returns a deep copy of an Anomaly slice.
func cloneAnomalies(in []envelope.Anomaly) []envelope.Anomaly {
	if in == nil {
		return nil
	}
	out := make([]envelope.Anomaly, len(in))
	copy(out, in)
	return out
}

// cloneBytes returns a copy of b, or nil if b is nil.
func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// buildH2FrameWireEnvelope constructs the per-H2DataEvent wire-record
// envelope dispatched to the WithH2FrameRecordCallback consumer (USK-897).
//
// The returned envelope mirrors the USK-889 detach-path frame envelope
// shape so the same record-only Pipeline + WireLevel discriminator
// (flow.WireLevelH2Frame) apply to both producers:
//
//   - Protocol  = envelope.ProtocolHTTP (per the H2DataEvent provenance)
//   - StreamID  = the inner envelope's StreamID (the lower-layer view)
//   - Direction = the inner envelope's Direction (Send / Receive)
//   - Sequence  = the inner envelope's Sequence (the orchestrator
//     rewrites this to a per-direction counter scoped to
//     (sessionStreamID, WireLevel=h2-frame) before
//     dispatching to the record-only Pipeline)
//   - Raw       = a defensive copy of the DATA payload bytes (no 9-byte
//     frame header — same fidelity as the H2DataEvent
//     envelope Raw and the USK-889 detach-path envelope)
//   - Message   = nil (DATA frame wire envelopes have no L7 structured
//     view by design — the matching HTTPMessage envelope
//     queued AFTER full aggregation already provides one)
//   - Context   = the inner envelope's Context (carries ConnID /
//     TargetHost / TLS / ClientAddr / ReceivedAt; the callback
//     expects to stamp WireLevel before forwarding), plus the
//     stream's request-head fields (RequestMethod / RequestPath /
//     RequestRawQuery / RequestAuthority) copied from headCtx —
//     the in-flight message's Context, stamped from the HEADERS
//     frame in absorbHeaders. USK-1199: the first overlay reaches
//     RecordStep before the semantic HTTPMessage and decides the
//     stream's capture_scope outcome, so it must expose the same
//     wire-observed request head the semantic envelope does. Only
//     Context is touched; Raw / Message / WireLevel stay as is.
//
// The defensive copy keeps the callback contract simple — consumers may
// retain the Raw slice without coordinating with the aggregator's
// raw-bytes capture (rawBuf, surfaced as Envelope.RawBuffer). The cost is one allocation per DATA frame; for gRPC over
// h2 this matches USK-896's grpc LPM wire-record allocation profile.
func buildH2FrameWireEnvelope(env *envelope.Envelope, evt *http2.H2DataEvent, headCtx *envelope.EnvelopeContext) *envelope.Envelope {
	ctx := env.Context
	if headCtx != nil {
		ctx.RequestMethod = headCtx.RequestMethod
		ctx.RequestPath = headCtx.RequestPath
		ctx.RequestRawQuery = headCtx.RequestRawQuery
		ctx.RequestAuthority = headCtx.RequestAuthority
	}
	return &envelope.Envelope{
		StreamID:  env.StreamID,
		Sequence:  env.Sequence,
		Direction: env.Direction,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       cloneBytes(evt.Payload),
		// Message intentionally nil — DATA frame wire envelopes have no
		// L7 structured view; the matching HTTPMessage envelope queued
		// AFTER full aggregation provides one. The session helper
		// stamping flow.WireLevelH2Frame on Context.WireLevel is the
		// authoritative discriminator the record path keys on.
		Context: ctx,
	}
}
