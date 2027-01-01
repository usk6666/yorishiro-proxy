package httpaggregator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// connectionSpecificHeadersInSend returns the verbatim wire-names of any
// RFC 7540 §8.1.2.2 / RFC 9113 §8.2.2 connection-specific headers in
// headers, plus any non-"trailers" `te` values. The result mirrors the
// list produced by the h2 wire encoder's strip path so the anomaly Detail
// reflects exactly what the encoder dropped. Order is preserved.
func connectionSpecificHeadersInSend(headers []envelope.KeyValue) []string {
	var out []string
	for _, kv := range headers {
		if http2.IsConnectionSpecificHeader(kv.Name) {
			out = append(out, kv.Name)
			continue
		}
		if strings.EqualFold(kv.Name, "te") && !http2.TEAllowedValue(kv.Value) {
			out = append(out, "te: "+kv.Value)
		}
	}
	return out
}

// sendChunkSize bounds the in-memory chunk size when emitting a large
// BodyBuffer body as DATA events. The Layer's writer further splits these
// at MAX_FRAME_SIZE, so this value is mostly a convenience for streaming
// file-backed readers without materializing the entire body into memory.
const sendChunkSize = 64 * 1024

// Send decomposes the aggregated HTTPMessage envelope into events and
// dispatches them sequentially on the underlying Channel: first an
// H2HeadersEvent, then H2DataEvent (optionally), then H2TrailersEvent
// (optionally). EndStream placement follows RFC 9113 §8.1 (trailers carry
// END_STREAM when present, else the last DATA, else the HEADERS event).
//
// 1xx informational responses (RFC 9110 §15.2: 100 Continue, 102 Processing,
// 103 Early Hints) are emitted as bodyless HEADERS but MUST NOT carry
// END_STREAM — the actual final response follows on the same stream.
// Sending END_STREAM on a 1xx pushes the stream into half-closed (remote)
// from the peer's view, so the subsequent final response HEADERS is
// rejected as a STREAM_CLOSED stream error (observed against Vercel-hosted
// origins emitting 103 Early Hints; symptom: page never paints).
//
// Envelope.Raw is never written: an h2 HTTPMessage's Raw is unframed HPACK
// fragments + DATA payloads against the source connection's dynamic table
// (RFC-001 §9.3 D4 h2 policy; see RawWinsSupported). The Pipeline refuses a
// plugin msg["raw"] on this route before RecordStep; a raw-authoritative
// envelope that still arrives here is logged (warnRawWinsIgnored) and
// rendered from its Message.
//
// TODO(USK-637 follow-up / USK-617 perf): Opaque zero-copy fast path
// dropped for N6.7 — Send always re-encodes via the event path. Restore
// if profiling warrants.
func (a *aggregatorChannel) Send(ctx context.Context, env *envelope.Envelope) error {
	msg, ok := env.Message.(*envelope.HTTPMessage)
	if !ok {
		return fmt.Errorf("httpaggregator: Send requires *HTTPMessage, got %T", env.Message)
	}
	if withholdIncomplete(ctx, env, msg) {
		return nil
	}
	if msg.BodyStream != nil {
		// USK-1401: Send owns a streamed body from here and closes it on
		// every exit (a no-op once it ended), so its producer is released
		// even when the HEADERS write fails.
		defer msg.BodyStream.Close()
	}
	warnRawWinsIgnored(ctx, env)

	// USK-833: capture the paired request line on the upstream-side
	// aggregator (RoleClient.Send transports the Send-direction request
	// envelope) so the matching Receive-direction response Next() emits with
	// EnvelopeContext.RequestPath populated. Without this, the upstream-side
	// aggregator's pairedRequestPath would remain empty (it never sees the
	// Send envelope via Next()), and direction:"both" rules would skip
	// path/method checks on the response side via the knowable=false path
	// in effectivePathAndMethod.
	if env.Direction == envelope.Send {
		a.capturePairedRequest(msg)
	}

	hasBody := len(msg.Body) > 0 || msg.BodyBuffer != nil || msg.BodyStream != nil
	// A streamed body's trailers come from the stream itself.
	hasTrailers := len(msg.Trailers) > 0 && msg.BodyStream == nil
	isInformational := isInformationalStatus(msg.Status)

	endStream := !isInformational && !hasBody && !hasTrailers
	endStream = a.applyTunnelExchangeOnSend(env, msg, endStream)

	// USK-840: RFC 7540 §8.1.2.2 / RFC 9113 §8.2.2 connection-specific
	// headers (and non-"trailers" `te` values) are stripped by the wire
	// encoder before HPACK-encoding because peers reject HEADERS frames
	// that carry these names with a PROTOCOL_ERROR. The strip itself is
	// unconditional. Surface the diagnostic on the HTTPMessage so analysts
	// can see which headers the producer attempted to emit — mirrors the
	// receive-side H2ConnectionSpecificHeader anomaly attached by the
	// assembler. Anomalies live on HTTPMessage (RFC-001 §3.1), so the
	// aggregator (which owns the HTTPMessage envelope on Send) is the
	// natural attachment point — the inner h2 channel only sees event
	// envelopes.
	noteStrippedHeaders(msg)

	// 1. HEADERS event.
	hdrEvt := &http2.H2HeadersEvent{
		Method:          msg.Method,
		Scheme:          msg.Scheme,
		Authority:       msg.Authority,
		Path:            msg.Path,
		RawQuery:        msg.RawQuery,
		ConnectProtocol: msg.ConnectProtocol,
		PseudoOrder:     msg.PseudoHeaderOrder,
		Status:          msg.Status,
		StatusReason:    msg.StatusReason,
		Headers:         cloneKVs(msg.Headers),
		EndStream:       endStream,
	}
	hdrEnv := &envelope.Envelope{
		StreamID:  env.StreamID,
		FlowID:    env.FlowID,
		Sequence:  env.Sequence,
		Direction: env.Direction,
		Protocol:  envelope.ProtocolHTTP,
		Message:   hdrEvt,
		Context:   env.Context,
	}
	if err := a.inner.Send(ctx, hdrEnv); err != nil {
		return err
	}
	if endStream {
		a.noteSentEnd(env, msg)
	}

	// 2'. A streamed body (USK-1401): forwarded event by event; its end
	// (END_STREAM or trailers) comes from the stream.
	if msg.BodyStream != nil {
		ended, err := a.sendStreamedBody(ctx, env, msg.BodyStream)
		if err != nil {
			return err
		}
		if ended {
			a.noteSentEnd(env, msg)
		}
		return nil
	}
	return a.sendBodyAndTrailers(ctx, env, msg, hasBody, hasTrailers)
}

// withholdIncomplete reports whether Send must write nothing for env: a
// buffered response the upstream did not complete — cut before END_STREAM
// (AnomalyTruncatedBody, USK-1424) or over max_body_size, of which only the
// leading bytes were read (AnomalyBodyTooLarge, USK-1486). The proxy never
// synthesizes a response the upstream did not complete, and on HTTP/2 a
// body cannot be ended short without looking complete. The upstream's next
// Next returns the terminal error, and the session's teardown resets this
// stream (the upstream's code for a reset, CANCEL otherwise). Send returns
// nil, not an error: an error would replace that upstream error as the
// session's outcome.
//
// Invariant: whoever produces a buffered Receive message carrying either
// anomaly must make its next Next return a terminal error, so the session
// resets this client stream. Today emitTruncated and tripMaxBodyLocked
// (phaseTerminated with termErr), the HTTP/1.x upstream Channel
// (receiveEnding: postFinalErr), and gRPC-Web's carryTruncatedBody (the
// inner aggregator's terminal error follows; gRPC-Web drops an over-max
// response itself) all do. A path that forwarded such a message without
// that error would leave the client stream with neither a response nor
// RST_STREAM until a timeout.
func withholdIncomplete(ctx context.Context, env *envelope.Envelope, msg *envelope.HTTPMessage) bool {
	if env.Direction != envelope.Receive || msg.BodyStream != nil || !hasIncompleteBody(msg.Anomalies) {
		return false
	}
	slog.DebugContext(ctx, "httpaggregator: incomplete buffered response withheld from the client",
		"stream_id", env.StreamID, "status", msg.Status)
	return true
}

// noteStrippedHeaders records, as an H2ConnectionSpecificHeaderStrippedOnSend
// anomaly on msg, the connection-specific headers the wire encoder drops.
func noteStrippedHeaders(msg *envelope.HTTPMessage) {
	if stripped := connectionSpecificHeadersInSend(msg.Headers); len(stripped) > 0 {
		msg.Anomalies = append(msg.Anomalies, envelope.Anomaly{
			Type:   envelope.H2ConnectionSpecificHeaderStrippedOnSend,
			Detail: strings.Join(stripped, ", "),
		})
	}
}

// capturePairedRequest records the request line a RoleClient aggregator
// sends so the matching response carries it (USK-833 / USK-1199).
func (a *aggregatorChannel) capturePairedRequest(msg *envelope.HTTPMessage) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pairedRequestPath = msg.Path
	a.pairedRequestMethod = msg.Method
	a.pairedRequestRawQuery = msg.RawQuery
	a.pairedRequestAuthority = msg.Authority
}

// sendBodyAndTrailers sends a buffered body as DATA event(s) (2.) and the
// trailers (3.) after the HEADERS.
func (a *aggregatorChannel) sendBodyAndTrailers(ctx context.Context, env *envelope.Envelope, msg *envelope.HTTPMessage, hasBody, hasTrailers bool) error {
	// 2. DATA event(s).
	if hasBody {
		if err := a.sendBody(ctx, env, msg, !hasTrailers); err != nil {
			return err
		}
	}

	// 3. TRAILERS event.
	if hasTrailers {
		tEvt := &http2.H2TrailersEvent{
			Trailers: cloneKVs(msg.Trailers),
		}
		if err := a.inner.Send(ctx, eventEnvelope(env, tEvt)); err != nil {
			return err
		}
	}
	if hasBody || hasTrailers {
		a.noteSentEnd(env, msg)
	}
	return nil
}

// noteSentEnd records that Send put END_STREAM on a final response, which
// ends the exchange from the client's view (U2: see noErrorResetApplies).
func (a *aggregatorChannel) noteSentEnd(env *envelope.Envelope, msg *envelope.HTTPMessage) {
	if env.Direction == envelope.Receive && !isInformationalStatus(msg.Status) {
		a.responseEnded.Store(true)
	}
}

// eventEnvelope wraps an h2 event with env's identity for the inner Send.
func eventEnvelope(env *envelope.Envelope, m envelope.Message) *envelope.Envelope {
	return &envelope.Envelope{
		StreamID:  env.StreamID,
		FlowID:    env.FlowID,
		Sequence:  env.Sequence,
		Direction: env.Direction,
		Protocol:  envelope.ProtocolHTTP,
		Message:   m,
		Context:   env.Context,
	}
}

// sendStreamedBody forwards a streamed body after its HEADERS (USK-1401
// R8). For a body another aggregator produced, every event its source pulls
// from the producing stream is forwarded as it is read: one DATA event per
// DATA frame received (the writer splits only at the peer's
// MAX_FRAME_SIZE / window, never coalesces), END_STREAM as received, and
// trailers after the last DATA. ended reports that the body ended with
// END_STREAM sent.
//
// A producer-side end before END_STREAM (the producing peer reset the
// stream or its connection dropped) ends the body, not the Send: the DATA
// received was forwarded, no END_STREAM is sent, and Send returns nil. The
// producing aggregator's next Next reports the error, so the session resets
// this stream with the producer's code (R13 / R14). A forward error or a
// cancellation is returned.
//
// An upstream that reset the request stream with RST_STREAM(NO_ERROR)
// (USK-1423) stops the forwarding: the error matches
// layer.ErrUpstreamStoppedReadingBody, which ends only the request
// direction, and Send's deferred Close ends the client's body unread. The
// chunk whose forward saw the reset was read and stays recorded.
func (a *aggregatorChannel) sendStreamedBody(ctx context.Context, env *envelope.Envelope, bs *envelope.BodyStream) (ended bool, err error) {
	src, ok := bs.Source().(*h2BodySource)
	if !ok {
		return a.sendForeignStream(ctx, env, bs)
	}
	src.forwardTo(func(m envelope.Message) error {
		err := a.inner.Send(ctx, eventEnvelope(env, m))
		if a.upstreamStoppedReading(env) {
			return layer.ErrUpstreamStoppedReadingBody
		}
		return err
	})
	buf := make([]byte, streamReadBufSize)
	for {
		_, rerr := bs.Read(buf)
		if ferr := src.forwardErr(); ferr != nil {
			return false, fmt.Errorf("httpaggregator: forward streamed body: %w", ferr)
		}
		if rerr == nil {
			continue
		}
		if errors.Is(rerr, io.EOF) {
			return true, nil
		}
		if res, _ := bs.Result(); res.Truncated {
			return false, nil
		}
		return false, fmt.Errorf("httpaggregator: read streamed body: %w", rerr)
	}
}

// upstreamStoppedReading reports whether the upstream reset the stream of
// the request body being forwarded with RST_STREAM(NO_ERROR) (USK-1423):
// RFC 9113 §8.1's "stop sending the request body, without error", sent
// after an early final response such as a 413. The h2 Layer completes the
// Sends that follow with nil and writes nothing, so without this check the
// rest of the client's upload would be read only to be dropped. Scoped to
// a request forwarded upstream (RoleClient, Send); an inner Channel without
// PeerResetNoError keeps forwarding.
func (a *aggregatorChannel) upstreamStoppedReading(env *envelope.Envelope) bool {
	if a.role != RoleClient || env.Direction != envelope.Send {
		return false
	}
	pr, ok := a.inner.(interface{ PeerResetNoError() bool })
	return ok && pr.PeerResetNoError()
}

// sendForeignStream sends a BodyStream another protocol produced (R23; no
// live path pairs one with HTTP/2 today). Its wire bytes are not HTTP/2, so
// it is re-framed semantically: one DATA event per Read (never collected
// into larger chunks), Envelope.Raw never written, the BodyResult's
// trailers after the last DATA, else an empty END_STREAM DATA.
func (a *aggregatorChannel) sendForeignStream(ctx context.Context, env *envelope.Envelope, bs *envelope.BodyStream) (bool, error) {
	buf := make([]byte, streamReadBufSize)
	for {
		n, rerr := bs.Read(buf)
		if n > 0 {
			payload := append([]byte(nil), buf[:n]...)
			if err := a.inner.Send(ctx, eventEnvelope(env, &http2.H2DataEvent{Payload: payload})); err != nil {
				return false, err
			}
		}
		if rerr == nil {
			continue
		}
		if !errors.Is(rerr, io.EOF) {
			if res, _ := bs.Result(); res.Truncated {
				return false, nil
			}
			return false, fmt.Errorf("httpaggregator: read streamed body: %w", rerr)
		}
		res, _ := bs.Result()
		if len(res.Trailers) > 0 {
			return true, a.inner.Send(ctx, eventEnvelope(env, &http2.H2TrailersEvent{Trailers: cloneKVs(res.Trailers)}))
		}
		return true, a.inner.Send(ctx, eventEnvelope(env, &http2.H2DataEvent{EndStream: true}))
	}
}

// sendBody emits the body as one or more H2DataEvent envelopes. The final
// DATA event carries END_STREAM iff endStreamOnFinal is true (i.e., no
// trailers follow).
func (a *aggregatorChannel) sendBody(ctx context.Context, env *envelope.Envelope, msg *envelope.HTTPMessage, endStreamOnFinal bool) error {
	// Fast path: memory-resident body.
	if msg.Body != nil {
		return a.sendDataEventForBytes(ctx, env, msg.Body, endStreamOnFinal)
	}

	// Disk-backed BodyBuffer: stream through its Reader in chunks.
	if msg.BodyBuffer != nil {
		r, rerr := msg.BodyBuffer.Reader()
		if rerr != nil {
			return fmt.Errorf("httpaggregator: open body buffer reader: %w", rerr)
		}
		defer r.Close()
		return a.streamBodyFromReader(ctx, env, r, endStreamOnFinal)
	}

	return nil
}

// sendDataEventForBytes wraps payload in a single H2DataEvent envelope and
// sends it. The Layer's writer is responsible for splitting at
// MAX_FRAME_SIZE; the aggregator does not need to fragment here.
func (a *aggregatorChannel) sendDataEventForBytes(ctx context.Context, env *envelope.Envelope, payload []byte, endStream bool) error {
	evt := &http2.H2DataEvent{
		Payload:   payload,
		EndStream: endStream,
	}
	dEnv := &envelope.Envelope{
		StreamID:  env.StreamID,
		FlowID:    env.FlowID,
		Sequence:  env.Sequence,
		Direction: env.Direction,
		Protocol:  envelope.ProtocolHTTP,
		Message:   evt,
		Context:   env.Context,
	}
	return a.inner.Send(ctx, dEnv)
}

// streamBodyFromReader reads from r in sendChunkSize chunks and emits
// H2DataEvent envelopes for each. The final event carries END_STREAM iff
// endStreamOnFinal is true and EOF is reached.
func (a *aggregatorChannel) streamBodyFromReader(ctx context.Context, env *envelope.Envelope, r io.Reader, endStreamOnFinal bool) error {
	buf := make([]byte, sendChunkSize)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, rerr := io.ReadFull(r, buf)
		eof := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if !eof && rerr != nil {
			return fmt.Errorf("httpaggregator: read body: %w", rerr)
		}

		if n == 0 {
			if eof && endStreamOnFinal {
				// Emit empty END_STREAM DATA to close the stream.
				return a.sendDataEventForBytes(ctx, env, nil, true)
			}
			return nil
		}

		chunk := buf[:n]
		endStream := eof && endStreamOnFinal
		if err := a.sendDataEventForBytes(ctx, env, append([]byte(nil), chunk...), endStream); err != nil {
			return err
		}
		if eof {
			return nil
		}
	}
}

// applyTunnelExchangeOnSend updates aggregator state for an extended
// CONNECT exchange and returns the END_STREAM flag the HEADERS event
// should carry. USK-775 / RFC 8441: neither the request HEADERS nor the
// matching 2xx response HEADERS may close the stream; the post-swap
// wrapper (ws.Layer) drives the wire afterwards.
//
//   - Send-side request (Direction=Send, :method=CONNECT, :protocol set):
//     mark the stream tunnelled.
//   - Send-side response (Direction=Receive, 2xx) on a tunnelled stream:
//     latch tunnelExchangeDone so subsequent Next() calls park rather
//     than try to absorb the post-swap DATA frames.
//
// USK-888 extends this for SSE-over-h2: a Send of a Receive-direction 2xx
// HTTPMessage whose Content-Type media type is text/event-stream MUST
// emit HEADERS without END_STREAM because the server-to-client DATA frames
// (the SSE event bytes) follow on the same stream. The post-swap
// runUpgradeSSEOverH2 orchestrator writes the event bytes via
// http2.Layer.DetachStream's writer.
//
// In either tunnelled-bootstrap case the returned END_STREAM is forced
// false so the stream stays open for the negotiated protocol's frames.
func (a *aggregatorChannel) applyTunnelExchangeOnSend(env *envelope.Envelope, msg *envelope.HTTPMessage, endStream bool) bool {
	classification := classifyTunnelExchangeOnSend(env, msg)
	a.mu.Lock()
	if !a.tunnelled && classification.isExtCONNECT {
		a.tunnelled = true
	}
	tunnelled := a.tunnelled
	if (tunnelled && classification.isTunnelAccept) || classification.isSSEAccept {
		a.tunnelExchangeDone = true
	}
	a.mu.Unlock()

	if !endStream {
		return endStream
	}
	if classification.isSSEAccept {
		return false
	}
	if tunnelled && (classification.isExtCONNECT || classification.isTunnelAccept) {
		return false
	}
	return endStream
}

// sendClassification captures the trigger predicates evaluated against the
// outgoing envelope for the tunnel/SSE Send-side state machine. Computed
// before lock acquisition to keep the critical section small.
type sendClassification struct {
	isExtCONNECT   bool
	isTunnelAccept bool
	isSSEAccept    bool
}

// classifyTunnelExchangeOnSend evaluates the Send-side predicates that
// drive applyTunnelExchangeOnSend without touching aggregator state.
// USK-888 introduces isSSEAccept; the existing isExtCONNECT /
// isTunnelAccept rules are unchanged.
func classifyTunnelExchangeOnSend(env *envelope.Envelope, msg *envelope.HTTPMessage) sendClassification {
	isReceive2xx := env.Direction == envelope.Receive && msg.Status >= 200 && msg.Status < 300
	return sendClassification{
		isExtCONNECT:   msg.Method == "CONNECT" && msg.ConnectProtocol != "" && env.Direction == envelope.Send,
		isTunnelAccept: isReceive2xx,
		isSSEAccept:    isReceive2xx && hasSSEContentType(msg.Headers),
	}
}

// hasSSEContentType reports whether the supplied headers slice carries a
// Content-Type media type of text/event-stream (case-insensitive token
// match; parameters are ignored). Helper for applyTunnelExchangeOnSend
// USK-888. Lossless wrt header order/casing — read-only.
func hasSSEContentType(headers []envelope.KeyValue) bool {
	for _, kv := range headers {
		if !strings.EqualFold(kv.Name, "content-type") {
			continue
		}
		ct := kv.Value
		if i := strings.IndexByte(ct, ';'); i >= 0 {
			ct = ct[:i]
		}
		ct = strings.TrimSpace(ct)
		if strings.EqualFold(ct, "text/event-stream") {
			return true
		}
	}
	return false
}

// hasIncompleteBody reports whether anomalies mark the body truncated or
// cut at max_body_size.
func hasIncompleteBody(anomalies []envelope.Anomaly) bool {
	for _, a := range anomalies {
		if a.Type == envelope.AnomalyTruncatedBody || a.Type == envelope.AnomalyBodyTooLarge {
			return true
		}
	}
	return false
}
