package http2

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

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// queuedEvent is one received event waiting in a channel's receive queue.
// credit is the stream flow-control credit the event carries — its DATA
// payload length, 0 for header blocks — returned to the peer once the
// consumer has taken the event (USK-1399). hdrBytes is what a header block
// is charged against the queued header-block budget (headerBlockCharge);
// 0 for DATA.
type queuedEvent struct {
	env      *envelope.Envelope
	credit   uint32
	hdrBytes uint64
}

// pushResult is the outcome of channel.push.
type pushResult uint8

const (
	// pushQueued: the event was appended.
	pushQueued pushResult = iota
	// pushDropped: the receive side is closed; the event is unreachable.
	pushDropped
	// pushOverflow: the queue already holds the per-stream event cap.
	pushOverflow
	// pushHeaderOverflow: the header block would take the queued
	// header-block bytes past the per-stream budget.
	pushHeaderOverflow
)

// channel implements layer.Channel for one HTTP/2 stream, using the
// event-granular envelope shape (H2HeadersEvent / H2DataEvent /
// H2TrailersEvent). Aggregation into HTTPMessage is the responsibility of
// an upper-layer wrapper (see internal/layer/httpaggregator) or a
// per-protocol adapter (e.g., GRPCLayer).
type channel struct {
	layer    *Layer
	streamID string // UUID-based identifier returned by StreamID()
	// h2Stream is the HTTP/2 stream identifier.
	//
	// For client-initiated channels (created via Layer.OpenStream) the
	// id is allocated lazily, on the first sendHeadersEvent, under l.mu
	// — this guarantees id order matches enqueue order on the writer
	// queue, satisfying RFC 9113 §5.1.1 wire-order without the chained
	// HEADERS-order gate that USK-739 introduced (USK-740). Until the
	// first Send, h2Stream reads as 0; Close() and MarkTerminatedWithRST
	// guard h2Stream == 0 to avoid emitting RST_STREAM on a stream the
	// peer has never seen (RFC 9113 §5.4.2 forbids RST on idle streams).
	//
	// For peer-initiated channels (server-role: client HEADERS arrives)
	// the id is set at construction time from the frame and never
	// mutates.
	//
	// Stored as atomic.Uint32 so the id-allocating Send path and any
	// concurrent reader (tests, aggregator inspection paths) cannot race.
	h2Stream atomic.Uint32

	// Receive queue (USK-1399, RFC-001 §9.1 point 3). The reader goroutine
	// appends with push, which never blocks, so a consumer that stops
	// reading one stream cannot stall the connection's other streams. The
	// consumer — Next, or the detach drain — takes events with pop and
	// returns their stream credit (returnRecvCredit), so the queued DATA
	// payload never exceeds the advertised stream window: the peer cannot
	// send past credit it has not been given back. Flow control bounds
	// bytes, not events, and not header blocks at all, so two more bounds
	// apply to what waits unread: the event count — every queued event,
	// small DATA frames included — is capped at Layer.streamEventCap, and
	// the header-block bytes at Layer.streamHeaderBudget.
	//
	// qMu guards q, qHdrBytes and recvClosed. qNotify (capacity 1, never
	// closed) wakes a consumer waiting for an event or for the receive side
	// to close.
	qMu     sync.Mutex
	q       []queuedEvent
	qNotify chan struct{}
	// qHdrBytes is the sum of hdrBytes over q.
	qHdrBytes uint64
	// recvClosed is set by closeRecv when no further event will be queued:
	// the assembler reached its terminal state, the stream failed, or the
	// connection shut down. Queued events are still delivered; once they
	// are drained the consumer sees io.EOF (or the stream error). Distinct
	// from termDone so a later RST_STREAM (failStream) can still install
	// its own terminal error via markTerminated without being shadowed by
	// an io.EOF stamp. push drops events once it is set (USK-721: e.g. a
	// peer that keeps writing DATA after END_STREAM).
	recvClosed bool

	// creditMu guards unacked: stream credit the consumer has taken but
	// not yet handed to the writer, batched up to Layer.streamCreditBatch.
	creditMu sync.Mutex
	unacked  uint32

	errCh         chan *layer.StreamError
	closeSendOnce sync.Once

	// closedLocal is set by closeStream (Close / CloseWithCode) after the
	// channel is terminated. Together with the stream being closed on the
	// wire it lets the channel leave l.channels (USK-1176): whichever of
	// closeStream (releaseClosedChannel) and the reader's stream cleanup
	// (cleanupRetired) observes the other's side second removes it.
	closedLocal atomic.Bool

	// peerResetNoError is set by the reader when the peer reset the stream
	// with RST_STREAM(NO_ERROR) — RFC 9113 §8.1's "stop sending the request
	// body, without error" after an early final response (USK-1423). It is
	// stored before the stream's pending writes are released, so a Send
	// that the reset completed with nil observes it.
	peerResetNoError atomic.Bool

	mu       sync.Mutex
	sequence int
	// headersHas is set, under mu and before the frame is handed to the
	// writer queue, when this endpoint first enqueues a HEADERS frame on the
	// stream — the request HEADERS for a client-role channel, the first
	// response HEADERS (1xx included) for a server-role channel. CloseWithCode
	// reads it: once HEADERS is queued the writer will put it on the wire
	// even if the Send gives up on its ctx, so the peer will see a response
	// start and REFUSED_STREAM no longer applies. Keying on "enqueued" rather
	// than "write completed" keeps a RST_STREAM(REFUSED_STREAM) from landing
	// behind a still-queued response HEADERS (USK-1157).
	headersHas bool
	closed     bool
	// rstSent is set when MarkTerminatedWithRST put a RST_STREAM on the
	// wire; Close must not emit a second one (USK-1157).
	rstSent bool

	// sentEndStream / recvEndStream drive Close's RST-or-not decision
	// (USK-618). sentEndStream is set when a Send path emits END_STREAM on
	// the wire (final DATA, trailer HEADERS, or a lone EndStream=true
	// HEADERS event). recvEndStream is set when the reader observes the
	// natural end of the receive half.
	sentEndStream bool
	recvEndStream bool

	// Terminal-state tracking.
	termMu   sync.Mutex
	termErr  error
	termOnce sync.Once
	termDone chan struct{}

	// detached is set to true exactly once when DetachStream(streamID)
	// transitions this channel into per-stream byte mode (RFC-001 §3.3.2).
	// Read by tests via detachActive(); writes happen under l.mu inside
	// the DetachStream constructor.
	detached atomic.Bool
	// detachWriter is the producer side of the io.Pipe that DetachStream
	// returns as the reader. Set under l.mu inside DetachStream;
	// written-to by the runDetachDrain goroutine; closed by
	// closeDetached. nil before detach.
	detachWriter *io.PipeWriter
	// detachPipeReader is the consumer-side handle. Stored on the channel
	// for symmetry; the actual reader returned to the caller wraps this
	// in a detachReader so future telemetry can hook in without changing
	// the io.Pipe surface.
	detachPipeReader *io.PipeReader
	// detachDrainDone fires when runDetachDrain exits.
	detachDrainDone chan struct{}
	// detachCloseOnce guards closeDetached against re-entry.
	detachCloseOnce sync.Once
	// detachFrameRecordCB is invoked synchronously inside runDetachDrain
	// for every H2DataEvent envelope drained from the queue BEFORE the
	// payload is written to the detach pipe. Set at most once by the
	// DetachStream variadic Option WithFrameRecordCallback (USK-889).
	//
	// Contract: the callback must NOT block — it runs on the
	// runDetachDrain goroutine which owns delivery of the detach byte
	// stream. The orchestrator that installs the callback typically
	// closes over a record-only Pipeline whose RecordStep performs a
	// local SQLite write; if that becomes too slow the orchestrator
	// should dispatch its own goroutine inside the callback rather
	// than block runDetachDrain.
	//
	// nil when DetachStream was called without the option (the existing
	// USK-781 callers do exactly this; the callback wiring is opt-in
	// and never alters the existing pipe.Write path).
	detachFrameRecordCB func(*envelope.Envelope)
}

// newChannel constructs a channel bound to layer for h2 stream id.
//
// Pass h2Stream=0 for client-initiated channels (the id is allocated
// lazily on the first sendHeadersEvent — see h2Stream's docstring).
// For peer-initiated channels, pass the wire id from the inbound frame.
func newChannel(l *Layer, h2Stream uint32) *channel {
	c := &channel{
		layer:    l,
		streamID: uuid.New().String(),
		qNotify:  make(chan struct{}, 1),
		errCh:    make(chan *layer.StreamError, 1),
		termDone: make(chan struct{}),
	}
	c.h2Stream.Store(h2Stream)
	return c
}

// push appends a received event for the consumer. Reader goroutine only;
// never blocks. limit is the per-stream event cap, counted over every
// queued event. A header block is also charged against the Layer's
// queued header-block budget; a queue holding no header-block bytes always
// admits one, so a single block larger than the budget still reaches a
// consumer that reads.
func (c *channel) push(env *envelope.Envelope, credit uint32, limit int) pushResult {
	hdr := headerBlockCharge(env)
	c.qMu.Lock()
	if c.recvClosed {
		c.qMu.Unlock()
		return pushDropped
	}
	if len(c.q) >= limit {
		c.qMu.Unlock()
		return pushOverflow
	}
	if hdr > 0 && c.qHdrBytes > 0 && c.qHdrBytes+hdr > c.layer.streamHeaderBudget {
		c.qMu.Unlock()
		return pushHeaderOverflow
	}
	c.q = append(c.q, queuedEvent{env: env, credit: credit, hdrBytes: hdr})
	c.qHdrBytes += hdr
	c.qMu.Unlock()
	c.wakeConsumer()
	return pushQueued
}

// headerBlockCharge is what a queued header block costs against the
// per-stream header-block budget: its raw HPACK bytes plus its decoded
// fields, each measured as in SETTINGS_MAX_HEADER_LIST_SIZE (name + value +
// 32, RFC 9113 §6.5.2). Pseudo-headers parsed out into event fields and
// decode anomalies are charged the same way. 0 for any other event.
func headerBlockCharge(env *envelope.Envelope) uint64 {
	const fieldOverhead = 32
	var n uint64
	field := func(name, value string) {
		n += uint64(len(name)) + uint64(len(value)) + fieldOverhead
	}
	var anomalies []envelope.Anomaly
	switch m := env.Message.(type) {
	case *H2HeadersEvent:
		for _, kv := range m.Headers {
			field(kv.Name, kv.Value)
		}
		for _, v := range []string{m.Method, m.Scheme, m.Authority, m.Path, m.RawQuery, m.StatusReason, m.ConnectProtocol} {
			if v != "" {
				field("", v)
			}
		}
		anomalies = m.Anomalies
	case *H2TrailersEvent:
		for _, kv := range m.Trailers {
			field(kv.Name, kv.Value)
		}
		anomalies = m.Anomalies
	default:
		return 0
	}
	for _, a := range anomalies {
		field(string(a.Type), a.Detail)
	}
	return n + uint64(len(env.Raw))
}

// pop removes the oldest queued event. ok is false when the queue is
// empty; closed then reports whether the receive side is closed, i.e. no
// event will ever arrive. The caller returns ev.credit with
// returnRecvCredit once the consumer has the event.
func (c *channel) pop() (ev queuedEvent, ok, closed bool) {
	c.qMu.Lock()
	if len(c.q) == 0 {
		closed = c.recvClosed
		c.qMu.Unlock()
		return queuedEvent{}, false, closed
	}
	ev = c.q[0]
	c.q[0] = queuedEvent{}
	c.q = c.q[1:]
	c.qHdrBytes -= ev.hdrBytes
	if len(c.q) == 0 {
		c.q = nil // let the backing array go
	}
	more := len(c.q) > 0 || c.recvClosed
	c.qMu.Unlock()
	if ev.env != nil {
		// SetTargetHost may have run after this envelope was queued.
		c.layer.applyTargetHost(&ev.env.Context)
	}
	if more {
		// Keep a wake-up available for another waiter (DetachStream's
		// drain taking over from a Next caller).
		c.wakeConsumer()
	}
	return ev, true, false
}

// wakeConsumer signals qNotify without blocking.
func (c *channel) wakeConsumer() {
	select {
	case c.qNotify <- struct{}{}:
	default:
	}
}

// closeRecv marks the receive side closed: queued events stay deliverable,
// later pushes are dropped. Idempotent.
func (c *channel) closeRecv() {
	c.qMu.Lock()
	c.recvClosed = true
	c.qMu.Unlock()
	c.wakeConsumer()
}

// releaseQueue closes the receive side and drops every queued event. Used
// when the consumer closes the channel: nobody will read them, and their
// stream credit is never returned — the stream is reset or fully closed.
func (c *channel) releaseQueue() {
	c.qMu.Lock()
	c.recvClosed = true
	c.q = nil
	c.qHdrBytes = 0
	c.qMu.Unlock()
	c.wakeConsumer()
}

// queuedEvents reports how many received events are waiting for the
// consumer. Test / diagnostic helper.
func (c *channel) queuedEvents() int {
	c.qMu.Lock()
	defer c.qMu.Unlock()
	return len(c.q)
}

// queuedHeaderBytes reports the header-block bytes waiting for the
// consumer (see headerBlockCharge). Diagnostic helper.
func (c *channel) queuedHeaderBytes() uint64 {
	c.qMu.Lock()
	defer c.qMu.Unlock()
	return c.qHdrBytes
}

// returnRecvCredit hands n bytes of stream flow-control credit back to the
// peer once the consumer has taken them (RFC-001 §9.1 point 3). Credit is
// batched: a WINDOW_UPDATE goes out when at least Layer.streamCreditBatch
// bytes (half the advertised stream window) have accumulated, carrying
// exactly the accumulated amount. None is sent once END_STREAM has been
// received — the peer can send no more DATA on the stream.
//
// Never blocks: the writer is woken and writes the WINDOW_UPDATE itself
// (grantStreamCredit), so a consumer is never held up by a full writer
// queue. Safe from any goroutine.
func (c *channel) returnRecvCredit(n uint32) {
	if n == 0 {
		return
	}
	id := c.h2Stream.Load()
	if id == 0 {
		return
	}
	c.creditMu.Lock()
	c.unacked += n
	if c.unacked < c.layer.streamCreditBatch {
		c.creditMu.Unlock()
		return
	}
	amount := c.unacked
	c.unacked = 0
	c.creditMu.Unlock()

	c.mu.Lock()
	ended := c.recvEndStream
	c.mu.Unlock()
	if ended {
		return
	}
	c.layer.grantStreamCredit(id, amount)
}

// Closed returns a channel closed when this Channel has reached its terminal
// state. See layer.Channel for the contract.
func (c *channel) Closed() <-chan struct{} { return c.termDone }

// Err returns the terminal error. See layer.Channel for the contract.
func (c *channel) Err() error {
	c.termMu.Lock()
	defer c.termMu.Unlock()
	return c.termErr
}

// markTerminated stores err (first-writer-wins) and closes termDone exactly
// once.
//
// On the first call we also fire the Layer's plugin state release so any
// ctx.stream_state held against this channel's StreamID is GC'd. The call
// is intentionally placed AFTER close(termDone) so a USK-671 dispatch path
// observing termDone has already run any terminal-event hook (e.g.
// grpc.on_end) before the backing dict is cleared.
func (c *channel) markTerminated(err error) {
	c.termMu.Lock()
	if c.termErr == nil {
		c.termErr = err
	}
	c.termMu.Unlock()
	c.termOnce.Do(func() {
		close(c.termDone)
		c.layer.releaseStreamState(c.streamID)
	})
}

// markRecvEnded records that the reader has observed the natural end of the
// receive half.
func (c *channel) markRecvEnded() {
	c.mu.Lock()
	c.recvEndStream = true
	c.mu.Unlock()
}

// nextSequence returns the next sequence number, atomically.
func (c *channel) nextSequence() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.sequence
	c.sequence++
	return n
}

// StreamID returns the channel's stable identifier (a UUID, not the h2
// stream id).
func (c *channel) StreamID() string { return c.streamID }

// H2StreamID returns the underlying HTTP/2 stream id. Used by tests and by
// the aggregator's Send path when it needs to reference the wire-level
// stream id (e.g., for RST_STREAM on MaxBodySize enforcement).
//
// Returns 0 for client-initiated channels that have not yet sent HEADERS
// (the id is allocated lazily on the first sendHeadersEvent, USK-740).
func (c *channel) H2StreamID() uint32 { return c.h2Stream.Load() }

// PeerResetNoError reports whether the peer reset this stream with
// RST_STREAM(NO_ERROR). Sends after that reset complete with nil and put
// nothing on the wire (USK-1166), so a forwarder streaming a request body
// checks it after each Send to stop reading the rest (USK-1423).
func (c *channel) PeerResetNoError() bool { return c.peerResetNoError.Load() }

// H2Layer returns the connection-level *Layer that owns this stream.
// HTTP/2 stream ids are per-connection (RFC 9113 §5.1.1), so a stream id
// is only meaningful together with the Layer reported here — in
// particular after a GOAWAY redial, where streams of one CONNECT live on
// different upstream connections. The upgrade orchestrator uses it to
// call DetachStream on the owning Layer (USK-1164).
func (c *channel) H2Layer() *Layer { return c.layer }

// MarkTerminatedWithRST emits RST_STREAM with the given wire error code and
// marks the channel terminated locally. Intended for the aggregator's
// MaxBodySize enforcement path, where the aggregator needs to reset the
// underlying stream without closing the whole channel surface itself.
// err becomes the channel's terminal Err.
//
// USK-740 guard: when h2Stream == 0 the peer has never been told this
// stream exists (lazy allocation: the id is reserved on the first
// sendHeadersEvent). Emitting RST_STREAM on an idle stream is a
// connection-level error per RFC 9113 §5.4.2, so we skip the wire emit
// and only run the local-teardown half. In practice the aggregator only
// reaches this entry point after HEADERS has been observed (post-Send
// receive paths), but the guard is defensive — any future caller that
// races allocation against teardown is covered.
//
// Note: this intentionally does NOT close the receive side. markTerminated
// closes termDone, which deliverEnvelope checks before queuing, so no
// further event is queued; events already queued stay deliverable ahead of
// the error (Next drains the queue before errCh). The queue is released
// when the caller eventually invokes channel.Close (bilateral close or
// session teardown).
func (c *channel) MarkTerminatedWithRST(code uint32, err error) {
	if id := c.h2Stream.Load(); id != 0 {
		c.mu.Lock()
		c.rstSent = true
		c.mu.Unlock()
		c.layer.enqueueWrite(writeRequest{rst: &writeRST{streamID: id, code: code}})
	}
	if err == nil {
		err = errors.New("http2: aggregator-initiated RST")
	}
	// Push onto errCh so any current Next blocked in select picks it up.
	// Non-blocking: if errCh is full a prior error is preserved (first-
	// writer-wins semantics match markTerminated).
	if se, ok := err.(*layer.StreamError); ok {
		select {
		case c.errCh <- se:
		default:
		}
	}
	c.markTerminated(err)
}

// Next returns the next event envelope on this channel.
//
// Returns io.EOF on normal close, *layer.StreamError on stream error,
// ctx.Err() on cancellation.
//
// Drain priority: already-queued envelopes take precedence over c.errCh.
// The reader goroutine populates both independently — when the peer
// sends HEADERS, DATA(END_STREAM), and a trailing RST_STREAM in quick
// succession (e.g., x/net/http2 server emits RST after a handler returns
// without draining the request body), the multi-way select would otherwise
// pick the StreamError before the consumer drains the response envelopes
// already sitting in the queue. That race surfaces as a phantom upstream error on
// a stream whose response actually arrived intact, which then cascades into
// a spurious RST_STREAM(CANCEL) toward the original client because the
// session never gets to deliver the response.
//
// The same holds when the wait itself picks c.errCh: the reader may queue
// the stream's last events and fail it between the empty pop and the
// select, leaving the notification and the error ready at once. The error
// is then put back and the queued event returned; the error follows once
// the queue is empty.
//
// Taking an event returns its stream flow-control credit to the peer
// (USK-1399): what the peer may send on this stream follows what the
// consumer has read.
func (c *channel) Next(ctx context.Context) (*envelope.Envelope, error) {
	for {
		ev, ok, closed := c.pop()
		if ok {
			c.returnRecvCredit(ev.credit)
			return ev.env, nil
		}
		if closed {
			select {
			case se := <-c.errCh:
				return nil, c.observeStreamError(se)
			default:
			}
			return nil, io.EOF
		}
		select {
		case <-c.qNotify:
		case se := <-c.errCh:
			if ev, ok, _ := c.pop(); ok {
				// Put the error back for the Next that finds the queue
				// empty. errCh holds one error and was just emptied; if
				// another producer refilled it meanwhile, that error is
				// the one delivered, as when both race to send.
				select {
				case c.errCh <- se:
				default:
				}
				c.returnRecvCredit(ev.credit)
				return ev.env, nil
			}
			return nil, c.observeStreamError(se)
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.layer.shutdown:
			// A stream error the reader delivered before closing shutdown
			// (USK-1426: an oversized frame fails every open stream first)
			// wins over the plain end of the connection; select would
			// otherwise pick between the two ready cases at random. As in
			// the errCh case, an event queued since the empty pop is
			// delivered first and the error put back for the next Next.
			select {
			case se := <-c.errCh:
				if ev, ok, _ := c.pop(); ok {
					select {
					case c.errCh <- se:
					default:
					}
					c.returnRecvCredit(ev.credit)
					return ev.env, nil
				}
				return nil, c.observeStreamError(se)
			default:
			}
			return nil, io.EOF
		}
	}
}

// observeStreamError installs se as the terminal error before Next hands it
// to the consumer, and returns it.
//
// The reader's failStream / failStreamsAfterGoAway push onto errCh BEFORE
// they call markTerminated, so without this a consumer could observe the
// StreamError from Next, start its teardown, and reach Close (whose
// markTerminated(io.EOF) would then win first-writer-wins) before the
// reader recorded the StreamError. Close's RST decision and the session's
// upstream-refused check both read Err(), so it must already hold the
// StreamError by the time anyone has seen it (USK-1157). markTerminated is
// idempotent; the reader's own later call is a no-op.
func (c *channel) observeStreamError(se *layer.StreamError) error {
	c.markTerminated(se)
	return se
}

// Send writes the given event envelope onto this stream. The Message must
// be one of *H2HeadersEvent / *H2DataEvent / *H2TrailersEvent; other Message
// types yield an error.
func (c *channel) Send(ctx context.Context, env *envelope.Envelope) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("http2: send on closed channel")
	}
	c.mu.Unlock()

	switch m := env.Message.(type) {
	case *H2HeadersEvent:
		return c.sendHeadersEvent(ctx, env, m)
	case *H2DataEvent:
		return c.sendDataEvent(ctx, m)
	case *H2TrailersEvent:
		return c.sendTrailersEvent(ctx, m)
	default:
		return fmt.Errorf("http2: Send requires *H2HeadersEvent / *H2DataEvent / *H2TrailersEvent, got %T", env.Message)
	}
}

// sendHeadersEvent encodes the event's pseudo-headers + headers into HPACK
// and writes HEADERS (+ CONTINUATION*) frames. When evt.EndStream is true,
// END_STREAM is placed on the last frame.
//
// For client-initiated channels (h2Stream == 0 on entry), the first call
// allocates the wire-level stream id under l.mu atomically with the
// state-machine Transition, the channels-map registration, and the
// writer-queue enqueue — this guarantees id order matches enqueue order
// on the writer queue (RFC 9113 §5.1.1 wire-order), without the chained
// HEADERS-order gate that USK-739 introduced. Subsequent HEADERS frames
// (trailer HEADERS, retry on the same channel) reuse the already-allocated
// id. Server-role channels arrive here with h2Stream pre-populated from
// the inbound frame and skip allocation.
func (c *channel) sendHeadersEvent(ctx context.Context, env *envelope.Envelope, evt *H2HeadersEvent) error {
	// USK-1007: use the Layer's resolved browser fingerprint so the request
	// pseudo-header order on the wire matches the advertised browser identity
	// (Firefox: :method :path :authority :scheme; Chrome: :method
	// :authority :scheme :path). ServerRole Layers and profiles without a
	// dedicated shape resolve to H2FingerprintDefault (historical order).
	fields := BuildHeaderFieldsFromEventWithFingerprint(env, evt, c.layer.h2Fingerprint)
	done := make(chan error, 1)

	// Record the HEADERS as sent before it reaches the writer queue, and
	// atomically with the closed check, so closeStream (which reads both
	// under mu) either sees the stream closed first — and this Send never
	// enqueues — or sees headersHas and picks CANCEL over REFUSED_STREAM.
	// If the enqueue below then fails, headersHas stays true and a later
	// CloseWithCode(REFUSED_STREAM) falls back to CANCEL, the conservative code.
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("http2: send on closed channel")
	}
	c.headersHas = true
	c.mu.Unlock()

	if err := c.allocateAndEnqueueFirstHeaders(ctx, fields, evt.EndStream, done); err != nil {
		return err
	}

	if err := waitDone(ctx, done, c.layer.shutdown, c.layer.writerDone); err != nil {
		return err
	}
	c.mu.Lock()
	if evt.EndStream {
		c.sentEndStream = true
	}
	c.mu.Unlock()
	return nil
}

// allocateAndEnqueueFirstHeaders performs the lazy id-allocation +
// state-machine Transition + channels-map registration + writer-queue
// enqueue sequence atomically under l.mu when this is the first HEADERS
// frame on a client-initiated channel. For subsequent HEADERS or for
// channels constructed with a pre-assigned id (server-role), it just
// enqueues using the already-stored id.
//
// Holding l.mu across the four steps is what makes the refactor work:
// because the writer queue is FIFO, any other goroutine racing through
// this same critical section serialises behind us — its allocation gets
// the next id, its enqueue lands strictly after ours. ID order matches
// wire order by construction; the explicit headers-order gate is no
// longer needed (USK-740).
func (c *channel) allocateAndEnqueueFirstHeaders(ctx context.Context, fields []hpack.HeaderField, endStream bool, done chan error) error {
	// Fast path: id is already populated (peer-initiated channel, or this
	// is a follow-up HEADERS on a client-initiated channel). No allocation
	// required; just enqueue with the existing id.
	if id := c.h2Stream.Load(); id != 0 {
		c.layer.enqueueWrite(writeRequest{headers: &writeHeaders{
			streamID:  id,
			fields:    fields,
			endStream: endStream,
			done:      done,
		}})
		return nil
	}

	// Lazy-allocation path: client-initiated, no id yet. Acquire l.mu and
	// (under it) re-check the shutdown flag, allocate the next odd id,
	// transition the stream-state machine, register the channel, then
	// enqueue. enqueueWrite must be called inside the lock so a concurrent
	// caller that wins the next allocation cannot enqueue ahead of us.
	l := c.layer
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return ErrWriterClosed
	}
	// USK-1175: a channel obtained from OpenStream before the connection's
	// GOAWAY must not open a stream after it (RFC 9113 §6.8). The peer
	// would ignore an id above its last_stream_id, and the GOAWAY scan
	// (failStreamsAfterGoAway) has already run or will not see us, so the
	// stream would hang until the peer closes the connection. Checked
	// under l.mu: HandleGoAway records the flag before
	// failStreamsAfterGoAway takes l.mu, so either we register first and
	// that scan refuses us, or we observe the flag here. That ordering
	// argument applies to a received GOAWAY only; when this Layer sent
	// GOAWAY there is no per-stream sweep, and the check is simply the
	// RFC 9113 §6.8 gate on opening new streams.
	if se := l.goAwayRefusal(); se != nil {
		l.mu.Unlock()
		c.refuseUnopened(se)
		return se
	}
	// The reader closes shutdown (outside l.mu) when the peer's connection
	// ends, without setting l.closed. Fail the first HEADERS on such a
	// Layer here so no id is spent and no channel is registered. Checked
	// after the GOAWAY gate so a connection that sent or received GOAWAY
	// still refuses the stream. This is only a cheap early-out: shutdown
	// can close right after this check, and waitDone's writerDone bound is
	// what ends the wait for a request queued after the writer stopped
	// (USK-1547).
	select {
	case <-l.shutdown:
		l.mu.Unlock()
		return ErrWriterClosed
	default:
	}

	id := l.nextClientStreamID
	l.nextClientStreamID += 2
	c.h2Stream.Store(id)

	_ = l.conn.Streams().Transition(id, EventSendHeaders)
	l.channels[id] = c
	l.assemblers[id] = newEventAssembler(id, c)

	// Inline the writer-queue enqueue rather than calling enqueueWrite so
	// the send happens under l.mu. The shutdown branch returns
	// ErrWriterClosed to the caller; we already checked l.closed above,
	// but a concurrent Close may close shutdown between the check and the
	// send — handle that case explicitly.
	req := writeRequest{headers: &writeHeaders{
		streamID:  id,
		fields:    fields,
		endStream: endStream,
		done:      done,
	}}
	// USK-812: try the buffered send in a non-blocking probe so a concurrent
	// close(shutdown) or ctx cancellation does not pseudo-randomly reject a
	// request the queue had room for. The writerLoop's drain branch processes
	// queued requests after shutdown, so a request enqueued just before
	// shutdown still reaches the wire. Mirrors the prefer-queue fix in
	// Layer.enqueueWrite. l.mu must be held across the probe — see the
	// allocateAndEnqueueFirstHeaders docstring.
	select {
	case l.writerQueue <- req:
		l.mu.Unlock()
		return nil
	default:
	}
	select {
	case l.writerQueue <- req:
		l.mu.Unlock()
		return nil
	case <-l.shutdown:
		l.mu.Unlock()
		failWriteRequest(req, ErrWriterClosed)
		return ErrWriterClosed
	case <-ctx.Done():
		l.mu.Unlock()
		failWriteRequest(req, ctx.Err())
		return ctx.Err()
	}
}

// refuseUnopened records se as the terminal error of a client-initiated
// channel whose stream was never opened on the wire (no id allocated,
// nothing registered), mirroring failStreamsAfterGoAway: Next surfaces the
// refusal, and Err reports it so the session propagates REFUSED_STREAM to
// its client instead of CANCEL (USK-1157 / USK-1175). Close later skips the
// RST_STREAM because h2Stream is still 0 (RFC 9113 §5.4.2: no RST on an
// idle stream).
func (c *channel) refuseUnopened(se *layer.StreamError) {
	select {
	case c.errCh <- se:
	default:
	}
	c.markTerminated(se)
	c.layer.closeChannelRecv(c)
}

// sendDataEvent writes a DATA frame (or splits the payload into multiple
// DATA frames per MAX_FRAME_SIZE), respecting flow control. When
// evt.EndStream is true, END_STREAM is placed on the final DATA frame.
//
// Requires that a HEADERS frame has already been sent on this channel
// (h2Stream != 0). DATA before HEADERS is a protocol violation; the
// nominal call sites (aggregator's request-body path, gRPC frame writer)
// always invoke Send(HEADERS) first, but we reject defensively here so a
// misuse surfaces as a clean error rather than emitting DATA on stream 0.
func (c *channel) sendDataEvent(ctx context.Context, evt *H2DataEvent) error {
	id := c.h2Stream.Load()
	if id == 0 {
		return errors.New("http2: DATA before HEADERS — channel has no allocated stream id")
	}
	done := make(chan error, 1)
	req := &writeDataEvent{
		streamID:  id,
		payload:   evt.Payload,
		endStream: evt.EndStream,
		done:      done,
	}
	c.layer.enqueueWrite(writeRequest{dataEvent: req})
	if err := waitDone(ctx, done, c.layer.shutdown, c.layer.writerDone); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
			// USK-1166: the caller gave up; withdraw whatever the writer
			// has not written yet (e.g. DATA parked on flow control) so it
			// does not reach the wire later. Wake the writer so a parked
			// request is dropped now rather than at the next window change.
			req.abandoned.Store(true)
			c.layer.signalWindowUpdate()
		}
		return err
	}
	if evt.EndStream {
		c.mu.Lock()
		c.sentEndStream = true
		c.mu.Unlock()
	}
	return nil
}

// sendTrailersEvent encodes the trailer fields into HPACK and writes a
// trailer HEADERS frame with END_STREAM per RFC 9113 §8.1.
//
// Requires h2Stream != 0; trailers without a preceding HEADERS frame is
// a protocol violation. See sendDataEvent's docstring for the same
// rationale.
func (c *channel) sendTrailersEvent(ctx context.Context, evt *H2TrailersEvent) error {
	id := c.h2Stream.Load()
	if id == 0 {
		return errors.New("http2: TRAILERS before HEADERS — channel has no allocated stream id")
	}
	done := make(chan error, 1)
	c.layer.enqueueWrite(writeRequest{headers: &writeHeaders{
		streamID:  id,
		fields:    BuildTrailerFields(evt.Trailers),
		endStream: true, // trailers always END_STREAM
		done:      done,
	}})
	if err := waitDone(ctx, done, c.layer.shutdown, c.layer.writerDone); err != nil {
		return err
	}
	c.mu.Lock()
	c.sentEndStream = true
	c.mu.Unlock()
	return nil
}

// BuildTrailerFields is the HPACK field list of the trailer HEADERS block
// the Layer sends for trailers. Anomalies for pseudo-header-in-trailers
// are surfaced by the aggregator at decode time; on Send, pseudo-headers
// are dropped silently to avoid emitting an invalid wire form (RFC 9113
// §8.1, matching the Receive path's handling), and names are lowercased.
func BuildTrailerFields(trailers []envelope.KeyValue) []hpack.HeaderField {
	fields := make([]hpack.HeaderField, 0, len(trailers))
	for _, kv := range trailers {
		if strings.HasPrefix(kv.Name, ":") {
			continue
		}
		fields = append(fields, hpack.HeaderField{
			Name:  strings.ToLower(kv.Name),
			Value: kv.Value,
		})
	}
	return fields
}

// Close tears down the receive side and, for abnormal terminations, emits
// RST_STREAM(CANCEL). Idempotent; mutually exclusive with CloseWithCode (the
// first of the two to run decides the code).
//
// USK-740 guard: when h2Stream == 0 we have not yet told the peer this
// stream exists (lazy id allocation: OpenStream is a pure constructor;
// the wire id is reserved on the first sendHeadersEvent). Emitting
// RST_STREAM on an idle stream is a connection-level error per RFC 9113
// §5.4.2, so we skip the wire emit on the close-before-send path. The
// local teardown half (markTerminated, closeChannelRecv) still runs.
//
// USK-1157 guard: no RST_STREAM is emitted when the stream was already
// reset on the wire or refused by the peer's GOAWAY — see
// streamAlreadyReset.
func (c *channel) Close() error {
	c.closeStream(ErrCodeCancel)
	return nil
}

// CloseWithCode is Close with the RST_STREAM error code the abnormal-close
// reset carries instead of CANCEL. The session uses it to tell this peer how
// the far side of the proxy ended the stream, as a direct connection would
// have; every guard of Close applies unchanged:
//
//   - the upstream reset the stream with RST_STREAM(code): the same code,
//     verbatim, whatever its value (RFC 9113 §7: unknown codes trigger no
//     special behavior) — USK-1269;
//   - the upstream refused the stream without processing it (GOAWAY above
//     the stream, or an OpenStream refusal the upstream caused — not one
//     left behind by a failed proxy redial, USK-1404): REFUSED_STREAM, so
//     the peer may retry it (RFC 9113 §8.7) — USK-1157.
//
// REFUSED_STREAM promises the request was not processed, which no longer
// holds once this endpoint queued any HEADERS on the stream (a 1xx
// included): the reset then falls back to CANCEL. Every other code is
// relayed regardless of HEADERS.
//
// Shares Close's sync.Once: whichever of the two runs first decides the
// code, and the other is a no-op.
func (c *channel) CloseWithCode(code uint32) error {
	c.closeStream(code)
	return nil
}

// closeStream is the single teardown path behind Close and CloseWithCode;
// code is the RST_STREAM error code of an abnormal close.
func (c *channel) closeStream(code uint32) {
	c.closeSendOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		sentEnd := c.sentEndStream
		recvEnd := c.recvEndStream
		headersSent := c.headersHas
		rstSent := c.rstSent
		c.mu.Unlock()

		// Only emit RST_STREAM if the peer has been told this stream
		// exists (h2Stream != 0) AND the close is abnormal (one side
		// still open) AND the stream has not already been reset. The
		// h2Stream guard makes the close-before-send path spec-compliant;
		// the abnormal-close guard preserves the USK-618 bilateral-close
		// contract.
		if id := c.h2Stream.Load(); id != 0 && (!sentEnd || !recvEnd) && !rstSent && !c.streamAlreadyReset() {
			requested := code
			if code == ErrCodeRefusedStream && headersSent {
				code = ErrCodeCancel
			}
			if requested != ErrCodeCancel {
				slog.Debug("http2: closing stream with relayed reset code",
					"conn_stream_id", c.layer.streamID,
					"h2_stream_id", id,
					"requested_code", ErrCodeString(requested),
					"rst_code", ErrCodeString(code),
					"headers_sent", headersSent)
			}
			c.layer.enqueueWrite(writeRequest{rst: &writeRST{
				streamID: id,
				code:     code,
			}})
		}
		// markTerminated first so Err() is stable before the receive side
		// closes. The consumer is done with the stream, so the queued
		// events are released rather than left for a reader that will
		// never come (USK-1399); their stream credit is not returned —
		// the stream is reset above or already fully closed.
		c.markTerminated(io.EOF)
		c.releaseQueue()
		// Terminated, so failStream / broadcastShutdown no longer need to
		// reach it: drop it from l.channels once the stream is closed.
		c.closedLocal.Store(true)
		c.layer.releaseClosedChannel(c)
	})
}

// streamAlreadyReset reports whether the stream already ended abnormally on
// the wire, so a teardown RST_STREAM would be redundant or forbidden
// (USK-1157). A *layer.StreamError terminal is only ever installed by:
//
//   - a peer RST_STREAM (handleStreamRST → failStream): RFC 9113 §5.4.2
//     forbids answering RST_STREAM with RST_STREAM;
//   - a stream-level WINDOW_UPDATE error, DATA beyond the stream receive
//     window, or an unread queue that reached its event cap or header-block
//     budget (reader), each of which enqueues its own RST_STREAM before
//     failStream;
//   - MarkTerminatedWithRST, which emits its own RST_STREAM;
//   - a peer GOAWAY whose last_stream_id is below a stream this Layer
//     initiated (failStreamsAfterGoAway): RFC 9113 §6.8 — the GOAWAY
//     sender never processed the stream and ignores further frames on it.
//     Peer-initiated streams are never failed by a GOAWAY (USK-1174).
func (c *channel) streamAlreadyReset() bool {
	var se *layer.StreamError
	return errors.As(c.Err(), &se)
}

// BuildHeaderFieldsFromEvent constructs the HPACK header field list for an
// H2HeadersEvent, generating request or response pseudo-headers based on
// envelope.Direction.
//
// Header-name case is lowercased on the wire per RFC 9113 §8.2.1.
// MITM-fidelity caveat: this normalizes case on the Send path. A preserve-
// case hook would require extending KeyValue with a marker; for now the
// Receive path flags uppercase-name anomalies on the observation side.
//
// USK-840: RFC 7540 §8.1.2.2 / RFC 9113 §8.2.2 connection-specific headers
// (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`,
// `upgrade`) and non-"trailers" `te` values are stripped before encoding.
// Stripping is required, not optional — peers reject HEADERS frames that
// carry these names with a PROTOCOL_ERROR. The list of stripped names is
// available via BuildHeaderFieldsFromEventWithDiag for callers that need to
// surface the diagnostic on the HTTPMessage envelope.
func BuildHeaderFieldsFromEvent(env *envelope.Envelope, evt *H2HeadersEvent) []hpack.HeaderField {
	fields, _ := BuildHeaderFieldsFromEventWithDiag(env, evt)
	return fields
}

// BuildHeaderFieldsFromEventWithFingerprint is the fingerprint-aware variant
// of BuildHeaderFieldsFromEvent (USK-1007). fp selects the request
// pseudo-header order (appendRequestPseudoHeaders): H2FingerprintFirefox
// emits :method :path :authority :scheme, H2FingerprintChrome :method
// :authority :scheme :path (USK-1565), H2FingerprintNone follows
// evt.PseudoOrder (USK-1438), and H2FingerprintDefault keeps the historical
// :method :scheme :authority :path order. Response pseudo-headers (:status) are unaffected. The native
// send path (sendHeadersEvent) calls this with the Layer's resolved
// fingerprint so the wire order matches the browser identity.
func BuildHeaderFieldsFromEventWithFingerprint(env *envelope.Envelope, evt *H2HeadersEvent, fp H2Fingerprint) []hpack.HeaderField {
	fields, _ := buildHeaderFieldsFromEventWithDiag(env, evt, fp)
	return fields
}

// BuildHeaderFieldsFromEventWithDiag is the diagnostic-aware variant of
// BuildHeaderFieldsFromEvent. It returns the HPACK field list and the
// verbatim wire-name(s) of any RFC 7540 §8.1.2.2 / RFC 9113 §8.2.2
// connection-specific headers (or invalid `te` values) that were stripped
// during encoding. Callers that own an HTTPMessage envelope (e.g.
// httpaggregator.Send) attach an
// envelope.H2ConnectionSpecificHeaderStrippedOnSend anomaly when the
// returned stripped slice is non-empty, mirroring the receive-side
// H2ConnectionSpecificHeader anomaly. The diagnostic is purely
// informational — the strip itself is unconditional because the alternative
// is an unframeable HEADERS block.
//
// `te` values other than "trailers" are reported as `"te: <value>"` to
// mirror the receive-side anomaly Detail shape (assembler.go
// regularHeaderAnomalies).
//
// The request pseudo-headers use the H2FingerprintNone order — the
// default fingerprint's (USK-1438): evt.PseudoOrder, or :method :scheme
// :authority :path when it is nil. The WireEncoder (EncodeWireBytes) uses
// this to render the modified variant, so under an explicit browser
// fingerprint the recorded variant's pseudo-header order can differ from
// the one that Layer put on the wire.
func BuildHeaderFieldsFromEventWithDiag(env *envelope.Envelope, evt *H2HeadersEvent) ([]hpack.HeaderField, []string) {
	return buildHeaderFieldsFromEventWithDiag(env, evt, H2FingerprintNone)
}

// buildHeaderFieldsFromEventWithDiag is the shared implementation behind
// BuildHeaderFieldsFromEventWithDiag (H2FingerprintNone) and
// BuildHeaderFieldsFromEventWithFingerprint (explicit fingerprint). fp only
// affects request pseudo-header ordering (appendRequestPseudoHeaders); the
// connection-specific strip and response path are identical for all
// fingerprints.
func buildHeaderFieldsFromEventWithDiag(env *envelope.Envelope, evt *H2HeadersEvent, fp H2Fingerprint) ([]hpack.HeaderField, []string) {
	out := make([]hpack.HeaderField, 0, len(evt.Headers)+5)

	if isResponseHeadersEvent(env, evt) {
		out = appendResponsePseudoHeaders(out, evt)
	} else {
		out = appendRequestPseudoHeaders(out, evt, fp)
	}

	var stripped []string
	for _, kv := range evt.Headers {
		// USK-840: RFC 7540 §8.1.2.2 / RFC 9113 §8.2.2 — drop the
		// connection-specific names entirely. Drop `te` values that are
		// not exactly "trailers" (the only RFC-permitted value).
		if IsConnectionSpecificHeader(kv.Name) {
			stripped = append(stripped, kv.Name)
			continue
		}
		if strings.EqualFold(kv.Name, "te") && !TEAllowedValue(kv.Value) {
			stripped = append(stripped, "te: "+kv.Value)
			continue
		}
		out = append(out, hpack.HeaderField{
			Name:  strings.ToLower(kv.Name),
			Value: kv.Value,
		})
	}
	return out, stripped
}

// isResponseHeadersEvent returns true when the headers event should be
// emitted with response-side pseudo-headers (:status). The envelope's
// Direction is the primary signal; when nil the encoder falls back to
// inspecting evt.Status so the test-shaped "no envelope" path still
// routes correctly.
func isResponseHeadersEvent(env *envelope.Envelope, evt *H2HeadersEvent) bool {
	if env != nil {
		return env.Direction == envelope.Receive
	}
	return evt.Status != 0
}

// appendResponsePseudoHeaders adds the :status pseudo-header for a
// response HEADERS event. evt.Status == 0 is normalised to "200" so
// callers that omit Status still produce a wire-valid frame.
func appendResponsePseudoHeaders(out []hpack.HeaderField, evt *H2HeadersEvent) []hpack.HeaderField {
	status := itoa3(evt.Status)
	if evt.Status == 0 {
		status = "200"
	}
	return append(out, hpack.HeaderField{Name: ":status", Value: status})
}

// appendRequestPseudoHeaders adds the :method / :scheme / :authority /
// :path / :protocol pseudo-headers for a request HEADERS event.
//
// The values always come from the structured fields, so an edit of them
// keeps its position. The order is selected by fingerprint (USK-1007,
// USK-1438):
//
//   - H2FingerprintNone ("none" / unset): the order the client sent
//     (evt.PseudoOrder). A pseudo-header that is sent but missing from that
//     order follows in the fallback order :method :scheme :authority :path
//     :protocol, still before the regular headers; with no order at all (an
//     HTTP/1.x client, resend / fuzz, a synthetic producer) the whole list
//     is in the fallback order.
//   - H2FingerprintDefault (historical): :method :scheme :authority :path
//   - H2FingerprintFirefox:              :method :path :authority :scheme
//   - H2FingerprintChrome:               :method :authority :scheme :path
//     (Chromium net/spdy/spdy_http_utils.cc, USK-1565)
//
// Default, Firefox and Chrome ignore evt.PseudoOrder: an explicit browser
// fingerprint claims that browser's order (CLAUDE.md MITM Principle #1
// applies to the real headers, appended verbatim by the caller after these
// pseudo-headers). :authority is emitted only when non-empty. :protocol is
// emitted only for extended CONNECT (RFC 8441 §4), last for Default,
// Firefox and Chrome.
func appendRequestPseudoHeaders(out []hpack.HeaderField, evt *H2HeadersEvent, fp H2Fingerprint) []hpack.HeaderField {
	method := evt.Method
	if method == "" {
		method = "GET"
	}
	scheme := evt.Scheme
	if scheme == "" {
		scheme = "https"
	}
	path := evt.Path
	if path == "" {
		path = "/"
	}
	if evt.RawQuery != "" {
		path = path + "?" + evt.RawQuery
	}

	methodField := hpack.HeaderField{Name: ":method", Value: method}
	schemeField := hpack.HeaderField{Name: ":scheme", Value: scheme}
	pathField := hpack.HeaderField{Name: ":path", Value: path}
	hasAuthority := evt.Authority != ""
	authorityField := hpack.HeaderField{Name: ":authority", Value: evt.Authority}

	// RFC 8441 §4: extended CONNECT carries :protocol on the request.
	// Emit it only when the event actually populates the field — this
	// keeps classic CONNECT (Method=CONNECT, ConnectProtocol="")
	// wire-compatible with HTTP/2 Layer's pre-USK-764 output.
	hasProtocol := evt.Method == "CONNECT" && evt.ConnectProtocol != ""
	protocolField := hpack.HeaderField{Name: ":protocol", Value: evt.ConnectProtocol}

	switch fp {
	case H2FingerprintNone:
		return appendPseudoHeadersInOrder(out, evt.PseudoOrder, [numRequestPseudo]pseudoField{
			{methodField, true},
			{schemeField, true},
			{authorityField, hasAuthority},
			{pathField, true},
			{protocolField, hasProtocol},
		})
	case H2FingerprintFirefox:
		// Firefox: :method :path :authority :scheme
		out = append(out, methodField, pathField)
		if hasAuthority {
			out = append(out, authorityField)
		}
		out = append(out, schemeField)
	case H2FingerprintChrome:
		// Chromium: :method :authority :scheme :path
		out = append(out, methodField)
		if hasAuthority {
			out = append(out, authorityField)
		}
		out = append(out, schemeField, pathField)
	default:
		// Default (historical): :method :scheme :authority :path
		out = append(out, methodField, schemeField)
		if hasAuthority {
			out = append(out, authorityField)
		}
		out = append(out, pathField)
	}
	if hasProtocol {
		out = append(out, protocolField)
	}
	return out
}

// numRequestPseudo is the number of request pseudo-headers (:method :scheme
// :authority :path :protocol).
const numRequestPseudo = 5

// pseudoField is one request pseudo-header and whether it is sent.
type pseudoField struct {
	field   hpack.HeaderField
	present bool
}

// appendPseudoHeadersInOrder appends the present fields of fallback in the
// order given by order, then the present fields order did not name in
// fallback order. Names in order that are not present, or repeated, are
// skipped.
func appendPseudoHeadersInOrder(out []hpack.HeaderField, order []string, fallback [numRequestPseudo]pseudoField) []hpack.HeaderField {
	var emitted [numRequestPseudo]bool
	for _, name := range order {
		for i, pf := range fallback {
			if pf.field.Name == name && pf.present && !emitted[i] {
				out = append(out, pf.field)
				emitted[i] = true
				break
			}
		}
	}
	for i, pf := range fallback {
		if pf.present && !emitted[i] {
			out = append(out, pf.field)
		}
	}
	return out
}

// itoa3 formats a status code without allocating for well-known 3-digit
// codes; falls back to fmt.Sprintf for edge cases.
func itoa3(n int) string {
	if n >= 100 && n <= 999 {
		b := [3]byte{
			byte('0' + n/100),
			byte('0' + (n/10)%10),
			byte('0' + n%10),
		}
		return string(b[:])
	}
	return fmt.Sprintf("%d", n)
}

// waitDone blocks until the writer signals done, ctx ends, or the writer
// goroutine has exited without delivering a result.
//
// USK-812: when shutdown fires before the writer has called deliverDone, we
// must NOT immediately surface ErrWriterClosed because the writerLoop's
// drain branch (`case <-l.shutdown:` inside writerLoop) processes any
// already-queued requests on its way out. The write can still complete
// successfully on the wire after shutdown closes; the consumer side just
// needs to wait for the writer's authoritative result.
//
// Concrete failure mode this fixes — the
// TestE2E_LiveGRPCWeb_DispatchDeliversEnvelope/binary_proto flake:
//
//  1. client.Send(response HEADERS) — enqueued + processed; deliverDone(nil).
//  2. client.Send(response DATA, END_STREAM) — enqueued; writer goroutine
//     hasn't picked it up yet OR is mid-write.
//  3. The test client receives HEADERS via the writer's earlier flush,
//     eventually closes — kernel TCP RST/FIN propagates to the proxy's
//     frameReader → handleReadError(io.EOF) → close(l.shutdown).
//  4. Original code: waitDone for step 2's done picks `<-shutdown`,
//     returns ErrWriterClosed. But the writer's drain branch was about to
//     (or did) process the queued DATA write successfully — the bytes
//     reached the test client (cli.Do returned matching bytes) yet the
//     session recorded the Stream as state=error.
//
// So after `<-shutdown` fires, waitDone keeps waiting for done: the
// writer's eventual deliverDone — whether success or a real wire error — is
// the authoritative result. That wait is bounded by writerDone (USK-1547).
// writerLoop signals every request it took, and fails every request still
// queued or parked, before close(writerDone); a request failed by
// failWriteRequest on the enqueue side has done filled before the caller
// gets here. So once writerDone is closed, done either already holds the
// result or never will: a request that landed on the buffered writerQueue
// after the writer stopped reading it has no consumer. waitDone then
// returns ErrWriterClosed instead of blocking forever.
//
// ctx is honoured in both phases: caller-driven cancellation returns
// ctx.Err() promptly instead of waiting for the writer. Each ctx and
// writerDone exit peeks at done first, so a write that completed
// concurrently still reports its actual result instead of being shadowed by
// the pseudo-random select.
//
// This is the H2 close-vs-write twin of the HTTP/1.x USK-798 fix
// (responseReadyMu mutex+atomic+sync.Once), simpler because the writer
// goroutine itself owns the done channel and is the sole writer to it.
func waitDone(ctx context.Context, done chan error, shutdown, writerDone <-chan struct{}) error {
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return doneOr(done, ctx.Err())
	case <-shutdown:
	}
	// close(shutdown) racing a pending write must not surface as
	// ErrWriterClosed while the writer's drain loop may still process the
	// request; wait for its result, the writer's exit, or ctx.
	select {
	case err := <-done:
		return err
	case <-writerDone:
		return doneOr(done, ErrWriterClosed)
	case <-ctx.Done():
		return doneOr(done, ctx.Err())
	}
}

// doneOr returns the result already on done, or fallback when there is
// none.
func doneOr(done chan error, fallback error) error {
	select {
	case err := <-done:
		return err
	default:
		return fallback
	}
}
