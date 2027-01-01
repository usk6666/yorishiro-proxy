package http2

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
)

// readerLoop drives the frame-reader goroutine. One per Layer/connection.
// Exits on read error, EOF, or shutdown signal.
func (l *Layer) readerLoop() {
	defer close(l.readerDone)
	defer l.broadcastShutdown()

	for {
		f, err := l.frameReader.ReadFrame()
		if err != nil {
			if l.writerStalled.Load() {
				// The stall teardown closed the connection under the
				// read; it already recorded the reader error.
				return
			}
			l.handleReadError(l.frameSizeConnError(err))
			return
		}

		// Clean up streams the writer closed since the last frame, so a
		// frame on one of them is handled as a frame on a closed stream.
		l.drainRetired()

		// Connection-level frame dispatch (stream ID 0).
		if f.Header.StreamID == 0 {
			if err := l.handleConnFrame(f); err != nil {
				l.handleReadError(err)
				return
			}
			if l.writerStalled.Load() {
				return
			}
			continue
		}

		if err := l.handleStreamFrame(f); err != nil {
			l.handleReadError(err)
			return
		}
		if l.writerStalled.Load() {
			return
		}
	}
}

// handleConnFrame processes a frame with stream ID 0.
func (l *Layer) handleConnFrame(f *frame.Frame) error {
	switch f.Header.Type {
	case frame.TypeSettings:
		return l.handleSettingsFrame(f)
	case frame.TypePing:
		return l.handlePingFrame(f)
	case frame.TypeGoAway:
		return l.handleGoAwayFrame(f)
	case frame.TypeWindowUpdate:
		if err := l.conn.HandleWindowUpdate(f); err != nil {
			return err
		}
		l.signalWindowUpdate()
		return nil
	default:
		// Unknown connection-level frames are ignored per RFC 9113 §5.1.
		return nil
	}
}

func (l *Layer) handleSettingsFrame(f *frame.Frame) error {
	params, err := l.conn.HandleSettings(f)
	if err != nil {
		return err
	}
	if params == nil {
		// SETTINGS ACK — already recorded by Conn.
		return nil
	}
	// The peer's MAX_FRAME_SIZE caps what WE send (RFC 9113 §6.5.2); the
	// writer applies it when it writes the ACK, so it holds from the first
	// frame after the ACK on. Our receive cap is the value we advertised
	// and is never touched here (RFC 9113 §4.2, USK-1426).
	peer := l.conn.PeerSettings()
	l.readerEnqueue(writeRequest{settingsAck: &writeSettingsAck{peerMaxFrameSize: peer.MaxFrameSize}})
	// If the peer adjusted INITIAL_WINDOW_SIZE, the writer may have new
	// capacity; signal it.
	l.signalWindowUpdate()
	return nil
}

func (l *Layer) handlePingFrame(f *frame.Frame) error {
	needsAck, data, err := l.conn.HandlePing(f)
	if err != nil {
		return err
	}
	if needsAck {
		l.readerEnqueue(writeRequest{pingAck: &writePingAck{data: data}})
	}
	return nil
}

func (l *Layer) handleGoAwayFrame(f *frame.Frame) error {
	lastStreamID, errCode, debugData, err := l.conn.HandleGoAway(f)
	if err != nil {
		return err
	}
	// USK-820: surface the upstream-provided error code and debug data so
	// SETTINGS-class incompatibilities (e.g. a client emitting ENABLE_PUSH=1)
	// are diagnosable from logs. The synthesized StreamError.Reason below
	// retains the literal "GOAWAY" for callers that pattern-match on it,
	// but enriched with the RFC 9113 §7 error-code name.
	codeName := ErrCodeString(errCode)
	attrs := []any{
		slog.String("role", l.role.String()),
		slog.String("conn_stream_id", l.streamID),
		slog.Uint64("last_stream_id", uint64(lastStreamID)),
		slog.Uint64("err_code", uint64(errCode)),
		slog.String("err_code_name", codeName),
	}
	if len(debugData) > 0 {
		// Truncate aggressively: GOAWAY debugData is opaque ASCII per
		// RFC 9113 §6.8, but a hostile peer could blow up logs. Cap to
		// the same 256-byte ceiling other diagnostic surfaces use.
		const maxDebugDataLog = 256
		if len(debugData) > maxDebugDataLog {
			attrs = append(attrs,
				slog.String("debug_data", string(debugData[:maxDebugDataLog])),
				slog.Int("debug_data_truncated_bytes", len(debugData)-maxDebugDataLog),
			)
		} else {
			attrs = append(attrs, slog.String("debug_data", string(debugData)))
		}
	}
	slog.Warn("http2: peer sent GOAWAY", attrs...)

	// USK-992 / USK-994: fire every registered GOAWAY observer exactly
	// once before failStreamsAfterGoAway. Ordering matters: at this
	// point l.conn has recorded GOAWAY-received, so GoAwayClosed() will
	// read true for any subsequent IsStaleH2 check the observers'
	// consumers perform.
	//
	// Observers are contracted to be non-blocking (godoc on
	// WithGoAwayObserver / RegisterGoAwayObserver), but to defend
	// against a misbehaved consumer we snapshot the list under
	// goAwayObsMu and drop the lock BEFORE firing each cb. This both
	// prevents the readerLoop's lock from being held across cb runtime
	// and lets a cancel func called from another goroutine make
	// progress concurrently with an in-flight cb.
	//
	// Per-registration sync.Once (entry.once) enforces single-fire per
	// (Layer, registration) tuple — multi-GOAWAY bursts (RFC 9113 §6.8)
	// and any hostile-peer flood fire each observer at most once;
	// downstream debouncing (e.g. the proxybuild pre-warm worker's
	// cap=1 wake channel) is layered on top.
	l.goAwayObsMu.Lock()
	l.goAwayHit = true
	snapshot := make([]*goAwayObsEntry, len(l.goAwayObs))
	copy(snapshot, l.goAwayObs)
	l.goAwayObsMu.Unlock()
	for _, entry := range snapshot {
		e := entry
		e.once.Do(e.cb)
	}

	// Notify the streams this Layer opened with id > lastStreamID; the
	// peer's own streams are outside last_stream_id's scope (§6.8).
	l.failStreamsAfterGoAway(lastStreamID, &layer.StreamError{
		Code:   layer.ErrorRefused,
		Reason: fmt.Sprintf("GOAWAY (%s)", codeName),
	})
	return nil
}

// handleStreamFrame dispatches a frame with non-zero stream ID.
func (l *Layer) handleStreamFrame(f *frame.Frame) error {
	// After this Layer sent GOAWAY, frames for peer streams above its
	// last_stream_id belong to streams that will never be processed
	// (USK-1188, RFC 9113 §6.8).
	if f.Header.Type != frame.TypeContinuation && l.afterLocalGoAway(f.Header.StreamID) {
		return l.handleFrameAfterGoAway(f)
	}
	switch f.Header.Type {
	case frame.TypeHeaders:
		return l.handleStreamHeaders(f)
	case frame.TypeContinuation:
		return l.handleStreamContinuation(f)
	case frame.TypeData:
		return l.handleStreamData(f)
	case frame.TypeRSTStream:
		return l.handleStreamRST(f)
	case frame.TypeWindowUpdate:
		if err := l.conn.HandleWindowUpdate(f); err != nil {
			// Stream-level window update errors are stream errors; reply
			// with RST_STREAM and drop the stream.
			var se *StreamError
			if errors.As(err, &se) {
				l.readerEnqueue(writeRequest{rst: &writeRST{streamID: se.StreamID, code: se.Code}})
				l.failStream(se.StreamID, &layer.StreamError{
					Code:   layer.ErrorProtocol,
					Reason: se.Reason,
				})
				return nil
			}
			return err
		}
		l.signalWindowUpdate()
		return nil
	case frame.TypePushPromise:
		return l.handleStreamPushPromise(f)
	case frame.TypePriority:
		// PRIORITY is deprecated (RFC 9113 §5.3.2) and not propagated.
		return nil
	default:
		// Unknown frame types on a stream are ignored per RFC 9113 §5.1.
		return nil
	}
}

func (l *Layer) handleStreamHeaders(f *frame.Frame) error {
	fragment, err := f.HeaderBlockFragment()
	if err != nil {
		return err
	}
	endHeaders := f.Header.Flags.Has(frame.FlagEndHeaders)
	endStream := f.Header.Flags.Has(frame.FlagEndStream)

	if l.isNewPeerStream(f.Header.StreamID) {
		if l.conn.Streams().IsClosed(f.Header.StreamID) {
			return l.handleHeadersOnClosedStream(f.Header.StreamID, fragment, endHeaders)
		}
		// S-2 guard: refuse new peer-initiated streams beyond our
		// advertised MAX_CONCURRENT_STREAMS so a malicious peer can't
		// force unbounded allocation by opening 1, 3, 5, ... ad infinitum.
		// The refused stream is closed (RFC 9113 §5.1) but gets no entry:
		// MarkSeen alone makes later frames on it closed-stream frames.
		// Its header block is still decoded so the HPACK dynamic table
		// stays in sync (RFC 9113 §4.3).
		// NoteLocalReset: the refusal closes the stream from this
		// endpoint's side, so the peer's already-queued trailers on it
		// are ignored rather than taken for stream-id reuse.
		if l.peerStreamLimitExceeded() {
			l.conn.Streams().MarkSeen(f.Header.StreamID)
			l.conn.Streams().NoteLocalReset(f.Header.StreamID)
			l.readerEnqueue(writeRequest{rst: &writeRST{streamID: f.Header.StreamID, code: ErrCodeRefusedStream}})
			return l.discardHeaderFragment(f.Header.StreamID, fragment, endHeaders)
		}
	}

	if l.opts.beforeAcceptPeerStream != nil && l.isNewPeerStream(f.Header.StreamID) {
		l.opts.beforeAcceptPeerStream(f.Header.StreamID)
	}
	asm, ch, isNew := l.assemblerFor(f.Header.StreamID, true)
	if asm == nil {
		if l.afterLocalGoAway(f.Header.StreamID) {
			// GOAWAY went out while this new stream's HEADERS was being
			// handled (USK-1188): ignore the stream, keep HPACK in sync.
			return l.discardHeaderFragment(f.Header.StreamID, fragment, endHeaders)
		}
		return nil
	}
	if isNew {
		if l.opts.afterRegisterPeerStream != nil {
			l.opts.afterRegisterPeerStream(f.Header.StreamID)
		}
		_ = l.conn.Streams().Transition(f.Header.StreamID, EventRecvHeaders)
		if l.role == ServerRole {
			l.emitChannel(ch)
		}
	}
	l.updatePendingHeaderStream(asm, endHeaders)

	direction := l.headerDirection(asm)
	env, blockEndStream, err := asm.handleHeadersFrame(fragment, endHeaders, endStream, l.decoder, direction)
	if err != nil {
		return err
	}
	l.finishHeaderFrame(f.Header.StreamID, ch, asm, env, blockEndStream)
	return nil
}

// finishHeaderFrame is the shared tail of handleStreamHeaders and
// handleStreamContinuation. It delivers the event produced by a completed
// header block (if any) and, when that block's HEADERS frame carried
// END_STREAM, transitions the stream to half-closed (remote). blockEndStream
// comes from the assembler, which latches END_STREAM from the HEADERS frame
// across any CONTINUATION frames (RFC 9113 §6.2), so a split header block
// reaches the same stream state as a single-frame one (USK-1137).
func (l *Layer) finishHeaderFrame(streamID uint32, ch *channel, asm *eventAssembler, env *envelope.Envelope, blockEndStream bool) {
	if env != nil {
		l.deliverEnvelope(ch, env, asm, 0)
	}
	if blockEndStream {
		l.retireOnRecv(streamID, EventRecvEndStream)
	}
}

// handleHeadersOnClosedStream handles a HEADERS frame on a stream that has
// closed and been retired (USK-1144).
//
// A peer-initiated id this endpoint closed by sending RST_STREAM (consumer
// Close → CANCEL, a body limit, REFUSED_STREAM): the peer may already have
// queued more of its request (e.g. trailers), which RFC 9113 §5.1 says to
// ignore. Any other peer-initiated id: the peer is reusing a stream id,
// which RFC 9113 §5.1.1 makes a connection error PROTOCOL_ERROR — it must
// never open a new stream.
//
// A locally initiated id: the stream closed because this endpoint reset it
// (or the peer is misbehaving after END_STREAM); the peer may already have
// queued its response, which RFC 9113 §5.1 says to ignore.
//
// An ignored header block is still decoded so the HPACK dynamic table stays
// in sync (§4.3).
func (l *Layer) handleHeadersOnClosedStream(streamID uint32, fragment []byte, endHeaders bool) error {
	if !l.isLocallyInitiated(streamID) && !l.conn.Streams().WasLocallyReset(streamID) {
		return &ConnError{
			Code:   ErrCodeProtocol,
			Reason: fmt.Sprintf("HEADERS on closed stream %d", streamID),
		}
	}
	return l.discardHeaderFragment(streamID, fragment, endHeaders)
}

// updatePendingHeaderStream tracks which stream is mid-CONTINUATION so a
// subsequent CONTINUATION frame can be routed correctly. pendingAsm keeps
// the assembler collecting the block reachable even if the stream is retired
// (USK-1144) before the block completes, so every fragment still reaches
// the HPACK decoder.
func (l *Layer) updatePendingHeaderStream(asm *eventAssembler, endHeaders bool) {
	if !endHeaders {
		l.setPendingHeaderStream(asm.streamID)
		l.pendingAsm = asm
	} else {
		l.setPendingHeaderStream(0)
		l.pendingAsm = nil
	}
}

// headerDirection picks the direction for the next HEADERS block. For the
// initial block, use Send (ServerRole reading requests) or Receive
// (ClientRole reading responses). For a trailer block, mirror the direction
// of the initial block so the aggregator can associate trailers with the
// correct in-flight HTTPMessage.
func (l *Layer) headerDirection(asm *eventAssembler) envelope.Direction {
	if asm.phase == phaseTrailers && asm.initialDirSet {
		return asm.initialDirection
	}
	if l.role == ServerRole {
		return envelope.Send
	}
	return envelope.Receive
}

func (l *Layer) handleStreamContinuation(f *frame.Frame) error {
	if l.pendingHeaderStream != f.Header.StreamID {
		return &ConnError{
			Code:   ErrCodeProtocol,
			Reason: fmt.Sprintf("CONTINUATION on unexpected stream %d (pending %d)", f.Header.StreamID, l.pendingHeaderStream),
		}
	}
	fragment, err := f.ContinuationFragment()
	if err != nil {
		return err
	}
	endHeaders := f.Header.Flags.Has(frame.FlagEndHeaders)

	// A block being decoded only for HPACK sync (refused or closed stream).
	if l.discard != nil && l.discard.streamID == f.Header.StreamID {
		return l.discardHeaderFragment(f.Header.StreamID, fragment, endHeaders)
	}

	asm, ch, _ := l.assemblerFor(f.Header.StreamID, false)
	if asm == nil && l.pendingAsm != nil && l.pendingAsm.streamID == f.Header.StreamID {
		// The stream was retired mid-block; finish decoding the block. Its
		// Channel is terminated (only a reset can close a stream whose
		// peer is still sending headers), so the event is dropped.
		asm, ch = l.pendingAsm, l.pendingAsm.channel
	}
	if asm == nil {
		return nil
	}

	direction := envelope.Receive
	if l.role == ServerRole && asm.phase != phaseTrailers {
		direction = envelope.Send
	}
	if asm.initialDirSet {
		direction = asm.initialDirection
	}

	// CONTINUATION never carries END_STREAM (RFC 9113 §6.10); the assembler
	// applies the END_STREAM latched from the opening HEADERS frame.
	env, blockEndStream, err := asm.handleHeadersFrame(fragment, endHeaders, false, l.decoder, direction)
	if err != nil {
		return err
	}
	if endHeaders {
		l.setPendingHeaderStream(0)
		l.pendingAsm = nil
	}
	l.finishHeaderFrame(f.Header.StreamID, ch, asm, env, blockEndStream)
	return nil
}

func (l *Layer) handleStreamData(f *frame.Frame) error {
	payload, err := f.DataPayload()
	if err != nil {
		return err
	}
	endStream := f.Header.Flags.Has(frame.FlagEndStream)
	streamID := f.Header.StreamID
	length := f.Header.Length

	// Both windows are consumed with the full frame length, padding
	// included (RFC 9113 §6.9.1). Connection credit is counted on arrival
	// for every DATA frame — delivered, ignored or rejected alike — and
	// returned at the Layer's cadence (connWindowUpdate), so one
	// stream's consumer never holds back the connection window (RFC-001
	// §9.1 point 2). Stream credit is returned as the consumer reads
	// (channel.returnRecvCredit, point 3).
	if length > 0 {
		if err := l.conn.ConsumeRecvWindow(int32(length)); err != nil {
			return err
		}
		l.connWindowUpdate(length)
		if err := l.conn.Streams().ConsumeRecvWindow(streamID, int32(length)); err != nil {
			// DATA on a closed stream (USK-1144): typically frames the
			// peer sent before it saw our RST_STREAM, which RFC 9113 §5.1
			// says to ignore.
			if l.conn.Streams().IsClosed(streamID) {
				return nil
			}
			var se *StreamError
			if errors.As(err, &se) && se.Code == ErrCodeFlowControl {
				l.resetStreamFlowControl(streamID, se)
				return nil
			}
			return err
		}
	}

	asm, ch, _ := l.assemblerFor(streamID, false)
	if asm == nil {
		// The stream closed between the window accounting and here.
		return nil
	}

	// Always produce exactly one H2DataEvent per DATA frame (RFC-001 §9.1
	// revised — deterministic 1:1 mapping).
	env := asm.handleDataFrame(payload, endStream)

	// The pad-length byte and padding count against the stream window but
	// never reach the consumer, so their credit is returned now; it rides
	// the next batched WINDOW_UPDATE (RFC 9113 §6.9.1). Nothing is
	// returned on END_STREAM: the peer can send no more DATA.
	if pad := length - uint32(len(payload)); pad > 0 && !endStream {
		ch.returnRecvCredit(pad)
	}

	if env != nil {
		l.deliverEnvelope(ch, env, asm, uint32(len(payload)))
	}
	// Close the Channel's receive side if the assembler has reached its
	// terminal state. deliverEnvelope already does so on the terminal
	// path; this is an idempotent backstop.
	if asm.isDone() {
		ch.markRecvEnded()
		l.closeChannelRecv(ch)
	}
	if endStream {
		l.retireOnRecv(streamID, EventRecvEndStream)
	}
	return nil
}

// resetStreamFlowControl handles DATA beyond the stream receive window the
// Layer advertised: a stream error FLOW_CONTROL_ERROR (RFC 9113 §6.9.1).
// The stream is reset and its Channel fails with the events already queued
// still deliverable; the connection and its other streams carry on. The
// frame's connection credit has already been returned.
//
// A stream whose channel already ended with a reset of its own — this one,
// queued for an earlier over-window frame and not yet written, or any other
// — or that its consumer closed (Close queues its own RST_STREAM) gets no
// further RST_STREAM: the peer may keep sending until it reads the first.
func (l *Layer) resetStreamFlowControl(streamID uint32, se *StreamError) {
	l.mu.Lock()
	ch := l.channels[streamID]
	l.mu.Unlock()
	if ch != nil && (ch.streamAlreadyReset() || ch.closedLocal.Load()) {
		return
	}
	slog.Debug("http2: peer exceeded the stream receive window; resetting stream",
		"role", l.role.String(),
		"conn_stream_id", l.streamID,
		"h2_stream_id", streamID,
		"reason", se.Reason)
	l.readerEnqueue(writeRequest{rst: &writeRST{streamID: streamID, code: ErrCodeFlowControl}})
	l.failStream(streamID, &layer.StreamError{
		Code:   layer.ErrorProtocol,
		Reason: "FLOW_CONTROL_ERROR: " + se.Reason,
	})
}

// resetStreamQueueFull handles a stream whose unread receive queue reached
// one of the bounds flow control does not provide (RFC-001 §9.1 point 3):
// the event cap (Layer.streamEventCap, counting every queued event, since
// flow control bounds DATA by bytes but not by frame count) or the queued
// header-block budget (Layer.streamHeaderBudget). A compliant peer can
// reach either — many small frames, or 1xx responses, sent to a stream
// whose consumer is held — so this is not taken as misbehaviour; the
// stream is reset with ENHANCE_YOUR_CALM to bound the memory. Its consumer
// gets the queued events, then the stream error. Sibling streams are
// unaffected.
//
// The first reset for each bound on a connection is logged at Warn, later
// ones at Debug (R16 operator signal without a per-stream log flood).
func (l *Layer) resetStreamQueueFull(ch *channel, res pushResult) {
	streamID := ch.h2Stream.Load()
	attrs := []any{
		"role", l.role.String(),
		"conn_stream_id", l.streamID,
		"h2_stream_id", streamID,
	}
	var msg, reason string
	var warned *atomic.Bool
	if res == pushHeaderOverflow {
		warned = &l.headerBudgetWarned
		msg = "http2: stream reset: unread header-block bytes reached budget"
		reason = fmt.Sprintf("ENHANCE_YOUR_CALM: unread header blocks reached the per-stream budget of %d bytes", l.streamHeaderBudget)
		attrs = append(attrs, "queued_header_bytes", ch.queuedHeaderBytes(), "header_budget", l.streamHeaderBudget)
	} else {
		warned = &l.eventCapWarned
		msg = "http2: stream reset: unread event queue reached cap"
		reason = fmt.Sprintf("ENHANCE_YOUR_CALM: unread event queue reached the per-stream cap of %d events", l.streamEventCap)
		attrs = append(attrs, "queued_events", ch.queuedEvents(), "event_cap", l.streamEventCap)
	}
	if warned.CompareAndSwap(false, true) {
		slog.Warn(msg, attrs...)
	} else {
		slog.Debug(msg, attrs...)
	}
	l.readerEnqueue(writeRequest{rst: &writeRST{streamID: streamID, code: ErrCodeEnhanceYourCalm}})
	l.failStream(streamID, &layer.StreamError{
		Code:   layer.ErrorProtocol,
		Reason: reason,
	})
}

// connWindowUpdate returns n bytes of DATA that arrived as connection
// credit (RFC-001 §9.1 point 2). The credit is counted on arrival and
// handed to the writer when the Layer's cadence (l.connCredit, see
// connCreditPolicyFor) says so: for every arrival on a ServerRole Layer,
// batched like the fingerprint's browser on a ClientRole one. It never
// waits for writer-queue space, so a peer that stops reading cannot stall
// the reader with DATA (USK-1418). Reader goroutine only. No-op for n == 0.
func (l *Layer) connWindowUpdate(n uint32) {
	if n == 0 {
		return
	}
	p := l.connCredit
	if p.batch == 0 {
		l.grantConnCredit(n)
		return
	}
	// The sum stays below the connection window, which ConsumeRecvWindow
	// has just bounded (at most 2^31-1), so it cannot overflow.
	l.connUnacked += n
	fire := l.connUnacked >= p.batch
	if p.strict {
		fire = l.connUnacked > p.batch
	}
	var now time.Time
	if p.idle > 0 {
		now = l.now()
		if !fire && now.Sub(l.lastConnWU) >= p.idle {
			fire = true
		}
	}
	if !fire {
		return
	}
	l.grantConnCredit(l.connUnacked)
	l.connUnacked = 0
	l.lastConnWU = now
}

func (l *Layer) handleStreamRST(f *frame.Frame) error {
	streamID := f.Header.StreamID
	code, ignored, err := l.conn.HandleRSTStream(f)
	if err != nil {
		return err
	}
	if ignored {
		// RST_STREAM on a stream that had already closed (USK-1144),
		// including one the writer retired concurrently: permitted and
		// ignored (RFC 9113 §5.1 "closed"). Its Channel was already told
		// how the stream ended, and recording a write reset now could
		// outlive the Channel's release (nothing would ever prune it).
		return nil
	}
	// The stream is closed now; retire it after the Channel is notified.
	defer l.retireAfterRecvRST(streamID)
	// RFC 9113 §5.4.2: RST_STREAM(NO_ERROR) signals the peer no longer
	// needs the stream — graceful cleanup, not a failure. Go's net/http2
	// server emits it after a handler returns without draining the request
	// body, even when the response was completed cleanly. Treat as EOF so
	// the consumer's Next returns io.EOF rather than a StreamError; if we
	// surfaced the error here, lateClientErrorWatcher would cascade a
	// CANCEL to the original client and abort an exchange that was already
	// successful on the wire.
	//
	// USK-1166: either way the stream is closed for sending (RFC 9113 §5.1),
	// so the writer drops DATA / HEADERS parked or queued for it. NO_ERROR
	// completes those Sends with nil — RFC 9113 §8.1's "abort transmission
	// of a request without error" after an early complete response (e.g. a
	// 413 for an upload); any other code completes them with the stream
	// error.
	if code == ErrCodeNo {
		// USK-1423: mark the stream before its writes are released, so a
		// Send the reset completes with nil happens-after the mark and a
		// forwarder can stop reading the request body it streams.
		l.mu.Lock()
		ch := l.channels[streamID]
		l.mu.Unlock()
		if ch != nil {
			ch.peerResetNoError.Store(true)
		}
		l.resetStreamWrites(f.Header.StreamID, nil)
		l.gracefulCloseStream(f.Header.StreamID)
		return nil
	}
	// The only place a peer wire code is attached (USK-1269): Code is the
	// lossy classification; PeerWireCode keeps the exact value so the
	// session can relay it to the other leg verbatim. Proxy-synthesized
	// terminations (GOAWAY refusals, local resets, MarkTerminatedWithRST)
	// never set it.
	se := &layer.StreamError{
		Code:            translateH2StreamError(code),
		Reason:          ErrCodeString(code),
		PeerWireCode:    code,
		HasPeerWireCode: true,
	}
	l.resetStreamWrites(f.Header.StreamID, se)
	l.failStream(f.Header.StreamID, se)
	return nil
}

// gracefulCloseStream marks the stream's recv side as ended with io.EOF,
// without queuing a StreamError. Used for RST_STREAM(NO_ERROR), which is
// the peer's "stream no longer needed" signal.
func (l *Layer) gracefulCloseStream(streamID uint32) {
	l.mu.Lock()
	ch, ok := l.channels[streamID]
	asm := l.assemblers[streamID]
	l.mu.Unlock()
	if !ok {
		return
	}
	if asm != nil {
		asm.phase = phaseDone
	}
	ch.markRecvEnded()
	ch.markTerminated(io.EOF)
	l.closeChannelRecv(ch)
}

// handleStreamPushPromise enforces RFC 9113 §§5.1.1/6.5.2/6.6 rejection of
// anomalous PUSH_PROMISE frames. HTTP/2 server-push RECORDING was retired in
// USK-823 (Chrome dropped push in 2022; Firefox/Safari followed; CDN majors
// don't push), so the proxy no longer surfaces pushed streams as recordable
// flows. What remains is the wire-protocol obligation:
//
//   - ServerRole MUST treat a peer-sent PUSH_PROMISE as PROTOCOL_ERROR
//     (only servers push; clients sending PUSH_PROMISE is a spec violation).
//   - ClientRole that advertised SETTINGS_ENABLE_PUSH=0 (the new default per
//     RFC 9113 §6.5.2, USK-820) MUST treat any received PUSH_PROMISE as
//     PROTOCOL_ERROR. With the previous WithEnablePush override gone, this
//     branch covers every ClientRole Layer the proxy now constructs.
//
// Both branches return *ConnError so the reader loop emits GOAWAY with the
// matching error code and tears down the connection. We deliberately do not
// allocate channels, decode the header block, or run state-machine
// transitions for the promised stream — the connection is fatal at this
// point.
func (l *Layer) handleStreamPushPromise(f *frame.Frame) error {
	if l.role == ServerRole {
		return &ConnError{
			Code:   ErrCodeProtocol,
			Reason: "server received PUSH_PROMISE",
		}
	}
	if l.conn.LocalSettings().EnablePush == 0 {
		return &ConnError{
			Code:   ErrCodeProtocol,
			Reason: "PUSH_PROMISE with local SETTINGS_ENABLE_PUSH=0",
		}
	}
	// Defensive: prior to USK-823 a ClientRole layer could explicitly
	// opt back into push reception via WithEnablePush(true). That escape
	// hatch is gone, so EnablePush should be 0 on every ClientRole layer
	// the proxy now constructs. If a future caller resurrects the option
	// without restoring the recording path, treat any incoming
	// PUSH_PROMISE as a protocol error rather than silently drop frames.
	return &ConnError{
		Code:   ErrCodeProtocol,
		Reason: "PUSH_PROMISE rejected: server-push recording retired (USK-823)",
	}
}

// assemblerFor returns (assembler, channel) for streamID, optionally creating
// the assembler+channel if missing (createIfMissing=true). Returns (nil, nil, false)
// if the stream is closed or the layer is shut down.
func (l *Layer) assemblerFor(streamID uint32, createIfMissing bool) (*eventAssembler, *channel, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil, nil, false
	}

	if asm, ok := l.assemblers[streamID]; ok {
		return asm, asm.channel, false
	}
	if !createIfMissing {
		return nil, nil, false
	}
	// A new peer stream above the last_stream_id of a GOAWAY already sent
	// is not opened (USK-1188). Checked under l.mu, which the idle GOAWAY
	// also holds while it decides and marks GoAwaySent.
	if l.afterLocalGoAway(streamID) {
		return nil, nil, false
	}

	ch := newChannel(l, streamID)
	l.channels[streamID] = ch
	asm := newEventAssembler(streamID, ch)
	l.assemblers[streamID] = asm
	l.conn.Streams().SetLastPeerStreamID(streamID)
	return asm, ch, true
}

// emitChannel sends ch on the Channels() output channel. Non-blocking on
// shutdown; drops the channel emission if the consumer has already torn down.
func (l *Layer) emitChannel(ch *channel) {
	select {
	case l.channelOut <- ch:
	case <-l.shutdown:
	}
}

// deliverEnvelope queues env for ch's consumer. It never blocks: the queued
// DATA is bounded by the stream window the Layer advertised (stream credit
// is only returned as the consumer reads), the event count by
// Layer.streamEventCap and the header-block bytes by
// Layer.streamHeaderBudget; a breach of either of the last two resets the
// stream (USK-1399). credit is the event's stream flow-control credit — its
// DATA payload length, 0 for header blocks.
//
// The event is dropped when the channel has been terminated (consumer
// Close, MarkTerminatedWithRST, a stream error) or its receive side closed
// (USK-721: a stray frame after the assembler's terminal state): the
// stream is over from the consumer's perspective.
func (l *Layer) deliverEnvelope(ch *channel, env *envelope.Envelope, asm *eventAssembler, credit uint32) {
	if env.FlowID == "" {
		env.FlowID = uuid.New().String()
	}
	if env.Context.ReceivedAt.IsZero() {
		env.Context = l.envelopeContextWithTime()
	}
	l.captureFirstPeerHeaders(env)

	select {
	case <-ch.termDone:
		return
	default:
	}

	// Mark recvEndStream BEFORE queuing the terminal envelope. A consumer
	// that reads the final event and immediately calls Close() must see
	// recvEndStream=true so the channel does not emit RST_STREAM(CANCEL) on a
	// stream that finished cleanly (e2e flake observed in
	// TestRawBytesRecording_ContainsWireFrames and friends). It also stops
	// the consumer's reads of the last events from sending a stream
	// WINDOW_UPDATE the peer can no longer use.
	terminal := asm != nil && asm.isDone()
	if terminal {
		ch.markRecvEnded()
	}
	switch res := ch.push(env, credit, l.streamEventCap); res {
	case pushOverflow, pushHeaderOverflow:
		l.resetStreamQueueFull(ch, res)
		return
	case pushDropped:
		return
	}
	if terminal {
		l.closeChannelRecv(ch)
	}
}

// closeChannelRecv closes ch's receive side: events already queued stay
// deliverable, after which the consumer sees io.EOF (or the stream error
// installed by failStream). Idempotent.
//
// USK-721: distinct from markTerminated / termDone so this path does NOT
// install a terminal error — letting a later RST_STREAM (failStream) win
// the first-writer-wins race in markTerminated.
func (l *Layer) closeChannelRecv(ch *channel) {
	ch.closeRecv()
}

// failStream delivers a stream error to ch and closes its recv side.
func (l *Layer) failStream(streamID uint32, se *layer.StreamError) {
	l.mu.Lock()
	ch, ok := l.channels[streamID]
	asm := l.assemblers[streamID]
	l.mu.Unlock()
	if !ok {
		return
	}
	select {
	case ch.errCh <- se:
	default:
	}
	// Populate Err before closing termDone so subscribers observe a stable
	// value. First-writer-wins: a prior local markTerminated (e.g. from
	// channel.Close) keeps its terminal error.
	ch.markTerminated(se)
	if asm != nil {
		asm.phase = phaseDone
	}
	l.closeChannelRecv(ch)
}

// failStreamsAfterGoAway notifies every open stream THIS Layer initiated
// with id > lastStreamID.
//
// RFC 9113 §6.8: a GOAWAY's last_stream_id is the highest stream "initiated
// by the receiver of the GOAWAY" that the sender processed, so it says
// nothing about the streams the GOAWAY's sender opened itself. On a
// ServerRole Layer that means a client GOAWAY (e.g. a browser draining with
// GOAWAY(0)) leaves the client's own in-flight streams untouched (USK-1174);
// they end normally or via connection teardown.
func (l *Layer) failStreamsAfterGoAway(lastStreamID uint32, se *layer.StreamError) {
	l.mu.Lock()
	channels := make([]*channel, 0)
	for id, ch := range l.channels {
		if l.isLocallyInitiated(id) && id > lastStreamID {
			channels = append(channels, ch)
			// USK-1166: the peer ignores every further frame on a
			// refused stream, so the writer drops its queued / parked
			// writes rather than holding them for window that will
			// never come.
			l.resetStreamWrites(id, se)
		}
	}
	l.mu.Unlock()
	for _, ch := range channels {
		select {
		case ch.errCh <- se:
		default:
		}
		ch.markTerminated(se)
		l.closeChannelRecv(ch)
	}
}

// isLocallyInitiated reports whether streamID was opened by this endpoint:
// clients use odd ids, servers even ids (RFC 9113 §5.1.1).
func (l *Layer) isLocallyInitiated(streamID uint32) bool {
	return (streamID%2 == 1) == (l.role == ClientRole)
}

// broadcastShutdown terminates every channel, closes its receive side and
// closes the channelOut chan. Idempotent.
func (l *Layer) broadcastShutdown() {
	l.mu.Lock()
	channels := make([]*channel, 0, len(l.channels))
	for _, ch := range l.channels {
		channels = append(channels, ch)
	}
	l.mu.Unlock()

	for _, ch := range channels {
		ch.markTerminated(io.EOF)
		l.closeChannelRecv(ch)
	}
	l.closeChannelOutOnce.Do(func() {
		close(l.channelOut)
	})
}

// signalWindowUpdate wakes the writer so it resumes DATA parked on flow
// control and applies pending stream resets (USK-1166). Never blocks.
func (l *Layer) signalWindowUpdate() {
	select {
	case l.windowUpdated <- struct{}{}:
	default:
	}
}

// frameSizeConnError turns a frame larger than the MAX_FRAME_SIZE we
// advertised into a FRAME_SIZE_ERROR connection error (RFC 9113 §4.2) and
// fails every open stream with a StreamError naming it, so the anomaly is
// recorded with each stream instead of the streams ending with a plain
// io.EOF. It runs on the reader goroutine before handleReadError closes
// shutdown, so broadcastShutdown's later markTerminated(io.EOF) is a no-op
// for those streams. Any other error is returned unchanged.
//
// Only the 9-byte header of the oversized frame was read, so the Reason
// lists the header fields; the payload never reached us.
func (l *Layer) frameSizeConnError(err error) error {
	var sizeErr *frame.SizeError
	if !errors.As(err, &sizeErr) {
		return err
	}
	h := sizeErr.Header
	reason := fmt.Sprintf("FRAME_SIZE_ERROR: %s frame (flags 0x%02x) on stream %d of %d bytes exceeds advertised MAX_FRAME_SIZE %d",
		h.Type, uint8(h.Flags), h.StreamID, h.Length, sizeErr.Max)
	l.failOpenStreams(&layer.StreamError{Code: layer.ErrorProtocol, Reason: reason})
	return &ConnError{Code: ErrCodeFrameSize, Reason: reason}
}

// failOpenStreams fails every stream whose receive half is still open with
// se (see failStream). A stream that already received its END_STREAM stays
// in l.channels until the consumer closes it; it finished cleanly, so it is
// left for broadcastShutdown to end with io.EOF rather than being recorded
// with a sibling's error. recvEndStream is set on this (reader) goroutine.
func (l *Layer) failOpenStreams(se *layer.StreamError) {
	l.mu.Lock()
	chs := make(map[uint32]*channel, len(l.channels))
	for id, ch := range l.channels {
		chs[id] = ch
	}
	l.mu.Unlock()
	ids := make([]uint32, 0, len(chs))
	for id, ch := range chs {
		ch.mu.Lock()
		ended := ch.recvEndStream
		ch.mu.Unlock()
		if !ended {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		l.failStream(id, se)
	}
}

// handleReadError is called when the reader cannot proceed.
func (l *Layer) handleReadError(err error) {
	if errors.Is(err, io.EOF) {
		l.shutdownOnce.Do(func() { close(l.shutdown) })
		return
	}

	l.lastErrMu.Lock()
	l.lastErr = err
	l.lastErrMu.Unlock()

	var ce *ConnError
	if errors.As(err, &ce) {
		last := l.conn.Streams().LastPeerStreamID()
		// USK-1175: record GoAwaySent before the GOAWAY is enqueued, not
		// after the writer has put it on the wire. Otherwise the peer can
		// read our GOAWAY while GoAwaySent is still false, and a first
		// Send in that window passes goAwayRefusal() and puts HEADERS on
		// the wire after our GOAWAY (RFC 9113 §6.8). The mark is taken
		// under l.mu, which Send holds across its check and its HEADERS
		// enqueue: either that HEADERS is queued ahead of this GOAWAY, or
		// Send observes the flag and refuses. The enqueue itself stays
		// outside l.mu so a full writer queue cannot block Close (which
		// takes l.mu before closing shutdown), and is bounded by
		// readerEnqueueTimeout (USK-1418): if the writer cannot take it,
		// the stall teardown ends the connection and lastErr keeps err.
		l.mu.Lock()
		l.conn.MarkGoAwaySent(last)
		l.mu.Unlock()
		l.readerEnqueue(writeRequest{goAway: &writeGoAway{
			lastStreamID: last,
			code:         ce.Code,
		}})
	}
	l.shutdownOnce.Do(func() { close(l.shutdown) })
}

// envelopeContextWithTime returns the layer's context template with a fresh
// ReceivedAt timestamp.
func (l *Layer) envelopeContextWithTime() envelope.EnvelopeContext {
	c := l.opts.ctx
	l.applyTargetHost(&c)
	c.ReceivedAt = time.Now()
	return c
}

// isNewPeerStream reports whether streamID has no assembler: a stream not
// yet seen on this connection, or one that has closed and been retired
// (USK-1144; the caller tells the two apart with StreamMap.IsClosed).
func (l *Layer) isNewPeerStream(streamID uint32) bool {
	if streamID == 0 {
		return false
	}
	l.mu.Lock()
	_, exists := l.assemblers[streamID]
	l.mu.Unlock()
	return !exists
}

// peerStreamLimitExceeded reports whether accepting a new peer-initiated
// stream would exceed our advertised SETTINGS_MAX_CONCURRENT_STREAMS.
func (l *Layer) peerStreamLimitExceeded() bool {
	limit := l.conn.LocalSettings().MaxConcurrentStreams
	if limit == 0 {
		return false
	}
	return uint32(l.conn.Streams().ActiveCount()) >= limit
}
