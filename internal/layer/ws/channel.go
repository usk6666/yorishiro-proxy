package ws

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
)

// wsChannel implements layer.Channel for a single WebSocket bidirectional
// stream. Read goroutine model is Next-driven (no background read pump):
// each Next call consumes one frame from the wire and emits one Envelope.
//
// The terminal-state contract follows the RFC-001 N1 design:
//
//   - termErr is populated via markTerminated BEFORE recvDone is closed,
//     so any observer of Closed() reading Err() sees a stable value.
//   - markTerminated is first-writer-wins (sync.Once on the close side,
//     guarded by termMu on the err side).
//   - Close on the Channel itself is a no-op: the Layer owns the wire
//     resources (matches the http1 channel.Close pattern).
type wsChannel struct {
	layer    *Layer
	streamID string
	role     Role

	mu        sync.Mutex
	nextSeq   int
	closeSeen bool // a Close-frame envelope has been emitted; next Next returns io.EOF

	// Per-direction deflate state. Lazily initialised from options the
	// first time a frame in that direction is seen.
	clientDS *deflateState
	serverDS *deflateState
	opts     *options

	// Per-direction reassembly buffer for compressed fragmented messages.
	// When a frame with Compressed=true && Fin=false is observed, its
	// payload bytes are appended; the FIN frame triggers decompression
	// over the concatenated buffer per RFC 7692 fragmentation rules.
	clientFragBuf []byte
	clientFragOn  bool
	serverFragBuf []byte
	serverFragOn  bool

	// Termination state.
	termOnce sync.Once
	termMu   sync.Mutex
	termErr  error
	recvDone chan struct{}

	// lastClose caches the wire-observed Close-frame WSMessage so
	// markTerminated can deliver it to (ws, on_close) hooks. nil when
	// the connection terminated without ever observing a peer Close
	// frame; markTerminated then synthesizes a 1006 (abnormal closure)
	// WSMessage.
	lastClose *envelope.WSMessage

	// firstNextLogged fires the USK-841 Phase A milestone (e) trace exactly
	// once per Channel. The trace records that wsChannel.Next observed its
	// first wire-read attempt — distinguishing "post-Upgrade session never
	// started reading WS frames" from "ws.Layer started reading but every
	// read errored". Operator-relevant because WS swap orchestration is
	// rare; not a noisy hot-path log.
	firstNextLogged sync.Once
}

// newChannel constructs a wsChannel under the given Layer. The Layer
// holds the canonical reference and the Channel borrows reader/writer/
// closer pointers via the Layer struct.
func newChannel(l *Layer, streamID string, role Role, opts *options) *wsChannel {
	c := &wsChannel{
		layer:    l,
		streamID: streamID,
		role:     role,
		opts:     opts,
		recvDone: make(chan struct{}),
		nextSeq:  opts.initialSequence,
	}
	if opts.deflateEnabled {
		if opts.clientDeflate.enabled {
			c.clientDS = newDeflateState(opts.clientDeflate)
		}
		if opts.serverDeflate.enabled {
			c.serverDS = newDeflateState(opts.serverDeflate)
		}
	}
	return c
}

// StreamID returns the caller-supplied stream identifier.
func (c *wsChannel) StreamID() string { return c.streamID }

// EnvelopeConnID returns the EnvelopeContext.ConnID stamped on every
// Envelope this Channel emits. The session-level keepalive goroutine
// (USK-854) reads this so the plugin opt-out lookup
// (ctx.stream_state["ws_hold_keepalive"]) sees the same ConnID a
// (ws, on_upgrade, pre) plugin hook used when writing the value.
// Returns the empty string when no EnvelopeContext template was
// configured (test paths that bypass ws.WithEnvelopeContext).
func (c *wsChannel) EnvelopeConnID() string {
	if c == nil || c.opts == nil {
		return ""
	}
	return c.opts.ctxTmpl.ConnID
}

// Closed returns a channel that fires when the wsChannel has reached its
// terminal state. termErr is populated before this fires.
func (c *wsChannel) Closed() <-chan struct{} { return c.recvDone }

// Err returns the cached terminal error (nil before recvDone fires;
// io.EOF on graceful termination; *layer.StreamError on abnormal).
func (c *wsChannel) Err() error {
	c.termMu.Lock()
	defer c.termMu.Unlock()
	return c.termErr
}

// Close is a no-op. The Layer owns the underlying reader/writer/closer
// triple; the wrapper channel does not directly close transport
// resources. Mirrors the internal/layer/http1 channel.Close contract.
func (c *wsChannel) Close() error { return nil }

// markTerminated caches err as the terminal error (first call wins,
// guarded by termMu) and closes recvDone exactly once. Safe to call from
// multiple goroutines.
//
// On the first call we also fire (ws, on_close) lifecycle hooks (USK-683)
// and the configured pluginv2 state release. Ordering inside the once
// block:
//
//  1. close(recvDone) — terminal signal observers (e.g. session-level
//     RST watchers) unblock.
//  2. fireOnClose — (ws, on_close) hooks run with transaction_state
//     still live so plugin code can read whatever earlier on_message
//     hooks stashed.
//  3. releaseTransactionState — backing ScopedState (transaction scope)
//     is cleared after the hook returns.
//  4. releaseStreamState — per-Stream ScopedState is cleared (USK-853).
//     After USK-848 the handshake StreamID survived the protocol flip
//     and is shared with this Channel; this Layer is the canonical
//     owner that fires ReleaseStream.
//
// USK-670 reserved the lifecycle ordering (channel.go documentation);
// USK-683 realised on_close; USK-853 wires the Stream-scope release.
func (c *wsChannel) markTerminated(err error) {
	c.termOnce.Do(func() {
		c.termMu.Lock()
		if c.termErr == nil {
			c.termErr = err
		}
		c.termMu.Unlock()
		close(c.recvDone)
		c.fireOnClose()
		c.releaseTransactionState()
		c.releaseStreamState()
	})
}

// fireOnClose dispatches (ws, on_close) hooks via the configured
// lifecycleEngine. No-op when no Engine is wired. The msg payload is
// derived from lastClose (the most recent peer Close frame) when
// available; otherwise a synthetic WSMessage with CloseCode=1006
// (abnormal closure) is constructed so the plugin always sees a stable
// shape. Errors from FireLifecycle are swallowed (fail-soft per RFC
// §9.3): a misbehaving plugin must not break wire teardown.
func (c *wsChannel) fireOnClose() {
	if c.opts == nil || c.opts.lifecycleEngine == nil {
		return
	}
	c.termMu.Lock()
	last := c.lastClose
	c.termMu.Unlock()

	var payloadMsg *envelope.WSMessage
	if last != nil {
		payloadMsg = last
	} else {
		// Synthetic 1006 (abnormal closure). RFC 6455 close reasons are
		// peer-supplied UTF-8 strings; surfacing the internal Go error
		// would surprise plugin authors expecting wire-style reasons.
		// The terminal error is still observable via Channel.Err().
		payloadMsg = &envelope.WSMessage{
			Opcode:    envelope.WSClose,
			Fin:       true,
			CloseCode: 1006,
		}
	}
	envCtx := c.opts.ctxTmpl
	env := &envelope.Envelope{
		StreamID: c.streamID,
		Protocol: envelope.ProtocolWebSocket,
		Message:  payloadMsg,
		Context:  envCtx,
	}
	payload := pluginv2.BuildWSCloseDict(payloadMsg)
	_, _ = c.opts.lifecycleEngine.FireLifecycle(context.Background(), pluginv2.ProtoWS, pluginv2.EventOnClose, env, payload)
}

// releaseTransactionState fires the configured pluginv2.StateReleaser for
// this Channel's (ConnID, StreamID) — the WS upgrade-pair scope. No-op
// when no releaser was configured or when the Layer's EnvelopeContext
// has no ConnID.
func (c *wsChannel) releaseTransactionState() {
	if c.opts == nil || c.opts.stateReleaser == nil {
		return
	}
	if c.opts.ctxTmpl.ConnID == "" {
		return
	}
	c.opts.stateReleaser.ReleaseTransaction(c.opts.ctxTmpl.ConnID, c.streamID)
}

// releaseStreamState fires the configured pluginv2.StateReleaser for the
// Channel's StreamID — the per-Stream scope cleanup added in USK-853 to
// close the gap left by USK-848 (where the http1 handshake StreamID
// survives the protocol flip and is shared with this Channel). No-op
// when no releaser was configured, when ConnID is unset, or when
// streamID is empty.
func (c *wsChannel) releaseStreamState() {
	if c.layer == nil {
		return
	}
	c.layer.releaseStreamState(c.streamID)
}

// readDirection returns the Direction stamped on envelopes produced by
// Next(). It is driven by Role: RoleServer reads client→server frames
// (Direction=Send); RoleClient reads server→client frames (Direction=
// Receive).
func (c *wsChannel) readDirection() envelope.Direction {
	if c.role == RoleServer {
		return envelope.Send
	}
	return envelope.Receive
}

// sendDirection returns the Direction stamped on envelopes produced by
// Send(). RoleServer writes server→client frames (Direction=Receive);
// RoleClient writes client→server frames (Direction=Send).
func (c *wsChannel) sendDirection() envelope.Direction {
	if c.role == RoleServer {
		return envelope.Receive
	}
	return envelope.Send
}

// Next consumes the next WebSocket frame from the wire and returns one
// Envelope per call. Returns io.EOF on graceful termination (peer
// half-closed before sending a frame, OR after a Close-frame envelope
// was emitted). Returns *layer.StreamError on protocol violations,
// mid-frame reader errors, deflate failures, etc.
func (c *wsChannel) Next(ctx context.Context) (*envelope.Envelope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// USK-880: propagate ctx.Deadline() to the underlying conn so callers
	// that wrap ctx with WithTimeout (e.g. handleResendWS at rtCtx) see
	// the wire read fail at deadline instead of blocking until peer EOF.
	// Mirrors internal/layer/bytechunk/channel.go:43-50. The closer is a
	// net.Conn in all production paths (resend_ws, proxybuild); test paths
	// that wire io.Pipe-style synthetic readers degrade to no-op via the
	// type-assertion miss, which is the intended fail-soft behavior.
	if deadline, ok := ctx.Deadline(); ok {
		if setter, ok := c.layer.closer.(interface {
			SetReadDeadline(time.Time) error
		}); ok {
			_ = setter.SetReadDeadline(deadline)
			defer setter.SetReadDeadline(time.Time{}) //nolint:errcheck
		}
	}

	// Cached terminal state from a previous Next or a prior Send error:
	// surface immediately. Checked BEFORE the closeSeen short-circuit so a
	// prior StreamError is never masked by io.EOF if a future refactor
	// allows both flags to coexist.
	if termErr := c.Err(); termErr != nil {
		return nil, termErr
	}

	c.mu.Lock()
	if c.closeSeen {
		c.mu.Unlock()
		c.markTerminated(io.EOF)
		return nil, io.EOF
	}
	c.mu.Unlock()

	frame, raw, err := ReadFrameRawLimit(c.layer.reader, c.opts.frameCap())
	// USK-841 Phase A milestone (e): emit ONE Debug log on the first
	// wire-read attempt per Channel. Captures whether the read returned a
	// frame (opcode + length) or an error (typed reason). Operators tracing
	// "WS frames not recorded" filter by phase=wsChannel-Next-first and
	// match streamID against the runUpgradeWS milestones to localize the
	// blocking site. Fail-soft: log path is fully inside a sync.Once so the
	// hot path is unaffected after the first frame.
	c.logFirstNext(frame, raw, err)
	if err != nil {
		// USK-880: deadline-fired reads must surface as canonical
		// context.DeadlineExceeded so callers (resend_ws) can wrap the
		// error consistently with other timeout paths. mapReadError would
		// otherwise classify the net.OpError as ErrorProtocol.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, c.mapReadError(err, raw)
	}

	dir := c.readDirection()
	// RFC 8441 §5.3: in h2 mode, MASK MUST NOT be set in either
	// direction. A peer that violates this is reported as a stream-level
	// protocol error so the operator can see the deviation in the flow
	// record, while the proxy stays alive (no panic, no silent fallback).
	// Checked on the parsed Frame BEFORE buildEnvelope so the observed
	// payload is preserved in Envelope.Raw via the caller's path.
	if c.opts != nil && c.opts.h2Mode && frame.Masked {
		se := &layer.StreamError{
			Code:   layer.ErrorProtocol,
			Reason: "ws: h2 mode: peer set MASK bit (RFC 8441 §5.3 violation)",
		}
		c.markTerminated(se)
		return nil, se
	}
	env, buildErr := c.buildEnvelope(frame, raw, dir)
	if buildErr != nil {
		c.markTerminated(buildErr)
		return nil, buildErr
	}
	return env, nil
}

// logFirstNext fires the USK-841 Phase A milestone (e) trace exactly once
// per Channel. The trace records the first wire-read outcome:
//
//   - On success: opcode (text/binary/close/...) + payload length + raw
//     wire-byte count.
//   - On error: typed error string (io.EOF / io.ErrUnexpectedEOF /
//     malformed-frame text).
//
// The "side" field is derived from Role: RoleServer reads client→server
// frames so side=client; RoleClient reads server→client frames so
// side=upstream. This matches the operator's mental model — "client side
// of the proxy is the side facing the client" — even though Role names it
// from the WS handshake's perspective. The trace runs at Debug level (rare,
// operator-relevant) per CLAUDE.md Log Level Guidelines.
func (c *wsChannel) logFirstNext(frame *Frame, raw []byte, err error) {
	c.firstNextLogged.Do(func() {
		side := "upstream"
		role := "client" // RoleClient is the upstream-facing side
		if c.role == RoleServer {
			side = "client"
			role = "server"
		}
		connID := ""
		if c.opts != nil {
			connID = c.opts.ctxTmpl.ConnID
		}
		attrs := []any{
			"phase", "wsChannel-Next-first",
			"streamID", c.streamID,
			"side", side,
			"role", role,
			"connID", connID,
		}
		if err != nil {
			attrs = append(attrs, "err", err.Error(), "rawBytes", len(raw))
			slog.Debug("ws: first Next() read error", attrs...)
			return
		}
		opcode := byte(0)
		payloadLen := 0
		fin := false
		if frame != nil {
			opcode = frame.Opcode
			payloadLen = len(frame.Payload)
			fin = frame.Fin
		}
		attrs = append(attrs,
			"opcode", OpcodeString(opcode),
			"payloadLen", payloadLen,
			"fin", fin,
			"rawBytes", len(raw),
		)
		slog.Debug("ws: first Next() read frame", attrs...)
	})
}

// mapReadError maps a frame.go error into the contract specified in
// Friction 11. raw may be partial bytes consumed up to the error point;
// it is currently discarded but available to a future error envelope.
func (c *wsChannel) mapReadError(err error, raw []byte) error {
	_ = raw
	if errors.Is(err, io.EOF) {
		// Graceful pre-frame EOF — peer abandoned without Close. MITM
		// principle: forward what we see.
		c.markTerminated(io.EOF)
		return io.EOF
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		// Mid-frame EOF / TCP RST: treat as Aborted.
		se := &layer.StreamError{
			Code:   layer.ErrorAborted,
			Reason: "ws: " + err.Error(),
		}
		c.markTerminated(se)
		return se
	}
	// Any other ReadFrame failure is malformed-frame territory.
	se := &layer.StreamError{
		Code:   layer.ErrorProtocol,
		Reason: "ws: " + err.Error(),
	}
	c.markTerminated(se)
	return se
}

// buildEnvelope constructs the WSMessage + outer Envelope for a parsed
// Frame. Handles Close-frame mapping, deflate decompression, and
// fragmented-compressed reassembly per RFC 7692.
func (c *wsChannel) buildEnvelope(frame *Frame, raw []byte, dir envelope.Direction) (*envelope.Envelope, *layer.StreamError) {
	c.mu.Lock()
	seq := c.nextSeq
	c.nextSeq++
	c.mu.Unlock()

	msg := &envelope.WSMessage{
		Opcode:  envelope.WSOpcode(frame.Opcode),
		Fin:     frame.Fin,
		Masked:  frame.Masked,
		Mask:    frame.MaskKey,
		Payload: frame.Payload,
	}

	// Per-message-deflate handling. RSV1 indicates compression on this
	// message (the FIRST data frame of a message; continuations carry
	// RSV1=0 per RFC 7692 §6.1). For the FIN frame of a fragmented
	// compressed message, decompress the reassembled buffer; for a
	// continuation, append to the buffer and surface the verbatim
	// compressed bytes as Payload.
	ds := c.deflateForDirection(dir)
	var inflated *inflateResult
	if ds != nil {
		var se *layer.StreamError
		if inflated, se = c.applyDeflate(frame, dir, msg); se != nil {
			return nil, se
		}
	}

	// Close-frame structured fields. If the wire payload is at least
	// 2 bytes, the first 2 are the CloseCode big-endian and the rest is
	// the (UTF-8) reason string.
	if msg.Opcode == envelope.WSClose {
		c.populateCloseFields(msg, frame)
		c.mu.Lock()
		c.closeSeen = true
		c.mu.Unlock()
		// Cache the wire-observed close so markTerminated can deliver
		// it to (ws, on_close) hooks (USK-683). Last-writer-wins under
		// termMu so a peer that sends multiple close frames (RFC 6455
		// forbids this but we surface what the wire shows) only fires
		// the hook with the most recent payload.
		closeCopy := *msg
		c.termMu.Lock()
		c.lastClose = &closeCopy
		c.termMu.Unlock()
	}

	envCtx := c.opts.ctxTmpl

	out := &envelope.Envelope{
		StreamID:  c.streamID,
		FlowID:    uuid.New().String(),
		Sequence:  seq,
		Direction: dir,
		Protocol:  envelope.ProtocolWebSocket,
		Raw:       cloneBytes(raw),
		Message:   msg,
		Context:   envCtx,
	}
	if inflated != nil {
		if inflated.truncated {
			c.markDecompressedTooLarge(msg, inflated)
		}
		if inflated.truncated || inflated.fragmented {
			out.Opaque = newReceivedFrame(out, msg, inflated, ds.params, c.opts.decompressCap())
		}
	}
	return out, nil
}

// applyDeflate handles Compressed-flag detection, fragment buffering,
// and decompression. Sets msg.Compressed and may overwrite msg.Payload.
//
// The cumulative size of the per-direction continuation buffer is capped at
// the Layer's frame cap (WithMaxFrameSize) to prevent unbounded memory growth from a peer
// chaining many continuation frames (mirror of the USK-640 / USK-641
// decompression-bomb defense, applied to the pre-decompress accumulator).
//
// The returned inflateResult is non-nil when a whole message was
// decompressed on this frame (a single-frame message or the FIN of a
// fragmented one); buildEnvelope consults it for the over-cap handling
// and, for the FIN of a fragmented message, the receivedFrame snapshot
// the relaying Send forwards it with (USK-1272).
func (c *wsChannel) applyDeflate(frame *Frame, dir envelope.Direction, msg *envelope.WSMessage) (*inflateResult, *layer.StreamError) {
	ds := c.deflateForDirection(dir)
	bufPtr, onPtr := c.fragStateForDirection(dir)

	// A non-continuation data frame with RSV1 starts a (possibly
	// fragmented) compressed message. Continuation frames inherit
	// the compression flag from the start frame.
	startsCompressed := frame.RSV1 && frame.Opcode != OpcodeContinuation
	if startsCompressed {
		msg.Compressed = true
		if !frame.Fin {
			// Buffer payload for later reassembly; surface verbatim.
			// Reset to start fresh (any prior buffer state is discarded
			// by validateFragmentAppend's len-only-check on the new total).
			if se := validateFragmentAppend(0, len(frame.Payload), c.opts.frameCap()); se != nil {
				return nil, se
			}
			*bufPtr = append((*bufPtr)[:0], frame.Payload...)
			*onPtr = true
			return nil, nil
		}
		// Single-frame compressed message: decompress the payload.
		res, err := ds.inflate(frame.Payload, c.opts.frameCap(), c.opts.decompressCap())
		if err != nil {
			return nil, &layer.StreamError{
				Code:   layer.ErrorProtocol,
				Reason: "ws: deflate: " + err.Error(),
			}
		}
		msg.Payload = res.payload
		return &res, nil
	}

	if frame.Opcode == OpcodeContinuation && *onPtr {
		// Continuation of a compressed message.
		msg.Compressed = true
		if se := validateFragmentAppend(len(*bufPtr), len(frame.Payload), c.opts.frameCap()); se != nil {
			// Reset accumulator on overflow so a future legitimate message
			// is not contaminated by truncated state.
			*bufPtr = (*bufPtr)[:0]
			*onPtr = false
			return nil, se
		}
		if !frame.Fin {
			// Append; surface verbatim.
			*bufPtr = append(*bufPtr, frame.Payload...)
			return nil, nil
		}
		// FIN continuation: reassemble + decompress, surface decoded.
		// The window before the message is kept for the relaying Send,
		// which forwards this frame as received (USK-1272).
		*bufPtr = append(*bufPtr, frame.Payload...)
		var before []byte
		if ds.params.contextTakeover {
			before = ds.window()
		}
		res, err := ds.inflate(*bufPtr, c.opts.frameCap(), c.opts.decompressCap())
		if err != nil {
			return nil, &layer.StreamError{
				Code:   layer.ErrorProtocol,
				Reason: "ws: deflate: " + err.Error(),
			}
		}
		res.fragmented = true
		if res.windowBefore == nil {
			res.windowBefore = before
		}
		// Reset the buffer state.
		*bufPtr = (*bufPtr)[:0]
		*onPtr = false
		msg.Payload = res.payload
		return &res, nil
	}

	// Uncompressed frame — leave msg.Compressed=false and Payload as-is.
	return nil, nil
}

// validateFragmentAppend rejects a continuation-buffer append that would
// exceed limit. Callers pass the same cap inflate enforces on its
// compressed input, so a chain of fragments cannot grow the accumulator
// past what inflate will accept on the FIN frame anyway. A non-positive
// limit selects maxCompressedPayloadSize.
func validateFragmentAppend(have, add int, limit int64) *layer.StreamError {
	if limit <= 0 {
		limit = maxCompressedPayloadSize
	}
	if int64(have)+int64(add) > limit {
		return &layer.StreamError{
			Code:   layer.ErrorProtocol,
			Reason: fmt.Sprintf("ws: deflate: fragment buffer overflow: %d + %d > %d", have, add, limit),
		}
	}
	return nil
}

// deflateForDirection returns the per-direction deflate state, or nil if
// permessage-deflate is disabled (master switch off) or this direction
// did not negotiate the extension.
func (c *wsChannel) deflateForDirection(dir envelope.Direction) *deflateState {
	if !c.opts.deflateEnabled {
		return nil
	}
	// Direction=Send is client→server (clientDS owns it).
	if dir == envelope.Send {
		return c.clientDS
	}
	return c.serverDS
}

// fragStateForDirection returns pointers to the per-direction
// fragmentation buffer + on-flag. Used to assemble RFC 7692 fragmented
// compressed messages.
func (c *wsChannel) fragStateForDirection(dir envelope.Direction) (*[]byte, *bool) {
	if dir == envelope.Send {
		return &c.clientFragBuf, &c.clientFragOn
	}
	return &c.serverFragBuf, &c.serverFragOn
}

// populateCloseFields parses an RFC 6455 §5.5.1 Close frame body into
// CloseCode + CloseReason. A 0-length payload is valid (no code, no
// reason). A 1-byte payload is malformed but we surface what we have to
// avoid hiding wire reality.
func (c *wsChannel) populateCloseFields(msg *envelope.WSMessage, frame *Frame) {
	if len(frame.Payload) >= 2 {
		msg.CloseCode = binary.BigEndian.Uint16(frame.Payload[:2])
		if len(frame.Payload) > 2 {
			msg.CloseReason = string(frame.Payload[2:])
		}
	}
}

// Send writes one WebSocket frame to the wire derived from env.Message.
// Send-direction is set by Role (RoleServer→Receive frame, RoleClient→
// Send frame). The Layer never reads env.Direction — it could differ
// from the role's expected outgoing direction (e.g., Pipeline-replayed
// envelopes), but the wire shape is determined by Role.
//
// Concurrency: Send is NOT safe for concurrent invocation from multiple
// goroutines on the same Channel. The Pipeline / Session driver is
// expected to serialize Send (single-flight). When permessage-deflate is
// enabled, two concurrent Sends would race on the per-direction LZ77
// dictionary inside (*deflateState).compress and produce frames the peer
// cannot decompress. Concurrent Send + Next is safe because they use
// disjoint deflateState instances per Role (Send uses the opposite
// direction's state from Next).
//
// Mask handling:
//   - RoleClient (writes client→server frames per RFC 6455 §5.3): the
//     mask key is generated freshly via crypto/rand for every frame.
//     env.Message.WSMessage.Mask is informational; the Layer does not
//     re-use it.
//   - RoleServer (writes server→client frames): unmasked.
//
// Compression: if env.Message.WSMessage.Compressed is true and the
// corresponding direction's deflateState is configured, the Layer
// compresses Payload and sets RSV1 in the wire frame. Otherwise the
// payload is written verbatim.
//
// Fragmented compressed messages (USK-1272): a non-final fragment's
// Payload is already the compressed bytes, so it is written as-is, with
// RSV1 on the message's first frame only (RFC 7692 §6.1). The final
// fragment carries the whole inflated message and cannot be compressed
// again (the peer's inflater has consumed the earlier fragments): it is
// forwarded as the received frame or refused, like an over-cap message.
// Under context takeover every compressed fragment written — on the
// Message path or as raw wins — feeds one send-side accumulator that is
// inflated at the FIN, so the send window follows the peer's.
//
// Raw wins (RFC-001 §9.3 D4, USK-1238): when env.RawWins() holds (a
// plugin assigned msg["raw"]), env.Raw is written to the wire verbatim
// in one Write and the WSMessage is ignored — no re-mask, no RSV
// clearing, no recompression, no Close rebuild, no frame-size cap. The
// bytes may be malformed, partial, or several frames. See sendRawWins
// for how the permessage-deflate send context is kept in step.
//
// Over-cap compressed messages (USK-1321): a message whose decompressed
// size exceeded the receiving Layer's cap carries only a truncated
// Payload, so re-compressing it would silently deliver a cut message. If
// it reaches Send unmodified the received wire frame is written verbatim;
// if it was modified, or the verbatim frame no longer fits the peer's
// deflate window, Send fails with a StreamError and writes nothing. The
// verbatim frame is held to max_frame_size like a Message-path frame
// (raw wins stays exempt). See sendReceivedFrame.
func (c *wsChannel) Send(ctx context.Context, env *envelope.Envelope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if env == nil || env.Message == nil {
		return errors.New("ws: Send: nil envelope or Message")
	}
	msg, ok := env.Message.(*envelope.WSMessage)
	if !ok {
		return fmt.Errorf("ws: Send: unsupported Message type %T", env.Message)
	}

	if env.RawWins() {
		return c.sendRawWins(ctx, env.Raw)
	}

	// A message the receiving Layer truncated at its decompression cap,
	// or the final fragment of a fragmented compressed message, cannot be
	// rebuilt from WSMessage: it is forwarded as the received frame or
	// refused (USK-1321, USK-1272).
	if snap, ok := receivedFrameOf(env, msg); ok {
		return c.sendReceivedFrame(ctx, snap, msg)
	}

	wireDir := c.sendDirection()
	c.resetSendFragState(wireDir, byte(msg.Opcode))

	frame := &Frame{
		Fin:    msg.Fin,
		Opcode: byte(msg.Opcode),
		// RSV2/RSV3 zeroed on Send per design decision (we never preserve
		// these from WSMessage; observed RSV bits live only on
		// Envelope.Raw at Receive time).
	}

	// Build the wire payload. For Close frames, prefer the structured
	// fields (CloseCode + CloseReason) over the raw Payload to make
	// pipeline-modified close events trivially round-trippable.
	payload, err := c.buildSendPayload(msg, wireDir)
	if err != nil {
		se := &layer.StreamError{
			Code:   layer.ErrorAborted,
			Reason: "ws: " + err.Error(),
		}
		c.markTerminated(se)
		return se
	}

	// A non-final fragment of a compressed message is already
	// compressed; any other compressed message is compressed here.
	ds := c.deflateForDirection(wireDir)
	fragment := msg.Compressed && !msg.Fin && ds != nil
	if fragment {
		frame.RSV1 = msg.Opcode != envelope.WSContinuation
	} else if payload, err = c.compressForSend(msg, wireDir, frame, payload); err != nil {
		return err
	}

	frame.Payload = payload
	if err := c.writeSendFrame(frame); err != nil {
		return err
	}
	if fragment {
		c.trackSentCompressedFrame(ctx, ds, frame)
	}
	return nil
}

// writeSendFrame applies the max_frame_size cap to frame's pre-mask
// payload, masks it as this Role requires and writes it. Any failure
// terminates the Channel.
func (c *wsChannel) writeSendFrame(frame *Frame) error {
	if se := c.checkSendPayloadSize(uint64(len(frame.Payload))); se != nil {
		return se
	}
	if se := c.applySendMask(frame); se != nil {
		return se
	}
	if werr := WriteFrame(c.layer.writer, frame); werr != nil {
		se := &layer.StreamError{
			Code:   layer.ErrorAborted,
			Reason: "ws: send: " + werr.Error(),
		}
		c.markTerminated(se)
		return se
	}
	return nil
}

// checkSendPayloadSize enforces max_frame_size on a frame's pre-mask
// payload length for Send. Over the cap it terminates the Channel and
// returns the StreamError; nothing has been written.
func (c *wsChannel) checkSendPayloadSize(n uint64) *layer.StreamError {
	maxSize := c.opts.frameCap()
	if n <= uint64(maxSize) {
		return nil
	}
	se := &layer.StreamError{
		Code:   layer.ErrorAborted,
		Reason: fmt.Sprintf("ws: send: payload too large: %d > %d", n, maxSize),
	}
	c.markTerminated(se)
	return se
}

// compressForSend compresses payload with the send direction's deflate
// state when msg is flagged Compressed and the direction negotiated
// permessage-deflate, setting frame.RSV1. Otherwise payload is returned
// unchanged. A compress failure terminates the Channel. Only single-frame
// messages reach it: fragments of a compressed message are written as
// received (see Send).
func (c *wsChannel) compressForSend(msg *envelope.WSMessage, wireDir envelope.Direction, frame *Frame, payload []byte) ([]byte, error) {
	if !msg.Compressed || !c.opts.deflateEnabled {
		return payload, nil
	}
	ds := c.deflateForDirection(wireDir)
	if ds == nil {
		return payload, nil
	}
	compressed, err := ds.compress(payload, c.opts.frameCap())
	if err != nil {
		se := &layer.StreamError{
			Code:   layer.ErrorAborted,
			Reason: "ws: deflate compress: " + err.Error(),
		}
		c.markTerminated(se)
		return nil, se
	}
	frame.RSV1 = true
	return compressed, nil
}

// applySendMask installs a fresh per-frame mask key on frame iff the
// Layer is RoleClient AND not in h2 mode. RFC 6455 §5.3 mandates
// client-side masking on a TCP transport; RFC 8441 §5.3 inverts that
// rule for extended CONNECT (h2 is the security boundary, masking is
// forbidden). h2Mode is checked FIRST so a future caller that flips the
// flag at build time gets the right wire output regardless of role.
//
// Returns a non-nil *layer.StreamError when the crypto/rand read fails
// (and marks the channel terminated); nil on success or when no mask is
// required.
func (c *wsChannel) applySendMask(frame *Frame) *layer.StreamError {
	if c.role != RoleClient {
		return nil
	}
	if c.opts != nil && c.opts.h2Mode {
		return nil
	}
	var key [4]byte
	if _, rerr := rand.Read(key[:]); rerr != nil {
		se := &layer.StreamError{
			Code:   layer.ErrorAborted,
			Reason: "ws: send: mask gen: " + rerr.Error(),
		}
		c.markTerminated(se)
		return se
	}
	frame.Masked = true
	frame.MaskKey = key
	return nil
}

// buildSendPayload reconstructs the wire payload from a WSMessage. For
// Close frames it prefers structured CloseCode+CloseReason; for other
// opcodes it returns Payload verbatim.
//
// wireDir is currently unused (kept for symmetry with Receive-side
// helpers in case future versions distinguish per-direction).
func (c *wsChannel) buildSendPayload(msg *envelope.WSMessage, wireDir envelope.Direction) ([]byte, error) {
	_ = wireDir
	if msg.Opcode != envelope.WSClose {
		return msg.Payload, nil
	}
	// Close: prefer structured fields when set.
	if msg.CloseCode == 0 && msg.CloseReason == "" && len(msg.Payload) == 0 {
		return nil, nil
	}
	if msg.CloseCode == 0 && len(msg.Payload) > 0 {
		// Caller filled Payload directly without using structured fields.
		return msg.Payload, nil
	}
	// CloseCode is set; reason may or may not be set.
	out := make([]byte, 2+len(msg.CloseReason))
	binary.BigEndian.PutUint16(out[:2], msg.CloseCode)
	copy(out[2:], msg.CloseReason)
	return out, nil
}

// cloneBytes returns a copy of b, or nil if b is nil/empty.
func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
