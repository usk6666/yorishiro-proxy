package ws

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// Over-cap permessage-deflate messages (USK-1321).
//
// The receiving Layer inflates a compressed message for the L7 view and
// keeps at most decompressCap() bytes of it as WSMessage.Payload. When a
// message decompresses past the cap, the payload is a truncated view; the
// wire frame in Envelope.Raw is still complete. Such a message is marked
// with envelope.AnomalyWSDecompressedTooLarge (recorded with the flow) and
// carries a receivedFrame snapshot on Envelope.Opaque. On Send the
// relaying Layer writes the received frame verbatim when the message is
// unchanged, and refuses it otherwise — "cut the record, never the wire".
//
// Both relay legs are built from the same negotiated extension header and
// transport mode (session.go), so a frame received on one leg is valid on
// the other: same deflate parameters, masked toward the server on an
// HTTP/1.1 Upgrade, unmasked toward the client and on h2 (RFC 8441).
//
// The same snapshot is created for the FIN frame of every fragmented
// compressed message (USK-1272), truncated or not: its WSMessage carries
// the whole inflated message while the peer's inflater has already taken
// the earlier fragments as received, so the FIN cannot be re-compressed
// either. Single-frame messages under the cap keep the re-compress path.
// Widening verbatim forwarding to every unmodified compressed frame means
// creating the snapshot for all compressed messages in buildEnvelope and
// letting a modified, non-truncated single-frame message fall back to
// re-compression in Send.

// receivedFrame is the Layer-private Envelope.Opaque snapshot of an
// over-cap compressed message or of the FIN frame of a fragmented
// compressed message, taken by the receiving Channel and read by the
// relaying Channel's Send.
type receivedFrame struct {
	// raw is the received wire frame (shares Envelope.Raw's backing
	// array; wire bytes are never modified in place).
	raw []byte

	// The WSMessage fields as emitted, compared on Send to detect a
	// modification. Mask / Masked are excluded (as RecordStep's
	// wsMessageModified does); Payload is compared by length + SHA-256 so
	// an in-place edit of the slice is caught without a 16 MiB copy.
	opcode      envelope.WSOpcode
	fin         bool
	compressed  bool
	closeCode   uint16
	closeReason string
	payloadLen  int
	payloadSum  [sha256.Size]byte

	// inflateCap is the receiving Layer's decompression cap; truncated
	// reports that the payload was cut at it.
	inflateCap int64
	truncated  bool

	// fragmented reports that raw is the FIN frame of a fragmented
	// message: Send advances its window by inflating the fragments it
	// wrote rather than adopting windowAfter (which is nil for a
	// fragmented message that was not truncated).
	fragmented bool

	// contextTakeover and the windows before / after this message on the
	// receiving leg (nil without context takeover).
	contextTakeover bool
	windowBefore    []byte
	windowAfter     []byte
}

// unchanged reports whether msg still carries what the receiving Layer
// emitted.
func (r *receivedFrame) unchanged(msg *envelope.WSMessage) bool {
	if msg.Opcode != r.opcode || msg.Fin != r.fin || msg.Compressed != r.compressed {
		return false
	}
	if msg.CloseCode != r.closeCode || msg.CloseReason != r.closeReason {
		return false
	}
	return len(msg.Payload) == r.payloadLen && sha256.Sum256(msg.Payload) == r.payloadSum
}

// decompressedTooLargeDetail is the anomaly Detail for a message truncated
// at inflateCap. fullSize < 0 means the full size is unknown (no context
// takeover: the message is not inflated past the cap).
func decompressedTooLargeDetail(inflateCap, fullSize int64) string {
	d := fmt.Sprintf("decompressed payload exceeds %d bytes; recorded payload is the first %d bytes", inflateCap, inflateCap)
	if fullSize >= 0 {
		d += fmt.Sprintf(" of %d", fullSize)
	}
	return d
}

// markDecompressedTooLarge records the over-cap anomaly on msg. Called by
// buildEnvelope before the receivedFrame snapshot is taken.
func (c *wsChannel) markDecompressedTooLarge(msg *envelope.WSMessage, res *inflateResult) {
	inflateCap := c.opts.decompressCap()
	msg.Anomalies = append(msg.Anomalies, envelope.Anomaly{
		Type:   envelope.AnomalyWSDecompressedTooLarge,
		Detail: decompressedTooLargeDetail(inflateCap, res.fullSize),
	})
	slog.Debug("ws: permessage-deflate message exceeds the decompression cap; payload truncated for the record, wire frame kept",
		slog.String("stream_id", c.streamID),
		slog.Int64("cap", inflateCap),
		slog.Int64("full_size", res.fullSize),
	)
}

// newReceivedFrame returns the snapshot of env as emitted. Called by
// buildEnvelope after env.Raw and every msg field are final.
func newReceivedFrame(env *envelope.Envelope, msg *envelope.WSMessage, res *inflateResult, params deflateParams, inflateCap int64) *receivedFrame {
	return &receivedFrame{
		raw:             env.Raw,
		opcode:          msg.Opcode,
		fin:             msg.Fin,
		compressed:      msg.Compressed,
		closeCode:       msg.CloseCode,
		closeReason:     msg.CloseReason,
		payloadLen:      len(msg.Payload),
		payloadSum:      sha256.Sum256(msg.Payload),
		inflateCap:      inflateCap,
		truncated:       res.truncated,
		fragmented:      res.fragmented,
		contextTakeover: params.contextTakeover,
		windowBefore:    res.windowBefore,
		windowAfter:     res.windowAfter,
	}
}

// receivedFrameOf returns the receivedFrame snapshot to send env with and
// whether Send must take the received-frame path: either the snapshot is
// present, or msg is an over-cap message or the FIN of a fragmented
// compressed message without it (the envelope was cloned — e.g. an
// intercept modify_and_forward — and the snapshot dropped), in which case
// snap is nil and Send fails closed.
func receivedFrameOf(env *envelope.Envelope, msg *envelope.WSMessage) (snap *receivedFrame, ok bool) {
	if snap, ok = env.Opaque.(*receivedFrame); ok && snap != nil {
		return snap, true
	}
	return nil, hasDecompressedTooLarge(msg) || isCompressedFinFragment(msg)
}

func hasDecompressedTooLarge(msg *envelope.WSMessage) bool {
	for _, a := range msg.Anomalies {
		if a.Type == envelope.AnomalyWSDecompressedTooLarge {
			return true
		}
	}
	return false
}

// isCompressedFinFragment reports whether msg is the final fragment of a
// fragmented compressed message, whose Payload is the whole inflated
// message.
func isCompressedFinFragment(msg *envelope.WSMessage) bool {
	return msg.Compressed && msg.Fin && msg.Opcode == envelope.WSContinuation
}

// sendReceivedFrame writes an over-cap message's received wire frame, or
// the FIN frame of a fragmented compressed message, verbatim when it may
// be forwarded unchanged, and otherwise refuses it.
//
// Refused (StreamError ErrorAborted, nothing written, Channel terminated):
//   - the snapshot is gone (cloned envelope) or msg was modified;
//   - this leg cannot carry the frame as received (deflate not negotiated
//     here, or a masking shape this Role must not emit);
//   - the frame's payload exceeds this leg's max_frame_size, the same
//     pre-mask cap a Message-path frame is held to;
//   - under context takeover, this leg's send window differs from the
//     receiving leg's window before the message — an earlier compressed
//     message in this direction was modified or dropped, so the frame's
//     back-references would decode to different bytes at the peer.
//
// After a verbatim write under context takeover the send window is set to
// the receiving leg's window after the message, so later re-compressed
// messages reference what the peer's inflater holds. For a fragmented
// message the FIN frame instead completes the send-side accumulator of
// the fragments this leg wrote, which is inflated into the window.
func (c *wsChannel) sendReceivedFrame(ctx context.Context, snap *receivedFrame, msg *envelope.WSMessage) error {
	what := c.receivedFrameWhat(snap, msg)
	if snap == nil {
		return c.refuseReceivedFrame(what, "the Layer's received-frame snapshot was dropped (the envelope was cloned, e.g. by an intercept modify_and_forward)")
	}
	if !snap.unchanged(msg) {
		return c.refuseReceivedFrame(what, "the message was modified")
	}
	wireDir := c.sendDirection()
	ds := c.deflateForDirection(wireDir)
	if ds == nil || ds.params.contextTakeover != snap.contextTakeover {
		return c.refuseReceivedFrame(what, "permessage-deflate parameters differ on the sending leg")
	}
	if len(snap.raw) < 2 || (snap.raw[1]&0x80 != 0) != c.sendMasks() {
		return c.refuseReceivedFrame(what, "the received frame's masking does not fit the sending leg")
	}
	if se := c.checkReceivedFrameSize(snap.raw); se != nil {
		return se
	}
	if snap.contextTakeover && !ds.windowMatches(snap.windowBefore) {
		return c.refuseReceivedFrame(what, "the deflate window diverged (an earlier message in this direction was modified or dropped)")
	}

	c.resetSendFragState(wireDir, byte(msg.Opcode))
	if _, err := c.layer.writer.Write(snap.raw); err != nil {
		se := &layer.StreamError{
			Code:   layer.ErrorAborted,
			Reason: "ws: send: " + err.Error(),
		}
		c.markTerminated(se)
		return se
	}
	switch {
	case !snap.contextTakeover:
	case snap.fragmented:
		// The frame came from this Layer's own reader, so it parses.
		frame, _, err := ReadFrameRawLimit(bytes.NewReader(snap.raw), int64(len(snap.raw)))
		if err != nil {
			c.abandonSendFragState(ctx, wireDir, err)
			return nil
		}
		c.trackSentCompressedFrame(ctx, ds, frame)
	default:
		ds.setWindow(snap.windowAfter)
	}
	return nil
}

// receivedFrameWhat names the message sendReceivedFrame may refuse, for
// the StreamError reason.
func (c *wsChannel) receivedFrameWhat(snap *receivedFrame, msg *envelope.WSMessage) string {
	truncated, inflateCap := hasDecompressedTooLarge(msg), c.opts.decompressCap()
	if snap != nil {
		truncated, inflateCap = snap.truncated, snap.inflateCap
	}
	if truncated {
		return fmt.Sprintf("a message truncated at the %d-byte decompression cap", inflateCap)
	}
	return "the final fragment of a fragmented compressed message (it cannot be re-compressed)"
}

// checkReceivedFrameSize applies the send-side max_frame_size to the
// payload length declared in raw's frame header (len(raw) >= 2 is checked
// by the caller).
func (c *wsChannel) checkReceivedFrameSize(raw []byte) *layer.StreamError {
	n, err := decodePayloadLength(bytes.NewReader(raw[2:]), raw[1]&0x7F)
	if err != nil {
		se := &layer.StreamError{
			Code:   layer.ErrorAborted,
			Reason: "ws: send: received frame header: " + err.Error(),
		}
		c.markTerminated(se)
		return se
	}
	return c.checkSendPayloadSize(n)
}

// sendMasks reports whether frames this Channel writes carry a mask: only
// client→server frames on an RFC 6455 transport (see applySendMask).
func (c *wsChannel) sendMasks() bool {
	return c.role == RoleClient && (c.opts == nil || !c.opts.h2Mode)
}

// refuseReceivedFrame terminates the Channel with the StreamError reported
// for a message (what) that cannot be forwarded intact.
func (c *wsChannel) refuseReceivedFrame(what, why string) error {
	se := &layer.StreamError{
		Code:   layer.ErrorAborted,
		Reason: fmt.Sprintf("ws: send: refusing to forward %s: %s", what, why),
	}
	c.markTerminated(se)
	return se
}
