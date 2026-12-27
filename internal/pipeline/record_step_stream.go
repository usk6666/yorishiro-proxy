package pipeline

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
)

// streamBodyCapture accumulates a streamed body for the record: one copy of
// the decoded body and one of its raw wire bytes, each capped at the record
// cap (max_record_body_size). The forwarded body is never bounded by it.
//
// Each copy is held in memory up to the spill threshold
// (body_spill_threshold) and moved to a temp file in the spill dir
// (body_spill_dir) once a write would take it past that (USK-1494), so the
// memory a streamed body costs the recorder stays near twice the threshold
// however large the record cap is. The disk writes are synchronous, on the
// reading goroutine, inside the BodyStream observer (under the stream's
// lock): a Close racing a Read waits for at most one write. A copy whose
// temp file cannot be created or written stops capturing; the bytes it holds
// are kept and the record is marked cut. Forwarding is never affected.
//
// Written on the reading goroutine; read in the completion callback, which
// BodyStream orders after the last write. The callback releases the temp
// files once the Flow rows were saved.
type streamBodyCapture struct {
	limit     int64
	threshold int64
	dir       string
	logger    *slog.Logger
	streamID  string
	direction string
	semantic  captureCopy
	raw       captureCopy
}

// captureCopy is one record copy of a streamed body: in mem until the spill
// threshold, then in buf (a file-backed BodyBuffer).
type captureCopy struct {
	name string // "body" or "raw", for the log
	mem  []byte
	buf  *bodybuf.BodyBuffer
	n    int64 // bytes held (in mem or buf)
	// cut reports that the record cap stopped the capture.
	cut bool
	// spillFailed reports that a temp file could not be created or
	// written; the capture stopped at n bytes.
	spillFailed bool
}

func newStreamBodyCapture(s *RecordStep, env *envelope.Envelope) *streamBodyCapture {
	threshold := s.spillThreshold
	if threshold <= 0 {
		threshold = config.DefaultBodySpillThreshold
	}
	dir := s.spillDir
	if dir == "" {
		dir = os.TempDir()
	}
	return &streamBodyCapture{
		limit:     s.recordCap(),
		threshold: threshold,
		dir:       dir,
		logger:    s.logger,
		streamID:  env.StreamID,
		direction: env.Direction.String(),
		semantic:  captureCopy{name: "body"},
		raw:       captureCopy{name: "raw"},
	}
}

func (c *streamBodyCapture) onSemantic(p []byte) { c.write(&c.semantic, p) }

func (c *streamBodyCapture) onRaw(p []byte) { c.write(&c.raw, p) }

func (c *streamBodyCapture) write(cp *captureCopy, p []byte) {
	if cp.cut || cp.spillFailed {
		return
	}
	// Clip to the record cap first: a write past the cap never reaches
	// memory or the temp file.
	if room := c.limit - cp.n; int64(len(p)) > room {
		if room < 0 {
			room = 0
		}
		p = p[:room]
		cp.cut = true
	}
	if len(p) == 0 {
		return
	}
	if cp.buf == nil && cp.n+int64(len(p)) > c.threshold {
		if err := c.spill(cp); err != nil {
			// Keep what fits under the threshold in memory.
			if keep := c.threshold - cp.n; keep > 0 {
				c.appendMem(cp, p[:keep])
			}
			c.fail(cp, err)
			return
		}
	}
	if cp.buf != nil {
		n, err := cp.buf.Write(p)
		cp.n += int64(n)
		if err != nil {
			c.fail(cp, err)
		}
		return
	}
	c.appendMem(cp, p)
}

// appendMem appends p to cp.mem, never growing its capacity past the spill
// threshold (append's doubling could otherwise reserve twice that).
func (c *streamBodyCapture) appendMem(cp *captureCopy, p []byte) {
	if need := cp.n + int64(len(p)); int64(cap(cp.mem)) < need {
		grow := 2 * int64(cap(cp.mem))
		if grow < need {
			grow = need
		}
		if grow > c.threshold && need <= c.threshold {
			grow = c.threshold
		}
		grown := make([]byte, len(cp.mem), grow)
		copy(grown, cp.mem)
		cp.mem = grown
	}
	cp.mem = append(cp.mem, p...)
	cp.n += int64(len(p))
}

// spill moves cp's in-memory bytes to a new temp file. On failure cp is
// left in memory, unchanged.
func (c *streamBodyCapture) spill(cp *captureCopy) error {
	buf, err := bodybuf.NewFile(c.dir, config.BodySpillPrefix, 0)
	if err != nil {
		return err
	}
	if len(cp.mem) > 0 {
		if _, err := buf.Write(cp.mem); err != nil {
			_ = buf.Release()
			return err
		}
	}
	cp.buf = buf
	cp.mem = nil
	return nil
}

func (c *streamBodyCapture) fail(cp *captureCopy, err error) {
	cp.spillFailed = true
	// Flow body data loss — operator-visible event; once per copy.
	c.logger.Warn("record step: streamed body spill failed; record cut",
		"stream_id", c.streamID,
		"direction", c.direction,
		"copy", cp.name,
		"dir", c.dir,
		"recorded_bytes", cp.n,
		"error", err,
	)
}

// semanticBody returns the decoded body copy: the in-memory slice itself
// (shared by every variant; zero-copy) or the temp file read back.
func (c *streamBodyCapture) semanticBody(ctx context.Context) ([]byte, error) {
	if c.semantic.buf == nil {
		return c.semantic.mem, nil
	}
	return c.semantic.buf.Bytes(ctx)
}

// appendRaw appends the first n bytes of the raw copy to dst, which has
// room for them.
func (c *streamBodyCapture) appendRaw(dst []byte, n int64) ([]byte, error) {
	if n <= 0 {
		return dst, nil
	}
	if c.raw.buf == nil {
		return append(dst, c.raw.mem[:n]...), nil
	}
	r, err := c.raw.buf.Reader()
	if err != nil {
		return dst, err
	}
	defer r.Close()
	start := len(dst)
	dst = dst[:start+int(n)]
	if _, err := io.ReadFull(r, dst[start:]); err != nil {
		return dst[:start], err
	}
	return dst, nil
}

// release removes the temp files, if any.
func (c *streamBodyCapture) release() {
	for _, cp := range []*captureCopy{&c.semantic, &c.raw} {
		if cp.buf == nil {
			continue
		}
		if err := cp.buf.Release(); err != nil {
			c.logger.Warn("record step: streamed body spill file not removed",
				"stream_id", c.streamID,
				"direction", c.direction,
				"copy", cp.name,
				"error", err,
			)
		}
		cp.buf = nil
	}
}

// recordStreamedHTTP records an HTTP message whose body is a BodyStream
// (USK-1409, RFC-001 §3.2.1). The head is projected now (header-arrival
// time, the snapshot / current variant decision); the body and its wire
// bytes are observed while the consumer forwards them, capped at the
// record cap; the Flow rows are saved once the body ended — on whichever
// goroutine ended it — exactly once. A truncated or aborted body is saved
// with what was observed and the anomalies the producer reported.
//
// The modified variant's RawBytes are the encoder's head (the body cannot
// be re-encoded; EncodeWireBytes returns it with ErrPartialWireBytes)
// followed by the observed raw body: a streamed body is never rewritten, so
// that is what reached the wire. env.Raw is never mutated.
func (s *RecordStep) recordStreamedHTTP(ctx context.Context, snap, env *envelope.Envelope, bs *envelope.BodyStream) {
	saveCtx := context.WithoutCancel(ctx)
	// R7: the Flow timestamp is header arrival, which the producer stamps
	// on the Envelope; RecordStep runs after the other Steps.
	headerAt := env.Context.ReceivedAt
	if headerAt.IsZero() {
		headerAt = time.Now()
	}
	capture := newStreamBodyCapture(s, env)

	var flows []*flow.Flow
	if snap != nil && envelopeModified(snap, env) {
		orig := s.envelopeToFlow(saveCtx, snap)
		orig.Metadata["variant"] = "original"
		mod := s.envelopeToFlow(saveCtx, env)
		mod.ID = uuid.NewString()
		mod.Metadata["variant"] = "modified"
		mod.Metadata["base_flow_id"] = env.FlowID
		s.applyWireEncode(saveCtx, env, mod)
		flows = []*flow.Flow{orig, mod}
	} else {
		flows = []*flow.Flow{s.envelopeToFlow(saveCtx, env)}
	}

	bs.Observe(capture.onSemantic, capture.onRaw)
	var once sync.Once
	bs.OnComplete(func(res envelope.BodyResult) {
		once.Do(func() {
			// The temp files go once the rows were saved, whatever happened.
			defer capture.release()
			body, bodyErr := capture.semanticBody(saveCtx)
			if bodyErr != nil {
				// Flow body data loss — operator-visible event.
				s.logger.Warn("record step: read back spilled streamed body failed",
					"stream_id", env.StreamID,
					"flow_id", env.FlowID,
					"direction", env.Direction.String(),
					"error", bodyErr,
				)
			}
			for _, fl := range flows {
				s.finishStreamedFlow(fl, headerAt, capture, body, bodyErr, res)
				if err := s.store.SaveFlow(saveCtx, fl); err != nil {
					s.logger.Error("record step: streamed flow save failed",
						"stream_id", fl.StreamID,
						"flow_id", fl.ID,
						"direction", fl.Direction,
						"error", err,
					)
				}
			}
		})
	})
}

// finishStreamedFlow completes a head-only Flow with the observed body.
// body / bodyErr are the decoded copy read back once for every variant.
func (s *RecordStep) finishStreamedFlow(fl *flow.Flow, headerAt time.Time, c *streamBodyCapture, body []byte, bodyErr error, res envelope.BodyResult) {
	fl.Timestamp = headerAt
	if bodyErr != nil {
		fl.Body = nil
		fl.BodyTruncated = true
	} else {
		fl.Body = body
		fl.BodyTruncated = c.semantic.cut || c.semantic.spillFailed
	}

	s.finishStreamedRaw(fl, c)

	if trlrs := keyValuesToMap(res.Trailers); trlrs != nil {
		fl.Trailers = trlrs
	}
	for _, a := range res.Anomalies {
		if key := httpAnomalyMetadataKey(a.Type); key != "" {
			fl.Metadata[key] = a.Detail
		}
	}
}

// finishStreamedRaw sets fl.RawBytes to its head (the projected head-only
// RawBytes) followed by the observed raw body, and marks any cut.
func (s *RecordStep) finishStreamedRaw(fl *flow.Flow, c *streamBodyCapture) {
	limit := s.recordCap()
	// Head + observed raw body, cut at the record cap. Each part is clamped
	// to the room left under limit first, so the result is bounded by limit
	// and allocated once at its final size.
	head, bodyLen := fl.RawBytes, c.raw.n
	cut := c.raw.cut
	if limit < 0 {
		limit = 0
	}
	if int64(len(head)) > limit {
		head = head[:limit]
		cut = true
	}
	room := limit - int64(len(head))
	if bodyLen > room {
		bodyLen = room
		cut = true
	}
	raw := make([]byte, 0, int64(len(head))+bodyLen)
	raw = append(raw, head...)
	raw, rawErr := c.appendRaw(raw, bodyLen)
	if rawErr != nil {
		// Flow raw data loss — operator-visible event.
		s.logger.Warn("record step: read back spilled streamed raw bytes failed",
			"stream_id", fl.StreamID,
			"flow_id", fl.ID,
			"direction", fl.Direction,
			"error", rawErr,
		)
	}
	fl.RawBytes = raw
	if fl.Metadata["wire_bytes"] == "partial" {
		// The head came from the encoder and the body's wire bytes are
		// appended: the record is the whole wire image (or cut below).
		delete(fl.Metadata, "wire_bytes")
	}
	if cut && !strings.Contains(fl.Metadata[rawTruncatedMetadataKey], "max_record_body_size") {
		markRecordRawTruncated(fl, limit)
	}
	switch {
	case rawErr != nil:
		markRecordRawSpillCut(fl, len(raw), "body spill read failed")
	case c.raw.spillFailed && bodyLen == c.raw.n:
		// The spill failure, not the record cap, is where the raw copy
		// ends (a cap cut below it is already marked above).
		markRecordRawSpillCut(fl, len(raw), "body spill write failed")
	}
}

// markRecordRawSpillCut records that the streamed body's raw copy stopped at
// at bytes because its temp file failed (USK-1494). It shares the
// raw-truncated key; an earlier note is kept, this one appended.
func markRecordRawSpillCut(fl *flow.Flow, at int, why string) {
	detail := "recorded raw bytes cut at " + strconv.Itoa(at) + " bytes (" + why + ")"
	if prev := fl.Metadata[rawTruncatedMetadataKey]; prev != "" {
		detail = prev + "; " + detail
	}
	fl.Metadata[rawTruncatedMetadataKey] = detail
}
