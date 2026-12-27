package http1

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
)

// USK-1409: HTTP/1.x response body streaming (RFC-001 §3.2.1 "HTTP body
// streaming").
//
// For a final response the body-mode predicate (WithResponseBodyMode)
// chose to stream, the receive loop emits the Envelope right after the
// header section with HTTPMessage.BodyStream set, and waits until that
// body ended before parsing anything else from the conn. The body is read
// by the goroutine that forwards the response — the session goroutine,
// inside the client Channel's Send — directly from the parser's body
// reader. The parser's raw tap (parser.RawTapSetter) reports every wire
// byte of the body as it is read; an HTTP/1.x client Channel writes those
// bytes to its client verbatim, so chunk sizes, extensions and trailers
// reach the client exactly as the upstream sent them, and RecordStep
// observes them for the record.

// streamCopyBufSize is the read / write unit of a streamed body.
const streamCopyBufSize = 32 << 10

// streamedResponse is a response the receive loop emits with a streamed
// body.
type streamedResponse struct {
	env *envelope.Envelope
	src *h1BodySource
}

// maybeStreamResponse applies the body-mode decision to a parsed final
// response. It returns streamed != nil when the body is streamed. For a
// layer.BodyBufferUpTo decision that read part or all of the body, probe
// holds what was read (probe.ended when the body fit); the caller then
// assembles the buffered envelope from it.
func (c *channel) maybeStreamResponse(rawResp *parser.RawResponse) (probe *probedBody, streamed *streamedResponse, err error) {
	declared := int64(-1)
	if n, ok := declaredContentLength(rawResp); ok {
		declared = n
	}
	probe, src, err := c.applyBodyMode(c.responseBodyMode(rawResp), rawResp.Body, declared)
	if err != nil {
		return nil, nil, err
	}
	if src == nil {
		return probe, nil, nil
	}
	src.closeDelimited = c.responseFraming(rawResp).CloseDelimited
	return nil, c.streamResponse(rawResp, src), nil
}

// applyBodyMode applies a body-mode decision to a parsed message whose
// body reader is body; declared is its Content-Length (-1 when not
// Content-Length framed). It returns src != nil when the body is streamed.
// For layer.BodyBufferUpTo, probe holds what the probe read when the body
// is buffered: probe.ended when it fit. A body that did not fit — over the
// limit, or framed so heavily that the probe's raw capture reached
// probeRawCaptureCap before the limit (USK-1495) — streams with the probed
// prefix replayed. Only when that prefix cannot be replayed (a spilled
// probe cannot be reopened, or its raw capture was cut — which the
// parser's per-Read framing bound rules out before the terminal chunk,
// parser.MaxChunkFramingPerRead) does it keep buffering — the
// pre-USK-1409 path, bounded by max_body_size. Since USK-1508 no wire
// shape reaches that fallback: only a local I/O fault does — the raw
// spill's write failing (which latches the capture as truncated, e.g. a
// full disk) or the spilled probe failing to reopen.
func (c *channel) applyBodyMode(mode layer.BodyMode, body io.Reader, declared int64) (probe *probedBody, src *h1BodySource, err error) {
	switch mode.Kind {
	case layer.BodyStream:
		return nil, c.newBodySource(body, nil), nil
	case layer.BodyBufferUpTo:
		limit := c.probeLimit(mode.Limit)
		if declared >= 0 && declared > limit {
			return nil, c.newBodySource(body, nil), nil
		}
		probe, err := c.probeBody(body, declared, limit)
		if err != nil {
			return nil, nil, err
		}
		if probe.ended {
			return probe, nil, nil
		}
		if src := c.newBodySource(body, probe); src != nil {
			return nil, src, nil
		}
		return probe, nil, nil
	default:
		return nil, nil, nil
	}
}

// probeLimit clamps a BufferUpTo limit to what the probe can buffer: its
// spill file and the parser's raw capture are both bounded by
// max_body_size, and the probe reads limit+1 bytes, so the effective limit
// is min(limit, max_body_size-1). A larger body is streamed past the
// plugin, never refused (USK-1409 review F-6).
func (c *channel) probeLimit(limit int64) int64 {
	return min(limit, c.maxBodySize()-1)
}

// probeRawCaptureCap is the probe's raw-capture budget: twice
// max_body_size (saturating), so chunk framing of up to the body's own size
// fits. The probe stops reading once its raw capture reaches it, and a body
// framed more heavily than that streams with the probed prefix replayed
// (USK-1495), like a body over the probe's limit. The capture itself is
// capped a little higher (probeRawCaptureHardCap), so stopping at this
// budget never cuts it.
func probeRawCaptureCap(maxBody int64) int64 {
	if maxBody > math.MaxInt64/2 {
		return math.MaxInt64
	}
	return 2 * maxBody
}

// probeReadStep is the largest Read the probe issues, so one Read adds at
// most probeReadStep+parser.MaxChunkFramingPerRead raw bytes.
const probeReadStep = streamCopyBufSize

// probeRawCaptureHardCap is the raw-capture cap during a probe: the budget
// (soft) plus the most one probe Read can add past it (saturating). The
// parser's one exception to its per-Read bound, the terminal chunk's
// trailer section (parser.MaxChunkFramingPerRead), can still cut the
// capture; that body has ended, so it is buffered.
func probeRawCaptureHardCap(soft int64) int64 {
	const perRead = probeReadStep + parser.MaxChunkFramingPerRead
	if soft > math.MaxInt64-perRead {
		return math.MaxInt64
	}
	return soft + perRead
}

// errProbeRawBudget is returned by probeBudgetReader once the probe's raw
// capture reached its budget.
var errProbeRawBudget = errors.New("http1: probe raw-capture budget reached")

// probeBudgetReader is the reader a probe reads the body through (USK-1495).
// Before each Read it checks the parser's raw capture against budget and
// returns errProbeRawBudget once it is reached; otherwise it reads at most
// probeReadStep bytes, so the capture stays under probeRawCaptureHardCap.
type probeBudgetReader struct {
	r      io.Reader
	raw    parser.RawBodyLenProvider
	budget int64
}

func (b *probeBudgetReader) Read(p []byte) (int, error) {
	if b.raw.RawBodyLen() >= b.budget {
		return 0, errProbeRawBudget
	}
	if len(p) > probeReadStep {
		p = p[:probeReadStep]
	}
	return b.r.Read(p)
}

// maxBodySize is the resolved max_body_size.
func (c *channel) maxBodySize() int64 {
	if c.bodyOpts.maxBody > 0 {
		return c.bodyOpts.maxBody
	}
	return config.MaxBodySize
}

// responseBodyMode returns the body mode for rawResp. The predicate is not
// consulted — the body is buffered — when none is configured and for
// responses whose body is empty by framing or protocol, or which belong to
// gRPC-Web (whose Layer reassembles the whole body, USK-1409 R13).
func (c *channel) responseBodyMode(rawResp *parser.RawResponse) layer.BodyMode {
	if c.bodyMode == nil || c.direction != envelope.Receive {
		return layer.Buffer()
	}
	code := rawResp.StatusCode
	if code < 200 || code == 204 || code == 304 {
		return layer.Buffer()
	}
	switch strings.ToUpper(c.pairedRequestMethod()) {
	case "HEAD", "CONNECT":
		return layer.Buffer()
	}
	if !c.responseFraming(rawResp).HasBody() {
		return layer.Buffer()
	}
	if isGRPCWebMediaType(rawResp.Headers.Get("Content-Type")) {
		return layer.Buffer()
	}
	if p := c.requestContentType.Load(); p != nil && isGRPCWebMediaType(*p) {
		return layer.Buffer()
	}
	if _, ok := rawResp.Body.(parser.RawTapSetter); !ok {
		return layer.Buffer()
	}
	env, msg := c.responseHeadEnvelope(rawResp)
	return c.bodyMode(env, msg)
}

// responseFraming returns how rawResp frames its body (parser
// ResponseFraming, the rule the parser read it with): the paired request's
// method makes a response to HEAD, and a 2xx to CONNECT, bodyless. A body
// that is chunked, has a positive Content-Length, or is delimited by the
// connection close (RFC 9112 §6.3 rule 8) can carry bytes.
func (c *channel) responseFraming(rawResp *parser.RawResponse) parser.BodyFraming {
	return parser.ResponseFraming(rawResp.Headers, rawResp.Proto, rawResp.StatusCode, c.pairedRequestMethod())
}

// declaredContentLength returns the response's Content-Length when it is
// the body framing (not chunked) and parses.
func declaredContentLength(rawResp *parser.RawResponse) (int64, bool) {
	if rawResp.Proto != "HTTP/1.0" && parser.IsChunked(rawResp.Headers) {
		return 0, false
	}
	cl := rawResp.Headers.Get("Content-Length")
	if cl == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(cl), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// isGRPCWebMediaType reports whether ct names a gRPC-Web media type.
func isGRPCWebMediaType(ct string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/grpc-web")
}

// headerKVValue returns the first value of name (case-insensitive).
func headerKVValue(headers []envelope.KeyValue, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// responseHeadEnvelope builds the header-only response Message and the
// Envelope the predicate sees: the Channel's context template, which
// carries the paired request's method / path / authority (USK-1409 R2), so
// the predicate's rule matchers see what the Pipeline Steps will see.
func (c *channel) responseHeadEnvelope(rawResp *parser.RawResponse) (*envelope.Envelope, *envelope.HTTPMessage) {
	msg := &envelope.HTTPMessage{
		Status:       rawResp.StatusCode,
		StatusReason: extractStatusReason(rawResp.Status),
		HTTPVersion:  envelope.HTTPVersionFromProto(rawResp.Proto),
		Headers:      rawHeadersToKV(rawResp.Headers),
		Anomalies:    convertAnomalies(rawResp.Anomalies),
	}
	env := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message:   msg,
		Context:   c.ctxTmpl,
	}
	return env, msg
}

// probedBody is the semantic body a BufferUpTo probe read: in memory up to
// body_spill_threshold, spilled to a BodyBuffer file beyond it (the same
// representation readBodyWithThreshold gives a buffered body). ended
// reports that the body ended within the probe's limit.
type probedBody struct {
	body  []byte
	bb    *bodybuf.BodyBuffer
	ended bool
}

// release frees the spilled copy, if any.
func (p *probedBody) release() {
	if p != nil && p.bb != nil {
		_ = p.bb.Release()
		p.bb = nil
	}
}

// probeBody reads up to limit+1 semantic body bytes (USK-1409 R14).
// Memory is sized from the body, not from limit: the in-memory part grows
// with the bytes read (seeded from a declared Content-Length) and stops at
// body_spill_threshold, past which the probe spills to a BodyBuffer file
// bounded by max_body_size — as readBodyWithThreshold does for a buffered
// body. Raw-body spill is configured first, as for a buffered body, so the
// wire bytes of the probed prefix are captured whatever its size. The probe
// stops early, not ended, once that capture reaches probeRawCaptureCap
// (USK-1495), so a heavily framed body streams instead of having its
// capture cut.
func (c *channel) probeBody(body io.Reader, declared, limit int64) (probe *probedBody, err error) {
	// The raw capture holds the probed prefix's wire bytes, which a streamed
	// body forwards first; if it is cut, the body cannot stream. Its budget
	// leaves headroom over the semantic bound (limit < max_body_size) for
	// chunk framing (USK-1409 review F-6); the probe stops at the budget,
	// and the cap sits one probe Read above it (USK-1495).
	budget := probeRawCaptureCap(c.maxBodySize())
	rawOpts := c.bodyOpts
	rawOpts.maxBody = probeRawCaptureHardCap(budget)
	configureRawBodySpill(body, rawOpts)
	src := body
	if lp, ok := body.(parser.RawBodyLenProvider); ok {
		src = &probeBudgetReader{r: body, raw: lp, budget: budget}
	}
	if limit < 0 {
		limit = 0
	}
	threshold := c.bodyOpts.spillThreshold
	if threshold <= 0 {
		threshold = config.DefaultBodySpillThreshold
	}
	maxBody := c.maxBodySize()
	memCap := min(limit, threshold) + 1
	hint := int64(streamCopyBufSize)
	if declared >= 0 {
		hint = declared + 1
	}
	probe = &probedBody{}
	// The error path releases through pb, not the named result: a
	// `return nil, err` sets probe to nil before deferred functions run,
	// which leaked a spilled probe's file and fd (USK-1409 review F-5).
	pb := probe
	defer func() {
		if err != nil {
			pb.release()
			probe = nil
			releaseOrphanRawBodyBuffer(body)
		}
	}()

	var rerr error
	probe.body, rerr = readUpTo(src, memCap, hint)
	if rerr != nil {
		if errors.Is(rerr, errProbeRawBudget) {
			// Not ended: the body streams with this prefix replayed.
			return probe, nil
		}
		if bodyEndedOrCut(body, rerr) {
			probe.ended = true
			if probe.body == nil {
				probe.body = []byte{}
			}
			return probe, nil
		}
		return nil, fmt.Errorf("http1: read body: %w", rerr)
	}
	if memCap > limit {
		// limit+1 bytes read: the body does not fit.
		return probe, nil
	}

	// Over body_spill_threshold but possibly within limit: spill.
	bb, ferr := bodybuf.NewFile(c.bodyOpts.spillDir, config.BodySpillPrefix, maxBody)
	if ferr != nil {
		return nil, fmt.Errorf("http1: create body file: %w", ferr)
	}
	probe.bb = bb
	head := probe.body
	probe.body = nil
	if _, werr := bb.Write(head); werr != nil {
		return nil, bodyWriteErr(werr)
	}
	_, cerr := io.CopyN(bb, src, limit+1-int64(len(head)))
	switch {
	case cerr == nil, errors.Is(cerr, errProbeRawBudget):
		return probe, nil
	case bodyEndedOrCut(body, cerr):
		probe.ended = true
		return probe, nil
	default:
		return nil, bodyWriteErr(cerr)
	}
}

// readUpTo reads from r until n bytes were read (nil error) or r ends
// (its error, io.EOF / io.ErrUnexpectedEOF at the body's end). The buffer
// starts at min(hint, n) bytes and doubles as needed, so a short body
// costs a short allocation whatever n is.
func readUpTo(r io.Reader, n, hint int64) ([]byte, error) {
	buf := make([]byte, 0, min(max(hint, 512), n))
	for int64(len(buf)) < n {
		if len(buf) == cap(buf) {
			next := make([]byte, len(buf), min(int64(cap(buf))*2, n))
			copy(next, buf)
			buf = next
		}
		m, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+m]
		if err != nil {
			return buf, err
		}
	}
	return buf, nil
}

// isBodyEnd reports whether err from a body read marks the body's end
// (clean, or truncated — truncation is surfaced via bodyTruncationAnomaly).
func isBodyEnd(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// bodyEndedOrCut reports whether err, from reading (or copying out of) the
// parser body reader parserBody, marks the body's end: a clean end, or a
// cut the parser flagged (BodyTruncated) — a FIN, or a connection reset
// whose error is returned unchanged (USK-1412). A buffered body then ends
// with the bytes received, as on the streamed path; the truncation is
// surfaced via bodyTruncationAnomaly. A BodyBuffer write error (max size)
// is never an end.
func bodyEndedOrCut(parserBody io.Reader, err error) bool {
	if isBodyEnd(err) {
		return true
	}
	if err == nil || errors.Is(err, bodybuf.ErrMaxSizeExceeded) {
		return false
	}
	_, cut := bodyTruncationAnomaly(parserBody)
	return cut
}

// bodyWriteErr maps a BodyBuffer write / copy error the way
// readBodyWithThreshold does.
func bodyWriteErr(err error) error {
	if errors.Is(err, bodybuf.ErrMaxSizeExceeded) {
		return &layer.StreamError{
			Code:   layer.ErrorInternalError,
			Reason: "http1: body exceeds max size",
		}
	}
	return fmt.Errorf("http1: read body: %w", err)
}

// newBodySource builds the streamed body over the parser body reader body,
// which must implement parser.RawTapSetter. probe holds body bytes a probe
// already read (nil when none); their wire bytes are still in the parser's
// raw capture and are forwarded first. Returns nil when that capture was
// cut (the prefix cannot be forwarded verbatim) or a spilled probe cannot
// be reopened — after USK-1508 only local I/O faults (a raw-spill write
// error, a spill reopen error) do either — and probe is then left to the
// caller. Otherwise the stream owns
// the probe's spilled copy, and the Channel's bodyStream is set.
func (c *channel) newBodySource(body io.Reader, probe *probedBody) *h1BodySource {
	src := &h1BodySource{
		ch:   c,
		body: body,
		done: make(chan struct{}),
	}
	if probe != nil {
		rp, ok := body.(parser.RawBodyProvider)
		if !ok || rp.RawBodyTruncated() {
			return nil
		}
		if probe.bb != nil {
			r, err := probe.bb.Reader()
			if err != nil {
				return nil
			}
			src.semPrefixR = r
			src.semPrefixBuf = probe.bb
			probe.bb = nil
		}
		src.semPrefix = probe.body
		src.rawPrefix = rp.RawBody()
		src.rawPrefixBuf = rp.RawBodyBuffer()
	}
	src.bs = envelope.NewBodyStream(src)
	body.(parser.RawTapSetter).SetRawTap(src.onRaw)
	c.bodyStream.Store(src.bs)
	return src
}

// streamResponse builds the streamed-body Envelope for rawResp, whose body
// is src.
func (c *channel) streamResponse(rawResp *parser.RawResponse, src *h1BodySource) *streamedResponse {
	env, msg := c.responseHeadEnvelope(rawResp)
	msg.BodyStream = src.bs
	env.Context.ReceivedAt = time.Now()

	emitSeq, _ := c.advanceResponseSequence(rawResp.StatusCode)
	if c.currentStreamID == "" {
		c.currentStreamID = uuid.New().String()
	}
	opaque := &opaqueHTTP1{
		rawResp: rawResp,
		origKV:  cloneKV(msg.Headers),
	}
	opaque.snapshotStatusLine(msg)

	env.StreamID = c.currentStreamID
	env.FlowID = uuid.New().String()
	env.Sequence = emitSeq
	// Raw is the header section only, like the SSE bypass: the body's wire
	// bytes are observed through the BodyStream as they are forwarded.
	env.Raw = rawResp.RawBytes
	env.Opaque = opaque

	c.recordEmittedFlowID(env.FlowID)
	return &streamedResponse{env: env, src: src}
}

// Raw-prefix ownership states for h1BodySource.prefixState.
const (
	prefixPending int32 = iota
	prefixFlushing
	prefixReleased
)

// h1BodySource is the HTTP/1.x producer of a streamed response body
// (envelope.BodyStreamSource). Read runs on the consumer's goroutine and is
// the only reader of the parent Layer's bufio.Reader until done is closed;
// the receive loop waits on done.
type h1BodySource struct {
	ch   *channel
	body io.Reader // parser body reader (raw tap installed)
	bs   *envelope.BodyStream

	// semPrefix / rawPrefix / rawPrefixBuf: a BufferUpTo probe's bytes,
	// replayed first (semantic via Read, raw via onRaw on the first Read).
	semPrefix    []byte
	rawPrefix    []byte
	rawPrefixBuf *bodybuf.BodyBuffer
	prefixState  atomic.Int32

	// semPrefixR / semPrefixBuf: a probe prefix that spilled past
	// body_spill_threshold, read from its file (after semPrefix, which is
	// then empty). Set before the stream is published and never reassigned;
	// semPrefixOnce closes and releases them exactly once — from Read when
	// exhausted or from Finish. semPrefixDone is reading-goroutine state.
	semPrefixR    io.ReadCloser
	semPrefixBuf  *bodybuf.BodyBuffer
	semPrefixOnce sync.Once
	semPrefixDone bool

	// closeDelimited: the response body ends with the upstream connection
	// (RFC 9112 §6.3 rule 8), so its clean end leaves the Layer unusable.
	// Set before the stream is published.
	closeDelimited bool

	// fwd, when set by an HTTP/1.x client Channel, receives the raw body
	// bytes; fwdErr latches its first write error. Reading goroutine only.
	fwd    *bufio.Writer
	fwdErr error

	// USK-1415: a streamed request body's forwarding can be stopped from
	// the client Channel's goroutine (stopForwarding) while the upstream
	// Send reads it. stopMu guards stopped and fwdLayer, the upstream
	// Layer the body is written to (set by sendRequestStreamed).
	stopMu   sync.Mutex
	stopped  bool
	fwdLayer *Layer

	done chan struct{}
}

// Read implements envelope.BodyStreamSource.
func (s *h1BodySource) Read(p []byte) (int, error) {
	if s.prefixState.CompareAndSwap(prefixPending, prefixFlushing) {
		s.flushRawPrefix()
		s.prefixState.Store(prefixReleased)
	}
	if len(s.semPrefix) > 0 {
		n := copy(p, s.semPrefix)
		s.semPrefix = s.semPrefix[n:]
		return n, nil
	}
	if s.semPrefixR != nil && !s.semPrefixDone {
		n, err := s.semPrefixR.Read(p)
		if err == nil {
			return n, nil
		}
		s.semPrefixDone = true
		s.releaseSemPrefix()
		if !errors.Is(err, io.EOF) {
			return n, fmt.Errorf("http1: read probed body: %w", err)
		}
		if n > 0 {
			return n, nil
		}
	}
	return s.body.Read(p)
}

// releaseSemPrefix closes and releases a spilled probe prefix. Safe to call
// from Finish concurrently with a Read: closing an *os.File makes an
// in-flight Read on it return an error.
func (s *h1BodySource) releaseSemPrefix() {
	if s.semPrefixR == nil {
		return
	}
	s.semPrefixOnce.Do(func() {
		_ = s.semPrefixR.Close()
		_ = s.semPrefixBuf.Release()
	})
}

// onRaw is the parser raw tap: forward the wire bytes, then report them to
// the BodyStream observers.
func (s *h1BodySource) onRaw(p []byte) {
	if s.fwd != nil && s.fwdErr == nil {
		if _, err := s.fwd.Write(p); err != nil {
			s.fwdErr = err
		}
	}
	s.bs.EmitRaw(p)
}

// flushRawPrefix forwards / reports the probe's raw bytes and releases the
// spilled copy. Called once, from the first Read.
func (s *h1BodySource) flushRawPrefix() {
	if len(s.rawPrefix) > 0 {
		s.onRaw(s.rawPrefix)
		s.rawPrefix = nil
	}
	if s.rawPrefixBuf == nil {
		return
	}
	defer func() {
		_ = s.rawPrefixBuf.Release()
		s.rawPrefixBuf = nil
	}()
	r, err := s.rawPrefixBuf.Reader()
	if err != nil {
		s.fwdErr = fmt.Errorf("http1: open probed raw body: %w", err)
		return
	}
	defer r.Close()
	buf := make([]byte, streamCopyBufSize)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			s.onRaw(buf[:n])
		}
		if rerr != nil {
			return
		}
	}
}

// forwardTo makes the raw tap write the body's wire bytes to w. Must be
// called on the reading goroutine before the first Read.
func (s *h1BodySource) forwardTo(w *bufio.Writer) { s.fwd = w }

// flushForward flushes the forwarded bytes, returning the first forward
// write error.
func (s *h1BodySource) flushForward() error {
	if s.fwdErr != nil {
		return s.fwdErr
	}
	if s.fwd == nil {
		return nil
	}
	if err := s.fwd.Flush(); err != nil {
		s.fwdErr = err
	}
	return s.fwdErr
}

// Finish implements envelope.BodyStreamSource. On the reading goroutine
// (cause from Read) it collects trailers / anomalies and, for an abnormal
// end, stores the exchange's terminal error before Read returns — so the
// consumer's next Next on the upstream Channel reports it (USK-1409 R8) —
// and marks the Layer dead. For a body closed unread (cause
// ErrBodyStreamClosed, possibly concurrent with a Read) it touches no
// reader state: it marks the Layer dead and arms an immediate read
// deadline so an in-flight read returns. done is closed last, releasing
// the receive loop.
//
// A request body (the producer is a client-facing Channel, USK-1414) ends
// through finishRequest instead.
func (s *h1BodySource) Finish(cause error) envelope.BodyResult {
	defer close(s.done)
	s.releaseSemPrefix()
	if s.prefixState.CompareAndSwap(prefixPending, prefixReleased) && s.rawPrefixBuf != nil {
		_ = s.rawPrefixBuf.Release()
	}
	if s.ch.direction == envelope.Send {
		return s.finishRequest(cause)
	}
	l := s.ch.layer
	var res envelope.BodyResult
	if errors.Is(cause, envelope.ErrBodyStreamClosed) {
		res.Err = cause
		l.markDead("streamed response body closed before its end", cause)
		_ = l.conn.SetReadDeadline(time.Now())
		return res
	}
	res.Trailers, res.Anomalies = extractTrailers(s.body)
	if a, ok := bodyTruncationAnomaly(s.body); ok {
		res.Anomalies = append(res.Anomalies, a)
		res.Truncated = true
		se := &layer.StreamError{
			Code:   layer.ErrorAborted,
			Reason: "http1: upstream closed the connection mid-body",
		}
		res.Err = se
		s.ch.postFinalErr.Store(se)
		l.markDead("upstream closed mid-body", se)
		return res
	}
	if !errors.Is(cause, io.EOF) {
		se := &layer.StreamError{
			Code:   layer.ErrorProtocol,
			Reason: fmt.Sprintf("http1: read response body: %v", cause),
		}
		res.Err = se
		s.ch.postFinalErr.Store(se)
		l.markDead("streamed response body read failed", cause)
		return res
	}
	if s.closeDelimited {
		// The body ended because the upstream closed the connection.
		l.markDead("close-delimited body ended", nil)
	}
	return res
}

// sendResponseStreamed writes a response whose body is a BodyStream
// (USK-1409). The Channel owns the stream from here: it is closed on every
// exit. The head is written and flushed first, then the body is read and
// the upstream's body wire bytes are written to the client as they arrive
// (raw forwarding through the parser tap; never re-chunked). An upstream
// cut ends the body, not the Send: the bytes received are written, the
// exchange is marked incomplete so the client connection closes, and the
// upstream Channel's next Next reports the abort. A client write error is
// returned.
func (c *channel) sendResponseStreamed(msg *envelope.HTTPMessage, env *envelope.Envelope) error {
	bs := msg.BodyStream
	defer bs.Close()
	if env.RawWins() {
		if err := c.sendRawWins(env.Raw, "response"); err != nil {
			return err
		}
		c.noteResponseWritten(msg, true, writtenHead{})
		return nil
	}
	src, ok := bs.Source().(*h1BodySource)
	opaque, _ := env.Opaque.(*opaqueHTTP1)
	if !ok || opaque == nil || opaque.rawResp == nil {
		// USK-1409 D4: only an HTTP/1.x upstream produces BodyStream today.
		return errors.New("http1: send response: body stream was not produced by an HTTP/1.x upstream")
	}
	head, d, written := opaqueResponseHead(msg, opaque)
	bw := bufio.NewWriterSize(c.layer.conn, streamCopyBufSize)
	if _, err := bw.Write(head); err != nil {
		return fmt.Errorf("http1: send response: %w", err)
	}
	if err := bw.Flush(); err != nil {
		what := "send response"
		if d.zeroCopy {
			what = "send response raw"
		}
		return fmt.Errorf("http1: %s: %w", what, err)
	}
	src.forwardTo(bw)
	buf := make([]byte, streamCopyBufSize)
	for {
		_, rerr := bs.Read(buf)
		if ferr := src.flushForward(); ferr != nil {
			return fmt.Errorf("http1: send response body: %w", ferr)
		}
		if rerr == nil {
			continue
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if res, _ := bs.Result(); res.Truncated {
			c.responseIncomplete.Store(true)
			c.finalResponseSent.Store(true)
			return nil
		}
		return fmt.Errorf("http1: send response body: %w", rerr)
	}
	c.noteResponseWritten(msg, false, written)
	return nil
}
