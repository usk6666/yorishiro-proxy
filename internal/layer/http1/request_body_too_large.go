package http1

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
)

// bodyTooLargeError is what reading a buffered body returns when the body
// holds more than max_body_size bytes (USK-1422). It carries the leading
// max bytes read — in memory (body) or spilled (bb), never both — so a
// refused request can still be recorded. The byte that proved the overflow
// is never part of them. The holder owns bb: release it, or hand it on.
type bodyTooLargeError struct {
	body []byte
	bb   *bodybuf.BodyBuffer
	max  int64
}

func (e *bodyTooLargeError) Error() string { return "http1: body exceeds max size" }

// release frees the spilled copy, if any.
func (e *bodyTooLargeError) release() {
	if e.bb != nil {
		_ = e.bb.Release()
		e.bb = nil
	}
}

// streamError is the error a buffered body over max_body_size has always
// surfaced as. On the response path it is the terminal error the upstream
// Channel's Next returns after the partial response (USK-1486).
func (e *bodyTooLargeError) streamError() *layer.StreamError {
	return bodyTooLargeStreamError()
}

// bodyTooLargeStreamError is the internal error for a body over
// max_body_size.
func bodyTooLargeStreamError() *layer.StreamError {
	return &layer.StreamError{
		Code:   layer.ErrorInternalError,
		Reason: "http1: body exceeds max size",
	}
}

// withholdOverMaxResponse reports whether the client-facing Send must
// write nothing for env: a buffered response whose body exceeded
// max_body_size, of which only the leading bytes were read (USK-1486). The
// proxy never synthesizes a response the upstream did not complete
// (USK-1444): the exchange stays unanswered, so the client connection ends
// (endAfterUnanswered), as it did before the response was recorded. Send
// returns nil: an error would replace the upstream's terminal error as the
// session's outcome. The producer (the HTTP/1.x upstream Channel or the
// HTTP/2 aggregator) makes its next Next return that terminal error.
func withholdOverMaxResponse(ctx context.Context, env *envelope.Envelope, msg *envelope.HTTPMessage) bool {
	if env.Direction != envelope.Receive || msg.BodyStream != nil || !hasAnomalyType(msg.Anomalies, envelope.AnomalyBodyTooLarge) {
		return false
	}
	slog.DebugContext(ctx, "http1: response over max_body_size withheld from the client",
		"stream_id", env.StreamID, "status", msg.Status)
	return true
}

// anomaly is the BodyTooLarge anomaly recorded with the leading bytes.
func (e *bodyTooLargeError) anomaly() envelope.Anomaly {
	return envelope.Anomaly{
		Type:   envelope.AnomalyBodyTooLarge,
		Detail: fmt.Sprintf("max_body_size=%d", e.max),
	}
}

// As keeps errors.As(err, **layer.StreamError) true for a body over
// max_body_size, as before USK-1422, so a caller that only knows the
// generic Layer error contract still sees an internal stream error.
func (e *bodyTooLargeError) As(target any) bool {
	se, ok := target.(**layer.StreamError)
	if !ok {
		return false
	}
	*se = e.streamError()
	return true
}

// fillCapped copies the rest of r into bb without letting bb grow past
// maxBody: it copies at most maxBody-bb.Len() bytes, then reads one more
// byte, kept out of bb, to tell a body of exactly maxBody bytes from a
// larger one. A larger body yields a *bodyTooLargeError holding bb (the
// caller then no longer owns it); any other failure leaves bb with the
// caller. parserBody is as for readBodyWithThreshold.
func fillCapped(bb *bodybuf.BodyBuffer, r, parserBody io.Reader, maxBody int64) error {
	if remain := maxBody - bb.Len(); remain > 0 {
		if _, err := io.CopyN(bb, r, remain); err != nil {
			if bodyEndedOrCut(parserBody, err) {
				return nil
			}
			return bodyWriteErr(err)
		}
	}
	var probe [1]byte
	n, err := io.ReadFull(r, probe[:])
	if n == 1 {
		return &bodyTooLargeError{bb: bb, max: maxBody}
	}
	if bodyEndedOrCut(parserBody, err) {
		return nil
	}
	return fmt.Errorf("http1: read body: %w", err)
}

// contentTooLargeBody is the plain-text body of the 413 response.
const contentTooLargeBody = "request body too large\r\n"

// contentTooLargeResponse is the complete 413 Content Too Large response
// (RFC 9110 §15.5.14) the client-facing Layer writes for a buffered
// request body over max_body_size (USK-1422). Same shape and rationale as
// uriTooLongResponse: the rest of the body is never read, so nothing after
// it on the connection can be framed.
var contentTooLargeResponse = []byte("HTTP/1.1 413 Content Too Large\r\n" +
	"Server: yorishiro-proxy\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Content-Length: " + strconv.Itoa(len(contentTooLargeBody)) + "\r\n" +
	"Connection: close\r\n" +
	"\r\n" +
	contentTooLargeBody)

// refuseBodyTooLarge answers a buffered request whose body exceeded
// max_body_size with 413 and closes the connection, returning the
// *RequestHeadError that describes it (USK-1422). The request is never
// forwarded: it could not be judged whole. The error takes over tl's
// buffer and the parser's raw-body capture; env / msg are the head-only
// request the body was being read for.
func (c *channel) refuseBodyTooLarge(rawReq *parser.RawRequest, env *envelope.Envelope, msg *envelope.HTTPMessage, tl *bodyTooLargeError) error {
	rawBody, rawBuf, rawCut := extractRawBody(rawReq.Body)
	anomalies := append([]envelope.Anomaly(nil), msg.Anomalies...)
	anomalies = append(anomalies, tl.anomaly())
	if rawCut {
		anomalies = append(anomalies, envelope.Anomaly{
			Type:   envelope.AnomalyRawBodyTruncated,
			Detail: fmt.Sprintf("RawBody capped at %d bytes", capForTruncationDetail(c.bodyOpts, rawBuf != nil)),
		})
	}
	head := &RequestHeadError{
		Reason:        RequestBodyTooLarge,
		Phase:         RequestHeadPhaseBody,
		Scheme:        c.scheme,
		Raw:           rawReq.RawBytes,
		RawTruncated:  rawReq.Truncated,
		Method:        rawReq.Method,
		RequestTarget: rawReq.RequestURI,
		Proto:         rawReq.Proto,
		Path:          msg.Path,
		RawQuery:      msg.RawQuery,
		Authority:     msg.Authority,
		Headers:       rawReq.Headers,
		Status:        413,
		Started:       env.Context.ReceivedAt,
		Err:           fmt.Errorf("http1: read request body: request body exceeds max_body_size (%d bytes)", tl.max),
		Body:          tl.body,
		BodyBuffer:    tl.bb,
		RawBody:       rawBody,
		RawBodyBuffer: rawBuf,
		Anomalies:     anomalies,
	}
	slog.Debug("http1: buffered request body exceeds max_body_size; answering 413 and closing",
		"conn_id", c.ctxTmpl.ConnID, "max_body_size", tl.max)
	head.Response, head.ResponseWritten = c.layer.rejectRequestHead(contentTooLargeResponse)
	return head
}

// releaseQueuedErr releases the buffers of a queued terminal error that
// Next never handed out (USK-1422 backstop). Called from Close and when
// the spawn loop cannot yield the Channel.
func (c *channel) releaseQueuedErr() {
	c.termMu.Lock()
	err := c.queuedErr
	c.queuedErr = nil
	c.termMu.Unlock()
	var head *RequestHeadError
	if errors.As(err, &head) {
		head.Release()
	}
}

// takeQueuedErr returns and clears the queued terminal error.
func (c *channel) takeQueuedErr() error {
	c.termMu.Lock()
	defer c.termMu.Unlock()
	err := c.queuedErr
	c.queuedErr = nil
	return err
}
