package httpaggregator

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// RequestBodyTooLargeReason is the Stream failure_reason of a buffered
// request refused because its body exceeded max_body_size (USK-1485). The
// literal is the one HTTP/1.x records (http1.RequestBodyTooLarge, USK-1422).
const RequestBodyTooLargeReason = "request_body_too_large"

// refusalWriteTimeout bounds the write of the 413 answering a refused
// buffered request (the HTTP/1.x rejectWriteTimeout). A variable so tests
// can shorten it.
var refusalWriteTimeout = 5 * time.Second

// RequestBodyTooLargeError is the terminal error a client-facing
// (RoleServer) aggregator's Next returns after it refused a buffered request
// whose body exceeded max_body_size (USK-1485).
type RequestBodyTooLargeError struct {
	// Max is the max_body_size the body exceeded.
	Max int64
	// ResponseWritten reports whether the 413 response was written whole.
	ResponseWritten bool
}

// Error implements error.
func (e *RequestBodyTooLargeError) Error() string {
	return fmt.Sprintf("http2: read request body: request body exceeds max_body_size (%d bytes)", e.Max)
}

// FailureReason is the Stream failure_reason (session.ClassifyError).
func (e *RequestBodyTooLargeError) FailureReason() string { return RequestBodyTooLargeReason }

// As keeps errors.As(err, **layer.StreamError) true, with the internal
// error a body over max_body_size has always surfaced as, for a caller
// that only knows the generic Layer error contract.
func (e *RequestBodyTooLargeError) As(target any) bool {
	se, ok := target.(**layer.StreamError)
	if !ok {
		return false
	}
	*se = &layer.StreamError{Code: layer.ErrorInternalError, Reason: "http2: body exceeds max size"}
	return true
}

// WithRefusedRequestRecordCallback installs the callback a client-facing
// (RoleServer) aggregator calls when it refuses a buffered request whose
// body exceeded max_body_size (USK-1485). Such a request never reaches the
// Pipeline (Next returns *RequestBodyTooLargeError instead of it), so the
// callback is its only recording seam:
//
//   - req is the refused request: the head as received, Body / BodyBuffer
//     holding the leading max_body_size body bytes, RawBuffer every DATA
//     byte received (the tripping frame whole) and AnomalyBodyTooLarge.
//     Sequence is the HEADERS sequence.
//   - resp is the 413 the aggregator wrote (Direction Receive, Sequence
//     req.Sequence+1, same FlowID, Context.Synthetic), or nil when the
//     write failed.
//
// The callback runs synchronously on the Next goroutine, without the
// aggregator's mutex, before Next returns; the envelopes' buffers are
// released when it returns, so it must not retain them. It is not called
// when the partial request could not be kept (a body buffer write
// failure). nil = no recording.
func WithRefusedRequestRecordCallback(cb func(req, resp *envelope.Envelope)) WrapOption {
	return func(s *wrapState) { s.refusedCB = cb }
}

// pendingRefusal is a refused buffered request between absorbData (which
// detects it under a.mu) and collect (which answers and records it after
// the mutex is released).
type pendingRefusal struct {
	// req is the partial request (nil if it could not be kept).
	req *envelope.Envelope
	// head is the request's HEADERS envelope: the identity of the 413.
	head *envelope.Envelope
	err  *RequestBodyTooLargeError
}

// refusalBody is the 413 body (the HTTP/1.x refusal's body).
const refusalBody = "request body too large\r\n"

// takeRefusalLocked returns and clears the pending refusal. Must hold a.mu.
func (a *aggregatorChannel) takeRefusalLocked() *pendingRefusal {
	r := a.refusal
	a.refusal = nil
	return r
}

// refuse answers a refused buffered request with 413 and hands it to the
// refused-request callback (USK-1485). The 413 is written through Send, so
// it is encoded like any response and marks the response ended; with the
// request body abandoned, Close then resets the request half with
// RST_STREAM(NO_ERROR) (RFC 9113 §8.1). The write is bounded by
// refusalWriteTimeout: a client that does not open its window gets the
// stream reset with INTERNAL_ERROR, as before USK-1485, and no 413 is
// recorded. Returns the terminal error Next returns. Must not hold a.mu.
func (a *aggregatorChannel) refuse(ctx context.Context, r *pendingRefusal) error {
	resp := refusalResponse(r.head)
	wctx, cancel := context.WithTimeout(ctx, refusalWriteTimeout)
	err := a.Send(wctx, resp)
	cancel()
	if err != nil {
		slog.Debug("httpaggregator: writing the 413 for an over-max request failed",
			"stream_id", r.head.StreamID, "err", err)
		if rstCh, ok := a.inner.(interface {
			MarkTerminatedWithRST(code uint32, err error)
		}); ok {
			rstCh.MarkTerminatedWithRST(http2.ErrCodeInternal, r.err)
		}
		resp = nil
	} else {
		r.err.ResponseWritten = true
		a.mu.Lock()
		a.reqBodyAbandoned = true
		a.mu.Unlock()
	}
	if r.req == nil {
		slog.Debug("httpaggregator: over-max request refused without its partial recording",
			"stream_id", r.head.StreamID, "max_body_size", r.err.Max)
		return r.err
	}
	if a.refusedCB != nil {
		a.refusedCB(r.req, resp)
	}
	r.req.ReleaseBuffers()
	return r.err
}

// refusalResponse builds the 413 answering the request whose HEADERS
// envelope is head.
func refusalResponse(head *envelope.Envelope) *envelope.Envelope {
	ctx := head.Context
	ctx.Synthetic = true
	return &envelope.Envelope{
		StreamID:  head.StreamID,
		FlowID:    head.FlowID,
		Sequence:  head.Sequence + 1,
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Context:   ctx,
		Message: &envelope.HTTPMessage{
			Status: 413,
			Headers: []envelope.KeyValue{
				{Name: "content-type", Value: "text/plain; charset=utf-8"},
				{Name: "server", Value: "yorishiro-proxy"},
			},
			Body: []byte(refusalBody),
		},
	}
}
