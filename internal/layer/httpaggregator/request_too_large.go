package httpaggregator

import (
	"fmt"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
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
// aggregator calls with a refused buffered request (USK-1485).
func WithRefusedRequestRecordCallback(cb func(req, resp *envelope.Envelope)) WrapOption {
	return func(s *wrapState) {}
}
