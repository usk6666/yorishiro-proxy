package session

import (
	"fmt"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/layer/httpaggregator"
)

// USK-1485: a buffered HTTP/2 request refused over max_body_size records
// the same failure_reason as the HTTP/1.x refusal, even though the error
// also matches *layer.StreamError (internal_error).
func TestClassifyError_H2RequestBodyTooLarge(t *testing.T) {
	err := fmt.Errorf("client.Next: %w", &httpaggregator.RequestBodyTooLargeError{Max: 1000})
	if got, want := ClassifyError(err), string(http1.RequestBodyTooLarge); got != want {
		t.Errorf("ClassifyError = %q, want %q", got, want)
	}
	if httpaggregator.RequestBodyTooLargeReason != string(http1.RequestBodyTooLarge) {
		t.Errorf("httpaggregator.RequestBodyTooLargeReason = %q, want it equal to http1.RequestBodyTooLarge %q",
			httpaggregator.RequestBodyTooLargeReason, http1.RequestBodyTooLarge)
	}
}
