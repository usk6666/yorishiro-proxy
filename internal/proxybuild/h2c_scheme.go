package proxybuild

import (
	"fmt"
	"strings"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// h2cSchemeNotRelayableReason is the FailureReason of a listener h2c
// stream refused because its :scheme is not http (USK-1536).
const h2cSchemeNotRelayableReason = "h2c_scheme_not_relayable"

// h2StackOptions are per-route variations of buildOnHTTP2StackWith. The
// zero value is the h2 ALPN / CONNECT behavior.
type h2StackOptions struct {
	// refuseNonHTTPScheme refuses, after the pipeline and before any byte
	// goes upstream, a stream whose :scheme is not "http". Set for
	// listener h2c, whose upstream is always a cleartext h2c connection:
	// relaying a :scheme https request there would send it in cleartext
	// to a server that expects TLS.
	refuseNonHTTPScheme bool
}

// h2cSchemeRefusedError refuses one listener h2c stream. It unwraps to a
// REFUSED_STREAM StreamError, so the session resets the client stream
// with REFUSED_STREAM, and names its own FailureReason for the recording.
type h2cSchemeRefusedError struct {
	scheme string
}

func (e *h2cSchemeRefusedError) Error() string {
	return fmt.Sprintf("proxybuild: h2c stream :scheme %q is not relayable over cleartext h2c", e.scheme)
}

// Unwrap reports the stream as refused (RFC 9113 §8.7: not processed).
func (e *h2cSchemeRefusedError) Unwrap() error {
	return &layer.StreamError{Code: layer.ErrorRefused, Reason: h2cSchemeNotRelayableReason}
}

// FailureReason is recorded as the Stream's failure reason.
func (e *h2cSchemeRefusedError) FailureReason() string { return h2cSchemeNotRelayableReason }

// checkScheme returns an *h2cSchemeRefusedError when o refuses env's
// request scheme, and nil otherwise. env is the request envelope after the
// pipeline, so a plugin or transform that rewrote the scheme is honored.
func (o h2StackOptions) checkScheme(env *envelope.Envelope) error {
	if !o.refuseNonHTTPScheme || env == nil {
		return nil
	}
	var scheme string
	switch m := env.Message.(type) {
	case *envelope.HTTPMessage:
		scheme = m.Scheme
	case *envelope.GRPCStartMessage:
		scheme = m.Scheme
	default:
		return nil
	}
	if strings.EqualFold(scheme, "http") {
		return nil
	}
	return &h2cSchemeRefusedError{scheme: scheme}
}
