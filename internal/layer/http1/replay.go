package http1

import (
	"errors"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// ReplayRequest is a recorded HTTP/1.x request to send again (USK-1430).
type ReplayRequest struct {
	// Raw is the recorded send Flow's RawBytes: the header section as
	// read from the wire, followed by the on-wire body bytes (possibly
	// cut at the record cap).
	Raw []byte
	// Scheme is the resend's resolved scheme (HTTPMessage.Scheme).
	Scheme string
	// Body is the recorded decoded body (Flow.Body). It is sent when the
	// recorded raw body is incomplete.
	Body []byte
	// RawBodyCut reports that the recording marked the raw body as cut
	// (metadata http_anomaly_raw_body_truncated).
	RawBodyCut bool
}

// BuildReplaySendEnvelope is not implemented yet.
func BuildReplaySendEnvelope(req ReplayRequest) (*envelope.Envelope, error) {
	return nil, errors.New("http1: BuildReplaySendEnvelope: not implemented")
}

// SentAbsoluteFormAuthority is not implemented yet.
func SentAbsoluteFormAuthority(env *envelope.Envelope) string {
	msg, _ := env.Message.(*envelope.HTTPMessage)
	if msg == nil {
		return ""
	}
	return SyntheticAbsoluteFormAuthority(msg)
}

// IsForwardProxyHeader is not implemented yet.
func IsForwardProxyHeader(name string) bool { return false }
