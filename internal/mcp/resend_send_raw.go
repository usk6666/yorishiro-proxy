package mcp

import (
	"context"
	"log/slog"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	grpclayer "github.com/usk6666/yorishiro-proxy/internal/layer/grpc"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/httpaggregator"
)

// Send-row raw bytes for the MCP synthetic producers (USK-1454).
//
// RecordStep records a send envelope before the Layer encodes it
// (RFC-001 §9.3), so an envelope a producer builds from scratch reaches
// RecordStep with an empty Raw and its send row would record no wire
// bytes. Like resend_ws, resend_http / fuzz_http / resend_grpc /
// fuzz_grpc fill Envelope.Raw with the bytes the Layer will send before
// the Pipeline runs. A pre-set Raw does not change what is sent: the
// HTTP/1.x Layer writes Raw only when RawAuthoritative (never set here),
// the HTTP/2 aggregator never writes Raw, the gRPC Layer rebuilds Start
// and End from their fields, and a gRPC Data's Raw is set only when it
// equals what sendData would build. A failure to encode leaves Raw empty
// and never fails the send.

// fillResendHTTPSendRaw sets env.Raw to the bytes the resend_http /
// fuzz_http upstream Layer puts on the wire for env: the HTTP/1.x
// encoding (http1.EncodeWireBytes, which shares the synthetic head with
// the channel), or for an HTTP/2 send the unframed header block + body +
// trailer block the live path records
// (httpaggregator.EncodeUnframedSendRaw with the dial's fingerprint).
// fuzz_http calls it after the payload positions and §var§ expansion.
func (s *Server) fillResendHTTPSendRaw(ctx context.Context, env *envelope.Envelope) {
	msg, ok := env.Message.(*envelope.HTTPMessage)
	if !ok || msg == nil || len(env.Raw) > 0 || env.RawAuthoritative {
		return
	}
	var (
		raw []byte
		err error
	)
	if isResendHTTP2(msg.HTTPVersion) {
		raw, err = httpaggregator.EncodeUnframedSendRaw(env, http2.ClientFingerprint(s.currentTLSFingerprint()))
	} else {
		raw, err = http1.EncodeWireBytes(env)
	}
	if err != nil {
		slog.DebugContext(ctx, "resend: send row raw bytes not encoded", "stream_id", env.StreamID, "error", err)
		return
	}
	env.Raw = raw
}

// fillResendGRPCSendRaw sets env.Raw for a resend_grpc / fuzz_grpc
// Send-direction envelope from enc, which must see the call's Start and
// End in send order (grpclayer.SendRawEncoder). A compressed Data keeps
// an empty Raw.
func fillResendGRPCSendRaw(ctx context.Context, enc *grpclayer.SendRawEncoder, env *envelope.Envelope) {
	if enc == nil || env == nil || len(env.Raw) > 0 || env.RawAuthoritative {
		return
	}
	raw, err := enc.Encode(env)
	if err != nil {
		slog.DebugContext(ctx, "resend_grpc: send row raw bytes not encoded", "stream_id", env.StreamID, "error", err)
		return
	}
	if len(raw) > 0 {
		env.Raw = raw
	}
}
