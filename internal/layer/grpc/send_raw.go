package grpc

import (
	"fmt"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// sendRawHPACKTableSize is the HPACK dynamic table size SendRawEncoder
// assumes: the RFC 9113 default SETTINGS_HEADER_TABLE_SIZE, which a
// default ClientRole HTTP/2 Layer starts its encoder at.
const sendRawHPACKTableSize uint32 = 4096

// SendRawEncoder renders the Send-direction envelopes of one gRPC call in
// the shape the live path records them in (RFC-001 §9.3): a Start as the
// unframed HPACK request header block, a Data as its length-prefixed
// message, an End as the unframed HPACK trailer block. The MCP resend /
// fuzz producers fill Envelope.Raw with it before the Pipeline runs,
// because RecordStep records each send row before the Layer encodes it
// (USK-1454).
//
// The header and trailer fields are the ones this Layer sends for the
// envelope (startHeadersEvent / the End rebuild in sendEnd), with the
// HTTP/2 Layer's default request pseudo-header order. One encoder must
// see the call's Start and End in send order: both blocks share one
// freshly allocated HPACK encoder (4096-byte dynamic table), so the bytes
// match the wire exactly when the call is the only stream of a fresh
// connection whose peer keeps the default SETTINGS_HEADER_TABLE_SIZE of
// 4096 and whose Layer uses the default fingerprint — the case of every
// resend_grpc / fuzz_grpc call, each of which dials its own connection.
// Otherwise the blocks still decode to the same fields but may differ in
// representation.
type SendRawEncoder struct {
	enc *hpack.Encoder
}

// NewSendRawEncoder returns an encoder for one gRPC call.
func NewSendRawEncoder() *SendRawEncoder {
	return &SendRawEncoder{enc: hpack.NewEncoder(sendRawHPACKTableSize, true)}
}

// Encode returns the raw bytes the send row of env records. It returns
// nil, and no error, where no Raw must be set: a Receive-direction
// envelope, and a compressed Data — sendData writes a non-empty Raw
// verbatim, and a compressed message's wire form depends on the
// negotiated grpc-encoding.
func (e *SendRawEncoder) Encode(env *envelope.Envelope) ([]byte, error) {
	if env == nil || env.Message == nil {
		return nil, fmt.Errorf("grpc: SendRawEncoder: nil envelope or message")
	}
	if env.Direction != envelope.Send {
		return nil, nil
	}
	switch m := env.Message.(type) {
	case *envelope.GRPCStartMessage:
		if m == nil {
			return nil, fmt.Errorf("grpc: SendRawEncoder: nil GRPCStartMessage")
		}
		hdrEnv := &envelope.Envelope{Direction: env.Direction, Protocol: envelope.ProtocolHTTP}
		fields := http2.BuildHeaderFieldsFromEventWithFingerprint(hdrEnv, startHeadersEvent(env, m), http2.H2FingerprintDefault)
		return append([]byte(nil), e.enc.Encode(fields)...), nil
	case *envelope.GRPCDataMessage:
		return EncodeWireBytes(env)
	case *envelope.GRPCEndMessage:
		if m == nil {
			return nil, fmt.Errorf("grpc: SendRawEncoder: nil GRPCEndMessage")
		}
		return append([]byte(nil), e.enc.Encode(http2.BuildTrailerFields(sendEndTrailerKVs(env, m)))...), nil
	default:
		return nil, fmt.Errorf("grpc: SendRawEncoder: requires *GRPC{Start,Data,End}Message, got %T", env.Message)
	}
}

// sendEndTrailerKVs is the trailer list sendEnd writes for a
// Send-direction End: the observed trailer block when the End was
// absorbed from one, else the rebuild from the End's fields.
func sendEndTrailerKVs(env *envelope.Envelope, m *envelope.GRPCEndMessage) []envelope.KeyValue {
	if o := opaqueFromEnv(env); o != nil && o.trailers != nil {
		return o.trailers.trailerKVsFor(m)
	}
	return buildEndTrailerKVs(m)
}
