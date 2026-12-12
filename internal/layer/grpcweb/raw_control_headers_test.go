package grpcweb

import (
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// TestChannel_StartRawControlHeaders (USK-1452): the Start carries the
// grpc-timeout / grpc-accept-encoding values exactly as observed on the
// wire, taken from the same occurrence the Layer parses (the last one,
// like the native gRPC Layer — USK-1463), so the recording can show them
// even when the value does not parse. refillFromHTTPMessage serves both HTTP/1.x and HTTP/2, so one
// HTTPMessage-driven test covers both transports.
func TestChannel_StartRawControlHeaders(t *testing.T) {
	frame := EncodeFrame(false, false, []byte("ping"))
	tests := []struct {
		name        string
		request     bool
		headers     []envelope.KeyValue
		body        []byte
		wantTimeout string
		wantParsed  time.Duration
		wantAccept  string
		// Presence of each header on the wire, so an empty observed
		// value is told apart from an absent header.
		wantTimeoutPresent bool
		wantAcceptPresent  bool
	}{
		{
			name:    "request_verbatim_not_renormalized",
			request: true,
			headers: []envelope.KeyValue{
				{Name: "Content-Type", Value: "application/grpc-web+proto"},
				{Name: "Grpc-Timeout", Value: "1S"},
				{Name: "grpc-accept-encoding", Value: "gzip, identity"},
			},
			body:        frame,
			wantTimeout: "1S",
			wantParsed:  time.Second,
			wantAccept:  "gzip, identity",

			wantTimeoutPresent: true,
			wantAcceptPresent:  true,
		},
		{
			name:    "request_unparseable_timeout_kept",
			request: true,
			headers: []envelope.KeyValue{
				{Name: "Grpc-Timeout", Value: "soon"},
				{Name: "Content-Type", Value: "application/grpc-web+proto"},
			},
			body:        frame,
			wantTimeout: "soon",

			wantTimeoutPresent: true,
		},
		{
			// USK-1463: duplicated grpc-* control headers resolve to the
			// LAST occurrence, as on the native gRPC path (was first).
			name:    "request_duplicates_last_wins_like_parse",
			request: true,
			headers: []envelope.KeyValue{
				{Name: "grpc-timeout", Value: "5S"},
				{Name: "grpc-accept-encoding", Value: "deflate"},
				{Name: "Content-Type", Value: "application/grpc-web+proto"},
				{Name: "grpc-timeout", Value: "7S"},
				{Name: "grpc-accept-encoding", Value: "gzip,identity"},
			},
			body:        frame,
			wantTimeout: "7S",
			wantParsed:  7 * time.Second,
			wantAccept:  "gzip,identity",

			wantTimeoutPresent: true,
			wantAcceptPresent:  true,
		},
		{
			name:    "request_absent_empty",
			request: true,
			headers: []envelope.KeyValue{
				{Name: "Content-Type", Value: "application/grpc-web+proto"},
			},
			body: frame,
		},
		{
			name: "response_accept_encoding",
			headers: []envelope.KeyValue{
				{Name: "Content-Type", Value: "application/grpc-web+proto"},
				{Name: "Grpc-Accept-Encoding", Value: "identity, gzip"},
			},
			body:       validResponseBody(),
			wantAccept: "identity, gzip",

			wantAcceptPresent: true,
		},
		{
			name:    "request_empty_values_present",
			request: true,
			headers: []envelope.KeyValue{
				{Name: "Content-Type", Value: "application/grpc-web+proto"},
				{Name: "Grpc-Timeout", Value: ""},
				{Name: "Grpc-Accept-Encoding", Value: ""},
			},
			body: frame,

			wantTimeoutPresent: true,
			wantAcceptPresent:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var in *envelope.Envelope
			role := RoleClient
			if tt.request {
				in = requestEnv(tt.headers, tt.body, "/pkg.Svc/Do", "")
				role = RoleServer
			} else {
				in = responseEnv(tt.headers, tt.body, 200, "OK")
			}
			ch := Wrap(newMockChannel(in.StreamID, in), role)
			defer ch.Close()
			sm := startOf(t, drainEnvelopes(t, ch, 16))
			if sm.RawTimeout != tt.wantTimeout {
				t.Errorf("RawTimeout = %q, want %q", sm.RawTimeout, tt.wantTimeout)
			}
			if sm.Timeout != tt.wantParsed {
				t.Errorf("Timeout = %v, want %v", sm.Timeout, tt.wantParsed)
			}
			if sm.RawAcceptEncoding != tt.wantAccept {
				t.Errorf("RawAcceptEncoding = %q, want %q", sm.RawAcceptEncoding, tt.wantAccept)
			}
			if sm.RawTimeoutPresent != tt.wantTimeoutPresent {
				t.Errorf("RawTimeoutPresent = %v, want %v", sm.RawTimeoutPresent, tt.wantTimeoutPresent)
			}
			if sm.RawAcceptEncodingPresent != tt.wantAcceptPresent {
				t.Errorf("RawAcceptEncodingPresent = %v, want %v", sm.RawAcceptEncodingPresent, tt.wantAcceptPresent)
			}
		})
	}
}
