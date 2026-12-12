package grpc

import (
	"context"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// TestChannel_StartRawControlHeaders (USK-1452): the Start carries the
// grpc-timeout / grpc-accept-encoding values exactly as observed on the
// wire, taken from the same occurrence the Layer parses (the last one), so
// the recording can show them even when the value does not parse.
func TestChannel_StartRawControlHeaders(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		dir         envelope.Direction
		headers     []envelope.KeyValue
		wantTimeout string
		wantParsed  time.Duration
		wantAccept  string
		// Presence of each header on the wire, so an empty observed
		// value is told apart from an absent header.
		wantTimeoutPresent bool
		wantAcceptPresent  bool
	}{
		{
			name: "request_verbatim_not_renormalized",
			dir:  envelope.Send,
			headers: []envelope.KeyValue{
				{Name: "content-type", Value: "application/grpc"},
				{Name: "grpc-timeout", Value: "1000m"},
				{Name: "grpc-accept-encoding", Value: "gzip, identity"},
			},
			wantTimeout: "1000m",
			wantParsed:  time.Second,
			wantAccept:  "gzip, identity",

			wantTimeoutPresent: true,
			wantAcceptPresent:  true,
		},
		{
			name: "request_unparseable_timeout_kept",
			dir:  envelope.Send,
			headers: []envelope.KeyValue{
				{Name: "content-type", Value: "application/grpc"},
				{Name: "Grpc-Timeout", Value: "soon"},
			},
			wantTimeout: "soon",

			wantTimeoutPresent: true,
		},
		{
			name: "request_duplicates_last_wins_like_parse",
			dir:  envelope.Send,
			headers: []envelope.KeyValue{
				{Name: "grpc-timeout", Value: "5S"},
				{Name: "grpc-accept-encoding", Value: "deflate"},
				{Name: "content-type", Value: "application/grpc"},
				{Name: "grpc-timeout", Value: "7S"},
				{Name: "grpc-accept-encoding", Value: "gzip,identity"},
			},
			wantTimeout: "7S",
			wantParsed:  7 * time.Second,
			wantAccept:  "gzip,identity",

			wantTimeoutPresent: true,
			wantAcceptPresent:  true,
		},
		{
			name: "request_absent_empty",
			dir:  envelope.Send,
			headers: []envelope.KeyValue{
				{Name: "content-type", Value: "application/grpc"},
			},
		},
		{
			name: "response_accept_encoding",
			dir:  envelope.Receive,
			headers: []envelope.KeyValue{
				{Name: "content-type", Value: "application/grpc"},
				{Name: "grpc-accept-encoding", Value: "identity, gzip"},
			},
			wantAccept: "identity, gzip",

			wantAcceptPresent: true,
		},
		{
			name: "request_empty_values_present",
			dir:  envelope.Send,
			headers: []envelope.KeyValue{
				{Name: "content-type", Value: "application/grpc"},
				{Name: "grpc-timeout", Value: ""},
				{Name: "grpc-accept-encoding", Value: ""},
			},
			wantTimeoutPresent: true,
			wantAcceptPresent:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stub := newStubInner("stream-1")
			role := RoleServer
			hdr := &http2.H2HeadersEvent{Headers: tt.headers}
			if tt.dir == envelope.Send {
				hdr.Method, hdr.Scheme, hdr.Authority, hdr.Path = "POST", "https", "api.example.com", "/svc.S/M"
			} else {
				role = RoleClient
				hdr.Status = 200
			}
			stub.pushHeaders(tt.dir, []byte("HPACK"), hdr)
			ch := Wrap(stub, nil, role)
			defer ch.Close()
			env, err := ch.Next(context.Background())
			if err != nil {
				t.Fatalf("Next: %v", err)
			}
			sm, ok := env.Message.(*envelope.GRPCStartMessage)
			if !ok {
				t.Fatalf("Next = %T, want *GRPCStartMessage", env.Message)
			}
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
