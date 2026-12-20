package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// TestRecordStep_GRPCStartControlHeaders pins USK-1452: grpc-timeout and
// grpc-accept-encoding, stripped from GRPCStartMessage.Metadata by the
// Layers, are recorded as grpc_timeout / grpc_accept_encoding on the
// Start flow — the wire value verbatim when the Layer observed one, a
// rendering of the parsed field (in the form that protocol's Layer sends)
// when only the parsed field is set, and nothing when neither is.
func TestRecordStep_GRPCStartControlHeaders(t *testing.T) {
	tests := []struct {
		name        string
		proto       envelope.Protocol
		dir         envelope.Direction
		msg         *envelope.GRPCStartMessage
		wantTimeout string // "" = key absent
		wantAccept  string // "" = key absent
	}{
		{
			name:  "native_request_wire_verbatim",
			proto: envelope.ProtocolGRPC,
			dir:   envelope.Send,
			msg: &envelope.GRPCStartMessage{
				Service: "s.S", Method: "M",
				Timeout: time.Second, RawTimeout: "1000m",
				AcceptEncoding: []string{"gzip", "identity"}, RawAcceptEncoding: "gzip, identity",
			},
			wantTimeout: "1000m",
			wantAccept:  "gzip, identity",
		},
		{
			name:  "grpcweb_request_wire_verbatim",
			proto: envelope.ProtocolGRPCWeb,
			dir:   envelope.Send,
			msg: &envelope.GRPCStartMessage{
				Service: "s.S", Method: "M",
				Timeout: time.Second, RawTimeout: "1S",
				AcceptEncoding: []string{"identity"}, RawAcceptEncoding: "identity",
			},
			wantTimeout: "1S",
			wantAccept:  "identity",
		},
		{
			name:  "unparseable_timeout_recorded_as_is",
			proto: envelope.ProtocolGRPC,
			dir:   envelope.Send,
			msg: &envelope.GRPCStartMessage{
				Service: "s.S", Method: "M", RawTimeout: "soon",
			},
			wantTimeout: "soon",
		},
		{
			name:  "response_accept_encoding",
			proto: envelope.ProtocolGRPCWeb,
			dir:   envelope.Receive,
			msg: &envelope.GRPCStartMessage{
				AcceptEncoding: []string{"identity", "gzip"}, RawAcceptEncoding: "identity, gzip",
			},
			wantAccept: "identity, gzip",
		},
		{
			name:  "absent_keys_omitted",
			proto: envelope.ProtocolGRPC,
			dir:   envelope.Send,
			msg:   &envelope.GRPCStartMessage{Service: "s.S", Method: "M"},
		},
		{
			name:  "native_rendered_largest_unit_without_raw",
			proto: envelope.ProtocolGRPC,
			dir:   envelope.Send,
			msg: &envelope.GRPCStartMessage{
				Service: "s.S", Method: "M",
				Timeout: 2 * time.Second, AcceptEncoding: []string{"gzip", "identity"},
			},
			wantTimeout: "2S",
			wantAccept:  "gzip,identity",
		},
		{
			name:  "grpcweb_rendered_milliseconds_without_raw",
			proto: envelope.ProtocolGRPCWeb,
			dir:   envelope.Send,
			msg: &envelope.GRPCStartMessage{
				Service: "s.S", Method: "M", Timeout: 2 * time.Second,
			},
			wantTimeout: "2000m",
		},
		{
			// The recording equals what the native Layer sends: coarsened
			// (rounded up) to stay within the spec's 8 digits.
			name:  "native_rendered_within_8_digits",
			proto: envelope.ProtocolGRPC,
			dir:   envelope.Send,
			msg: &envelope.GRPCStartMessage{
				Service: "s.S", Method: "M", Timeout: 123456789 * time.Nanosecond,
			},
			wantTimeout: "123457u",
		},
		{
			name:  "grpcweb_rendered_within_8_digits",
			proto: envelope.ProtocolGRPCWeb,
			dir:   envelope.Send,
			msg: &envelope.GRPCStartMessage{
				Service: "s.S", Method: "M", Timeout: 100000000 * time.Millisecond,
			},
			wantTimeout: "100000S",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &mockWriter{}
			step := NewRecordStep(w, nil)
			step.Process(context.Background(), &envelope.Envelope{
				StreamID: "rpc-1", FlowID: "rpc-1-start", Direction: tt.dir,
				Protocol: tt.proto, Raw: []byte("head"), Message: tt.msg,
			})
			if len(w.flows) != 1 {
				t.Fatalf("expected 1 flow, got %d", len(w.flows))
			}
			md := w.flows[0].Metadata
			for key, want := range map[string]string{"grpc_timeout": tt.wantTimeout, "grpc_accept_encoding": tt.wantAccept} {
				got, has := md[key]
				switch {
				case want == "" && has:
					t.Errorf("metadata[%s] = %q, want the key absent", key, got)
				case want != "" && got != want:
					t.Errorf("metadata[%s] = %q (present=%v), want %q", key, got, has, want)
				}
			}
			if _, has := w.flows[0].Headers["grpc-timeout"]; has {
				t.Errorf("grpc-timeout leaked into Flow.Headers: %v", w.flows[0].Headers)
			}
		})
	}
}

// TestRecordStep_GRPCStartControlHeaders_EmptyObservedValue: a header the
// Layer observed with an empty value ("grpc-timeout:") is recorded as an
// empty-string metadata entry, not dropped — the Layer forwards it as
// observed, so the recording must not look as if it were absent.
func TestRecordStep_GRPCStartControlHeaders_EmptyObservedValue(t *testing.T) {
	for _, proto := range []envelope.Protocol{envelope.ProtocolGRPC, envelope.ProtocolGRPCWeb} {
		t.Run(string(proto), func(t *testing.T) {
			w := &mockWriter{}
			step := NewRecordStep(w, nil)
			step.Process(context.Background(), &envelope.Envelope{
				StreamID: "rpc-1", FlowID: "rpc-1-start", Direction: envelope.Send,
				Protocol: proto, Raw: []byte("head"),
				Message: &envelope.GRPCStartMessage{
					Service: "s.S", Method: "M",
					RawTimeoutPresent: true, RawAcceptEncodingPresent: true,
				},
			})
			if len(w.flows) != 1 {
				t.Fatalf("expected 1 flow, got %d", len(w.flows))
			}
			md := w.flows[0].Metadata
			for _, key := range []string{"grpc_timeout", "grpc_accept_encoding"} {
				got, has := md[key]
				if !has || got != "" {
					t.Errorf("metadata[%s] = %q (present=%v), want an empty-string entry", key, got, has)
				}
			}
		})
	}
}
