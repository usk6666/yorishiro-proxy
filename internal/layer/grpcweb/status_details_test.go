package grpcweb

import (
	"bytes"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	grpcrules "github.com/usk6666/yorishiro-proxy/internal/rules/grpc"
)

// USK-1460: GRPCEndMessage.StatusDetails is the decoded protobuf bytes of
// grpc-status-details-bin (envelope contract); the gRPC-Web Layer used to
// keep the base64 text and write it back unencoded. A grpc-status that is
// not a decimal uint32 is flagged instead of read as OK.

// statusDetailsB64 is google.rpc.Status{code: 3, message: "boom"} in the
// unpadded standard base64 grpc-go writes; statusDetailsBytes is its
// decoded protobuf.
const statusDetailsB64 = "CAMSBGJvb20"

var statusDetailsBytes = []byte{0x08, 0x03, 0x12, 0x04, 'b', 'o', 'o', 'm'}

// trailersOnlyEnv is a trailers-only response (status in the HTTP
// headers, empty body) with the given extra headers.
func trailersOnlyEnv(extra ...envelope.KeyValue) *envelope.Envelope {
	headers := append(grpcWebResponseHeaders(), extra...)
	return responseEnv(headers, nil, 200, "OK")
}

// T3: a non-numeric grpc-status is flagged on both parse paths and its
// Status stays 0.
func TestNext_NonNumericStatusFlagged(t *testing.T) {
	tests := []struct {
		name string
		in   *envelope.Envelope
	}{
		{name: "trailer_frame", in: trailerResponseEnv("grpc-status: abc\r\n")},
		{name: "trailers_only", in: trailersOnlyEnv(envelope.KeyValue{Name: "Grpc-Status", Value: "abc"})},
	}
	want := envelope.GRPCInvalidStatusAnomaly("abc")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			end := lastEnd(t, nextResponseEnvs(t, tt.in))
			if end.Status != 0 {
				t.Errorf("Status = %d, want 0", end.Status)
			}
			found := false
			for _, a := range end.Anomalies {
				if a == want {
					found = true
				}
			}
			if !found {
				t.Errorf("Anomalies = %v, want %v", end.Anomalies, want)
			}
		})
	}
}

// TestNext_NumericStatusNotFlagged guards the anomaly against firing on a
// valid status (surrounding whitespace accepted, as on the native Layer).
func TestNext_NumericStatusNotFlagged(t *testing.T) {
	end := lastEnd(t, nextResponseEnvs(t, trailerResponseEnv("grpc-status:  5 \r\n")))
	if end.Status != 5 || hasAnomaly(end.Anomalies, envelope.AnomalyGRPCInvalidStatus) {
		t.Errorf("End = status %d anomalies %v, want 5 and no invalid-status anomaly", end.Status, end.Anomalies)
	}
}

// T4: grpc-status-details-bin is decoded into StatusDetails on both parse
// paths.
func TestNext_StatusDetailsDecoded(t *testing.T) {
	tests := []struct {
		name string
		in   *envelope.Envelope
	}{
		{name: "trailer_frame", in: trailerResponseEnv("grpc-status: 3\r\ngrpc-status-details-bin: " + statusDetailsB64 + "\r\n")},
		{name: "trailers_only", in: trailersOnlyEnv(
			envelope.KeyValue{Name: "Grpc-Status", Value: "3"},
			envelope.KeyValue{Name: "Grpc-Status-Details-Bin", Value: statusDetailsB64},
		)},
		{name: "padded", in: trailerResponseEnv("grpc-status: 3\r\ngrpc-status-details-bin: " + statusDetailsB64 + "=\r\n")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			end := lastEnd(t, nextResponseEnvs(t, tt.in))
			if !bytes.Equal(end.StatusDetails, statusDetailsBytes) {
				t.Errorf("StatusDetails = %x, want %x", end.StatusDetails, statusDetailsBytes)
			}
		})
	}
}

// T5 (rebuild path): an End without the Layer's Opaque (Envelope.Clone, as
// intercept modify_and_forward does) is rebuilt from its fields, and the
// details are written base64-encoded.
func TestRelay_RebuiltEndWritesDetailsEncoded(t *testing.T) {
	out := relay(t, trailerResponseEnv("grpc-status: 7\r\n"), RoleClient, RoleServer, func(envs []*envelope.Envelope) []*envelope.Envelope {
		last := envs[len(envs)-1].Clone()
		last.Raw = nil
		end := last.Message.(*envelope.GRPCEndMessage)
		end.Status = 13
		end.StatusDetails = statusDetailsBytes
		envs[len(envs)-1] = last
		return envs
	})
	want := wantBody("grpc-status: 13\r\ngrpc-status-details-bin: " + statusDetailsB64 + "\r\n")
	if !bytes.Equal(out.Body, want) {
		t.Errorf("client-side body:\n got  %q\n want %q", out.Body, want)
	}
}

// T5 (trailers-only): an End details edit lands in the HTTP header
// base64-encoded.
func TestRelay_TrailersOnlyDetailsEditEncoded(t *testing.T) {
	in := trailersOnlyEnv(
		envelope.KeyValue{Name: "Grpc-Status", Value: "3"},
		envelope.KeyValue{Name: "Grpc-Status-Details-Bin", Value: statusDetailsB64},
	)
	out := relay(t, in, RoleClient, RoleServer, func(envs []*envelope.Envelope) []*envelope.Envelope {
		lastEnd(t, envs).StatusDetails = []byte{0x08, 0x0d}
		return envs
	})
	want := []envelope.KeyValue{
		{Name: "Content-Type", Value: "application/grpc-web+proto"},
		{Name: "Grpc-Status", Value: "3"},
		{Name: "Grpc-Status-Details-Bin", Value: "CA0"},
	}
	if got := withoutContentLength(out.Headers); !kvEqual(got, want) {
		t.Errorf("client-side headers:\n got  %v\n want %v", got, want)
	}
}

// T6 (guard): an untouched details value — padded, so re-encoding would
// change it — is relayed verbatim on an End whose status was edited.
func TestRelay_EditedEndKeepsObservedDetails(t *testing.T) {
	out := relay(t, trailerResponseEnv("grpc-status: 7\r\ngrpc-status-details-bin: "+statusDetailsB64+"=\r\n"), RoleClient, RoleServer,
		editLastEnd(t, grpcrules.TransformRule{ActionType: grpcrules.TransformSetStatus, StatusValue: 13}))
	want := wantBody("grpc-status: 13\r\ngrpc-status-details-bin: " + statusDetailsB64 + "=\r\n")
	if !bytes.Equal(out.Body, want) {
		t.Errorf("client-side body:\n got  %q\n want %q", out.Body, want)
	}
}
