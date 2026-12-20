package pipeline

import (
	"context"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// TestRecordStep_GRPCStartDuplicateControlHeaderAnomaly: the
// GRPCDuplicateControlHeader anomaly the gRPC / gRPC-Web Layers attach to
// a Start is recorded as grpc_anomaly_duplicate_control_header, on both
// protocols and both directions.
func TestRecordStep_GRPCStartDuplicateControlHeaderAnomaly(t *testing.T) {
	const detail = `grpc-timeout=["5S","7S"]`
	for _, proto := range []envelope.Protocol{envelope.ProtocolGRPC, envelope.ProtocolGRPCWeb} {
		for _, dir := range []envelope.Direction{envelope.Send, envelope.Receive} {
			t.Run(string(proto)+"_"+dir.String(), func(t *testing.T) {
				w := &mockWriter{}
				step := NewRecordStep(w, nil)
				step.Process(context.Background(), &envelope.Envelope{
					StreamID: "rpc-1", FlowID: "rpc-1-start", Direction: dir,
					Protocol: proto, Raw: []byte("head"),
					Message: &envelope.GRPCStartMessage{
						Service: "s.S", Method: "M", RawTimeout: "7S", RawTimeoutPresent: true,
						Anomalies: []envelope.Anomaly{{
							Type:   envelope.AnomalyGRPCDuplicateControlHeader,
							Detail: detail,
						}},
					},
				})
				if len(w.flows) != 1 {
					t.Fatalf("expected 1 flow, got %d", len(w.flows))
				}
				md := w.flows[0].Metadata
				if got, ok := md["grpc_anomaly_duplicate_control_header"]; !ok || got != detail {
					t.Errorf("metadata[grpc_anomaly_duplicate_control_header] = %q (present=%v), want %q; metadata=%v", got, ok, detail, md)
				}
				if got := md["grpc_timeout"]; got != "7S" {
					t.Errorf("metadata[grpc_timeout] = %q, want 7S", got)
				}
			})
		}
	}
}
