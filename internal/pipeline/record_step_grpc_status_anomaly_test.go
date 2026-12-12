package pipeline

import (
	"context"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1459: an End whose grpc-status is missing or not a decimal uint32
// carries Status 0 meaning "unknown". RecordStep must not record it as
// grpc_status "0" (a successful RPC); the anomaly key says what was seen.
// The envelopes mirror what the native gRPC Layer emits from absorbTrailers
// (Receive End, Raw = trailer HPACK block) and the gRPC-Web Layer's flush
// sentinel (Send End, Raw nil, no anomalies).
func TestRecordStep_GRPCEndStatusWithStatusAnomaly(t *testing.T) {
	tests := []struct {
		name       string
		protocol   envelope.Protocol
		dir        envelope.Direction
		msg        *envelope.GRPCEndMessage
		wantStatus string // "" = grpc_status must be absent
		wantKey    string
		wantDetail string
	}{
		{
			name:     "missing status",
			protocol: envelope.ProtocolGRPC, dir: envelope.Receive,
			msg: &envelope.GRPCEndMessage{Anomalies: []envelope.Anomaly{{
				Type: envelope.AnomalyGRPCMissingStatus, Detail: "response trailers carried no grpc-status",
			}}},
			wantKey:    "grpc_anomaly_missing_status",
			wantDetail: "response trailers carried no grpc-status",
		},
		{
			name:     "invalid status",
			protocol: envelope.ProtocolGRPC, dir: envelope.Receive,
			msg: &envelope.GRPCEndMessage{Anomalies: []envelope.Anomaly{{
				Type: envelope.AnomalyGRPCInvalidStatus, Detail: `grpc-status="thirteen"`,
			}}},
			wantKey:    "grpc_anomaly_invalid_status",
			wantDetail: `grpc-status="thirteen"`,
		},
		{
			name:     "status edited after invalid",
			protocol: envelope.ProtocolGRPC, dir: envelope.Receive,
			msg: &envelope.GRPCEndMessage{Status: 13, Anomalies: []envelope.Anomaly{{
				Type: envelope.AnomalyGRPCInvalidStatus, Detail: `grpc-status="thirteen"`,
			}}},
			wantStatus: "13",
			wantKey:    "grpc_anomaly_invalid_status",
			wantDetail: `grpc-status="thirteen"`,
		},
		{
			name:     "status 0 without anomaly",
			protocol: envelope.ProtocolGRPC, dir: envelope.Receive,
			msg:        &envelope.GRPCEndMessage{},
			wantStatus: "0",
		},
		{
			name:     "gRPC-Web flush sentinel",
			protocol: envelope.ProtocolGRPCWeb, dir: envelope.Send,
			msg:        &envelope.GRPCEndMessage{},
			wantStatus: "0",
		},
		{
			name:     "gRPC-Web anomaly sentinel",
			protocol: envelope.ProtocolGRPCWeb, dir: envelope.Receive,
			msg: &envelope.GRPCEndMessage{Anomalies: []envelope.Anomaly{{
				Type: envelope.AnomalyMalformedGRPCWebLPM, Detail: "flush sentinel: body failed to parse; no trailer observed",
			}}},
			wantStatus: "0",
			wantKey:    "grpc_anomaly_malformed_lpm",
			wantDetail: "flush sentinel: body failed to parse; no trailer observed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &mockWriter{}
			step := NewRecordStep(w, nil)
			step.Process(context.Background(), &envelope.Envelope{
				StreamID:  "s-end",
				FlowID:    "f-end",
				Direction: tt.dir,
				Sequence:  2,
				Protocol:  tt.protocol,
				Message:   tt.msg,
			})
			if len(w.flows) != 1 {
				t.Fatalf("flows recorded = %d, want 1", len(w.flows))
			}
			md := w.flows[0].Metadata
			if got := md["grpc_event"]; got != "end" {
				t.Errorf("Metadata[grpc_event] = %q, want end", got)
			}
			got, ok := md["grpc_status"]
			if tt.wantStatus == "" {
				if ok {
					t.Errorf("Metadata[grpc_status] = %q, want absent (no valid grpc-status on the wire)", got)
				}
			} else if !ok || got != tt.wantStatus {
				t.Errorf("Metadata[grpc_status] = %q (present=%v), want %q", got, ok, tt.wantStatus)
			}
			if tt.wantKey != "" {
				if got, ok := md[tt.wantKey]; !ok || got != tt.wantDetail {
					t.Errorf("Metadata[%q] = %q (present=%v), want %q; metadata=%v", tt.wantKey, got, ok, tt.wantDetail, md)
				}
			}
		})
	}
}
