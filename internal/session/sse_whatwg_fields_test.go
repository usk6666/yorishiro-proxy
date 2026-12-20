package session

import (
	"bytes"
	"context"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// sseCaptureStep records a value copy of every SSEMessage the Pipeline
// sees, so the test can assert what relaySSEEvent built from the parser.
type sseCaptureStep struct {
	msgs []envelope.SSEMessage
}

func (s *sseCaptureStep) Process(_ context.Context, env *envelope.Envelope) pipeline.Result {
	if m, ok := env.Message.(*envelope.SSEMessage); ok {
		s.msgs = append(s.msgs, *m)
	}
	return pipeline.Result{}
}

func hasSSEAnomaly(as []envelope.Anomaly, t envelope.AnomalyType) bool {
	for _, a := range as {
		if a.Type == t {
			return true
		}
	}
	return false
}

// TestRelaySSEEvent_WHATWGIgnoredFields covers USK-1458 on the live relay
// path (the one the differential oracle drives): a "+5" retry and an id
// containing NUL are not recorded as SSEMessage.Retry / ID, the two
// anomalies are attached and projected by RecordStep, and the client
// receives the upstream bytes verbatim.
func TestRelaySSEEvent_WHATWGIgnoredFields(t *testing.T) {
	tests := []struct {
		name        string
		raw         string
		wantID      string
		wantRetryMS string // recorded sse_retry_ms ("" = absent)
		wantAnoms   []envelope.AnomalyType
		wantMeta    []string
	}{
		{
			name:      "retry plus sign",
			raw:       "retry: +5\ndata: plus\n\n",
			wantAnoms: []envelope.AnomalyType{envelope.AnomalySSEInvalidRetry},
			wantMeta:  []string{"sse_anomaly_invalid_retry"},
		},
		{
			name:      "id containing NUL",
			raw:       "id: a\x00b\ndata: x\n\n",
			wantAnoms: []envelope.AnomalyType{envelope.AnomalySSEIgnoredID},
			wantMeta:  []string{"sse_anomaly_ignored_id"},
		},
		{
			name:        "earlier valid values survive",
			raw:         "id: 1\nid: z\x00\nretry: 5\nretry: -1\ndata: y\n\n",
			wantID:      "1",
			wantRetryMS: "5",
			wantAnoms:   []envelope.AnomalyType{envelope.AnomalySSEIgnoredID, envelope.AnomalySSEInvalidRetry},
			wantMeta:    []string{"sse_anomaly_ignored_id", "sse_anomaly_invalid_retry"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capture := &sseCaptureStep{}
			store := &sseH2RecordStub{}
			p := pipeline.New(capture, pipeline.NewRecordStep(store, nil))
			var client bytes.Buffer
			nextSeq := 1
			if err := relaySSEEvent(context.Background(), p, &client, []byte(tt.raw), false,
				"stream-usk1458", envelope.EnvelopeContext{}, &nextSeq, false); err != nil {
				t.Fatalf("relaySSEEvent: %v", err)
			}
			if client.String() != tt.raw {
				t.Errorf("client bytes = %q, want upstream bytes verbatim %q", client.String(), tt.raw)
			}
			if len(capture.msgs) != 1 {
				t.Fatalf("pipeline saw %d SSE messages, want 1", len(capture.msgs))
			}
			msg := capture.msgs[0]
			if msg.ID != tt.wantID {
				t.Errorf("SSEMessage.ID = %q, want %q", msg.ID, tt.wantID)
			}
			for _, a := range tt.wantAnoms {
				if !hasSSEAnomaly(msg.Anomalies, a) {
					t.Errorf("SSEMessage.Anomalies = %v, missing %s", msg.Anomalies, a)
				}
			}
			store.mu.Lock()
			defer store.mu.Unlock()
			if len(store.flows) != 1 {
				t.Fatalf("recorded %d flows, want 1", len(store.flows))
			}
			fl := store.flows[0]
			if got := fl.Metadata["sse_retry_ms"]; got != tt.wantRetryMS {
				t.Errorf("recorded sse_retry_ms = %q, want %q", got, tt.wantRetryMS)
			}
			if got := fl.Metadata["sse_id"]; got != tt.wantID {
				t.Errorf("recorded sse_id = %q, want %q", got, tt.wantID)
			}
			for _, k := range tt.wantMeta {
				if fl.Metadata[k] == "" {
					t.Errorf("recorded metadata missing %q: %v", k, fl.Metadata)
				}
			}
			if !bytes.Equal(fl.RawBytes, []byte(tt.raw)) {
				t.Errorf("recorded RawBytes = %q, want %q", fl.RawBytes, tt.raw)
			}
		})
	}
}
