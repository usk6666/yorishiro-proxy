package grpc

import (
	"slices"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// USK-1459: an End whose grpc-status is missing (response trailers) or not
// a decimal uint32 carries an anomaly, so the recording does not read as a
// successful RPC. Fixtures are H2TrailersEvent / H2HeadersEvent shapes the
// http2 assembler produces (see pushTrailerResponse); the values come from
// the Issue ("thirteen", absent) plus ParseUint's failure classes.

// endAnomalies drains a Channel wrapping stub and returns the End's
// anomalies.
func endAnomalies(t *testing.T, stub *stubInner, role Role) []envelope.Anomaly {
	t.Helper()
	ch := Wrap(stub, nil, role)
	defer ch.Close()
	_, end := endOf(t, drainAll(t, ch))
	return end.Anomalies
}

func anomalyOf(as []envelope.Anomaly, typ envelope.AnomalyType) (envelope.Anomaly, bool) {
	for _, a := range as {
		if a.Type == typ {
			return a, true
		}
	}
	return envelope.Anomaly{}, false
}

func TestChannel_ReceiveTrailers_StatusAnomalies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		trailers   []envelope.KeyValue
		want       envelope.AnomalyType // "" = no status anomaly
		wantDetail string               // substring of the Detail
	}{
		{"word", []envelope.KeyValue{{Name: "grpc-status", Value: "thirteen"}}, envelope.AnomalyGRPCInvalidStatus, `grpc-status="thirteen"`},
		{"empty", []envelope.KeyValue{{Name: "grpc-status", Value: ""}}, envelope.AnomalyGRPCInvalidStatus, `grpc-status=""`},
		{"negative", []envelope.KeyValue{{Name: "grpc-status", Value: "-1"}}, envelope.AnomalyGRPCInvalidStatus, `grpc-status="-1"`},
		{"overflow", []envelope.KeyValue{{Name: "grpc-status", Value: "4294967296"}}, envelope.AnomalyGRPCInvalidStatus, `grpc-status="4294967296"`},
		{"last_wins_invalid", []envelope.KeyValue{
			{Name: "grpc-status", Value: "3"},
			{Name: "Grpc-Status", Value: "x"},
		}, envelope.AnomalyGRPCInvalidStatus, `grpc-status="x"`},
		{"absent", []envelope.KeyValue{{Name: "x-only", Value: "v"}}, envelope.AnomalyGRPCMissingStatus, "grpc-status"},
		{"leading_zero", []envelope.KeyValue{{Name: "grpc-status", Value: "07"}}, "", ""},
		{"padded", []envelope.KeyValue{{Name: "grpc-status", Value: " 13 "}}, "", ""},
		{"internal", []envelope.KeyValue{{Name: "grpc-status", Value: "13"}}, "", ""},
		{"unregistered_code", []envelope.KeyValue{{Name: "grpc-status", Value: "99"}}, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stub := newStubInner("up")
			pushTrailerResponse(slices.Clone(tt.trailers))(stub)
			as := endAnomalies(t, stub, RoleClient)
			missing, hasMissing := anomalyOf(as, envelope.AnomalyGRPCMissingStatus)
			invalid, hasInvalid := anomalyOf(as, envelope.AnomalyGRPCInvalidStatus)
			switch tt.want {
			case "":
				if hasMissing || hasInvalid {
					t.Errorf("End.Anomalies = %+v, want no status anomaly", as)
				}
			case envelope.AnomalyGRPCMissingStatus:
				if !hasMissing || hasInvalid {
					t.Fatalf("End.Anomalies = %+v, want exactly GRPCMissingStatus", as)
				}
				if !strings.Contains(missing.Detail, tt.wantDetail) {
					t.Errorf("Detail = %q, want it to contain %q", missing.Detail, tt.wantDetail)
				}
			case envelope.AnomalyGRPCInvalidStatus:
				if !hasInvalid || hasMissing {
					t.Fatalf("End.Anomalies = %+v, want exactly GRPCInvalidStatus", as)
				}
				if !strings.Contains(invalid.Detail, tt.wantDetail) {
					t.Errorf("Detail = %q, want it to contain %q", invalid.Detail, tt.wantDetail)
				}
			}
		})
	}
}

// TestChannel_InvalidStatus_DetailCapped: an attacker-sized grpc-status
// value is not copied into the Detail whole.
func TestChannel_InvalidStatus_DetailCapped(t *testing.T) {
	t.Parallel()
	huge := strings.Repeat("\x01", 8192)
	stub := newStubInner("up")
	pushTrailerResponse([]envelope.KeyValue{{Name: "grpc-status", Value: huge}})(stub)
	a, ok := anomalyOf(endAnomalies(t, stub, RoleClient), envelope.AnomalyGRPCInvalidStatus)
	if !ok {
		t.Fatal("no GRPCInvalidStatus anomaly")
	}
	if len(a.Detail) > 4096+len(" ...(truncated)") {
		t.Errorf("len(Detail) = %d, want <= cap", len(a.Detail))
	}
	if !strings.HasSuffix(a.Detail, " ...(truncated)") {
		t.Errorf("Detail = %.80q..., want the truncation marker", a.Detail)
	}
}

// TestChannel_SendTrailers_StatusAnomalies: grpc-status is response-only,
// so request trailers without it are not anomalous; an invalid value on
// them is still flagged.
func TestChannel_SendTrailers_StatusAnomalies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		trailers    []envelope.KeyValue
		wantInvalid bool
	}{
		{"absent", []envelope.KeyValue{{Name: "x-req-trailer", Value: "v"}}, false},
		{"invalid", []envelope.KeyValue{{Name: "grpc-status", Value: "thirteen"}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stub := newStubInner("client")
			stub.pushHeaders(envelope.Send, []byte("HPACK-req"), requestStartHeaders("/svc.S/M"))
			stub.pushData(envelope.Send, makeLPM(false, []byte("req")), false)
			stub.pushTrailers(envelope.Send, []byte("HPACK-req-trl"), slices.Clone(tt.trailers))
			as := endAnomalies(t, stub, RoleServer)
			if _, ok := anomalyOf(as, envelope.AnomalyGRPCMissingStatus); ok {
				t.Errorf("request End.Anomalies = %+v, want no GRPCMissingStatus", as)
			}
			if _, ok := anomalyOf(as, envelope.AnomalyGRPCInvalidStatus); ok != tt.wantInvalid {
				t.Errorf("request End.Anomalies = %+v, want GRPCInvalidStatus=%v", as, tt.wantInvalid)
			}
		})
	}
}

// TestChannel_TrailersOnly_InvalidStatus: the D4 Trailers-Only End is
// parsed by the same code, so a non-numeric grpc-status there is flagged.
func TestChannel_TrailersOnly_InvalidStatus(t *testing.T) {
	t.Parallel()
	stub := newStubInner("up")
	stub.pushHeaders(envelope.Receive, []byte("HPACK-resp"), &http2.H2HeadersEvent{
		Status:    200,
		EndStream: true,
		Headers: []envelope.KeyValue{
			{Name: "content-type", Value: "application/grpc"},
			{Name: "grpc-status", Value: "thirteen"},
		},
	})
	as := endAnomalies(t, stub, RoleClient)
	a, ok := anomalyOf(as, envelope.AnomalyGRPCInvalidStatus)
	if !ok {
		t.Fatalf("Trailers-Only End.Anomalies = %+v, want GRPCInvalidStatus", as)
	}
	if !strings.Contains(a.Detail, `"thirteen"`) {
		t.Errorf("Detail = %q, want the observed value", a.Detail)
	}
	if _, ok := anomalyOf(as, envelope.AnomalyGRPCMissingStatus); ok {
		t.Errorf("Trailers-Only End.Anomalies = %+v, want no GRPCMissingStatus", as)
	}
}

// TestRelay_ClonedEndWithoutStatusFabricatesNone (wire guard): a Receive
// End from a trailer block without grpc-status that a Step Clone()d (which
// drops the Layer's Opaque) must not reach the client with a fabricated
// grpc-status: 0.
func TestRelay_ClonedEndWithoutStatusFabricatesNone(t *testing.T) {
	t.Parallel()
	trailers := []envelope.KeyValue{{Name: "x-only", Value: "v"}}
	cloneEnd := func(_ int, env *envelope.Envelope) *envelope.Envelope {
		if _, ok := env.Message.(*envelope.GRPCEndMessage); ok {
			return env.Clone()
		}
		return env
	}
	_, sent := relayResponse(t, pushTrailerResponse(slices.Clone(trailers)), cloneEnd)
	for _, e := range sent {
		var kvs []envelope.KeyValue
		switch m := e.Message.(type) {
		case *http2.H2TrailersEvent:
			kvs = m.Trailers
		case *http2.H2HeadersEvent:
			kvs = m.Headers
		}
		if _, ok := headerValue(kvs, "grpc-status"); ok {
			t.Fatalf("client frames carry a fabricated grpc-status: %v", describeSent(sent))
		}
	}
	if n := len(sent); n == 0 || !endsStream(sent[n-1]) {
		t.Errorf("client frames = %v, want the stream ended", describeSent(sent))
	}
}

func endsStream(e *envelope.Envelope) bool {
	switch m := e.Message.(type) {
	case *http2.H2TrailersEvent:
		return true
	case *http2.H2DataEvent:
		return m.EndStream
	case *http2.H2HeadersEvent:
		return m.EndStream
	}
	return false
}
