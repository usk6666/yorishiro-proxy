// resend_grpc_encoding_inherit_test.go — USK-1462: resend_grpc { flow_id }
// must inherit grpc-encoding / grpc-accept-encoding from where the
// recording actually keeps them. The Layers strip the gRPC control headers
// from GRPCStartMessage.Metadata, so Flow.Headers never carries them;
// RecordStep.projectGRPCStart (USK-1452) records them in Flow.Metadata as
// grpc_encoding / grpc_accept_encoding instead.
//
// The fixture flows are produced by the real pipeline.NewRecordStep, not
// hand-built, so the tests read the exact shape a live recording has.
package mcp

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

// recordUSK1462GRPCStream records a Send GRPCStart (carrying sendEncoding
// and accept-encoding "gzip, identity") and a Receive GRPCStart (no
// encoding, accept-encoding "deflate") through the real RecordStep, and
// returns the stream id usable as resend_grpc's flow_id.
func recordUSK1462GRPCStream(t *testing.T, store flow.Store, sendEncoding string) string {
	t.Helper()
	ctx := context.Background()
	p := pipeline.New(pipeline.NewRecordStep(store, testutil.DiscardLogger()))
	streamID := uuid.NewString()

	sendEnv := &envelope.Envelope{
		StreamID:  streamID,
		FlowID:    uuid.NewString(),
		Sequence:  0,
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPC,
		Message: &envelope.GRPCStartMessage{
			Authority:                "api.example.com",
			Scheme:                   "http",
			Path:                     "/pkg.Svc/M",
			Service:                  "pkg.Svc",
			Method:                   "M",
			ContentType:              "application/grpc",
			Encoding:                 sendEncoding,
			AcceptEncoding:           []string{"gzip", "identity"},
			RawAcceptEncoding:        "gzip, identity",
			RawAcceptEncodingPresent: true,
			Metadata:                 []envelope.KeyValue{{Name: "x-k", Value: "v"}},
		},
	}
	if _, action, _ := p.Run(ctx, sendEnv); action == pipeline.Drop {
		t.Fatal("record pipeline dropped the Send Start")
	}
	recvEnv := &envelope.Envelope{
		StreamID:  streamID,
		FlowID:    uuid.NewString(),
		Sequence:  1,
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolGRPC,
		Message: &envelope.GRPCStartMessage{
			ContentType:              "application/grpc",
			AcceptEncoding:           []string{"deflate"},
			RawAcceptEncoding:        "deflate",
			RawAcceptEncodingPresent: true,
		},
	}
	if _, action, _ := p.Run(ctx, recvEnv); action == pipeline.Drop {
		t.Fatal("record pipeline dropped the Receive Start")
	}
	return streamID
}

func usk1462StartMessage(t *testing.T, plan *resendGRPCPlan) *envelope.GRPCStartMessage {
	t.Helper()
	env := buildResendGRPCStartEnvelope(plan)
	msg, ok := env.Message.(*envelope.GRPCStartMessage)
	if !ok {
		t.Fatalf("env.Message type = %T, want *envelope.GRPCStartMessage", env.Message)
	}
	return msg
}

// TestBuildResendGRPCPlan_InheritsRecordedEncoding covers Test Plan rows
// 1-3: encoding and accept-encoding come from the Send Start flow's
// metadata, and compressed=true works without an explicit encoding.
func TestBuildResendGRPCPlan_InheritsRecordedEncoding(t *testing.T) {
	t.Parallel()
	store := newTestStore(t)
	s := &Server{flowStore: NewFlowStore(store, nil)}

	t.Run("encoding_inherited_from_send_start", func(t *testing.T) {
		t.Parallel()
		id := recordUSK1462GRPCStream(t, store, "gzip")
		plan, err := s.buildResendGRPCPlan(context.Background(), &resendGRPCInput{
			FlowID:   id,
			Messages: []resendGRPCData{{Payload: "x"}},
		})
		if err != nil {
			t.Fatalf("buildResendGRPCPlan: %v", err)
		}
		if got := usk1462StartMessage(t, plan).Encoding; got != "gzip" {
			t.Errorf("GRPCStartMessage.Encoding = %q, want %q", got, "gzip")
		}
	})

	t.Run("accept_encoding_inherited_from_send_start_not_receive", func(t *testing.T) {
		t.Parallel()
		id := recordUSK1462GRPCStream(t, store, "gzip")
		plan, err := s.buildResendGRPCPlan(context.Background(), &resendGRPCInput{
			FlowID:   id,
			Messages: []resendGRPCData{{Payload: "x"}},
		})
		if err != nil {
			t.Fatalf("buildResendGRPCPlan: %v", err)
		}
		want := []string{"gzip", "identity"}
		if got := usk1462StartMessage(t, plan).AcceptEncoding; !reflect.DeepEqual(got, want) {
			t.Errorf("GRPCStartMessage.AcceptEncoding = %q, want %q", got, want)
		}
	})

	t.Run("compressed_without_explicit_encoding_uses_recorded_gzip", func(t *testing.T) {
		t.Parallel()
		id := recordUSK1462GRPCStream(t, store, "gzip")
		plan, err := s.buildResendGRPCPlan(context.Background(), &resendGRPCInput{
			FlowID:   id,
			Messages: []resendGRPCData{{Payload: "x", Compressed: true}},
		})
		if err != nil {
			t.Fatalf("buildResendGRPCPlan: %v (want a plan: the recorded flow carried grpc-encoding gzip)", err)
		}
		if plan.encoding != "gzip" {
			t.Errorf("plan.encoding = %q, want %q", plan.encoding, "gzip")
		}
		if len(plan.messages) != 1 || !plan.messages[0].compressed {
			t.Errorf("plan.messages = %+v, want one compressed message", plan.messages)
		}
	})

	t.Run("no_recorded_encoding_sends_none", func(t *testing.T) {
		t.Parallel()
		id := recordUSK1462GRPCStream(t, store, "")
		plan, err := s.buildResendGRPCPlan(context.Background(), &resendGRPCInput{
			FlowID:   id,
			Messages: []resendGRPCData{{Payload: "x"}},
		})
		if err != nil {
			t.Fatalf("buildResendGRPCPlan: %v", err)
		}
		if got := usk1462StartMessage(t, plan).Encoding; got != "" {
			t.Errorf("GRPCStartMessage.Encoding = %q, want empty", got)
		}
	})
}

// TestBuildResendGRPCPlan_UserEncodingOverridesRecorded is Test Plan row 4:
// a regression guard on the merge in buildResendGRPCPlan (user input wins).
func TestBuildResendGRPCPlan_UserEncodingOverridesRecorded(t *testing.T) {
	t.Parallel()
	store := newTestStore(t)
	s := &Server{flowStore: NewFlowStore(store, nil)}
	id := recordUSK1462GRPCStream(t, store, "gzip")

	plan, err := s.buildResendGRPCPlan(context.Background(), &resendGRPCInput{
		FlowID:         id,
		Encoding:       "identity",
		AcceptEncoding: []string{"identity"},
		Messages:       []resendGRPCData{{Payload: "x"}},
	})
	if err != nil {
		t.Fatalf("buildResendGRPCPlan: %v", err)
	}
	msg := usk1462StartMessage(t, plan)
	if msg.Encoding != "identity" {
		t.Errorf("GRPCStartMessage.Encoding = %q, want %q (user input must win)", msg.Encoding, "identity")
	}
	if want := []string{"identity"}; !reflect.DeepEqual(msg.AcceptEncoding, want) {
		t.Errorf("GRPCStartMessage.AcceptEncoding = %q, want %q (user input must win)", msg.AcceptEncoding, want)
	}
}

// TestBuildResendGRPCPlan_RecordedUnsupportedEncoding is Test Plan row 5:
// a recorded codec the gRPC Layer cannot compress with is forwarded
// verbatim on the Start, but compressed=true with it is rejected before
// anything is sent.
func TestBuildResendGRPCPlan_RecordedUnsupportedEncoding(t *testing.T) {
	t.Parallel()
	store := newTestStore(t)
	s := &Server{flowStore: NewFlowStore(store, nil)}

	t.Run("compressed_true_rejected_naming_codec", func(t *testing.T) {
		t.Parallel()
		id := recordUSK1462GRPCStream(t, store, "snappy")
		_, err := s.buildResendGRPCPlan(context.Background(), &resendGRPCInput{
			FlowID:   id,
			Messages: []resendGRPCData{{Payload: "x", Compressed: true}},
		})
		if err == nil {
			t.Fatal("buildResendGRPCPlan: want an error for compressed=true with recorded encoding snappy, got nil")
		}
		if !strings.Contains(err.Error(), `"snappy"`) {
			t.Errorf("error = %q, want it to name the recorded encoding \"snappy\"", err.Error())
		}
	})

	t.Run("compressed_false_forwards_codec_verbatim", func(t *testing.T) {
		t.Parallel()
		id := recordUSK1462GRPCStream(t, store, "snappy")
		plan, err := s.buildResendGRPCPlan(context.Background(), &resendGRPCInput{
			FlowID:   id,
			Messages: []resendGRPCData{{Payload: "x"}},
		})
		if err != nil {
			t.Fatalf("buildResendGRPCPlan: %v", err)
		}
		if plan.encoding != "snappy" {
			t.Errorf("plan.encoding = %q, want %q", plan.encoding, "snappy")
		}
	})
}

// TestBuildResendGRPCPlan_RecordedEncodingCaseInsensitive: the gRPC Layer
// lowercases and trims grpc-encoding before choosing a codec, so a recorded
// "GZIP" / " Gzip " is compressible. compressed=true must be accepted, and
// the recorded value must still be forwarded verbatim on the Start.
func TestBuildResendGRPCPlan_RecordedEncodingCaseInsensitive(t *testing.T) {
	t.Parallel()
	store := newTestStore(t)
	s := &Server{flowStore: NewFlowStore(store, nil)}

	for _, enc := range []string{"GZIP", "Gzip", " gzip ", "Identity"} {
		t.Run(enc, func(t *testing.T) {
			t.Parallel()
			id := recordUSK1462GRPCStream(t, store, enc)
			plan, err := s.buildResendGRPCPlan(context.Background(), &resendGRPCInput{
				FlowID:   id,
				Messages: []resendGRPCData{{Payload: "x", Compressed: true}},
			})
			if err != nil {
				t.Fatalf("buildResendGRPCPlan: %v (want a plan: the gRPC Layer compresses %q)", err, enc)
			}
			if got := usk1462StartMessage(t, plan).Encoding; got != enc {
				t.Errorf("GRPCStartMessage.Encoding = %q, want %q verbatim", got, enc)
			}
		})
	}
}
