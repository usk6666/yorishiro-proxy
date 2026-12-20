// resend_grpc_content_type_inherit_test.go — USK-1455: resend_grpc and
// fuzz_grpc { flow_id } must send the recorded request's content-type
// verbatim instead of a fixed application/grpc+proto. RecordStep
// (projectGRPCStart) keeps the Start's content-type in Flow.Metadata as
// grpc_content_type; precedence is input > recorded Send Start > default.
//
// The fixture flows are produced by the real pipeline.NewRecordStep, not
// hand-built, so the tests read the exact shape a live recording has.
package mcp

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

// recordGRPCStreamWithContentType records a Send GRPCStart carrying
// sendCT and a Receive GRPCStart carrying recvCT through the real
// RecordStep, and returns the stream id usable as flow_id. An empty
// content type leaves grpc_content_type out of the recorded metadata.
func recordGRPCStreamWithContentType(t *testing.T, store flow.Store, sendCT, recvCT string) string {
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
			Authority:   "api.example.com",
			Scheme:      "http",
			Path:        "/pkg.Svc/M",
			Service:     "pkg.Svc",
			Method:      "M",
			ContentType: sendCT,
			Metadata:    []envelope.KeyValue{{Name: "x-k", Value: "v"}},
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
		Message:   &envelope.GRPCStartMessage{ContentType: recvCT},
	}
	if _, action, _ := p.Run(ctx, recvEnv); action == pipeline.Drop {
		t.Fatal("record pipeline dropped the Receive Start")
	}
	return streamID
}

func resendGRPCStartContentType(t *testing.T, plan *resendGRPCPlan) string {
	t.Helper()
	env := buildResendGRPCStartEnvelope(plan)
	msg, ok := env.Message.(*envelope.GRPCStartMessage)
	if !ok {
		t.Fatalf("env.Message type = %T, want *envelope.GRPCStartMessage", env.Message)
	}
	return msg.ContentType
}

// TestBuildResendGRPCPlan_ContentType covers Test Plan rows 2-6.
func TestBuildResendGRPCPlan_ContentType(t *testing.T) {
	t.Parallel()
	store := newTestStore(t)
	s := &Server{flowStore: NewFlowStore(store, nil)}

	tests := []struct {
		name   string
		sendCT string // recorded Send Start content-type ("" = not recorded)
		recvCT string
		noFlow bool
		input  string
		want   string
	}{
		{name: "inherits_recorded_non_default", sendCT: "application/grpc+json", recvCT: "application/grpc+json", want: "application/grpc+json"},
		{name: "inherits_recorded_bare_grpc", sendCT: "application/grpc", recvCT: "application/grpc", want: "application/grpc"},
		{name: "reads_send_start_not_receive", sendCT: "application/grpc+json", recvCT: "application/grpc", want: "application/grpc+json"},
		{name: "recorded_value_sent_verbatim", sendCT: "Application/GRPC+JSON; charset=utf-8", recvCT: "application/grpc", want: "Application/GRPC+JSON; charset=utf-8"},
		{name: "explicit_input_beats_recorded", sendCT: "application/grpc+json", recvCT: "application/grpc", input: "application/grpc+custom", want: "application/grpc+custom"},
		{name: "no_flow_no_input_defaults_proto", noFlow: true, want: "application/grpc+proto"},
		{name: "no_flow_explicit_input", noFlow: true, input: "application/grpc", want: "application/grpc"},
		{name: "record_without_content_type_defaults_proto", sendCT: "", recvCT: "", want: "application/grpc+proto"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := &resendGRPCInput{
				ContentType: tt.input,
				Messages:    []resendGRPCData{{Payload: "x"}},
			}
			if tt.noFlow {
				in.TargetAddr = "api.example.com:443"
				in.Service = "pkg.Svc"
				in.Method = "M"
			} else {
				in.FlowID = recordGRPCStreamWithContentType(t, store, tt.sendCT, tt.recvCT)
			}
			plan, err := s.buildResendGRPCPlan(context.Background(), in)
			if err != nil {
				t.Fatalf("buildResendGRPCPlan: %v", err)
			}
			if got := resendGRPCStartContentType(t, plan); got != tt.want {
				t.Errorf("GRPCStartMessage.ContentType = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestValidateResendGRPCInput_ContentTypeCRLF is Test Plan row 7 for
// resend_grpc.
func TestValidateResendGRPCInput_ContentTypeCRLF(t *testing.T) {
	t.Parallel()
	err := validateResendGRPCInput(&resendGRPCInput{
		TargetAddr:  "api.example.com:443",
		Service:     "pkg.Svc",
		Method:      "M",
		ContentType: "application/grpc\r\nx: y",
		Messages:    []resendGRPCData{{Payload: "x"}},
	})
	if err == nil {
		t.Fatal("validateResendGRPCInput: want an error for a CR/LF content_type, got nil")
	}
	if !strings.Contains(err.Error(), "content_type") {
		t.Errorf("error = %q, want it to name content_type", err.Error())
	}
}

// TestValidateFuzzGRPCInput_ContentTypeCRLF is Test Plan row 7 for
// fuzz_grpc.
func TestValidateFuzzGRPCInput_ContentTypeCRLF(t *testing.T) {
	t.Parallel()
	err := validateFuzzGRPCInput(&fuzzGRPCInput{
		TargetAddr:  "api.example.com:443",
		Service:     "pkg.Svc",
		Method:      "M",
		ContentType: "application/grpc\r\nx: y",
		Messages:    []resendGRPCData{{Payload: "x"}},
		Positions:   []fuzzGRPCPosition{{Path: "service", Payloads: []string{"a"}}},
	})
	if err == nil {
		t.Fatal("validateFuzzGRPCInput: want an error for a CR/LF content_type, got nil")
	}
	if !strings.Contains(err.Error(), "content_type") {
		t.Errorf("error = %q, want it to name content_type", err.Error())
	}
}

// TestBuildFuzzGRPCPlan_ContentType is Test Plan row 8: fuzz_grpc's base
// plan inherits the recorded content-type (or takes the explicit
// override), and every variant clone carries it.
func TestBuildFuzzGRPCPlan_ContentType(t *testing.T) {
	t.Parallel()
	store := newTestStore(t)
	s := &Server{flowStore: NewFlowStore(store, nil)}

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "inherits_recorded", want: "application/grpc+json"},
		{name: "explicit_override", input: "application/grpc+custom", want: "application/grpc+custom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			id := recordGRPCStreamWithContentType(t, store, "application/grpc+json", "application/grpc")
			fp, err := s.buildFuzzGRPCPlan(context.Background(), &fuzzGRPCInput{
				FlowID:      id,
				ContentType: tt.input,
				Messages:    []resendGRPCData{{Payload: "x"}},
				Positions:   []fuzzGRPCPosition{{Path: "service", Payloads: []string{"a", "b"}}},
			})
			if err != nil {
				t.Fatalf("buildFuzzGRPCPlan: %v", err)
			}
			if got := resendGRPCStartContentType(t, cloneFuzzGRPCPlan(fp.basePlan)); got != tt.want {
				t.Errorf("variant GRPCStartMessage.ContentType = %q, want %q", got, tt.want)
			}
		})
	}
}
