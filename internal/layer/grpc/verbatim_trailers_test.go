package grpc

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	grpcrules "github.com/usk6666/yorishiro-proxy/internal/rules/grpc"
)

// USK-1447: a trailer block (HEADERS → DATA → trailers) is relayed as the
// upstream sent it — names, values, order and duplicates — unless an End
// field was edited, in which case only that field's entries are rewritten
// in place. Fixture shapes are the H2TrailersEvent the http2 assembler
// produces (buildTrailersEvent: pseudo-headers dropped, regular fields in
// wire order); the trailer values come from the Issue's table and the
// gRPC differential oracle's skipped cases (PR #339), plus two invented
// edges flagged below.

// pushTrailerResponse pushes a normal gRPC response: HEADERS (no
// END_STREAM), one LPM in DATA, then a trailer block carrying trailers.
func pushTrailerResponse(trailers []envelope.KeyValue) func(*stubInner) {
	return func(s *stubInner) {
		s.pushHeaders(envelope.Receive, []byte("HPACK-resp"), &http2.H2HeadersEvent{
			Status:  200,
			Headers: []envelope.KeyValue{{Name: "content-type", Value: "application/grpc"}},
		})
		s.pushData(envelope.Receive, makeLPM(false, []byte("x")), false)
		s.pushTrailers(envelope.Receive, []byte("HPACK-trl"), trailers)
	}
}

// lastTrailers returns the trailer list of the last H2TrailersEvent in
// sent, failing when there is none.
func lastTrailers(t *testing.T, sent []*envelope.Envelope) []envelope.KeyValue {
	t.Helper()
	for i := len(sent) - 1; i >= 0; i-- {
		if tr, ok := sent[i].Message.(*http2.H2TrailersEvent); ok {
			return tr.Trailers
		}
	}
	t.Fatalf("no H2TrailersEvent sent: %v", describeSent(sent))
	return nil
}

// TestRelay_TrailersVerbatim (Test Plan 1): every trailer shape from the
// Issue's table reaches the client as the same list the upstream sent.
func TestRelay_TrailersVerbatim(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		trailers []envelope.KeyValue
	}{
		{"non_numeric_status_word", []envelope.KeyValue{{Name: "grpc-status", Value: "thirteen"}}},
		{"non_numeric_status_abc", []envelope.KeyValue{{Name: "grpc-status", Value: "abc"}}},
		{"leading_zero_status", []envelope.KeyValue{{Name: "grpc-status", Value: "07"}}},
		{"std_base64_details", []envelope.KeyValue{
			{Name: "grpc-status", Value: "3"},
			{Name: "grpc-status-details-bin", Value: "+/8="},
		}},
		{"url_base64_padded_details", []envelope.KeyValue{
			{Name: "grpc-status", Value: "3"},
			{Name: "grpc-status-details-bin", Value: "-_8="},
		}},
		{"non_canonical_message_encoding", []envelope.KeyValue{
			{Name: "grpc-status", Value: "2"},
			{Name: "grpc-message", Value: "caf%c3%a9 %41"},
		}},
		{"order_and_duplicates", []envelope.KeyValue{
			{Name: "x-trailer", Value: "first"},
			{Name: "grpc-message", Value: "late status"},
			{Name: "grpc-status", Value: "4"},
			{Name: "grpc-status", Value: "4"},
		}},
		// Invented edge: a trailer block without grpc-status must not gain
		// a fabricated grpc-status: 0.
		{"no_grpc_status", []envelope.KeyValue{{Name: "x-only", Value: "v"}}},
		// Invented edge: details no base64 form decodes stay on the wire.
		{"undecodable_details", []envelope.KeyValue{
			{Name: "grpc-status", Value: "5"},
			{Name: "grpc-status-details-bin", Value: "+-*"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, sent := relayResponse(t, pushTrailerResponse(slices.Clone(tt.trailers)), nil)
			if got := lastTrailers(t, sent); !slices.Equal(got, tt.trailers) {
				t.Errorf("client trailers:\n got  %s\n want %s", kvString(got), kvString(tt.trailers))
			}
		})
	}
}

// endTransform returns a relayMutate that runs the real gRPC Transform
// engine on the End with one compiled rule.
func endTransform(t *testing.T, action grpcrules.TransformActionType, status uint32, message string) relayMutate {
	t.Helper()
	rule, err := grpcrules.CompileTransformRule("r1", 0, grpcrules.DirectionReceive, "", "",
		action, "", "", "", "", status, message)
	if err != nil {
		t.Fatalf("CompileTransformRule: %v", err)
	}
	e := grpcrules.NewTransformEngine()
	e.SetRules([]grpcrules.TransformRule{*rule})
	return func(_ int, env *envelope.Envelope) *envelope.Envelope {
		if m, ok := env.Message.(*envelope.GRPCEndMessage); ok {
			e.TransformEnd(context.Background(), env, m)
		}
		return env
	}
}

// TestRelay_TrailersEditInPlace (Test Plan 2): a Transform status /
// message edit rewrites only those entries, in place; order, duplicates
// and other trailers are kept, and a status the wire never carried is
// appended lowercase.
func TestRelay_TrailersEditInPlace(t *testing.T) {
	t.Parallel()
	observed := []envelope.KeyValue{
		{Name: "x-trailer", Value: "first"},
		{Name: "grpc-message", Value: "late"},
		{Name: "grpc-status", Value: "4"},
		{Name: "grpc-status", Value: "4"},
	}
	tests := []struct {
		name     string
		trailers []envelope.KeyValue
		action   grpcrules.TransformActionType
		status   uint32
		message  string
		want     []envelope.KeyValue
	}{
		{
			name:     "set_status",
			trailers: observed,
			action:   grpcrules.TransformSetStatus,
			status:   7,
			want: []envelope.KeyValue{
				{Name: "x-trailer", Value: "first"},
				{Name: "grpc-message", Value: "late"},
				{Name: "grpc-status", Value: "7"},
				{Name: "grpc-status", Value: "7"},
			},
		},
		{
			name:     "set_status_message",
			trailers: observed,
			action:   grpcrules.TransformSetStatusMessage,
			message:  "café",
			want: []envelope.KeyValue{
				{Name: "x-trailer", Value: "first"},
				{Name: "grpc-message", Value: "caf%C3%A9"},
				{Name: "grpc-status", Value: "4"},
				{Name: "grpc-status", Value: "4"},
			},
		},
		{
			name:     "set_status_none_observed",
			trailers: []envelope.KeyValue{{Name: "X-Meta", Value: "v"}},
			action:   grpcrules.TransformSetStatus,
			status:   7,
			want: []envelope.KeyValue{
				{Name: "X-Meta", Value: "v"},
				{Name: "grpc-status", Value: "7"},
			},
		},
		{
			name: "message_edit_keeps_undecodable_details",
			trailers: []envelope.KeyValue{
				{Name: "grpc-status", Value: "5"},
				{Name: "grpc-status-details-bin", Value: "+-*"},
			},
			action:  grpcrules.TransformSetStatusMessage,
			message: "gone",
			want: []envelope.KeyValue{
				{Name: "grpc-status", Value: "5"},
				{Name: "grpc-status-details-bin", Value: "+-*"},
				{Name: "grpc-message", Value: "gone"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			mutate := endTransform(t, tt.action, tt.status, tt.message)
			_, sent := relayResponse(t, pushTrailerResponse(slices.Clone(tt.trailers)), mutate)
			if got := lastTrailers(t, sent); !slices.Equal(got, tt.want) {
				t.Errorf("client trailers:\n got  %s\n want %s", kvString(got), kvString(tt.want))
			}
		})
	}
}

// TestRelay_TrailersStatusDetailsDecode (Test Plan 3): every base64 form
// a peer may use decodes into StatusDetails; an undecodable value leaves
// it nil but is still relayed.
func TestRelay_TrailersStatusDetailsDecode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		value string
		want  []byte
	}{
		{"std_padded", "+/8=", []byte{0xFB, 0xFF}},
		{"std_raw", "+/8", []byte{0xFB, 0xFF}},
		{"url_raw", "-_8", []byte{0xFB, 0xFF}},
		{"url_padded", "-_8=", []byte{0xFB, 0xFF}},
		{"undecodable", "+-*", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			trailers := []envelope.KeyValue{
				{Name: "grpc-status", Value: "3"},
				{Name: "grpc-status-details-bin", Value: tt.value},
			}
			envs, sent := relayResponse(t, pushTrailerResponse(slices.Clone(trailers)), nil)
			_, end := endOf(t, envs)
			if !bytes.Equal(end.StatusDetails, tt.want) {
				t.Errorf("StatusDetails = %x, want %x", end.StatusDetails, tt.want)
			}
			if got := lastTrailers(t, sent); !slices.Equal(got, trailers) {
				t.Errorf("client trailers:\n got  %s\n want %s", kvString(got), kvString(trailers))
			}
		})
	}
}

// TestRelay_RequestTrailersVerbatim (Test Plan 4): request trailers (the
// h2 assembler gives them the initial HEADERS' Send direction) reach the
// upstream unchanged, without a fabricated grpc-status. Invented fixture.
func TestRelay_RequestTrailersVerbatim(t *testing.T) {
	t.Parallel()
	want := []envelope.KeyValue{{Name: "x-req-trailer", Value: "v"}}
	sent := relayRequestPush(t, func(s *stubInner) {
		s.pushHeaders(envelope.Send, []byte("HPACK-req"), requestStartHeaders("/svc.S/M"))
		s.pushData(envelope.Send, makeLPM(false, []byte("req")), false)
		s.pushTrailers(envelope.Send, []byte("HPACK-req-trl"), slices.Clone(want))
	}, nil)
	if got := lastTrailers(t, sent); !slices.Equal(got, want) {
		t.Errorf("upstream trailers:\n got  %s\n want %s", kvString(got), kvString(want))
	}
}

// TestChannel_SendEnd_SyntheticEndDetailsRawStd (Test Plan 5): an End
// without this Layer's Opaque keeps the buildEndTrailerKVs layout, and
// grpc-status-details-bin is written unpadded standard base64, the form
// grpc-go writes.
func TestChannel_SendEnd_SyntheticEndDetailsRawStd(t *testing.T) {
	t.Parallel()
	stub := newStubInner("stream-1")
	ch := Wrap(stub, nil, RoleServer)
	defer ch.Close()

	if err := ch.Send(context.Background(), receiveStart()); err != nil {
		t.Fatalf("Send(Start): %v", err)
	}
	end := receiveEnd(7, "blocked", envelope.KeyValue{Name: "x-t", Value: "1"})
	end.Message.(*envelope.GRPCEndMessage).StatusDetails = []byte{0xFB, 0xFF}
	if err := ch.Send(context.Background(), end); err != nil {
		t.Fatalf("Send(End): %v", err)
	}
	want := []envelope.KeyValue{
		{Name: "grpc-status", Value: "7"},
		{Name: "grpc-message", Value: "blocked"},
		{Name: "grpc-status-details-bin", Value: "+/8"},
		{Name: "x-t", Value: "1"},
	}
	if got := lastTrailers(t, stub.sentSnapshot()); !slices.Equal(got, want) {
		t.Errorf("trailers:\n got  %s\n want %s", kvString(got), kvString(want))
	}
}
