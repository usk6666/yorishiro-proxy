package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/rules/common"
)

// TestInterceptStep_ModifyAndForward_GRPCStartWireOverlay pins how the
// wire-verbatim grpc-timeout / grpc-accept-encoding overlay of a
// modify_and_forward gRPC / gRPC-Web Start follows the Layer's Opaque.
// The HoldQueue hands the control plane Envelope.Clone snapshots, which
// drop the Opaque (the Layer's observed header layout); the step restores
// the held one (USK-1461), so the Layer Sends the observed control headers
// and RecordStep must record them as observed ("1000m", not "1S").
// Only a held Start that carried no Opaque has nothing to restore: the
// Layer then synthesizes the headers from the parsed fields, and the
// overlay is cleared so the variant records what went out (USK-1452).
// A plain release (no Modified) keeps the held envelope as is.
func TestInterceptStep_ModifyAndForward_GRPCStartWireOverlay(t *testing.T) {
	type layerState struct{}
	cases := []struct {
		name        string
		modify      bool
		heldOpaque  bool
		wantOverlay bool
	}{
		{"release", false, true, true},
		{"modify", true, true, true},
		{"modify_no_held_opaque", true, false, false},
	}
	for _, proto := range []envelope.Protocol{envelope.ProtocolGRPC, envelope.ProtocolGRPCWeb} {
		for _, tc := range cases {
			t.Run(string(proto)+"/"+tc.name, func(t *testing.T) {
				queue := common.NewHoldQueue()
				step := NewInterceptStep(nil, nil, newTestGRPCInterceptEngine(newCatchAllGRPCRule()), nil, queue, nil, nil)
				env := &envelope.Envelope{
					Direction: envelope.Send,
					Protocol:  proto,
					Message: &envelope.GRPCStartMessage{
						Service: "Greeter", Method: "SayHello",
						Timeout: time.Second, RawTimeout: "1000m", RawTimeoutPresent: true,
						AcceptEncoding: []string{"gzip", "identity"}, RawAcceptEncoding: "gzip, identity", RawAcceptEncodingPresent: true,
					},
				}
				if tc.heldOpaque {
					env.Opaque = &layerState{}
				}
				go func() {
					deadline := time.Now().Add(2 * time.Second)
					for time.Now().Before(deadline) {
						entries := queue.List()
						if len(entries) > 0 {
							action := &common.HoldAction{Type: common.ActionModifyAndForward}
							if tc.modify {
								// The control plane edits its snapshot, as the
								// MCP intercept tool does.
								modified := entries[0].Envelope.Clone()
								modified.Message.(*envelope.GRPCStartMessage).Metadata = []envelope.KeyValue{{Name: "x-edited", Value: "1"}}
								action.Modified = modified
							}
							if err := queue.Release(entries[0].ID, action); err != nil {
								t.Errorf("Release: %v", err)
							}
							return
						}
						time.Sleep(time.Millisecond)
					}
					t.Error("timed out waiting for held entry")
				}()

				result := step.Process(context.Background(), env)
				if result.Action != Continue {
					t.Fatalf("Process action = %v, want Continue", result.Action)
				}
				fwd := env
				if result.Envelope != nil {
					fwd = result.Envelope
				}
				if gotOpaque := fwd.Opaque != nil; gotOpaque != tc.heldOpaque {
					t.Errorf("forwarded Opaque present = %v, want %v", gotOpaque, tc.heldOpaque)
				}
				sm := fwd.Message.(*envelope.GRPCStartMessage)
				if sm.Timeout != time.Second || len(sm.AcceptEncoding) != 2 {
					t.Errorf("parsed fields changed: Timeout=%v AcceptEncoding=%v", sm.Timeout, sm.AcceptEncoding)
				}
				if tc.wantOverlay {
					if sm.RawTimeout != "1000m" || !sm.RawTimeoutPresent || sm.RawAcceptEncoding != "gzip, identity" || !sm.RawAcceptEncodingPresent {
						t.Errorf("forwarded Start lost the wire overlay: RawTimeout=%q/%v RawAcceptEncoding=%q/%v", sm.RawTimeout, sm.RawTimeoutPresent, sm.RawAcceptEncoding, sm.RawAcceptEncodingPresent)
					}
					return
				}
				if sm.RawTimeout != "" || sm.RawTimeoutPresent || sm.RawAcceptEncoding != "" || sm.RawAcceptEncodingPresent {
					t.Errorf("Start without a layout kept the wire overlay (RawTimeout=%q/%v RawAcceptEncoding=%q/%v); Send synthesizes these headers", sm.RawTimeout, sm.RawTimeoutPresent, sm.RawAcceptEncoding, sm.RawAcceptEncodingPresent)
				}
			})
		}
	}
}
