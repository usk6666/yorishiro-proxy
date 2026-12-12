package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/rules/common"
)

// TestInterceptStep_ModifyAndForward_GRPCStartDropsRawControlHeaders pins
// USK-1452 on the intercept path: the HoldQueue hands the control plane
// Envelope.Clone snapshots, which drop the gRPC / gRPC-Web Layer's Opaque
// (its observed header layout), so the Layer Sends a modify_and_forward
// Start with grpc-timeout / grpc-accept-encoding synthesized from the
// parsed fields. The wire-verbatim overlay copied by CloneMessage would
// then record "1000m" for a variant that went out as "1S"; the step drops
// it so RecordStep renders the parsed fields the way the Layer sends them.
// A plain release (no Modified) keeps the held envelope, layout and
// overlay intact.
func TestInterceptStep_ModifyAndForward_GRPCStartDropsRawControlHeaders(t *testing.T) {
	for _, proto := range []envelope.Protocol{envelope.ProtocolGRPC, envelope.ProtocolGRPCWeb} {
		for _, modify := range []bool{true, false} {
			name := string(proto) + "/release"
			if modify {
				name = string(proto) + "/modify"
			}
			t.Run(name, func(t *testing.T) {
				queue := common.NewHoldQueue()
				step := NewInterceptStep(nil, nil, newTestGRPCInterceptEngine(newCatchAllGRPCRule()), nil, queue, nil, nil)
				type layerState struct{}
				env := &envelope.Envelope{
					Direction: envelope.Send,
					Protocol:  proto,
					Opaque:    &layerState{},
					Message: &envelope.GRPCStartMessage{
						Service: "Greeter", Method: "SayHello",
						Timeout: time.Second, RawTimeout: "1000m", RawTimeoutPresent: true,
						AcceptEncoding: []string{"gzip", "identity"}, RawAcceptEncoding: "gzip, identity", RawAcceptEncodingPresent: true,
					},
				}
				go func() {
					deadline := time.Now().Add(2 * time.Second)
					for time.Now().Before(deadline) {
						entries := queue.List()
						if len(entries) > 0 {
							action := &common.HoldAction{Type: common.ActionModifyAndForward}
							if modify {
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
				sm := fwd.Message.(*envelope.GRPCStartMessage)
				if modify {
					if sm.RawTimeout != "" || sm.RawTimeoutPresent || sm.RawAcceptEncoding != "" || sm.RawAcceptEncodingPresent {
						t.Errorf("modified Start kept the wire overlay (RawTimeout=%q/%v RawAcceptEncoding=%q/%v); Send synthesizes these headers", sm.RawTimeout, sm.RawTimeoutPresent, sm.RawAcceptEncoding, sm.RawAcceptEncodingPresent)
					}
					if sm.Timeout != time.Second || len(sm.AcceptEncoding) != 2 {
						t.Errorf("parsed fields changed: Timeout=%v AcceptEncoding=%v", sm.Timeout, sm.AcceptEncoding)
					}
					return
				}
				if sm.RawTimeout != "1000m" || !sm.RawTimeoutPresent || sm.RawAcceptEncoding != "gzip, identity" || !sm.RawAcceptEncodingPresent {
					t.Errorf("released Start lost the wire overlay: RawTimeout=%q/%v RawAcceptEncoding=%q/%v", sm.RawTimeout, sm.RawTimeoutPresent, sm.RawAcceptEncoding, sm.RawAcceptEncodingPresent)
				}
			})
		}
	}
}
