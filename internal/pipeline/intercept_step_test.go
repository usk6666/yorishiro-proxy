package pipeline

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/rules/common"
	grpcrules "github.com/usk6666/yorishiro-proxy/internal/rules/grpc"
	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
	wsrules "github.com/usk6666/yorishiro-proxy/internal/rules/ws"
)

func newTestInterceptEngine(rules ...httprules.InterceptRule) *httprules.InterceptEngine {
	e := httprules.NewInterceptEngine()
	e.SetRules(rules)
	return e
}

func newCatchAllRequestRule() httprules.InterceptRule {
	return httprules.InterceptRule{
		ID:        "catch-all",
		Enabled:   true,
		Direction: httprules.DirectionRequest,
	}
}

func newCatchAllResponseRule() httprules.InterceptRule {
	return httprules.InterceptRule{
		ID:        "catch-all-resp",
		Enabled:   true,
		Direction: httprules.DirectionResponse,
	}
}

func TestInterceptStep_Release(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllRequestRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(engine, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "GET",
			Path:   "/",
		},
	}

	go func() {
		// Wait for the entry to appear in the queue.
		for i := 0; i < 100; i++ {
			time.Sleep(time.Millisecond)
			entries := queue.List()
			if len(entries) > 0 {
				if err := queue.Release(entries[0].ID, &common.HoldAction{Type: common.ActionRelease}); err != nil {
					t.Errorf("Release error: %v", err)
				}
				return
			}
		}
		t.Error("timed out waiting for held entry")
	}()

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("Release: got action %v, want Continue", result.Action)
	}
	if result.Envelope != nil {
		t.Error("Release: expected nil Envelope in result")
	}
}

func TestInterceptStep_Drop(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllRequestRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(engine, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "GET",
			Path:   "/",
		},
	}

	go func() {
		for i := 0; i < 100; i++ {
			time.Sleep(time.Millisecond)
			entries := queue.List()
			if len(entries) > 0 {
				if err := queue.Release(entries[0].ID, &common.HoldAction{Type: common.ActionDrop}); err != nil {
					t.Errorf("Release error: %v", err)
				}
				return
			}
		}
		t.Error("timed out waiting for held entry")
	}()

	result := step.Process(context.Background(), env)
	// USK-829: HTTPMessage Drop is now converted to Respond + synthetic
	// 403 so the client receives a clean terminator instead of hanging.
	if result.Action != Respond {
		t.Errorf("Drop: got action %v, want Respond (USK-829 terminator)", result.Action)
	}
	if result.BlockedBy != BlockedByInterceptDrop {
		t.Errorf("Drop: BlockedBy = %q, want %q", result.BlockedBy, BlockedByInterceptDrop)
	}
	if result.Response == nil {
		t.Fatal("Drop: Response is nil; expected synthetic 403 envelope")
	}
	respMsg, ok := result.Response.Message.(*envelope.HTTPMessage)
	if !ok {
		t.Fatalf("Drop: Response.Message type = %T, want *HTTPMessage", result.Response.Message)
	}
	if respMsg.Status != 403 {
		t.Errorf("Drop: Response status = %d, want 403", respMsg.Status)
	}
	if result.Response.Direction != envelope.Receive {
		t.Errorf("Drop: Response.Direction = %v, want Receive", result.Response.Direction)
	}
}

func TestInterceptStep_ModifyAndForward(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllRequestRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(engine, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "GET",
			Path:   "/original",
		},
	}

	modifiedEnv := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "GET",
			Path:   "/modified",
		},
	}

	go func() {
		for i := 0; i < 100; i++ {
			time.Sleep(time.Millisecond)
			entries := queue.List()
			if len(entries) > 0 {
				action := &common.HoldAction{
					Type:     common.ActionModifyAndForward,
					Modified: modifiedEnv,
				}
				if err := queue.Release(entries[0].ID, action); err != nil {
					t.Errorf("Release error: %v", err)
				}
				return
			}
		}
		t.Error("timed out waiting for held entry")
	}()

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("ModifyAndForward: got action %v, want Continue", result.Action)
	}
	if result.Envelope == nil {
		t.Fatal("ModifyAndForward: expected non-nil Envelope in result")
	}
	msg, ok := result.Envelope.Message.(*envelope.HTTPMessage)
	if !ok {
		t.Fatal("ModifyAndForward: expected HTTPMessage")
	}
	if msg.Path != "/modified" {
		t.Errorf("ModifyAndForward: path = %q, want /modified", msg.Path)
	}
}

// TestInterceptStep_ModifyAndForward_KeepsLayerOpaque: the HoldQueue hands
// the control plane Envelope.Clone snapshots, which drop Opaque, so a
// modified envelope comes back without the producing Layer's state. The
// HTTP/1.x Layer needs that state to patch the modification onto the held
// wire bytes (re-frame a changed body, keep the held body on a header-only
// change); without it the request is serialized synthetically under the
// held framing headers (USK-1258). The gRPC / gRPC-Web Layers need it to
// Send a Start with the observed control-header layout instead of
// re-synthesizing it (USK-1461). The step restores the held envelope's
// Opaque when the forwarded message keeps the held message type, and
// leaves a message-type change (raw override on an HTTP hold) alone.
func TestInterceptStep_ModifyAndForward_KeepsLayerOpaque(t *testing.T) {
	type layerState struct{ id int }

	httpHeld := func() envelope.Message {
		return &envelope.HTTPMessage{Method: "POST", Path: "/", Body: []byte("orig")}
	}
	grpcHeld := func() envelope.Message {
		return &envelope.GRPCStartMessage{Service: "Greeter", Method: "SayHello"}
	}
	tests := []struct {
		name       string
		protocol   envelope.Protocol
		held       func() envelope.Message
		modified   envelope.Message
		wantOpaque bool
	}{
		{"http_message", envelope.ProtocolHTTP, httpHeld, &envelope.HTTPMessage{Method: "POST", Path: "/", Body: []byte("changed")}, true},
		{"raw_override", envelope.ProtocolHTTP, httpHeld, &envelope.RawMessage{Bytes: []byte("RAW")}, false},
		{"grpc_start", envelope.ProtocolGRPC, grpcHeld, &envelope.GRPCStartMessage{Service: "Greeter", Method: "SayHello", Metadata: []envelope.KeyValue{{Name: "x-edited", Value: "1"}}}, true},
		{"grpcweb_start", envelope.ProtocolGRPCWeb, grpcHeld, &envelope.GRPCStartMessage{Service: "Greeter", Method: "SayHello", Encoding: "gzip"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			queue := common.NewHoldQueue()
			var step *InterceptStep
			if _, ok := tc.modified.(*envelope.GRPCStartMessage); ok {
				step = NewInterceptStep(nil, nil, newTestGRPCInterceptEngine(newCatchAllGRPCRule()), nil, queue, nil, nil)
			} else {
				step = NewInterceptStep(newTestInterceptEngine(newCatchAllRequestRule()), nil, nil, nil, queue, nil, nil)
			}

			opaque := &layerState{id: 1}
			env := &envelope.Envelope{
				Direction: envelope.Send,
				Protocol:  tc.protocol,
				Opaque:    opaque,
				Message:   tc.held(),
			}

			go func() {
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					entries := queue.List()
					if len(entries) > 0 {
						// The control plane builds the modification from its
						// snapshot, exactly as the MCP intercept tool does.
						modified := entries[0].Envelope.Clone()
						modified.Message = tc.modified
						if err := queue.Release(entries[0].ID, &common.HoldAction{
							Type:     common.ActionModifyAndForward,
							Modified: modified,
						}); err != nil {
							t.Errorf("Release: %v", err)
						}
						return
					}
					time.Sleep(time.Millisecond)
				}
				t.Error("timed out waiting for held entry")
			}()

			result := step.Process(context.Background(), env)
			if result.Action != Continue || result.Envelope == nil {
				t.Fatalf("Process = %+v, want Continue with the modified envelope", result)
			}
			if result.Envelope.Message != tc.modified {
				t.Fatalf("forwarded Message = %v, want the modified one", result.Envelope.Message)
			}
			gotOpaque := result.Envelope.Opaque == any(opaque)
			if gotOpaque != tc.wantOpaque {
				t.Errorf("forwarded Opaque = %v, want held Opaque restored = %v", result.Envelope.Opaque, tc.wantOpaque)
			}
		})
	}
}

func TestInterceptStep_NoMatch(t *testing.T) {
	// Rule only matches /api/ paths.
	engine := newTestInterceptEngine(httprules.InterceptRule{
		ID:          "api-only",
		Enabled:     true,
		Direction:   httprules.DirectionRequest,
		PathPattern: regexp.MustCompile(`^/api/`),
	})
	queue := common.NewHoldQueue()
	step := NewInterceptStep(engine, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "GET",
			Path:   "/web/index.html",
		},
	}

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("NoMatch: got action %v, want Continue", result.Action)
	}
	if queue.Len() != 0 {
		t.Errorf("NoMatch: queue should be empty, got %d items", queue.Len())
	}
}

func TestInterceptStep_RawMessage_PassThrough(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllRequestRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(engine, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolRaw,
		Message:   &envelope.RawMessage{Bytes: []byte("hello")},
	}

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("RawMessage: got action %v, want Continue", result.Action)
	}
}

func TestInterceptStep_NilEngine(t *testing.T) {
	queue := common.NewHoldQueue()
	step := NewInterceptStep(nil, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "GET",
			Path:   "/",
		},
	}

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("NilEngine: got action %v, want Continue", result.Action)
	}
}

func TestInterceptStep_NilQueue(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllRequestRule())
	step := NewInterceptStep(engine, nil, nil, nil, nil, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "GET",
			Path:   "/",
		},
	}

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("NilQueue: got action %v, want Continue", result.Action)
	}
}

func TestInterceptStep_ContextCancellation(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllRequestRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(engine, nil, nil, nil, queue, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "GET",
			Path:   "/",
		},
	}

	go func() {
		// Wait for the entry to appear, then cancel context.
		for i := 0; i < 100; i++ {
			time.Sleep(time.Millisecond)
			if queue.Len() > 0 {
				cancel()
				return
			}
		}
		cancel()
	}()

	result := step.Process(ctx, env)
	if result.Action != Drop {
		t.Errorf("ContextCancellation: got action %v, want Drop", result.Action)
	}
	// USK-782: context-cancelled hold path is not attributed to
	// intercept_drop — no user action ever resolved the hold. USK-1193:
	// it is attributed to intercept_cancelled so it is recorded.
	if result.BlockedBy != BlockedByInterceptCancelled {
		t.Errorf("ContextCancellation: BlockedBy = %q, want %q", result.BlockedBy, BlockedByInterceptCancelled)
	}
}

func TestInterceptStep_ResponseMatch(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllResponseRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(engine, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Status:       200,
			StatusReason: "OK",
		},
	}

	go func() {
		for i := 0; i < 100; i++ {
			time.Sleep(time.Millisecond)
			entries := queue.List()
			if len(entries) > 0 {
				if err := queue.Release(entries[0].ID, &common.HoldAction{Type: common.ActionRelease}); err != nil {
					t.Errorf("Release error: %v", err)
				}
				return
			}
		}
		t.Error("timed out waiting for held entry")
	}()

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("ResponseMatch: got action %v, want Continue", result.Action)
	}
}

// ---------------------------------------------------------------------------
// WS / gRPC dispatch tests (USK-648).
// ---------------------------------------------------------------------------

func newTestWSInterceptEngine(rules ...wsrules.InterceptRule) *wsrules.InterceptEngine {
	e := wsrules.NewInterceptEngine()
	e.SetRules(rules)
	return e
}

func newCatchAllWSRule() wsrules.InterceptRule {
	return wsrules.InterceptRule{
		ID:        "ws-catch-all",
		Enabled:   true,
		Direction: wsrules.DirectionBoth,
	}
}

func newTestGRPCInterceptEngine(rules ...grpcrules.InterceptRule) *grpcrules.InterceptEngine {
	e := grpcrules.NewInterceptEngine()
	e.SetRules(rules)
	return e
}

func newCatchAllGRPCRule() grpcrules.InterceptRule {
	return grpcrules.InterceptRule{
		ID:        "grpc-catch-all",
		Enabled:   true,
		Direction: grpcrules.DirectionBoth,
	}
}

// releaseFirst is a goroutine helper that waits for the first held entry to
// appear in queue and applies action.
func releaseFirst(t *testing.T, queue *common.HoldQueue, action *common.HoldAction) {
	t.Helper()
	go func() {
		for i := 0; i < 100; i++ {
			time.Sleep(time.Millisecond)
			entries := queue.List()
			if len(entries) > 0 {
				if err := queue.Release(entries[0].ID, action); err != nil {
					t.Errorf("Release error: %v", err)
				}
				return
			}
		}
		t.Error("timed out waiting for held entry")
	}()
}

func TestInterceptStep_WS_Release(t *testing.T) {
	wsEngine := newTestWSInterceptEngine(newCatchAllWSRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(nil, wsEngine, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message: &envelope.WSMessage{
			Opcode:  envelope.WSText,
			Fin:     true,
			Payload: []byte(`{"hello":"world"}`),
		},
	}

	releaseFirst(t, queue, &common.HoldAction{Type: common.ActionRelease})

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("WS_Release: got action %v, want Continue", result.Action)
	}
}

func TestInterceptStep_WS_Drop(t *testing.T) {
	wsEngine := newTestWSInterceptEngine(newCatchAllWSRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(nil, wsEngine, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message: &envelope.WSMessage{
			Opcode:  envelope.WSText,
			Payload: []byte("attack"),
		},
	}

	releaseFirst(t, queue, &common.HoldAction{Type: common.ActionDrop})

	result := step.Process(context.Background(), env)
	if result.Action != Drop {
		t.Errorf("WS_Drop: got action %v, want Drop", result.Action)
	}
}

func TestInterceptStep_WS_ModifyAndForward(t *testing.T) {
	wsEngine := newTestWSInterceptEngine(newCatchAllWSRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(nil, wsEngine, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message: &envelope.WSMessage{
			Opcode:  envelope.WSText,
			Payload: []byte("original"),
		},
	}
	modifiedEnv := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message: &envelope.WSMessage{
			Opcode:  envelope.WSText,
			Payload: []byte("modified"),
		},
	}

	releaseFirst(t, queue, &common.HoldAction{
		Type:     common.ActionModifyAndForward,
		Modified: modifiedEnv,
	})

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("WS_Modify: got action %v, want Continue", result.Action)
	}
	if result.Envelope == nil {
		t.Fatal("WS_Modify: expected non-nil Envelope in result")
	}
	msg, ok := result.Envelope.Message.(*envelope.WSMessage)
	if !ok {
		t.Fatal("WS_Modify: expected WSMessage")
	}
	if string(msg.Payload) != "modified" {
		t.Errorf("WS_Modify: payload = %q, want %q", msg.Payload, "modified")
	}
}

func TestInterceptStep_WS_NilEngine(t *testing.T) {
	queue := common.NewHoldQueue()
	step := NewInterceptStep(nil, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message: &envelope.WSMessage{
			Opcode:  envelope.WSText,
			Payload: []byte("payload"),
		},
	}

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("WS_NilEngine: got action %v, want Continue", result.Action)
	}
	if queue.Len() != 0 {
		t.Errorf("WS_NilEngine: queue should be empty, got %d", queue.Len())
	}
}

func TestInterceptStep_GRPCStart_Release(t *testing.T) {
	grpcEngine := newTestGRPCInterceptEngine(newCatchAllGRPCRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(nil, nil, grpcEngine, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPC,
		Message: &envelope.GRPCStartMessage{
			Service: "Greeter",
			Method:  "SayHello",
		},
	}

	releaseFirst(t, queue, &common.HoldAction{Type: common.ActionRelease})

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("GRPCStart_Release: got action %v, want Continue", result.Action)
	}
}

// TestInterceptStep_GRPC_Drop_Terminator pins USK-1202 (U1): an intercept
// drop of a held Send-direction native-gRPC Start/Data envelope yields the
// same Respond + Receive GRPCEnd(PERMISSION_DENIED) terminator as a
// SafetyFilter block, attributed to intercept_drop. Receive-direction drops
// (skip one streamed message) keep plain Drop. gRPC-Web Send Start/Data get
// the same terminator (USK-1220).
func TestInterceptStep_GRPC_Drop_Terminator(t *testing.T) {
	tests := []struct {
		name        string
		dir         envelope.Direction
		proto       envelope.Protocol
		msg         envelope.Message
		wantRespond bool
	}{
		{
			name:        "native data send",
			dir:         envelope.Send,
			proto:       envelope.ProtocolGRPC,
			msg:         &envelope.GRPCDataMessage{Service: "Greeter", Method: "SayHello", Payload: []byte("body")},
			wantRespond: true,
		},
		{
			name:        "native start send",
			dir:         envelope.Send,
			proto:       envelope.ProtocolGRPC,
			msg:         &envelope.GRPCStartMessage{Service: "Greeter", Method: "SayHello"},
			wantRespond: true,
		},
		{
			name:  "native data receive",
			dir:   envelope.Receive,
			proto: envelope.ProtocolGRPC,
			msg:   &envelope.GRPCDataMessage{Service: "Greeter", Method: "SayHello", Payload: []byte("body")},
		},
		{
			name:        "grpc-web data send",
			dir:         envelope.Send,
			proto:       envelope.ProtocolGRPCWeb,
			msg:         &envelope.GRPCDataMessage{Service: "Greeter", Method: "SayHello", Payload: []byte("body")},
			wantRespond: true,
		},
		{
			name:        "grpc-web start send",
			dir:         envelope.Send,
			proto:       envelope.ProtocolGRPCWeb,
			msg:         &envelope.GRPCStartMessage{Service: "Greeter", Method: "SayHello"},
			wantRespond: true,
		},
		{
			name:  "grpc-web data receive",
			dir:   envelope.Receive,
			proto: envelope.ProtocolGRPCWeb,
			msg:   &envelope.GRPCDataMessage{Service: "Greeter", Method: "SayHello", Payload: []byte("body")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			grpcEngine := newTestGRPCInterceptEngine(newCatchAllGRPCRule())
			queue := common.NewHoldQueue()
			step := NewInterceptStep(nil, nil, grpcEngine, nil, queue, nil, nil)

			env := &envelope.Envelope{
				StreamID:  "stream-1",
				FlowID:    "flow-1",
				Sequence:  2,
				Direction: tt.dir,
				Protocol:  tt.proto,
				Message:   tt.msg,
			}

			releaseFirst(t, queue, &common.HoldAction{Type: common.ActionDrop})

			result := step.Process(context.Background(), env)
			if !tt.wantRespond {
				if result.Action != Drop {
					t.Errorf("got action %v, want Drop", result.Action)
				}
				if result.BlockedBy != BlockedByInterceptDrop {
					t.Errorf("BlockedBy = %q, want %q", result.BlockedBy, BlockedByInterceptDrop)
				}
				return
			}
			assertGRPCPolicyDropResult(t, result, env, BlockedByInterceptDrop)
			end := result.Response.Message.(*envelope.GRPCEndMessage)
			if v, _ := kvValue(end.Trailers, "x-yorishiro-matched-rules"); v != "grpc-catch-all" {
				t.Errorf("x-yorishiro-matched-rules = %q, want grpc-catch-all", v)
			}
		})
	}
}

// TestInterceptStep_GRPCEnd_Receive_Hold verifies an End event in Receive
// direction (native gRPC) is dispatched through MatchEnd and held by the
// queue under a catch-all rule.
func TestInterceptStep_GRPCEnd_Receive_Hold(t *testing.T) {
	grpcEngine := newTestGRPCInterceptEngine(newCatchAllGRPCRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(nil, nil, grpcEngine, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolGRPC,
		Message: &envelope.GRPCEndMessage{
			Status: 0,
		},
	}

	releaseFirst(t, queue, &common.HoldAction{Type: common.ActionRelease})

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("GRPCEnd_Receive_Hold: got action %v, want Continue", result.Action)
	}
}

// TestInterceptStep_GRPCEnd_Send_PassThrough verifies the grpc-web Send-side
// End sentinel is filtered before MatchEnd runs — even with a catch-all rule
// loaded, the queue must remain empty so the request flush doesn't hang.
func TestInterceptStep_GRPCEnd_Send_PassThrough(t *testing.T) {
	grpcEngine := newTestGRPCInterceptEngine(newCatchAllGRPCRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(nil, nil, grpcEngine, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPCWeb,
		Message: &envelope.GRPCEndMessage{
			Status: 0,
		},
	}

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("GRPCEnd_Send_PassThrough: got action %v, want Continue", result.Action)
	}
	if queue.Len() != 0 {
		t.Errorf("GRPCEnd_Send_PassThrough: queue should be empty (Send-side End sentinel), got %d", queue.Len())
	}
}

func TestInterceptStep_GRPC_NilEngine(t *testing.T) {
	queue := common.NewHoldQueue()
	step := NewInterceptStep(nil, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPC,
		Message: &envelope.GRPCStartMessage{
			Service: "Greeter",
			Method:  "SayHello",
		},
	}

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("GRPC_NilEngine: got action %v, want Continue", result.Action)
	}
	if queue.Len() != 0 {
		t.Errorf("GRPC_NilEngine: queue should be empty, got %d", queue.Len())
	}
}

// TestInterceptStep_SSE_PassThrough verifies SSEMessage envelopes pass through
// silently even when other engines are wired (N7 scope-out).
func TestInterceptStep_SSE_PassThrough(t *testing.T) {
	httpEngine := newTestInterceptEngine(newCatchAllRequestRule())
	wsEngine := newTestWSInterceptEngine(newCatchAllWSRule())
	grpcEngine := newTestGRPCInterceptEngine(newCatchAllGRPCRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(httpEngine, wsEngine, grpcEngine, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolSSE,
		Message: &envelope.SSEMessage{
			Event: "msg",
			Data:  "hello",
		},
	}

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("SSE_PassThrough: got action %v, want Continue", result.Action)
	}
	if queue.Len() != 0 {
		t.Errorf("SSE_PassThrough: queue should be empty, got %d", queue.Len())
	}
}

// ---------------------------------------------------------------------------
// SafetyStep re-check on modify_and_forward (USK-702).
//
// When the operator/AI agent supplies a modified envelope via the MCP
// `intercept` tool's modify_and_forward action, the modified envelope is
// re-checked against the same SafetyStep that gated the original held
// envelope at hold time. This is defense-in-depth — the SafetyStep ran
// BEFORE InterceptStep at hold time, so the original payload was safe;
// modify_and_forward could otherwise inject a destructive payload that
// bypasses the safety gate entirely.
// ---------------------------------------------------------------------------

func newDestructiveSQLSafetyStep(t *testing.T) *SafetyStep {
	t.Helper()
	httpSafety := httprules.NewSafetyEngine()
	if err := httpSafety.LoadPreset(common.PresetDestructiveSQL); err != nil {
		t.Fatalf("load http safety preset: %v", err)
	}
	wsSafety := wsrules.NewSafetyEngine()
	wsPattern, err := common.CompilePattern(`(?i)\bDROP\s+TABLE\b`)
	if err != nil {
		t.Fatalf("compile ws pattern: %v", err)
	}
	wsSafety.AddRule(common.CompiledRule{
		ID:      "ws:drop-table",
		Name:    "DROP TABLE in payload",
		Pattern: wsPattern,
		Targets: []common.Target{wsrules.TargetPayload},
	})
	grpcSafety := grpcrules.NewSafetyEngine()
	if err := grpcSafety.LoadPreset(common.PresetDestructiveSQL); err != nil {
		t.Fatalf("load grpc safety preset: %v", err)
	}
	return NewSafetyStep(httpSafety, wsSafety, grpcSafety, nil)
}

// TestInterceptStep_ModifyAndForward_SafetyRecheck_BlocksDestructiveBody
// verifies that an HTTP envelope modified via modify_and_forward to carry a
// destructive SQL payload is dropped by the SafetyStep re-check inside
// holdAndDispatch — the original safe held envelope passed SafetyStep at
// hold time, but the modified payload re-enters the gate and is rejected.
func TestInterceptStep_ModifyAndForward_SafetyRecheck_BlocksDestructiveBody(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllRequestRule())
	queue := common.NewHoldQueue()
	safety := newDestructiveSQLSafetyStep(t)
	step := NewInterceptStep(engine, nil, nil, nil, queue, safety, nil)

	// Original held envelope is safe — passes SafetyStep at hold time.
	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "POST",
			Path:   "/api/query",
			Body:   []byte(`{"query":"SELECT 1"}`),
		},
	}
	// Modified envelope carries a destructive payload — the operator (or
	// an AI agent acting on their behalf) attempts to bypass safety via
	// the modify_and_forward release path.
	modifiedEnv := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "POST",
			Path:   "/api/query",
			Body:   []byte("DROP TABLE users;"),
		},
	}

	releaseFirst(t, queue, &common.HoldAction{
		Type:     common.ActionModifyAndForward,
		Modified: modifiedEnv,
	})

	result := step.Process(context.Background(), env)
	// USK-829: SafetyStep recheck on a modify_and_forward HTTPMessage now
	// emits a Respond + synthetic 403 terminator (same conversion as a
	// direct SafetyStep block on a Send-direction HTTPMessage).
	if result.Action != Respond {
		t.Errorf("SafetyRecheck_Destructive: got action %v, want Respond (USK-829)", result.Action)
	}
	if result.BlockedBy != BlockedBySafetyFilter {
		t.Errorf("SafetyRecheck_Destructive: BlockedBy = %q, want %q", result.BlockedBy, BlockedBySafetyFilter)
	}
	if result.Response == nil {
		t.Fatal("SafetyRecheck_Destructive: Response is nil; expected synthetic 403 envelope")
	}
	if respMsg, ok := result.Response.Message.(*envelope.HTTPMessage); !ok {
		t.Fatalf("SafetyRecheck_Destructive: Response.Message type = %T, want *HTTPMessage", result.Response.Message)
	} else if respMsg.Status != 403 {
		t.Errorf("SafetyRecheck_Destructive: Response status = %d, want 403", respMsg.Status)
	}
	if result.Envelope != nil {
		t.Errorf("SafetyRecheck_Destructive: expected nil Envelope, got non-nil")
	}
}

// TestInterceptStep_ModifyAndForward_SafetyRecheck_AllowsSafeBody verifies
// that a safe modify_and_forward payload is forwarded unchanged — the
// re-check is permissive and only intervenes on a violation.
func TestInterceptStep_ModifyAndForward_SafetyRecheck_AllowsSafeBody(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllRequestRule())
	queue := common.NewHoldQueue()
	safety := newDestructiveSQLSafetyStep(t)
	step := NewInterceptStep(engine, nil, nil, nil, queue, safety, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "POST",
			Path:   "/api/query",
			Body:   []byte(`{"query":"SELECT 1"}`),
		},
	}
	modifiedEnv := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "POST",
			Path:   "/api/query",
			Body:   []byte(`{"query":"SELECT 2"}`),
		},
	}

	releaseFirst(t, queue, &common.HoldAction{
		Type:     common.ActionModifyAndForward,
		Modified: modifiedEnv,
	})

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("SafetyRecheck_Safe: got action %v, want Continue", result.Action)
	}
	if result.Envelope == nil {
		t.Fatal("SafetyRecheck_Safe: expected non-nil Envelope (modified)")
	}
	msg, ok := result.Envelope.Message.(*envelope.HTTPMessage)
	if !ok {
		t.Fatal("SafetyRecheck_Safe: expected HTTPMessage on result envelope")
	}
	if string(msg.Body) != `{"query":"SELECT 2"}` {
		t.Errorf("SafetyRecheck_Safe: body = %q, want SELECT 2", msg.Body)
	}
}

// TestInterceptStep_ModifyAndForward_SafetyRecheck_NilSafety_PassThrough
// verifies that a nil SafetyStep disables the re-check — preserves the
// pre-USK-702 behaviour for callers/tests that don't wire safety.
func TestInterceptStep_ModifyAndForward_SafetyRecheck_NilSafety_PassThrough(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllRequestRule())
	queue := common.NewHoldQueue()
	step := NewInterceptStep(engine, nil, nil, nil, queue, nil, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "POST",
			Path:   "/api/query",
			Body:   []byte(`{"query":"SELECT 1"}`),
		},
	}
	// Even a clearly destructive modify is forwarded when no SafetyStep
	// is wired — caller's responsibility to opt in.
	modifiedEnv := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "POST",
			Path:   "/api/query",
			Body:   []byte("DROP TABLE users;"),
		},
	}

	releaseFirst(t, queue, &common.HoldAction{
		Type:     common.ActionModifyAndForward,
		Modified: modifiedEnv,
	})

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("NilSafety: got action %v, want Continue", result.Action)
	}
	if result.Envelope == nil {
		t.Fatal("NilSafety: expected non-nil Envelope")
	}
}

// TestInterceptStep_ModifyAndForward_SafetyRecheck_WS verifies the re-check
// fires on WS modify_and_forward when the modified frame carries a payload
// matching the WS SafetyEngine's rules.
func TestInterceptStep_ModifyAndForward_SafetyRecheck_WS(t *testing.T) {
	wsEngine := newTestWSInterceptEngine(newCatchAllWSRule())
	queue := common.NewHoldQueue()
	safety := newDestructiveSQLSafetyStep(t)
	step := NewInterceptStep(nil, wsEngine, nil, nil, queue, safety, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message: &envelope.WSMessage{
			Opcode:  envelope.WSText,
			Payload: []byte(`{"hello":"world"}`),
		},
	}
	modifiedEnv := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message: &envelope.WSMessage{
			Opcode:  envelope.WSText,
			Payload: []byte("DROP TABLE accounts;"),
		},
	}

	releaseFirst(t, queue, &common.HoldAction{
		Type:     common.ActionModifyAndForward,
		Modified: modifiedEnv,
	})

	result := step.Process(context.Background(), env)
	if result.Action != Drop {
		t.Errorf("WS_SafetyRecheck: got action %v, want Drop", result.Action)
	}
}

// TestInterceptStep_ModifyAndForward_SafetyRecheck_GRPCData verifies the
// re-check fires on gRPC modify_and_forward when the modified LPM payload
// matches the gRPC SafetyEngine's rules.
func TestInterceptStep_ModifyAndForward_SafetyRecheck_GRPCData(t *testing.T) {
	grpcEngine := newTestGRPCInterceptEngine(newCatchAllGRPCRule())
	queue := common.NewHoldQueue()
	safety := newDestructiveSQLSafetyStep(t)
	step := NewInterceptStep(nil, nil, grpcEngine, nil, queue, safety, nil)

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPC,
		Message: &envelope.GRPCDataMessage{
			Service: "Greeter",
			Method:  "SayHello",
			Payload: []byte("safe payload"),
		},
	}
	modifiedEnv := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPC,
		Message: &envelope.GRPCDataMessage{
			Service: "Greeter",
			Method:  "SayHello",
			Payload: []byte("DROP TABLE sessions;"),
		},
	}

	releaseFirst(t, queue, &common.HoldAction{
		Type:     common.ActionModifyAndForward,
		Modified: modifiedEnv,
	})

	result := step.Process(context.Background(), env)
	// USK-1202: the safety re-check forwards SafetyStep's native-gRPC
	// terminator (Respond + GRPCEnd PERMISSION_DENIED) verbatim.
	if result.Action != Respond {
		t.Errorf("GRPC_SafetyRecheck: got action %v, want Respond", result.Action)
	}
	if result.BlockedBy != BlockedBySafetyFilter {
		t.Errorf("GRPC_SafetyRecheck: BlockedBy = %q, want %q", result.BlockedBy, BlockedBySafetyFilter)
	}
	if result.Response == nil {
		t.Fatal("GRPC_SafetyRecheck: Response is nil")
	}
	if end, ok := result.Response.Message.(*envelope.GRPCEndMessage); !ok || end.Status != 7 {
		t.Errorf("GRPC_SafetyRecheck: Response.Message = %#v, want GRPCEnd status 7", result.Response.Message)
	}
}

// TestInterceptStep_ModifyAndForward_SafetyRecheck_ReceiveDirection_Skip
// verifies that a Receive-direction modified response passes through even
// when its body would otherwise match a SafetyEngine rule. SafetyStep is a
// Send-only Input Filter; output filter re-evaluation is explicitly out of
// scope for USK-702 (separate per-MCP-response masking path).
func TestInterceptStep_ModifyAndForward_SafetyRecheck_ReceiveDirection_Skip(t *testing.T) {
	engine := newTestInterceptEngine(newCatchAllResponseRule())
	queue := common.NewHoldQueue()
	safety := newDestructiveSQLSafetyStep(t)
	step := NewInterceptStep(engine, nil, nil, nil, queue, safety, nil)

	env := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Status:       200,
			StatusReason: "OK",
		},
	}
	modifiedEnv := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Status: 200,
			// Even a body matching a Send-side rule must pass through on
			// Receive — Input Filter is Send-only.
			Body: []byte("DROP TABLE users;"),
		},
	}

	releaseFirst(t, queue, &common.HoldAction{
		Type:     common.ActionModifyAndForward,
		Modified: modifiedEnv,
	})

	result := step.Process(context.Background(), env)
	if result.Action != Continue {
		t.Errorf("Receive_SafetyRecheck_Skip: got action %v, want Continue", result.Action)
	}
}
