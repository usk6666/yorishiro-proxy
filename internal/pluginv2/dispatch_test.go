package pluginv2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"go.starlark.net/starlark"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

// builtinHook wraps a Go function as a Starlark Callable suitable for
// Hook.Fn. The function receives the *MessageDict and *Ctx the dispatcher
// would normally pass to a Starlark hook.
func builtinHook(name string, fn func(msg *MessageDict, c *Ctx) (starlark.Value, error)) starlark.Callable {
	return starlark.NewBuiltin(name, func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, _ []starlark.Tuple) (starlark.Value, error) {
		if len(args) != 2 {
			return nil, fmt.Errorf("hook expects (msg, ctx); got %d args", len(args))
		}
		msg, ok := args[0].(*MessageDict)
		if !ok {
			return nil, fmt.Errorf("arg 0 not *MessageDict: %T", args[0])
		}
		c, ok := args[1].(*Ctx)
		if !ok {
			return nil, fmt.Errorf("arg 1 not *Ctx: %T", args[1])
		}
		return fn(msg, c)
	})
}

func httpEnv(t *testing.T) *envelope.Envelope {
	t.Helper()
	return &envelope.Envelope{
		StreamID:  "stream-1",
		FlowID:    "flow-1",
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		Message: &envelope.HTTPMessage{
			Method:    "GET",
			Path:      "/",
			Authority: "example.com",
			Headers:   []envelope.KeyValue{{Name: "Host", Value: "example.com"}},
		},
	}
}

func TestDispatch_NoneReturn_Continue(t *testing.T) {
	e := NewEngine(nil)
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("noop", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			return starlark.None, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Action != ActionContinue {
		t.Errorf("Action = %v, want ActionContinue", out.Action)
	}
	if out.Mutation != MutationUnchanged {
		t.Errorf("Mutation = %v, want Unchanged", out.Mutation)
	}
}

func TestDispatch_DropString_Drop(t *testing.T) {
	e := NewEngine(nil)
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("drop", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			return starlark.String("DROP"), nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Action != ActionDrop {
		t.Errorf("Action = %v, want ActionDrop", out.Action)
	}
}

func TestDispatch_RespondAction_Respond(t *testing.T) {
	e := NewEngine(nil)
	payload := &RespondAction{HTTPResponse: &HTTPRespondPayload{StatusCode: 418, Body: []byte("teapot")}}
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("respond", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			return payload, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Action != ActionRespond {
		t.Errorf("Action = %v, want ActionRespond", out.Action)
	}
	if out.Respond != payload {
		t.Errorf("Respond payload not propagated")
	}
}

func TestDispatch_InPlaceMutation_MessageOnly(t *testing.T) {
	e := NewEngine(nil)
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("mutate", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			if err := msg.SetKey(starlark.String("method"), starlark.String("POST")); err != nil {
				return nil, err
			}
			return starlark.None, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Action != ActionContinue {
		t.Fatalf("Action = %v", out.Action)
	}
	if out.Mutation != MutationMessageOnly {
		t.Errorf("Mutation = %v, want MessageOnly", out.Mutation)
	}
	httpMsg, ok := out.NewMessage.(*envelope.HTTPMessage)
	if !ok {
		t.Fatalf("NewMessage type %T", out.NewMessage)
	}
	if httpMsg.Method != "POST" {
		t.Errorf("Method = %q, want POST", httpMsg.Method)
	}
}

func TestDispatch_RawMutation_RawOnly(t *testing.T) {
	e := NewEngine(nil)
	newRaw := []byte("RAW REPLACEMENT")
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("raw", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			if err := msg.SetKey(starlark.String("raw"), starlark.Bytes(newRaw)); err != nil {
				return nil, err
			}
			return starlark.None, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Mutation != MutationRawOnly {
		t.Errorf("Mutation = %v, want RawOnly", out.Mutation)
	}
	if string(out.NewRaw) != string(newRaw) {
		t.Errorf("NewRaw = %q", string(out.NewRaw))
	}
}

func TestDispatch_BothMutation_RawWins(t *testing.T) {
	e := NewEngine(nil)
	newRaw := []byte("RAW WINS")
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("both", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			_ = msg.SetKey(starlark.String("method"), starlark.String("POST"))
			_ = msg.SetKey(starlark.String("raw"), starlark.Bytes(newRaw))
			return starlark.None, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Mutation != MutationBoth {
		t.Errorf("Mutation = %v, want Both", out.Mutation)
	}
	if string(out.NewRaw) != string(newRaw) {
		t.Errorf("NewRaw = %q", string(out.NewRaw))
	}
	httpMsg := out.NewMessage.(*envelope.HTTPMessage)
	if httpMsg.Method != "POST" {
		t.Errorf("NewMessage.Method = %q", httpMsg.Method)
	}
}

func TestDispatch_MidStreamDrop_ReturnsDisallowedAction(t *testing.T) {
	e := NewEngine(nil)
	env := &envelope.Envelope{
		StreamID:  "s",
		FlowID:    "f",
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPC,
		Message:   &envelope.GRPCDataMessage{Service: "S", Method: "M", Payload: []byte("hi")},
	}
	hook := Hook{
		Protocol: ProtoGRPC, Event: EventOnData, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("drop", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			return starlark.String("DROP"), nil
		}),
	}
	_, err := e.Dispatch(context.Background(), hook, env)
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, ErrDisallowedAction) {
		t.Errorf("err not ErrDisallowedAction: %v", err)
	}
}

func TestDispatch_MidStreamRespond_ReturnsDisallowedAction(t *testing.T) {
	e := NewEngine(nil)
	env := &envelope.Envelope{
		StreamID:  "s",
		FlowID:    "f",
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolWebSocket,
		Message:   &envelope.WSMessage{Opcode: envelope.WSText, Fin: true, Payload: []byte("hello")},
	}
	hook := Hook{
		Protocol: ProtoWS, Event: EventOnMessage, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("respond", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			return &RespondAction{HTTPResponse: &HTTPRespondPayload{StatusCode: 200}}, nil
		}),
	}
	_, err := e.Dispatch(context.Background(), hook, env)
	if !errors.Is(err, ErrDisallowedAction) {
		t.Errorf("err = %v, want ErrDisallowedAction", err)
	}
}

func TestDispatch_HookErrors_FailSoftContinue(t *testing.T) {
	e := NewEngine(nil)
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("err", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			return nil, fmt.Errorf("boom")
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Action != ActionContinue {
		t.Errorf("Action = %v, want ActionContinue (fail-soft)", out.Action)
	}
}

func TestDispatch_HookErrorWithInPlaceMutation_PreservesMutation(t *testing.T) {
	e := NewEngine(nil)
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("mutate-then-err", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			_ = msg.SetKey(starlark.String("method"), starlark.String("POST"))
			return nil, fmt.Errorf("boom")
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Mutation != MutationMessageOnly {
		t.Errorf("Mutation = %v, want MessageOnly (in-place mutation must survive runtime error)", out.Mutation)
	}
}

func TestDispatch_BareRESPONDString_FailSoftContinue(t *testing.T) {
	e := NewEngine(nil)
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("bare-respond", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			return starlark.String("RESPOND"), nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Action != ActionContinue {
		t.Errorf("Action = %v, want ActionContinue (bare RESPOND degrades)", out.Action)
	}
}

func TestDispatch_UnsupportedReturn_FailSoftContinue(t *testing.T) {
	e := NewEngine(nil)
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("int", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			return starlark.MakeInt(42), nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Action != ActionContinue {
		t.Errorf("Action = %v, want ActionContinue", out.Action)
	}
}

func TestDispatch_ContinueString_Explicit(t *testing.T) {
	e := NewEngine(nil)
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("cont", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			return starlark.String("CONTINUE"), nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Action != ActionContinue {
		t.Errorf("Action = %v", out.Action)
	}
}

// TestDispatch_ContextCancel_AbortsHook pins that cancelling the Dispatch
// ctx aborts a long-running Starlark hook via the ctx.Done() →
// thread.Cancel bridge. The hook is a real Starlark function whose loop
// would run for minutes; the plugin's MaxSteps budget is raised far above
// the loop length so the step limit cannot be what stops it. Dispatch
// itself returns Continue/nil (fail-soft), so the observable proof of
// cancellation is the Warn log carrying the "context canceled" reason.
func TestDispatch_ContextCancel_AbortsHook(t *testing.T) {
	path := writeScript(t, `
def h(msg, ctx):
    print("yorishiro-test-hook-loop-entered")
    n = 0
    for _ in range(1000000000):
        n = n + 1
    return None
register_hook("http", "on_request", h)
`)
	// CaptureLogger is a mutex-protected io.Writer: the test polls it while
	// the Dispatch goroutine is still writing to it.
	logs, _ := testutil.NewCaptureLogger()
	e := NewEngine(slog.New(slog.NewJSONHandler(logs, nil)))
	cfg := PluginConfig{Path: path, OnError: string(OnErrorAbort), MaxSteps: 1_000_000_000_000}
	if err := e.LoadPlugins(context.Background(), []PluginConfig{cfg}); err != nil {
		t.Fatalf("LoadPlugins: %v", err)
	}
	hooks := e.Registry().Lookup(ProtoHTTP, EventOnRequest, PhasePrePipeline)
	if len(hooks) != 1 {
		t.Fatalf("Lookup returned %d hooks, want 1", len(hooks))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type result struct {
		out *HookOutcome
		err error
	}
	env := httpEnv(t)
	resCh := make(chan result, 1)
	go func() {
		out, err := e.Dispatch(ctx, hooks[0], env)
		resCh <- result{out, err}
	}()

	// Cancel only once the hook is running its loop; its print() goes to
	// the engine logger.
	testutil.WaitFor(t, 5*time.Second, "the hook to report it entered its loop", func() bool {
		return logs.Contains("yorishiro-test-hook-loop-entered")
	})
	cancel()

	var res result
	select {
	case res = <-resCh:
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not return within 5s of ctx cancel; ctx.Done() is not bridged to thread.Cancel")
	}
	if res.err != nil {
		t.Fatalf("err = %v", res.err)
	}
	if res.out.Action != ActionContinue {
		t.Errorf("Action = %v, want Continue", res.out.Action)
	}

	var sawCancel bool
	for _, rec := range parseSlogJSONLines(t, []byte(logs.Output())) {
		if rec["msg"] != "pluginv2: hook returned error" {
			continue
		}
		errStr, _ := rec["error"].(string)
		if strings.Contains(errStr, "too many steps") {
			t.Errorf("hook stopped by step budget, not by ctx cancel: %q", errStr)
		}
		if strings.Contains(errStr, context.Canceled.Error()) {
			sawCancel = true
		}
	}
	if !sawCancel {
		t.Errorf("no Warn log with %q in error; logs:\n%s", context.Canceled.Error(), logs.Output())
	}
}

// rawEnv builds a minimal raw-protocol envelope suitable for (raw, on_chunk)
// hook dispatch. The bytes payload is small so that test mutations alone
// determine whether the cap fires.
func rawEnv(t *testing.T) *envelope.Envelope {
	t.Helper()
	chunk := []byte("hello")
	return &envelope.Envelope{
		StreamID:  "stream-raw",
		FlowID:    "flow-raw",
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolRaw,
		Raw:       chunk,
		Message:   &envelope.RawMessage{Bytes: chunk},
	}
}

// TestDispatch_RawOnChunk_NewRawTooLarge confirms that the (raw, on_chunk)
// path enforces maxTCPPluginChunkSize on the msg["raw"] egress channel.
// The plugin returns oversized bytes via msg["raw"]; Dispatch must surface
// ErrChunkTooLarge so the Pipeline dispatcher can fail-soft.
func TestDispatch_RawOnChunk_NewRawTooLarge(t *testing.T) {
	e := NewEngine(nil)
	oversized := bytes.Repeat([]byte("A"), maxTCPPluginChunkSize+1)
	hook := Hook{
		Protocol: ProtoRaw, Event: EventOnChunk, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("raw-too-large", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			if err := msg.SetKey(starlark.String("raw"), starlark.Bytes(oversized)); err != nil {
				return nil, err
			}
			return starlark.None, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, rawEnv(t))
	if err == nil {
		t.Fatalf("expected ErrChunkTooLarge, got outcome=%+v", out)
	}
	if !errors.Is(err, ErrChunkTooLarge) {
		t.Fatalf("err not ErrChunkTooLarge: %v", err)
	}
	if out != nil {
		t.Errorf("outcome must be nil on cap-hit, got %+v", out)
	}
}

// TestDispatch_RawOnChunk_MessageBytesTooLarge confirms that the
// (raw, on_chunk) path enforces maxTCPPluginChunkSize on the msg["bytes"]
// egress channel — the *RawMessage.Bytes field that bytechunk.Channel.Send
// writes to the wire. This is the path the Issue identified as previously
// uncapped (msg["raw"] was already capped at 16 MiB by raw_field.go SetKey).
func TestDispatch_RawOnChunk_MessageBytesTooLarge(t *testing.T) {
	e := NewEngine(nil)
	oversized := bytes.Repeat([]byte("B"), maxTCPPluginChunkSize+1)
	hook := Hook{
		Protocol: ProtoRaw, Event: EventOnChunk, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("bytes-too-large", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			if err := msg.SetKey(starlark.String("bytes"), starlark.Bytes(oversized)); err != nil {
				return nil, err
			}
			return starlark.None, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, rawEnv(t))
	if err == nil {
		t.Fatalf("expected ErrChunkTooLarge, got outcome=%+v", out)
	}
	if !errors.Is(err, ErrChunkTooLarge) {
		t.Fatalf("err not ErrChunkTooLarge: %v", err)
	}
	if out != nil {
		t.Errorf("outcome must be nil on cap-hit, got %+v", out)
	}
}

// TestDispatch_RawOnChunk_BothLargeButNewRawCapped confirms that when a
// hook returns BOTH oversized NewRaw and oversized Message.Bytes, the cap
// still fires (NewRaw is checked first, so the error references that path,
// but either branch is sufficient).
func TestDispatch_RawOnChunk_BothLargeButNewRawCapped(t *testing.T) {
	e := NewEngine(nil)
	oversized := bytes.Repeat([]byte("C"), maxTCPPluginChunkSize+1)
	hook := Hook{
		Protocol: ProtoRaw, Event: EventOnChunk, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("both-too-large", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			if err := msg.SetKey(starlark.String("bytes"), starlark.Bytes(oversized)); err != nil {
				return nil, err
			}
			if err := msg.SetKey(starlark.String("raw"), starlark.Bytes(oversized)); err != nil {
				return nil, err
			}
			return starlark.None, nil
		}),
	}
	_, err := e.Dispatch(context.Background(), hook, rawEnv(t))
	if !errors.Is(err, ErrChunkTooLarge) {
		t.Fatalf("err not ErrChunkTooLarge: %v", err)
	}
}

// TestDispatch_RawOnChunk_AtLimit confirms the cap is `>` (strict greater-
// than) — exactly maxTCPPluginChunkSize bytes are accepted. The Issue
// specifies this hard-cap intent; the operator is `>` not `>=`.
func TestDispatch_RawOnChunk_AtLimit(t *testing.T) {
	e := NewEngine(nil)
	atLimit := bytes.Repeat([]byte("D"), maxTCPPluginChunkSize)
	hook := Hook{
		Protocol: ProtoRaw, Event: EventOnChunk, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("at-limit", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			if err := msg.SetKey(starlark.String("bytes"), starlark.Bytes(atLimit)); err != nil {
				return nil, err
			}
			return starlark.None, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, rawEnv(t))
	if err != nil {
		t.Fatalf("at-limit chunk must pass, got err=%v", err)
	}
	if out.Action != ActionContinue {
		t.Errorf("Action = %v, want ActionContinue", out.Action)
	}
	rm, ok := out.NewMessage.(*envelope.RawMessage)
	if !ok {
		t.Fatalf("NewMessage type %T, want *envelope.RawMessage", out.NewMessage)
	}
	if len(rm.Bytes) != maxTCPPluginChunkSize {
		t.Errorf("Bytes len = %d, want %d", len(rm.Bytes), maxTCPPluginChunkSize)
	}
}

// TestDispatch_HTTPHook_NotGated is the critical regression-prevention
// test. HTTP plugins legitimately produce bodies up to MaxBodySize
// (254 MiB) via msg["raw"] — for example a fully reframed HTTP request.
// The 1 MiB TCP cap MUST NOT clip these because the relay buffer × fan-out
// argument that motivates the cap only applies to the bytechunk Layer's
// raw TCP path. Per design review (agentId a03c3c7f8acb2cc1f), gating by
// hook identity instead of message type is what enables this distinction.
func TestDispatch_HTTPHook_NotGated(t *testing.T) {
	e := NewEngine(nil)
	// 2 MiB raw bytes — would trip the TCP cap if the gate were missing,
	// but stays under maxPluginRawSize (16 MiB) so the SetKey ceiling
	// permits the assignment.
	bigRaw := bytes.Repeat([]byte("E"), 2<<20)
	hook := Hook{
		Protocol: ProtoHTTP, Event: EventOnRequest, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("http-big-raw", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			if err := msg.SetKey(starlark.String("raw"), starlark.Bytes(bigRaw)); err != nil {
				return nil, err
			}
			return starlark.None, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, httpEnv(t))
	if err != nil {
		t.Fatalf("HTTP hook must NOT be gated by TCP chunk cap, got err=%v", err)
	}
	if out.Action != ActionContinue {
		t.Errorf("Action = %v, want ActionContinue", out.Action)
	}
	if len(out.NewRaw) != len(bigRaw) {
		t.Errorf("NewRaw len = %d, want %d (HTTP raw must pass the cap untouched)", len(out.NewRaw), len(bigRaw))
	}
}

// TestDispatch_RawHookSmallChunk_Passes is the positive control: a
// (raw, on_chunk) hook returning a small (≤ cap) chunk passes through
// normally.
func TestDispatch_RawHookSmallChunk_Passes(t *testing.T) {
	e := NewEngine(nil)
	small := []byte("modified chunk")
	hook := Hook{
		Protocol: ProtoRaw, Event: EventOnChunk, Phase: PhasePrePipeline,
		PluginName: "p1",
		Fn: builtinHook("raw-small", func(msg *MessageDict, c *Ctx) (starlark.Value, error) {
			if err := msg.SetKey(starlark.String("bytes"), starlark.Bytes(small)); err != nil {
				return nil, err
			}
			return starlark.None, nil
		}),
	}
	out, err := e.Dispatch(context.Background(), hook, rawEnv(t))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out.Action != ActionContinue {
		t.Errorf("Action = %v, want ActionContinue", out.Action)
	}
	rm := out.NewMessage.(*envelope.RawMessage)
	if string(rm.Bytes) != string(small) {
		t.Errorf("Bytes = %q, want %q", string(rm.Bytes), string(small))
	}
}

// TestEnforceTCPChunkCap_TableDriven exercises the helper directly to lock
// in the gating logic across the matrix of (hook identity, mutation kind,
// raw-size, message-bytes-size) combinations.
func TestEnforceTCPChunkCap_TableDriven(t *testing.T) {
	tests := []struct {
		name         string
		hook         Hook
		kind         MutationKind
		rawLen       int
		bytesLen     int
		wantErr      bool
		wantSentinel error
	}{
		{
			name:     "raw_on_chunk: small both: ok",
			hook:     Hook{Protocol: ProtoRaw, Event: EventOnChunk},
			kind:     MutationBoth,
			rawLen:   100,
			bytesLen: 100,
			wantErr:  false,
		},
		{
			name:         "raw_on_chunk: oversized NewRaw: err",
			hook:         Hook{Protocol: ProtoRaw, Event: EventOnChunk},
			kind:         MutationRawOnly,
			rawLen:       maxTCPPluginChunkSize + 1,
			bytesLen:     100,
			wantErr:      true,
			wantSentinel: ErrChunkTooLarge,
		},
		{
			name:         "raw_on_chunk: oversized Message.Bytes: err",
			hook:         Hook{Protocol: ProtoRaw, Event: EventOnChunk},
			kind:         MutationMessageOnly,
			rawLen:       0,
			bytesLen:     maxTCPPluginChunkSize + 1,
			wantErr:      true,
			wantSentinel: ErrChunkTooLarge,
		},
		{
			name:     "raw_on_chunk: at-limit Message.Bytes: ok",
			hook:     Hook{Protocol: ProtoRaw, Event: EventOnChunk},
			kind:     MutationMessageOnly,
			rawLen:   0,
			bytesLen: maxTCPPluginChunkSize,
			wantErr:  false,
		},
		{
			name:     "http_on_request: oversized NewRaw: not gated",
			hook:     Hook{Protocol: ProtoHTTP, Event: EventOnRequest},
			kind:     MutationRawOnly,
			rawLen:   maxTCPPluginChunkSize + 1,
			bytesLen: 0,
			wantErr:  false,
		},
		{
			name:     "raw_on_chunk: NewRaw oversized but MutationUnchanged: skipped",
			hook:     Hook{Protocol: ProtoRaw, Event: EventOnChunk},
			kind:     MutationUnchanged,
			rawLen:   maxTCPPluginChunkSize + 1,
			bytesLen: 100,
			wantErr:  false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := bytes.Repeat([]byte("X"), tc.rawLen)
			msg := &envelope.RawMessage{Bytes: bytes.Repeat([]byte("Y"), tc.bytesLen)}
			err := enforceTCPChunkCap(tc.hook, tc.kind, raw, msg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if tc.wantSentinel != nil && !errors.Is(err, tc.wantSentinel) {
					t.Errorf("err = %v, want sentinel %v", err, tc.wantSentinel)
				}
				return
			}
			if err != nil {
				t.Errorf("unexpected err = %v", err)
			}
		})
	}
}

func TestLookupMaxSteps_DefaultForUnknown(t *testing.T) {
	e := NewEngine(nil)
	if got := e.lookupMaxSteps("nonexistent"); got != DefaultMaxSteps {
		t.Errorf("lookupMaxSteps(\"nonexistent\") = %d, want %d", got, DefaultMaxSteps)
	}
	if got := e.lookupMaxSteps(""); got != DefaultMaxSteps {
		t.Errorf("lookupMaxSteps(\"\") = %d, want %d", got, DefaultMaxSteps)
	}
}
