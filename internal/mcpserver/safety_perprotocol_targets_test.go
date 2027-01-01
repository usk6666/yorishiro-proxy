package mcpserver

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// customInputProxyConfig returns a ProxyConfig with a single enabled custom
// SafetyFilter Input rule.
func customInputProxyConfig(id, pattern string, targets ...string) *config.ProxyConfig {
	return &config.ProxyConfig{
		SafetyFilter: &config.SafetyFilterConfig{
			Enabled: true,
			Input: &config.SafetyFilterInputConfig{
				Rules: []config.SafetyFilterRuleConfig{
					{ID: id, Pattern: pattern, Targets: targets},
				},
			},
		},
	}
}

// mustPerProtocolEngines builds the live-path engines from proxyCfg.
func mustPerProtocolEngines(t *testing.T, proxyCfg *config.ProxyConfig) PerProtocolSafetyEngines {
	t.Helper()
	engines, err := InitPerProtocolSafetyEngines(config.Default(), proxyCfg)
	if err != nil {
		t.Fatalf("InitPerProtocolSafetyEngines: %v", err)
	}
	if engines.HTTP == nil || engines.WS == nil || engines.GRPC == nil {
		t.Fatalf("engines not built: %+v", engines)
	}
	return engines
}

// TestInitPerProtocolSafetyEngines_BareHeaderTargetBlocks pins that a custom
// input rule with the bare "header" target is evaluated on the live HTTP
// path: each header value is inspected and the violation names "header".
func TestInitPerProtocolSafetyEngines_BareHeaderTargetBlocks(t *testing.T) {
	engines := mustPerProtocolEngines(t, customInputProxyConfig("hdr-evil", "evil", "header"))

	msg := &envelope.HTTPMessage{
		Method:    "GET",
		Scheme:    "http",
		Authority: "example.com",
		Path:      "/",
		Headers: []envelope.KeyValue{
			{Name: "Host", Value: "example.com"},
			{Name: "X-Test", Value: "evil"},
		},
	}
	v := engines.HTTP.CheckInput(context.Background(), msg)
	if v == nil {
		t.Fatal("CheckInput: no violation for a header value matching a bare \"header\" rule")
	}
	if v.RuleID != "hdr-evil" {
		t.Errorf("RuleID = %q, want %q", v.RuleID, "hdr-evil")
	}
	if v.Target != "header" {
		t.Errorf("Target = %q, want %q", v.Target, "header")
	}
	if v.Match != "evil" {
		t.Errorf("Match = %q, want %q", v.Match, "evil")
	}
}

// TestInitPerProtocolSafetyEngines_MixedCaseTargetsBlock pins that target
// names are case-insensitive on the live HTTP path, matching config
// validation and the MCP-side engine.
func TestInitPerProtocolSafetyEngines_MixedCaseTargetsBlock(t *testing.T) {
	tests := []struct {
		name       string
		target     string
		msg        *envelope.HTTPMessage
		wantTarget string
	}{
		{
			name:   "Headers",
			target: "Headers",
			msg: &envelope.HTTPMessage{
				Method: "GET", Scheme: "http", Authority: "example.com", Path: "/",
				Headers: []envelope.KeyValue{{Name: "X-Test", Value: "evil"}},
			},
			wantTarget: "headers",
		},
		{
			name:   "URL",
			target: "URL",
			msg: &envelope.HTTPMessage{
				Method: "GET", Scheme: "http", Authority: "example.com", Path: "/evil",
			},
			wantTarget: "url",
		},
		{
			name:   "HEADER",
			target: "HEADER",
			msg: &envelope.HTTPMessage{
				Method: "GET", Scheme: "http", Authority: "example.com", Path: "/",
				Headers: []envelope.KeyValue{{Name: "X-Test", Value: "evil"}},
			},
			wantTarget: "header",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			engines := mustPerProtocolEngines(t, customInputProxyConfig("mixed", "evil", tc.target))
			v := engines.HTTP.CheckInput(context.Background(), tc.msg)
			if v == nil {
				t.Fatalf("CheckInput: no violation for target %q", tc.target)
			}
			if v.Target != tc.wantTarget {
				t.Errorf("Target = %q, want %q", v.Target, tc.wantTarget)
			}
		})
	}
}

// TestInitPerProtocolSafetyEngines_HeaderTargetsBlockThroughSafetyStep pins
// that the rules above reach the client as a synthetic 403 through the real
// SafetyStep, including on a WebSocket Upgrade request.
func TestInitPerProtocolSafetyEngines_HeaderTargetsBlockThroughSafetyStep(t *testing.T) {
	plain := func() *envelope.HTTPMessage {
		return &envelope.HTTPMessage{
			Method: "GET", Scheme: "http", Authority: "example.com", Path: "/evil",
			Headers: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
				{Name: "X-Test", Value: "evil"},
			},
		}
	}
	upgrade := func() *envelope.HTTPMessage {
		return &envelope.HTTPMessage{
			Method: "GET", Scheme: "http", Authority: "example.com", Path: "/ws/evil",
			Headers: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
				{Name: "Upgrade", Value: "websocket"},
				{Name: "Connection", Value: "Upgrade"},
				{Name: "Sec-WebSocket-Key", Value: "dGhlIHNhbXBsZSBub25jZQ=="},
				{Name: "Sec-WebSocket-Version", Value: "13"},
				{Name: "X-Test", Value: "evil"},
			},
		}
	}
	for _, target := range []string{"header", "Headers", "URL"} {
		for _, req := range []struct {
			kind string
			msg  func() *envelope.HTTPMessage
		}{{"plain", plain}, {"ws-upgrade", upgrade}} {
			t.Run(target+"/"+req.kind, func(t *testing.T) {
				engines := mustPerProtocolEngines(t, customInputProxyConfig("step", "evil", target))
				step := pipeline.NewSafetyStep(engines.HTTP, engines.WS, engines.GRPC, nil)
				env := &envelope.Envelope{
					Direction: envelope.Send,
					Protocol:  envelope.ProtocolHTTP,
					Message:   req.msg(),
				}
				result := step.Process(context.Background(), env)
				if result.Action != pipeline.Respond {
					t.Fatalf("Action = %v, want Respond", result.Action)
				}
				if result.Response == nil {
					t.Fatal("Response is nil; want synthetic 403")
				}
				resp, ok := result.Response.Message.(*envelope.HTTPMessage)
				if !ok {
					t.Fatalf("Response.Message type = %T, want *HTTPMessage", result.Response.Message)
				}
				if resp.Status != 403 {
					t.Errorf("Response status = %d, want 403", resp.Status)
				}
			})
		}
	}
}

// TestInitPerProtocolSafetyEngines_LiveAgreesWithResendEngine builds both
// the resend/fuzz engine (InitSafetyFilter) and the live-path engines
// (InitPerProtocolSafetyEngines) from one config and asserts that they
// agree on whether a request is blocked.
func TestInitPerProtocolSafetyEngines_LiveAgreesWithResendEngine(t *testing.T) {
	const host = "example.com"
	tests := []struct {
		name    string
		pattern string
		target  string
		path    string
		headers []envelope.KeyValue
		want    bool
	}{
		{
			name: "header value hit", pattern: "evil", target: "header", path: "/",
			headers: []envelope.KeyValue{{Name: "X-Test", Value: "evil"}},
			want:    true,
		},
		{
			name: "header name only is not a header hit", pattern: "evil", target: "header", path: "/",
			headers: []envelope.KeyValue{{Name: "X-evil", Value: "ok"}},
			want:    false,
		},
		{
			name: "hit in the second of duplicate headers", pattern: "evil", target: "header", path: "/",
			headers: []envelope.KeyValue{
				{Name: "X-Dup", Value: "fine"},
				{Name: "x-dup", Value: "evil"},
			},
			want: true,
		},
		{
			name: "empty header value", pattern: ".*", target: "header", path: "/",
			headers: []envelope.KeyValue{{Name: "X-Empty", Value: ""}},
			want:    false,
		},
		{
			name: "zero-length pattern match", pattern: "z*", target: "header", path: "/",
			headers: []envelope.KeyValue{{Name: "X-Test", Value: "abc"}},
			want:    false,
		},
		{
			name: "no header hit", pattern: "evil", target: "header", path: "/evil",
			headers: []envelope.KeyValue{{Name: "X-Test", Value: "ok"}},
			want:    false,
		},
		{
			name: "Headers uppercase", pattern: "evil", target: "Headers", path: "/",
			headers: []envelope.KeyValue{{Name: "X-Test", Value: "evil"}},
			want:    true,
		},
		{
			name: "URL uppercase", pattern: "evil", target: "URL", path: "/evil",
			want: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			proxyCfg := customInputProxyConfig("agree", tc.pattern, tc.target)

			resendEng, err := InitSafetyFilter(config.Default(), proxyCfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatalf("InitSafetyFilter: %v", err)
			}
			if resendEng == nil {
				t.Fatal("InitSafetyFilter returned a nil engine")
			}
			rawURL := "http://" + host + tc.path
			resendHit := resendEng.CheckInput(nil, rawURL, tc.headers) != nil

			engines := mustPerProtocolEngines(t, proxyCfg)
			msg := &envelope.HTTPMessage{
				Method: "GET", Scheme: "http", Authority: host, Path: tc.path,
				Headers: tc.headers,
			}
			liveHit := engines.HTTP.CheckInput(context.Background(), msg) != nil

			if resendHit != tc.want {
				t.Errorf("resend engine matched = %v, want %v", resendHit, tc.want)
			}
			if liveHit != resendHit {
				t.Errorf("live matched = %v, resend matched = %v; want agreement", liveHit, resendHit)
			}
		})
	}
}

// TestInitPerProtocolSafetyEngines_NamedHeaderTargetRejectedAnyCase pins
// that the "header:<name>" input shorthand is a boot error regardless of
// the keyword's case.
func TestInitPerProtocolSafetyEngines_NamedHeaderTargetRejectedAnyCase(t *testing.T) {
	for _, target := range []string{"header:X", "Header:X-Test", "HEADER:x"} {
		t.Run(target, func(t *testing.T) {
			_, err := InitPerProtocolSafetyEngines(config.Default(), customInputProxyConfig("named", "x", target))
			if err == nil {
				t.Fatalf("target %q: expected a boot error, got nil", target)
			}
			if !strings.Contains(err.Error(), "not supported on the live data path") {
				t.Errorf("error = %q, want substring %q", err.Error(), "not supported on the live data path")
			}
		})
	}
}

// TestInitPerProtocolSafetyEngines_MixedCasePayloadGatesWSFrames pins that
// target lower-casing also reaches the WS engine.
func TestInitPerProtocolSafetyEngines_MixedCasePayloadGatesWSFrames(t *testing.T) {
	engines := mustPerProtocolEngines(t, customInputProxyConfig("ws-payload", "evil", "Payload"))
	ctx := context.Background()
	bad := &envelope.WSMessage{Opcode: envelope.WSText, Fin: true, Payload: []byte("an evil frame")}
	v := engines.WS.CheckInput(ctx, bad)
	if v == nil {
		t.Fatal("WS CheckInput: no violation for a \"Payload\" rule")
	}
	if v.RuleID != "ws-payload" {
		t.Errorf("RuleID = %q, want %q", v.RuleID, "ws-payload")
	}
	benign := &envelope.WSMessage{Opcode: envelope.WSText, Fin: true, Payload: []byte("hello")}
	if v := engines.WS.CheckInput(ctx, benign); v != nil {
		t.Errorf("benign frame produced violation: %+v", v)
	}
}
