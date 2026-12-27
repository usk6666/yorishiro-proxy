package session

import (
	"context"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1504 (T9): UpgradeStep latches UpgradeConnectTunnel for an
// HTTP/1.x CONNECT answered 2xx, and only then.
func TestUpgradeStep_ConnectTunnel(t *testing.T) {
	sse := []envelope.KeyValue{{Name: "Content-Type", Value: "text/event-stream"}}
	tests := []struct {
		name     string
		req      *envelope.HTTPMessage
		status   int
		respHdrs []envelope.KeyValue
		want     UpgradeKind
	}{
		{"CONNECT then 200 latches connect",
			&envelope.HTTPMessage{Method: "CONNECT", Authority: "t.example:443", HTTPVersion: envelope.HTTPVersion11}, 200, nil, UpgradeConnectTunnel},
		{"CONNECT then 204 latches connect",
			&envelope.HTTPMessage{Method: "CONNECT", HTTPVersion: envelope.HTTPVersion11}, 204, nil, UpgradeConnectTunnel},
		{"HTTP/1.0 CONNECT then 200 latches connect",
			&envelope.HTTPMessage{Method: "CONNECT", HTTPVersion: envelope.HTTPVersion10}, 200, nil, UpgradeConnectTunnel},
		{"CONNECT then 407 does not latch",
			&envelope.HTTPMessage{Method: "CONNECT", HTTPVersion: envelope.HTTPVersion11}, 407, nil, ""},
		{"CONNECT then 502 does not latch",
			&envelope.HTTPMessage{Method: "CONNECT", HTTPVersion: envelope.HTTPVersion11}, 502, nil, ""},
		{"lowercase connect does not latch (ResponseFraming gives it a body)",
			&envelope.HTTPMessage{Method: "connect", HTTPVersion: envelope.HTTPVersion11}, 200, nil, ""},
		{"h2 CONNECT does not latch",
			&envelope.HTTPMessage{Method: "CONNECT", HTTPVersion: envelope.HTTPVersionH2}, 200, nil, ""},
		{"h2c CONNECT does not latch",
			&envelope.HTTPMessage{Method: "CONNECT", HTTPVersion: envelope.HTTPVersionH2C}, 200, nil, ""},
		{"extended CONNECT stays a WS-over-h2 upgrade, not a tunnel",
			&envelope.HTTPMessage{Method: "CONNECT", ConnectProtocol: "websocket", HTTPVersion: envelope.HTTPVersionH2}, 200, nil, UpgradeWSOverH2},
		{"2xx text/event-stream to CONNECT latches connect, not SSE",
			&envelope.HTTPMessage{Method: "CONNECT", HTTPVersion: envelope.HTTPVersion11}, 200, sse, UpgradeConnectTunnel},
		{"GET then 200 does not latch",
			&envelope.HTTPMessage{Method: "GET", HTTPVersion: envelope.HTTPVersion11}, 200, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			notice := &UpgradeNotice{}
			ctx := WithUpgradeNotice(context.Background(), notice)
			step := NewUpgradeStep()
			req := &envelope.Envelope{StreamID: "s1", Direction: envelope.Send, Protocol: envelope.ProtocolHTTP, Message: tt.req}
			step.Process(ctx, req)
			if got := notice.Pending(); got != "" {
				t.Fatalf("Pending after Send only = %q, want empty", got)
			}
			resp := &envelope.Envelope{StreamID: "s1", Direction: envelope.Receive, Protocol: envelope.ProtocolHTTP,
				Message: &envelope.HTTPMessage{Status: tt.status, Headers: tt.respHdrs, HTTPVersion: tt.req.HTTPVersion}}
			step.Process(ctx, resp)
			if got := notice.Pending(); got != tt.want {
				t.Fatalf("Pending = %q, want %q", got, tt.want)
			}
			if tt.want == UpgradeConnectTunnel {
				got := notice.ConnectRequest()
				if got == nil || got.StreamID != "s1" {
					t.Fatalf("ConnectRequest = %+v, want a clone of the CONNECT request", got)
				}
				if got == req {
					t.Error("ConnectRequest is the live envelope, want a clone")
				}
			}
		})
	}
}

// A 407 answer does not latch, and the notice is per exchange: the retry
// with credentials on the same connection gets a fresh notice whose 200
// latches (USK-1504 decision 3).
func TestUpgradeStep_ConnectTunnel_407ThenRetry(t *testing.T) {
	step := NewUpgradeStep()
	run := func(status int) UpgradeKind {
		notice := &UpgradeNotice{}
		ctx := WithUpgradeNotice(context.Background(), notice)
		step.Process(ctx, &envelope.Envelope{Direction: envelope.Send, Protocol: envelope.ProtocolHTTP,
			Message: &envelope.HTTPMessage{Method: "CONNECT", HTTPVersion: envelope.HTTPVersion11}})
		step.Process(ctx, &envelope.Envelope{Direction: envelope.Receive, Protocol: envelope.ProtocolHTTP,
			Message: &envelope.HTTPMessage{Status: status}})
		return notice.Pending()
	}
	if got := run(407); got != "" {
		t.Fatalf("407 latched %q, want nothing", got)
	}
	if got := run(200); got != UpgradeConnectTunnel {
		t.Fatalf("retry 200 latched %q, want %q", got, UpgradeConnectTunnel)
	}
}
