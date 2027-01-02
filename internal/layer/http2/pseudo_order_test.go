package http2

import (
	"context"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// USK-1438: with tls_fingerprint "none" (the default) or unset, a ClientRole
// Layer sends the request pseudo-headers in the order the client-facing
// (ServerRole) Layer received them. An explicit browser fingerprint keeps
// its own order.

// relayRequestPseudoOrder feeds the client-facing ServerRole Layer a request
// HEADERS block whose fields are in the given order, takes the event it
// yields, sends that envelope through a real ClientRole Layer built with
// clientOpts, and returns the pseudo-header names the upstream peer decoded.
func relayRequestPseudoOrder(t *testing.T, in []hpack.HeaderField, clientOpts ...Option) []string {
	t.Helper()

	srv, client, srvCleanup := startServerLayer(t)
	defer srvCleanup()
	client.consumePeerSettings(t)
	client.sendInitialSettings(t)
	client.expectSettingsAck(t)

	if err := client.wr.WriteHeaders(1, true, true, client.encoder.Encode(in)); err != nil {
		t.Fatalf("write HEADERS: %v", err)
	}
	var inCh interface {
		Next(context.Context) (*envelope.Envelope, error)
	}
	select {
	case ch := <-srv.Channels():
		inCh = ch
	case <-time.After(2 * time.Second):
		t.Fatal("no channel emitted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reqEnv, err := inCh.Next(ctx)
	if err != nil {
		t.Fatalf("Next (request HEADERS): %v", err)
	}

	up, origin, upCleanup := startClientLayer(t, clientOpts...)
	defer upCleanup()
	origin.consumePeerSettings(t)

	outCh, err := up.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	go func() {
		_ = outCh.Send(context.Background(), reqEnv)
	}()
	return pseudoNames(readHeadersFields(t, origin))
}

func TestLayer_RelayPseudoOrder_NonePreservesClientOrder(t *testing.T) {
	pathFirst := []hpack.HeaderField{
		{Name: ":path", Value: "/p?q=1"},
		{Name: ":method", Value: "GET"},
		{Name: ":authority", Value: "example.com"},
		{Name: ":scheme", Value: "https"},
		{Name: "user-agent", Value: "test"},
	}
	authorityFirst := []hpack.HeaderField{
		{Name: ":authority", Value: "example.com"},
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/"},
		{Name: ":scheme", Value: "https"},
	}
	tests := []struct {
		name string
		in   []hpack.HeaderField
		opts []Option
		want []string
	}{
		{"unset_path_first", pathFirst, nil, []string{":path", ":method", ":authority", ":scheme"}},
		{"empty_path_first", pathFirst, []Option{WithH2Fingerprint("")}, []string{":path", ":method", ":authority", ":scheme"}},
		{"none_path_first", pathFirst, []Option{WithH2Fingerprint("none")}, []string{":path", ":method", ":authority", ":scheme"}},
		{"none_mixed_case", pathFirst, []Option{WithH2Fingerprint(" NONE ")}, []string{":path", ":method", ":authority", ":scheme"}},
		{"none_authority_first", authorityFirst, []Option{WithH2Fingerprint("none")}, []string{":authority", ":method", ":path", ":scheme"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := relayRequestPseudoOrder(t, tt.in, tt.opts...)
			assertStringSliceEqual(t, got, tt.want)
		})
	}
}

// TestLayer_RelayPseudoOrder_ExplicitFingerprintKeepsItsOrder is the
// regression guard: an explicit browser fingerprint ignores the client's
// order and keeps the order it had before USK-1438.
func TestLayer_RelayPseudoOrder_ExplicitFingerprintKeepsItsOrder(t *testing.T) {
	pathFirst := []hpack.HeaderField{
		{Name: ":path", Value: "/p"},
		{Name: ":method", Value: "GET"},
		{Name: ":authority", Value: "example.com"},
		{Name: ":scheme", Value: "https"},
	}
	tests := []struct {
		name    string
		profile string
		want    []string
	}{
		{"firefox", "firefox", []string{":method", ":path", ":authority", ":scheme"}},
		{"chrome", "chrome", []string{":method", ":authority", ":scheme", ":path"}},
		{"edge", "edge", []string{":method", ":authority", ":scheme", ":path"}},
		{"safari", "safari", []string{":method", ":scheme", ":authority", ":path"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := relayRequestPseudoOrder(t, pathFirst, WithH2Fingerprint(tt.profile))
			assertStringSliceEqual(t, got, tt.want)
		})
	}
}
