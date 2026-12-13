package http1

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// sentSyntheticRequest sends msg on a fresh upstream-side Layer and
// returns every byte the Layer wrote for it.
func sentSyntheticRequest(t *testing.T, msg *envelope.HTTPMessage) []byte {
	t.Helper()
	peer, server := testConn(t)
	l := New(server, "parity", envelope.Receive)
	t.Cleanup(func() { _ = peer.Close() })

	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(peer)
		got <- b
	}()
	ch := l.OpenExchange()
	if ch == nil {
		t.Fatal("OpenExchange returned nil")
	}
	env := &envelope.Envelope{Direction: envelope.Send, Protocol: envelope.ProtocolHTTP, Message: msg, StreamID: "s1"}
	if err := ch.Send(context.Background(), env); err != nil {
		t.Fatalf("Send: %v", err)
	}
	_ = l.Close()
	select {
	case b := <-got:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("peer did not see the connection close")
		return nil
	}
}

// TestEncodeWireBytes_SyntheticRequestMatchesSend (USK-1454): the MCP
// resend / fuzz producers record EncodeWireBytes as the send row's raw
// bytes, so for an opaque-less request it must produce exactly what the
// channel's synthetic send writes — including the edge cases the encoder
// used to rewrite on its own (an empty method, an empty path).
func TestEncodeWireBytes_SyntheticRequestMatchesSend(t *testing.T) {
	tests := []struct {
		name string
		msg  func() *envelope.HTTPMessage
	}{
		{"get", func() *envelope.HTTPMessage {
			return &envelope.HTTPMessage{Method: "GET", Path: "/a", RawQuery: "x=1",
				Headers: []envelope.KeyValue{{Name: "Host", Value: "upstream.test"}, {Name: "x-Mixed", Value: "v"}}}
		}},
		{"post_with_body", func() *envelope.HTTPMessage {
			return &envelope.HTTPMessage{Method: "POST", Path: "/submit",
				Headers: []envelope.KeyValue{{Name: "Host", Value: "upstream.test"}}, Body: []byte("payload")}
		}},
		{"http10", func() *envelope.HTTPMessage {
			return &envelope.HTTPMessage{Method: "GET", Path: "/", HTTPVersion: envelope.HTTPVersion10,
				Headers: []envelope.KeyValue{{Name: "Host", Value: "upstream.test"}}}
		}},
		{"empty_method", func() *envelope.HTTPMessage {
			return &envelope.HTTPMessage{Path: "/p", Headers: []envelope.KeyValue{{Name: "Host", Value: "upstream.test"}}}
		}},
		{"empty_path", func() *envelope.HTTPMessage {
			return &envelope.HTTPMessage{Method: "GET", Headers: []envelope.KeyValue{{Name: "Host", Value: "upstream.test"}}}
		}},
		{"empty_path_with_query", func() *envelope.HTTPMessage {
			return &envelope.HTTPMessage{Method: "GET", RawQuery: "q=1",
				Headers: []envelope.KeyValue{{Name: "Host", Value: "upstream.test"}}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enc, err := EncodeWireBytes(&envelope.Envelope{Direction: envelope.Send, Protocol: envelope.ProtocolHTTP, Message: tt.msg()})
			if err != nil {
				t.Fatalf("EncodeWireBytes: %v", err)
			}
			sent := sentSyntheticRequest(t, tt.msg())
			if !bytes.Equal(enc, sent) {
				t.Errorf("EncodeWireBytes (got) vs synthetic send (want):\n got: %q\nwant: %q", enc, sent)
			}
		})
	}
}
