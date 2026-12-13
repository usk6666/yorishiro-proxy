package grpc

import (
	"bytes"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

func TestSendRawEncoder(t *testing.T) {
	enc := NewSendRawEncoder()
	dec := hpack.NewDecoder(4096)

	start := &envelope.Envelope{Direction: envelope.Send, Message: &envelope.GRPCStartMessage{
		Service: "pkg.Svc", Method: "Call", Authority: "up.test", ContentType: "application/grpc",
		Metadata: []envelope.KeyValue{{Name: "x-meta", Value: "1"}},
	}}
	raw, err := enc.Encode(start)
	if err != nil {
		t.Fatalf("Encode(Start): %v", err)
	}
	fields, err := dec.Decode(raw)
	if err != nil {
		t.Fatalf("Start raw does not HPACK-decode: %v", err)
	}
	got := map[string]string{}
	for _, f := range fields {
		got[f.Name] = f.Value
	}
	for name, want := range map[string]string{":method": "POST", ":path": "/pkg.Svc/Call", ":authority": "up.test", "x-meta": "1"} {
		if got[name] != want {
			t.Errorf("Start field %s = %q, want %q (fields=%v)", name, got[name], want, fields)
		}
	}

	data := &envelope.Envelope{Direction: envelope.Send, Message: &envelope.GRPCDataMessage{Payload: []byte("hi"), WireLength: 2}}
	if raw, err = enc.Encode(data); err != nil || !bytes.Equal(raw, []byte{0, 0, 0, 0, 2, 'h', 'i'}) {
		t.Errorf("Encode(Data) = %x, %v; want the LPM bytes", raw, err)
	}
	compressed := &envelope.Envelope{Direction: envelope.Send, Message: &envelope.GRPCDataMessage{Payload: []byte("hi"), Compressed: true}}
	if raw, err = enc.Encode(compressed); err != nil || raw != nil {
		t.Errorf("Encode(compressed Data) = %x, %v; want nil", raw, err)
	}

	end := &envelope.Envelope{Direction: envelope.Send, Message: &envelope.GRPCEndMessage{
		Trailers: []envelope.KeyValue{{Name: "X-Trailer", Value: "t"}},
	}}
	if raw, err = enc.Encode(end); err != nil {
		t.Fatalf("Encode(End): %v", err)
	}
	// The End block continues the Start's HPACK state: decode it with the
	// same decoder.
	fields, err = dec.Decode(raw)
	if err != nil {
		t.Fatalf("End raw does not HPACK-decode after the Start: %v", err)
	}
	found := false
	for _, f := range fields {
		if f.Name == "x-trailer" && f.Value == "t" {
			found = true
		}
	}
	if !found {
		t.Errorf("End raw fields %v lack x-trailer: t", fields)
	}

	recv := &envelope.Envelope{Direction: envelope.Receive, Message: &envelope.GRPCStartMessage{Service: "s", Method: "m"}}
	if raw, err = enc.Encode(recv); err != nil || raw != nil {
		t.Errorf("Encode(Receive Start) = %x, %v; want nil", raw, err)
	}
}
