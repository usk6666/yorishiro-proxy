package httpaggregator

import (
	"bytes"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// TestEncodeUnframedSendRaw (USK-1454): the result is the unframed header
// block, the body, then the trailer block, sharing one HPACK state, with
// the fingerprint's pseudo-header order.
func TestEncodeUnframedSendRaw(t *testing.T) {
	msg := &envelope.HTTPMessage{
		Method: "POST", Scheme: "https", Authority: "up.test", Path: "/p",
		Headers:  []envelope.KeyValue{{Name: "X-Req", Value: "1"}},
		Body:     []byte("body"),
		Trailers: []envelope.KeyValue{{Name: "X-Trailer", Value: "t"}},
	}
	env := &envelope.Envelope{Direction: envelope.Send, Protocol: envelope.ProtocolHTTP, Message: msg}

	for _, tc := range []struct {
		name  string
		fp    http2.H2Fingerprint
		order []string
	}{
		{"default", http2.ClientFingerprint(""), []string{":method", ":scheme", ":authority", ":path"}},
		{"firefox", http2.ClientFingerprint("firefox"), []string{":method", ":path", ":authority", ":scheme"}},
		{"chrome", http2.ClientFingerprint("chrome"), []string{":method", ":authority", ":scheme", ":path"}},
		{"edge", http2.ClientFingerprint("edge"), []string{":method", ":authority", ":scheme", ":path"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := EncodeUnframedSendRaw(env, tc.fp)
			if err != nil {
				t.Fatalf("EncodeUnframedSendRaw: %v", err)
			}
			want := hpack.NewEncoder(defaultEncoderTableSize, true)
			head := want.Encode(http2.BuildHeaderFieldsFromEventWithFingerprint(env, headersEventFromMessage(msg), tc.fp))
			if !bytes.HasPrefix(raw, head) {
				t.Fatalf("raw does not start with the header block:\n got %x\nwant prefix %x", raw, head)
			}
			rest := raw[len(head):]
			if !bytes.HasPrefix(rest, msg.Body) {
				t.Fatalf("body does not follow the header block: %x", rest)
			}
			trailer := want.Encode(http2.BuildTrailerFields(msg.Trailers))
			if !bytes.Equal(rest[len(msg.Body):], trailer) {
				t.Errorf("trailer block (got) %x vs (want) %x", rest[len(msg.Body):], trailer)
			}
			fields, err := hpack.NewDecoder(4096).Decode(head)
			if err != nil {
				t.Fatalf("header block does not decode: %v", err)
			}
			for i, name := range tc.order {
				if i >= len(fields) || fields[i].Name != name {
					t.Fatalf("pseudo-header order = %v, want %v first", fields, tc.order)
				}
			}
		})
	}

	for _, profile := range []string{"chrome", "edge", " Chrome "} {
		if got := http2.ClientFingerprint(profile); got != http2.H2FingerprintChrome {
			t.Errorf("ClientFingerprint(%q) = %d, want H2FingerprintChrome (%d)", profile, got, http2.H2FingerprintChrome)
		}
	}

	streamed := &envelope.Envelope{Direction: envelope.Send, Message: &envelope.HTTPMessage{Method: "GET", BodyStream: &envelope.BodyStream{}}}
	if raw, err := EncodeUnframedSendRaw(streamed, http2.H2FingerprintDefault); raw != nil || err != nil {
		t.Errorf("streamed body: got %x, %v; want nil, nil", raw, err)
	}
}

// TestEncodeWireBytes_TrailerNamesMatchWire: the recorded modified variant
// (EncodeWireBytes) builds the trailer block exactly as the h2 Layer does
// on the wire (http2.BuildTrailerFields), including non-ASCII names.
func TestEncodeWireBytes_TrailerNamesMatchWire(t *testing.T) {
	trailers := []envelope.KeyValue{
		{Name: "X-Ä-Trailer", Value: "t"},
		{Name: ":bogus", Value: "dropped"},
		{Name: "Grpc-Status", Value: "0"},
	}
	env := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message:   &envelope.HTTPMessage{Status: 200, Body: []byte("b"), Trailers: trailers},
	}
	wire, err := EncodeWireBytes(env)
	if err != nil {
		t.Fatalf("EncodeWireBytes: %v", err)
	}

	r := frame.NewReader(bytes.NewReader(wire))
	var headerBlocks [][]byte
	for {
		f, rerr := r.ReadFrame()
		if rerr != nil {
			break
		}
		if f.Header.Type == frame.TypeHeaders {
			frag, ferr := f.HeaderBlockFragment()
			if ferr != nil {
				t.Fatalf("HeaderBlockFragment: %v", ferr)
			}
			headerBlocks = append(headerBlocks, frag)
		}
	}
	if len(headerBlocks) != 2 {
		t.Fatalf("got %d HEADERS frames, want 2 (head + trailers)", len(headerBlocks))
	}
	dec := hpack.NewDecoder(4096)
	if _, err := dec.Decode(headerBlocks[0]); err != nil {
		t.Fatalf("decode head block: %v", err)
	}
	got, err := dec.Decode(headerBlocks[1])
	if err != nil {
		t.Fatalf("decode trailer block: %v", err)
	}
	want := http2.BuildTrailerFields(trailers)
	if len(got) != len(want) {
		t.Fatalf("trailer fields = %v, want %v", got, want)
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Value != want[i].Value {
			t.Errorf("trailer[%d] = %q: %q, want %q: %q", i, got[i].Name, got[i].Value, want[i].Name, want[i].Value)
		}
	}
}
