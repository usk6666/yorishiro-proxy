package ws

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1440: an empty message compressed under permessage-deflate is the
// single byte 0x00 (RFC 7692 §7.2.3.6): with the 00 00 ff ff trailer it is
// an empty non-final stored block followed by an empty sync block, so it
// inflates to zero bytes and flate ends with io.ErrUnexpectedEOF.

var deflateModes = []struct {
	name     string
	takeover bool
}{
	{name: "no_context_takeover", takeover: false},
	{name: "context_takeover", takeover: true},
}

// emptyCompressedPayloads are wire forms of an empty compressed message:
// 0x00 is what RFC 7692 §7.2.3.6 shows (and Go's flate writer emits on a
// Flush with nothing pending, trailer stripped); 02 00 is an empty
// fixed-Huffman block (BTYPE=01, just the end-of-block code) followed by
// byte-alignment padding.
var emptyCompressedPayloads = []struct {
	name    string
	payload []byte
}{
	{name: "00", payload: []byte{0x00}},
	{name: "02_00", payload: []byte{0x02, 0x00}},
}

func TestDeflateState_Inflate_EmptyCompressedMessage(t *testing.T) {
	for _, m := range deflateModes {
		for _, p := range emptyCompressedPayloads {
			t.Run(m.name+"/"+p.name, func(t *testing.T) {
				ds := newDeflateState(deflateParams{enabled: true, contextTakeover: m.takeover, windowBits: 15})
				defer ds.close()
				res, err := ds.inflate(p.payload, 0, 1<<20)
				if err != nil {
					t.Fatalf("inflate(%x) error = %v, want nil (empty message)", p.payload, err)
				}
				if len(res.payload) != 0 || res.truncated || res.fullSize != 0 {
					t.Errorf("inflate(%x) = payload %q truncated %v fullSize %d, want empty", p.payload, res.payload, res.truncated, res.fullSize)
				}
			})
		}
	}
}

// TestDeflateState_Inflate_ContextTakeover_EmptyMessageKeepsWindow: msg,
// empty (0x00), then a message that back-references msg — all three from
// one long-lived compressor — decode on one inflater.
func TestDeflateState_Inflate_ContextTakeover_EmptyMessageKeepsWindow(t *testing.T) {
	first := []byte("the quick brown fox jumps over the lazy dog")
	third := []byte("the quick brown fox jumps over the lazy dog, again")
	wire := deflateCompressWithContext(t, [][]byte{first, nil, third})
	if !bytes.Equal(wire[1], []byte{0x00}) {
		t.Fatalf("test setup: empty message compressed to %x, want 00", wire[1])
	}
	ds := newDeflateState(deflateParams{enabled: true, contextTakeover: true, windowBits: 15})
	defer ds.close()
	want := [][]byte{first, {}, third}
	for i, w := range wire {
		got, err := ds.decompress(w, 1<<20)
		if err != nil {
			t.Fatalf("decompress message %d (%x): %v", i, w, err)
		}
		if !bytes.Equal(got, want[i]) {
			t.Errorf("decompress message %d = %q, want %q", i, got, want[i])
		}
	}
}

// dynamicHuffmanPrefix returns the first 10 bytes of a compressed message
// of varied tokens; its first block is dynamic Huffman (BTYPE=10), so any
// prefix that short decodes to nothing before the input runs out.
func dynamicHuffmanPrefix(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&b, "%d:%c%x ", i*7919%1000, 'a'+i%26, i*i)
	}
	c := deflateCompress(t, b.Bytes())
	if btype := (c[0] >> 1) & 0x3; btype != 2 {
		t.Fatalf("test setup: first block BTYPE = %d (byte %#x), want 2 (dynamic Huffman)", btype, c[0])
	}
	return c[:10]
}

// TestDeflateState_Inflate_CorruptStillErrors: a message that decodes to
// nothing because its input is truncated or corrupt is still rejected.
// (0x01 is NOT corrupt: it is a valid final empty stored block.)
func TestDeflateState_Inflate_CorruptStillErrors(t *testing.T) {
	inputs := []struct {
		name    string
		payload []byte
	}{
		{name: "02 (fixed block without end-of-block)", payload: []byte{0x02}},
		{name: "ff (reserved BTYPE)", payload: []byte{0xff}},
		{name: "dynamic Huffman prefix", payload: dynamicHuffmanPrefix(t)},
	}
	for _, m := range deflateModes {
		for _, in := range inputs {
			t.Run(m.name+"/"+in.name, func(t *testing.T) {
				ds := newDeflateState(deflateParams{enabled: true, contextTakeover: m.takeover, windowBits: 15})
				defer ds.close()
				if m.takeover {
					// Exercise the dictionary path too.
					if _, err := ds.decompress(deflateCompress(t, []byte("seed the window")), 1<<20); err != nil {
						t.Fatalf("seed: %v", err)
					}
				}
				before := ds.window()
				if _, err := ds.inflate(in.payload, 0, 1<<20); err == nil {
					t.Fatalf("inflate(%x) error = nil, want an error", in.payload)
				}
				if got := ds.window(); !bytes.Equal(got, before) {
					t.Errorf("window changed on error: %q, want %q", got, before)
				}
				if m.takeover {
					if err := ds.advanceWindow(in.payload, 0); err == nil {
						t.Errorf("advanceWindow(%x) error = nil, want an error", in.payload)
					}
				}
			})
		}
	}
}

// TestDeflateState_Inflate_TruncatedNonEmptyKeepsPartialOutput pins
// today's behaviour: a message whose input runs out after some output is
// accepted with that partial output.
func TestDeflateState_Inflate_TruncatedNonEmptyKeepsPartialOutput(t *testing.T) {
	c := deflateCompress(t, []byte("hello, hello"))
	if btype := (c[0] >> 1) & 0x3; btype != 1 {
		t.Fatalf("test setup: BTYPE = %d, want 1 (fixed Huffman)", btype)
	}
	for _, m := range deflateModes {
		t.Run(m.name, func(t *testing.T) {
			ds := newDeflateState(deflateParams{enabled: true, contextTakeover: m.takeover, windowBits: 15})
			defer ds.close()
			got, err := ds.decompress(c[:5], 1<<20)
			if err != nil {
				t.Fatalf("decompress(%x) error = %v, want nil", c[:5], err)
			}
			// The last partial byte combines with the appended trailer bits,
			// so the tail may not be plaintext; only "non-empty, no error"
			// is today's contract.
			if len(got) == 0 {
				t.Errorf("decompress(%x) = empty, want the partial output", c[:5])
			}
		})
	}
}

// TestChannel_Next_DeflateOn_EmptyCompressedFrame: the frame C1 01 00
// (FIN, RSV1, Text, payload 0x00) surfaces as an empty compressed message,
// and the next compressed frame still decodes.
func TestChannel_Next_DeflateOn_EmptyCompressedFrame(t *testing.T) {
	t.Parallel()
	for _, m := range deflateModes {
		t.Run(m.name, func(t *testing.T) {
			params := deflateParams{enabled: true, contextTakeover: m.takeover, windowBits: 15}
			comp := newDeflateState(params)
			defer comp.close()
			first := []byte("hello world hello world")
			third := []byte("hello world, hello again world")
			c1, err := comp.compress(first, maxFramePayloadSize)
			if err != nil {
				t.Fatalf("compress: %v", err)
			}
			c3, err := comp.compress(third, maxFramePayloadSize)
			if err != nil {
				t.Fatalf("compress: %v", err)
			}
			var wire bytes.Buffer
			for _, p := range [][]byte{c1, {0x00}, c3} {
				if len(p) > 125 {
					t.Fatalf("test setup: payload too long: %d", len(p))
				}
				wire.WriteByte(0xC1) // FIN=1, RSV1=1, Opcode=Text
				wire.WriteByte(byte(len(p)))
				wire.Write(p)
			}
			rwc := newFakeRWC(wire.Bytes())
			l := New(rwc, rwc, rwc, "s-1", RoleClient, WithDeflateEnabled(true), WithServerDeflate(params))
			defer l.Close()
			ch := <-l.Channels()
			for i, want := range [][]byte{first, {}, third} {
				env, err := ch.Next(context.Background())
				if err != nil {
					t.Fatalf("Next message %d: %v", i, err)
				}
				msg := env.Message.(*envelope.WSMessage)
				if !msg.Compressed {
					t.Errorf("message %d: Compressed = false, want true", i)
				}
				if !bytes.Equal(msg.Payload, want) {
					t.Errorf("message %d: Payload = %q, want %q", i, msg.Payload, want)
				}
			}
		})
	}
}

// TestDeflateState_AdvanceWindow_EmptyCompressedMessage: the send-side
// window tracker accepts 0x00 under context takeover, leaves the window
// unchanged, and keeps matching the peer's inflater afterwards.
func TestDeflateState_AdvanceWindow_EmptyCompressedMessage(t *testing.T) {
	wire := deflateCompressWithContext(t, [][]byte{resyncM0, nil, resyncM1})
	params := deflateParams{enabled: true, contextTakeover: true, windowBits: 15}
	sender := newDeflateState(params)
	defer sender.close()
	peer := newDeflateState(params)
	defer peer.close()

	if err := sender.advanceWindow(wire[0], 0); err != nil {
		t.Fatalf("advanceWindow(m0): %v", err)
	}
	before := sender.window()
	if err := sender.advanceWindow([]byte{0x00}, 0); err != nil {
		t.Fatalf("advanceWindow(00) error = %v, want nil", err)
	}
	if got := sender.window(); !bytes.Equal(got, before) {
		t.Errorf("window after empty message = %q, want unchanged %q", got, before)
	}
	if err := sender.advanceWindow(wire[2], 0); err != nil {
		t.Fatalf("advanceWindow(m1): %v", err)
	}
	for i, w := range wire {
		if _, err := peer.decompress(w, 1<<20); err != nil {
			t.Fatalf("peer decompress %d: %v", i, err)
		}
	}
	if !sender.windowMatches(peer.window()) {
		t.Errorf("sender window %q does not match peer window %q", sender.window(), peer.window())
	}
}
