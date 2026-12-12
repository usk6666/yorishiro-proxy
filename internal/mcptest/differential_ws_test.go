package mcptest

import (
	"bytes"
	"compress/flate"
	"fmt"
	"strconv"
	"strings"
	"testing"

	wslayer "github.com/usk6666/yorishiro-proxy/internal/layer/ws"
)

// Unit self-checks for the WebSocket differential oracle (USK-1434): the
// independent deflate codec round-trips, a faithful exchange passes with
// a different mask key and different compressed bytes, and every other
// difference is reported under its own invariant only.

const diffWSTestExt = "permessage-deflate"

func diffWSTestScripts() (client, upstream []DifferentialWSFrame) {
	rep := func(s string) []byte { return []byte(strings.Repeat(s, 12)) }
	frags := WSFragments(wslayer.OpcodeText, []byte("frag-a"), nil, []byte("frag-c"))
	client = WSFrames(
		WSText("hello"),
		WSCompressed(WSText(string(rep("client compressible text ")))),
		WSCompressed(WSBinary(rep("client compressible text, again "))),
		frags[:1], WSPing([]byte("between")), frags[1:],
		WSCompressed(WSText(string(rep("client compressible text ")))),
		WSBinary(bytes.Repeat([]byte{0xa5}, 200)),
		WSClose(1000, "bye"),
	)
	upstream = WSFrames(
		WSText("world"),
		WSCompressed(WSText(string(rep("upstream compressible text ")))),
		WSCompressed(WSText(string(rep("upstream compressible text, again ")))),
		WSPong(nil),
		WSCompressed(WSBinary(rep("upstream compressible text "))),
		WSFragments(wslayer.OpcodeBinary, []byte{0, 1}, []byte{2}),
		WSClose(1000, "bye"),
	)
	return client, upstream
}

func diffWSTestEncode(t *testing.T, frames []DifferentialWSFrame, masked bool, level int, seed byte) [][]byte {
	t.Helper()
	b, err := encodeDifferentialWSFrames(frames, masked, true, level, seed)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return b
}

func diffWSTestParse(t *testing.T, wire [][]byte) []differentialWSWireFrame {
	t.Helper()
	out := make([]differentialWSWireFrame, len(wire))
	for i, b := range wire {
		f, err := parseDifferentialWSFrame(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("parse frame %d: %v", i, err)
		}
		out[i] = f
	}
	return out
}

// diffWSTestRows is a faithful recording of one direction: one WS row
// per frame (body = the plaintext, every compressed message here being a
// single frame; raw = the bytes the sender wrote).
func diffWSTestRows(dir string, script []DifferentialWSFrame, wrote [][]byte) []differentialRawChunk {
	var out []differentialRawChunk
	compressed := false
	for i, f := range script {
		if !isDifferentialWSControl(f.Opcode) && f.Opcode != wslayer.OpcodeContinuation {
			compressed = f.Compressed
		}
		md := map[string]string{
			"ws_opcode":     strconv.Itoa(int(f.Opcode)),
			"ws_fin":        strconv.FormatBool(f.Fin),
			"ws_compressed": strconv.FormatBool(compressed && !isDifferentialWSControl(f.Opcode)),
		}
		if f.Opcode == wslayer.OpcodeClose {
			md["ws_close_code"], md["ws_close_reason"] = "1000", "bye"
		}
		out = append(out, differentialRawChunk{
			ID: fmt.Sprintf("%s-%d", dir, i), Sequence: i + 1, Direction: dir, WireLevel: "semantic",
			Metadata: md, Body: append([]byte(nil), f.Payload...), Raw: wrote[i], HasRaw: true,
		})
	}
	return out
}

// diffWSGoodObservation is a faithful exchange in which every received
// frame carries a different mask key (client direction) and different
// compressed bytes (a different deflate level) than the frame sent.
func diffWSGoodObservation(t *testing.T) differentialWSObservation {
	t.Helper()
	client, upstream := diffWSTestScripts()
	clientWrote := diffWSTestEncode(t, client, true, flate.DefaultCompression, 0x3d)
	upstreamWrote := diffWSTestEncode(t, upstream, false, flate.DefaultCompression, 0)
	rows := []differentialRawChunk{
		{ID: "req", Sequence: 0, Direction: "send", WireLevel: "semantic", Body: []byte{}, HasRaw: true},
		{ID: "resp", Sequence: 0, Direction: "receive", WireLevel: "semantic", Body: []byte{}, HasRaw: true},
	}
	rows = append(rows, diffWSTestRows("send", client, clientWrote)...)
	rows = append(rows, diffWSTestRows("receive", upstream, upstreamWrote)...)
	return differentialWSObservation{
		Extensions:            diffWSTestExt,
		ClientScript:          client,
		UpstreamScript:        upstream,
		ClientWrote:           clientWrote,
		UpstreamWrote:         upstreamWrote,
		UpstreamReceived:      diffWSTestParse(t, diffWSTestEncode(t, client, true, flate.HuffmanOnly, 0x77)),
		ClientReceived:        diffWSTestParse(t, diffWSTestEncode(t, upstream, false, flate.BestSpeed, 0)),
		UpstreamConns:         1,
		UpstreamGotExtensions: []string{diffWSTestExt},
		ClientGotExtensions:   []string{diffWSTestExt},
		Recorded:              differentialWSRecording{Protocol: "ws", State: "complete", NewFlows: 1, Rows: rows},
	}
}

func TestCompareDifferentialWS_AllowedDifferencesPass(t *testing.T) {
	obs := diffWSGoodObservation(t)
	// Guard against a vacuous fixture: the received frames must really
	// differ from the sent ones in mask key and compressed bytes.
	sentUp := diffWSTestParse(t, obs.ClientWrote)
	if bytes.Equal(obs.UpstreamReceived[0].Raw, obs.ClientWrote[0]) {
		t.Fatalf("fixture: upstream-received frame 0 has the sender's mask key")
	}
	if bytes.Equal(obs.UpstreamReceived[1].Payload, sentUp[1].Payload) {
		t.Fatalf("fixture: upstream-received compressed frame has the sender's compressed bytes")
	}
	if bytes.Equal(obs.ClientReceived[1].Payload, diffWSTestParse(t, obs.UpstreamWrote)[1].Payload) {
		t.Fatalf("fixture: client-received compressed frame has the sender's compressed bytes")
	}
	if ms := compareDifferentialWS(obs); len(ms) != 0 {
		t.Errorf("faithful exchange reported mismatches: %+v", ms)
	}
}

func TestDifferentialWSDeflate_RoundTrip(t *testing.T) {
	msgs := [][]byte{
		[]byte(strings.Repeat("the same words again and again ", 30)),
		[]byte(strings.Repeat("the same words again and again ", 31)),
		{},
		[]byte(strings.Repeat("the same words again and again ", 29)),
	}
	for _, takeover := range []bool{true, false} {
		t.Run(fmt.Sprintf("takeover=%v", takeover), func(t *testing.T) {
			d := &differentialWSDeflater{takeover: takeover, level: flate.DefaultCompression}
			in := &differentialWSInflater{takeover: takeover}
			var sizes []int
			for i, m := range msgs {
				c, err := d.fragment(m, true)
				if err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
				if len(m) == 0 && !bytes.Equal(c, []byte{0x00}) {
					t.Errorf("empty message compressed to % x, want 00 (RFC 7692 §7.2.3.6)", c)
				}
				got, err := in.inflate(c)
				if err != nil || !bytes.Equal(got, m) {
					t.Fatalf("message %d: inflate = %q, %v; want %q", i, got, err, m)
				}
				sizes = append(sizes, len(c))
			}
			// The fourth message repeats the first: only a context that
			// carried over can encode it as a short back-reference.
			if shared := sizes[3] < sizes[0]/2; shared != takeover {
				t.Errorf("compressed sizes %v: back-reference into an earlier message = %v, want %v", sizes, shared, takeover)
			}
		})
	}
	t.Run("fragmented message", func(t *testing.T) {
		d := &differentialWSDeflater{takeover: true, level: flate.DefaultCompression}
		parts := [][]byte{[]byte("frag one "), {}, []byte(strings.Repeat("frag three ", 9))}
		var wire, plain []byte
		for i, p := range parts {
			c, err := d.fragment(p, i == len(parts)-1)
			if err != nil {
				t.Fatalf("fragment %d: %v", i, err)
			}
			wire = append(wire, c...)
			plain = append(plain, p...)
		}
		if bytes.HasSuffix(wire, differentialWSTail) {
			t.Errorf("message ends in the 00 00 ff ff tail; the sender must strip it")
		}
		got, err := (&differentialWSInflater{takeover: true}).inflate(wire)
		if err != nil || !bytes.Equal(got, plain) {
			t.Errorf("inflate = %q, %v; want %q", got, err, plain)
		}
	})
}

func TestValidateDifferentialWSSpec_Rejects(t *testing.T) {
	step := func(c ...[]DifferentialWSFrame) DifferentialWSSpec {
		return DifferentialWSSpec{Steps: []DifferentialWSStep{{ClientSends: WSFrames(c...)}}}
	}
	tests := []struct {
		name string
		spec DifferentialWSSpec
	}{
		{"no steps", DifferentialWSSpec{}},
		{"empty step", DifferentialWSSpec{Steps: []DifferentialWSStep{{}}}},
		{"continuation first", step(WSFragments(wslayer.OpcodeText, []byte("a"), []byte("b"))[1:])},
		{"unterminated message", step(WSFragments(wslayer.OpcodeText, []byte("a"), []byte("b"))[:1])},
		{"long ping", step(WSPing(make([]byte, 126)))},
		{"compressed without extension", step(WSCompressed(WSText("x")))},
		{"window bits", DifferentialWSSpec{Steps: step(WSText("x")).Steps, Extensions: "permessage-deflate; client_max_window_bits"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateDifferentialWSSpec(tt.spec); err == nil {
				t.Errorf("validateDifferentialWSSpec accepted %+v", tt.spec)
			}
		})
	}
}

// TestDifferentialWSFrameCodec_RFC6455Vectors pins the frame codec both
// peers share with the proxy to the hand-written examples of RFC 6455
// §5.7 (plus 16- and 64-bit lengths): the encoder must produce exactly
// these bytes, and the peers' reader and the independent header decoder
// must both decode them to the frame described.
func TestDifferentialWSFrameCodec_RFC6455Vectors(t *testing.T) {
	hello := []byte("Hello")
	len16 := append([]byte{0x82, 0x7e, 0x01, 0x00}, bytes.Repeat([]byte{0x11}, 256)...)
	len64 := append([]byte{0x82, 0x7f, 0, 0, 0, 0, 0, 0x01, 0x00, 0x00}, bytes.Repeat([]byte{0x22}, 65536)...)
	tests := []struct {
		name  string
		frame wslayer.Frame
		wire  []byte
	}{
		{"unmasked text", wslayer.Frame{Fin: true, Opcode: wslayer.OpcodeText, Payload: hello},
			[]byte{0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f}},
		{"masked text", wslayer.Frame{Fin: true, Opcode: wslayer.OpcodeText, Masked: true, MaskKey: [4]byte{0x37, 0xfa, 0x21, 0x3d}, Payload: hello},
			[]byte{0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58}},
		{"first fragment", wslayer.Frame{Opcode: wslayer.OpcodeText, Payload: []byte("Hel")},
			[]byte{0x01, 0x03, 0x48, 0x65, 0x6c}},
		{"last fragment", wslayer.Frame{Fin: true, Opcode: wslayer.OpcodeContinuation, Payload: []byte("lo")},
			[]byte{0x80, 0x02, 0x6c, 0x6f}},
		{"unmasked ping", wslayer.Frame{Fin: true, Opcode: wslayer.OpcodePing, Payload: hello},
			[]byte{0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f}},
		{"masked pong", wslayer.Frame{Fin: true, Opcode: wslayer.OpcodePong, Masked: true, MaskKey: [4]byte{0x37, 0xfa, 0x21, 0x3d}, Payload: hello},
			[]byte{0x8a, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58}},
		{"compressed text (RSV1)", wslayer.Frame{Fin: true, RSV1: true, Opcode: wslayer.OpcodeText, Payload: []byte{0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00}},
			[]byte{0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00}},
		{"16-bit length", wslayer.Frame{Fin: true, Opcode: wslayer.OpcodeBinary, Payload: len16[4:]}, len16},
		{"64-bit length", wslayer.Frame{Fin: true, Opcode: wslayer.OpcodeBinary, Payload: len64[10:]}, len64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			f := tt.frame
			if err := wslayer.WriteFrame(&b, &f); err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}
			if !bytes.Equal(b.Bytes(), tt.wire) {
				t.Errorf("WriteFrame wire (got) vs RFC 6455 vector (want): %s", diffBytes(b.Bytes(), tt.wire))
			}
			g, err := decodeDifferentialWSHeader(tt.wire)
			if err != nil {
				t.Fatalf("independent decode: %v", err)
			}
			if g.Fin != tt.frame.Fin || g.RSV1 != tt.frame.RSV1 || g.RSV2 || g.RSV3 || g.Opcode != tt.frame.Opcode ||
				g.Masked != tt.frame.Masked || g.MaskKey != tt.frame.MaskKey || !bytes.Equal(g.Payload, tt.frame.Payload) {
				t.Errorf("independent decode = %+v, want %+v", g, tt.frame)
			}
			p, err := parseDifferentialWSFrame(bytes.NewReader(tt.wire))
			if err != nil {
				t.Fatalf("parseDifferentialWSFrame: %v", err)
			}
			if p.Fin != tt.frame.Fin || p.RSV1 != tt.frame.RSV1 || p.RSV2 || p.RSV3 || p.Opcode != tt.frame.Opcode ||
				p.Masked != tt.frame.Masked || !bytes.Equal(p.Payload, tt.frame.Payload) || !bytes.Equal(p.Raw, tt.wire) {
				t.Errorf("parseDifferentialWSFrame = %+v, want %+v", p, tt.frame)
			}
		})
	}
}

// TestCheckDifferentialWSFrameBytes_ReportsCodecDisagreement checks that
// the independent decode catches a frame codec that writes or reads any
// header field differently from the wire bytes.
func TestCheckDifferentialWSFrameBytes_ReportsCodecDisagreement(t *testing.T) {
	wire := []byte{0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58}
	good := wslayer.Frame{Fin: true, Opcode: wslayer.OpcodeText, Masked: true, MaskKey: [4]byte{0x37, 0xfa, 0x21, 0x3d}, Payload: []byte("Hello")}
	if err := checkDifferentialWSFrameBytes(wire, &good); err != nil {
		t.Fatalf("faithful frame: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(f *wslayer.Frame)
		want   string
	}{
		{"FIN", func(f *wslayer.Frame) { f.Fin = false }, "FIN"},
		{"RSV1", func(f *wslayer.Frame) { f.RSV1 = true }, "RSV1-3"},
		{"RSV2", func(f *wslayer.Frame) { f.RSV2 = true }, "RSV1-3"},
		{"RSV3", func(f *wslayer.Frame) { f.RSV3 = true }, "RSV1-3"},
		{"opcode", func(f *wslayer.Frame) { f.Opcode = wslayer.OpcodeBinary }, "opcode"},
		{"MASK", func(f *wslayer.Frame) { f.Masked = false }, "MASK"},
		{"masking key", func(f *wslayer.Frame) { f.MaskKey[3] ^= 1 }, "masking key"},
		{"payload", func(f *wslayer.Frame) { f.Payload = []byte("Hellp") }, "unmasked payload"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := good
			f.Payload = append([]byte(nil), good.Payload...)
			tt.mutate(&f)
			err := checkDifferentialWSFrameBytes(wire, &f)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want one naming %q", err, tt.want)
			}
		})
	}
	if err := checkDifferentialWSFrameBytes(wire[:len(wire)-1], &good); err == nil || !strings.Contains(err.Error(), "length field") {
		t.Errorf("truncated frame: err = %v, want a length mismatch", err)
	}
}
