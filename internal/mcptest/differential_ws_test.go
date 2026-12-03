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
