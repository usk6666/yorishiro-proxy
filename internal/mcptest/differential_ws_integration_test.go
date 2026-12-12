//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1434: the WebSocket differential oracle through the plain-HTTP
// forward proxy. Each case plays a scripted, lockstep frame exchange and
// AssertDifferentialWS checks invariants (h), (i), (ii) and (iii) per
// frame. The allowed differences are the mask key and the compressed
// bytes of a compressed message.

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/layer/ws"
	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

const (
	diffWSDeflateTakeover   = "permessage-deflate"
	diffWSDeflateNoTakeover = "permessage-deflate; client_no_context_takeover; server_no_context_takeover"
)

// diffWSRandom is n deterministic pseudo-random bytes.
func diffWSRandom(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func diffWSStep(client, upstream []mcptest.DifferentialWSFrame) mcptest.DifferentialWSStep {
	return mcptest.DifferentialWSStep{ClientSends: client, UpstreamSends: upstream}
}

// diffWSClosingSteps ends a spec: client Close(1000, "bye"), upstream
// answers with its own Close.
func diffWSClosingSteps() []mcptest.DifferentialWSStep {
	return []mcptest.DifferentialWSStep{diffWSStep(mcptest.WSClose(1000, "bye"), mcptest.WSClose(1000, "bye"))}
}

// assertDiffWSResultPopulated guards against a vacuous oracle: the
// recording is identified and every scripted frame was read and
// recorded on both sides.
func assertDiffWSResultPopulated(t *testing.T, spec mcptest.DifferentialWSSpec, res mcptest.DifferentialWSResult) {
	t.Helper()
	var client, upstream int
	for _, s := range spec.Steps {
		client += len(s.ClientSends)
		upstream += len(s.UpstreamSends)
	}
	if res.FlowID == "" {
		t.Errorf("Result.FlowID is empty: no recorded stream was compared")
	}
	if res.UpstreamFrames != client || res.RecordedSendFrames != client {
		t.Errorf("upstream read %d / recorded %d client frames, want %d", res.UpstreamFrames, res.RecordedSendFrames, client)
	}
	if res.ClientFrames != upstream || res.RecordedReceiveFrames != upstream {
		t.Errorf("client read %d / recorded %d upstream frames, want %d", res.ClientFrames, res.RecordedReceiveFrames, upstream)
	}
	if res.UpstreamConns != 1 {
		t.Errorf("Result.UpstreamConns = %d, want 1", res.UpstreamConns)
	}
}

func runDiffWS(t *testing.T, spec mcptest.DifferentialWSSpec) {
	t.Helper()
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	res := h.AssertDifferentialWS(t, diffStartForwardProxy(t, h), spec)
	assertDiffWSResultPopulated(t, spec, res)
}

// TestE2E_DifferentialWS_NoDeflate: every opcode, empty and boundary
// payload sizes (125 / 126 / 65535 / 65536 / 1 MiB), fragmented messages
// with an empty first fragment and with a Ping between fragments, Ping /
// Pong with empty and 125-byte payloads, a server-first Ping, and the
// closing handshake.
func TestE2E_DifferentialWS_NoDeflate(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	frags := mcptest.WSFragments(ws.OpcodeBinary, []byte("bin-a"), []byte("bin-b\x00\xff"), []byte("bin-c"))
	steps := []mcptest.DifferentialWSStep{
		diffWSStep(mcptest.WSText("hello"), mcptest.WSText("world")),
		diffWSStep(mcptest.WSBinary(all), mcptest.WSBinary(bytes.Repeat([]byte{0xfe, 0x00}, 100))),
		diffWSStep(mcptest.WSText(""), mcptest.WSBinary(nil)),
		diffWSStep(mcptest.WSBinary(diffWSRandom(1, 125)), mcptest.WSBinary(diffWSRandom(2, 126))),
		diffWSStep(mcptest.WSBinary(diffWSRandom(3, 65535)), mcptest.WSBinary(diffWSRandom(4, 65536))),
		diffWSStep(mcptest.WSBinary(diffWSRandom(5, 1<<20)), mcptest.WSBinary(diffWSRandom(6, 1<<20+3))),
		diffWSStep(mcptest.WSFragments(ws.OpcodeText, nil, []byte("frag-b"), []byte("frag-c")),
			mcptest.WSFragments(ws.OpcodeText, nil, []byte("up-b"), []byte("up-c"))),
		diffWSStep(mcptest.WSFrames(frags[:1], mcptest.WSPing([]byte("mid")), frags[1:]),
			mcptest.WSFrames(frags[:2], mcptest.WSPing(nil), frags[2:])),
		diffWSStep(mcptest.WSPing(nil), mcptest.WSPong(nil)),
		diffWSStep(mcptest.WSPing(diffWSRandom(7, 125)), mcptest.WSPong(diffWSRandom(7, 125))),
		diffWSStep(nil, mcptest.WSPing([]byte("server-first"))),
		diffWSStep(mcptest.WSPong([]byte("server-first")), mcptest.WSText("after pong")),
	}
	runDiffWS(t, mcptest.DifferentialWSSpec{Steps: append(steps, diffWSClosingSteps()...)})
}

// diffWSDeflateSteps is the permessage-deflate script: at least three
// repetitive compressed messages per direction (so a back-reference into
// an earlier message is possible under context takeover), an
// uncompressed message and an uncompressed fragmented message under the
// negotiated extension, a ~1 MiB compressed message, control frames and
// the closing handshake. The empty compressed message has its own test
// (TestE2E_DifferentialWS_DeflateEmptyMessage).
func diffWSDeflateSteps() []mcptest.DifferentialWSStep {
	rep := func(s string, n int) string { return strings.Repeat(s, n) }
	c := func(s string) []mcptest.DifferentialWSFrame { return mcptest.WSCompressed(mcptest.WSText(s)) }
	steps := []mcptest.DifferentialWSStep{
		diffWSStep(c(rep("client says hello, compress me. ", 20)), c(rep("upstream says hello, compress me. ", 20))),
		diffWSStep(c(rep("client says hello, compress me. ", 21)), c(rep("upstream says hello, compress me. ", 22))),
		diffWSStep(mcptest.WSCompressed(mcptest.WSBinary(bytes.Repeat([]byte{0, 1, 2, 3, 0xff}, 300))),
			c(rep("upstream says hello, compress me. ", 3)+"and a tail")),
		diffWSStep(mcptest.WSText("plain under deflate"), mcptest.WSBinary([]byte("plain bin under deflate"))),
		diffWSStep(mcptest.WSFragments(ws.OpcodeText, []byte("plain-"), []byte("fragmented")),
			mcptest.WSFrames(mcptest.WSFragments(ws.OpcodeBinary, nil, []byte("x")), mcptest.WSPing([]byte("p")))),
		diffWSStep(c(rep("client says hello, compress me. ", 5)), c(rep("upstream says hello, compress me. ", 5))),
		diffWSStep(mcptest.WSCompressed(mcptest.WSBinary(diffWSRandom(8, 1<<20))),
			mcptest.WSCompressed(mcptest.WSBinary(append(bytes.Repeat([]byte("abc"), 1<<18), diffWSRandom(9, 1<<18)...)))),
		diffWSStep(mcptest.WSPing([]byte("ping")), mcptest.WSPong([]byte("ping"))),
		diffWSStep(c(rep("last compressed client message ", 4)), c(rep("last compressed upstream message ", 4))),
	}
	return append(steps, diffWSClosingSteps()...)
}

// TestE2E_DifferentialWS_DeflateContextTakeover: permessage-deflate with
// both directions keeping their LZ77 context across messages.
func TestE2E_DifferentialWS_DeflateContextTakeover(t *testing.T) {
	runDiffWS(t, mcptest.DifferentialWSSpec{Steps: diffWSDeflateSteps(), Extensions: diffWSDeflateTakeover})
}

// TestE2E_DifferentialWS_DeflateNoContextTakeover: the same script with
// client_no_context_takeover and server_no_context_takeover.
func TestE2E_DifferentialWS_DeflateNoContextTakeover(t *testing.T) {
	runDiffWS(t, mcptest.DifferentialWSSpec{Steps: diffWSDeflateSteps(), Extensions: diffWSDeflateNoTakeover})
}

// TestE2E_DifferentialWS_DeflateEmptyMessage: an empty compressed
// message in each direction (RFC 7692 §7.2.3.6: compressed form 0x00),
// followed by a compressed message that must still decode, under both
// context-takeover variants.
func TestE2E_DifferentialWS_DeflateEmptyMessage(t *testing.T) {
	t.Skip("not yet implemented: USK-1440")
	for _, ext := range []string{diffWSDeflateTakeover, diffWSDeflateNoTakeover} {
		t.Run(ext, func(t *testing.T) {
			steps := []mcptest.DifferentialWSStep{
				diffWSStep(mcptest.WSCompressed(mcptest.WSText("before")), mcptest.WSCompressed(mcptest.WSText("before"))),
				diffWSStep(mcptest.WSCompressed(mcptest.WSText("")), mcptest.WSCompressed(mcptest.WSBinary(nil))),
				diffWSStep(mcptest.WSCompressed(mcptest.WSText("after before")), mcptest.WSCompressed(mcptest.WSText("after before"))),
			}
			runDiffWS(t, mcptest.DifferentialWSSpec{Steps: append(steps, diffWSClosingSteps()...), Extensions: ext})
		})
	}
}

// diffWSDeflateFragmentedSteps: a compressed message split over several
// frames (RSV1 on the first frame only, RFC 7692 §6.1) in both
// directions, then one more compressed message per direction that must
// still decode at the peer.
func diffWSDeflateFragmentedSteps() []mcptest.DifferentialWSStep {
	frag := func(who string) []mcptest.DifferentialWSFrame {
		return mcptest.WSCompressed(mcptest.WSFragments(ws.OpcodeText,
			[]byte(strings.Repeat(who+" fragment one ", 8)), []byte(strings.Repeat(who+" fragment two ", 8)), []byte(who+" end")))
	}
	steps := []mcptest.DifferentialWSStep{
		diffWSStep(frag("client"), frag("upstream")),
		diffWSStep(mcptest.WSCompressed(mcptest.WSText("after the fragmented message")), mcptest.WSCompressed(mcptest.WSText("after it too"))),
	}
	return append(steps, diffWSClosingSteps()...)
}

// TestE2E_DifferentialWS_DeflateFragmented: the fragmented compressed
// script under context takeover.
func TestE2E_DifferentialWS_DeflateFragmented(t *testing.T) {
	runDiffWS(t, mcptest.DifferentialWSSpec{Steps: diffWSDeflateFragmentedSteps(), Extensions: diffWSDeflateTakeover})
}

// TestE2E_DifferentialWS_DeflateFragmentedNoContextTakeover: the same
// script with client_no_context_takeover and server_no_context_takeover.
func TestE2E_DifferentialWS_DeflateFragmentedNoContextTakeover(t *testing.T) {
	runDiffWS(t, mcptest.DifferentialWSSpec{Steps: diffWSDeflateFragmentedSteps(), Extensions: diffWSDeflateNoTakeover})
}

// TestE2E_DifferentialWS_UpstreamClosesFirst: the upstream starts the
// closing handshake with Close(1001, "away") and the client answers with
// a Close without a payload.
func TestE2E_DifferentialWS_UpstreamClosesFirst(t *testing.T) {
	runDiffWS(t, mcptest.DifferentialWSSpec{Steps: []mcptest.DifferentialWSStep{
		diffWSStep(mcptest.WSText("hi"), mcptest.WSText("going away soon")),
		diffWSStep(nil, mcptest.WSClose(1001, "away")),
		diffWSStep(mcptest.WSClose(0, ""), nil),
	}})
}
