//go:build e2e

package mcptest_test

// USK-1434: the WebSocket differential oracle through the plain-HTTP
// forward proxy. Each case plays a scripted, lockstep frame exchange and
// AssertDifferentialWS checks invariants (h), (i), (ii) and (iii) per
// frame. The allowed differences are the mask key and the compressed
// bytes of a compressed message.
//
// This file is in the smoke tier (merge gate). Only its representative
// case is here; the other cases are in
// differential_ws_exhaustive_integration_test.go (full tier only).

import (
	"bytes"
	"math/rand/v2"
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
