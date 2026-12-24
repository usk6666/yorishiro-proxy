//go:build e2e && !e2e_smoke

package mcptest_test

// The WebSocket differential cases other than the smoke-tier
// representative, which stays in differential_ws_integration_test.go
// with the helpers these cases share. Everything here runs only in the
// full e2e tier (make test-e2e).

import (
	"bytes"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/layer/ws"
	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

const (
	diffWSDeflateTakeover   = "permessage-deflate"
	diffWSDeflateNoTakeover = "permessage-deflate; client_no_context_takeover; server_no_context_takeover"
)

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
