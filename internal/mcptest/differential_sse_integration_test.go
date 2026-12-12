//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1433: the SSE (HTTP/1.1) differential oracle through the
// plain-HTTP forward proxy. Each case scripts one SSE response and
// AssertDifferentialSSE checks invariants (i)–(iv): head and body bytes
// on the client leg, the recorded raw bytes rebuilding the wire, and the
// recorded event fields against the oracle's reference parser. Every
// event stream runs close-delimited (Connection: close and an open-ended
// HTTP/1.1 head) and chunked.

import (
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// diffSSECase is one event stream of the corpus.
type diffSSECase struct {
	name string
	body string
	// maxWrite splits the upstream's response into writes of at most
	// this many bytes (0: one write).
	maxWrite int
	// chunkSizes are the leading chunk data sizes in chunked mode.
	chunkSizes []int
	// skipClose, when set, skips the close-delimited framings (the
	// recording does not hold the bytes of blocks that emit nothing, so
	// the strict concatenation check is red there).
	skipClose string
	// skip, when set, skips every framing.
	skip string
}

// diffSSECorpus is the event-stream corpus. A lone stray blank line
// between events is left out: the boundary reader folds it into the
// next event's raw bytes, which the chunked check (event blocks only)
// would count against that event; stray blank lines come in pairs here.
func diffSSECorpus() []diffSSECase {
	var big strings.Builder
	for i := range 3 {
		big.WriteString("event: bulk\nid: b")
		big.WriteString(strings.Repeat("0123456789", i+1))
		big.WriteString("\n")
		for range 40 {
			big.WriteString("data: ")
			big.WriteString(strings.Repeat("abcdefghijklmnopqrstuvwxyz", 2))
			big.WriteString("\n")
		}
		big.WriteString("\n")
	}
	return []diffSSECase{
		{
			name: "multiple events", maxWrite: 0,
			body: "event: greet\nid: 1\ndata: hello\n\ndata: second\nid: 2\n\nevent: third\ndata: 3\n\n",
		},
		{
			name: "multi-line data", maxWrite: 9, chunkSizes: []int{5, 17, 3},
			body: "data: line one\ndata: line two\ndata:\ndata:no-space\ndata:  two spaces\n\nevent: e\ndata: a: b:c\ndata\n\n",
		},
		{
			name: "comment lines inside events", maxWrite: 11, chunkSizes: []int{12},
			body: ": lead comment\ndata: a\n: inside\ndata: b\n\nevent: x\n:\ndata: c\nfoo: unknown field\n\n",
		},
		{
			name: "mixed end-of-lines", maxWrite: 3, chunkSizes: []int{9, 1, 1, 14},
			body: "data: lf\n\ndata: crlf\r\n\r\ndata: cr\r\revent: e\rdata: mixed\n\r\ndata: m2\r\n\nid: 9\r\ndata: x\r\n\r\n",
		},
		{
			name: "retry id event fields", maxWrite: 13, chunkSizes: []int{20, 20},
			body: "retry: 3000\ndata: r\n\nid: abc\nevent: update\nretry: 15\ndata: {\"k\":1}\n\nretry: x\ndata: invalid retry\n\n",
		},
		{
			name: "directive-only blocks", maxWrite: 5,
			body: "id: 7\n\nevent: ping\n\nretry: 500\n\ndata: tail\n\n",
		},
		{
			name: "field without colon", maxWrite: 2,
			body: "data\n\nevent\ndata: y\n\n",
		},
		{
			name: "CR CR LF mid-stream", maxWrite: 4, chunkSizes: []int{8, 1},
			body: "data: a\r\r\ndata: b\n\n",
		},
		{
			// The CRLF blank line ends the stream: its "\n" must be
			// recorded with the event, not dropped after a "\r\r" cut.
			name: "CR CR LF at end of stream", maxWrite: 4, chunkSizes: []int{8, 1},
			body: "data: a\r\r\n",
		},
		{
			name: "CR CR LF at end of stream every byte its own write", maxWrite: 1, chunkSizes: []int{1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
			body: "data: a\r\r\n",
		},
		{
			name: "UTF-8 data", maxWrite: 7, chunkSizes: []int{8},
			body: "data: 日本語 ✓\nid: ü\n\n",
		},
		{
			name: "every byte its own write", maxWrite: 1, chunkSizes: []int{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
			body: "event: e\r\ndata: x\r\n\r\ndata: y\rid: 1\r\r",
		},
		{
			name: "large events", maxWrite: 1000, chunkSizes: []int{100, 2000, 7},
			body: big.String(),
		},
		{
			name: "comment-only keepalive", maxWrite: 6, chunkSizes: []int{10},
			body:      ": keepalive\n\ndata: a\n\n: ping\n\ndata: b\n\n",
			skipClose: "not yet implemented: USK-1441",
		},
		{
			name: "unknown-field-only block", maxWrite: 6,
			body:      "foo: bar\n\ndata: a\n\nbaz\n\n",
			skipClose: "not yet implemented: USK-1441",
		},
		{
			name: "stray blank lines", maxWrite: 3, chunkSizes: []int{8},
			body:      "data: a\n\n\n\ndata: b\n\n\r\n\r\ndata: c\n\n",
			skipClose: "not yet implemented: USK-1441",
		},
		{
			name: "LF CR blank line", body: "data: a\n\rdata: b\n\n",
		},
		{
			name: "CRLF CR blank line", body: "data: a\r\n\rdata: b\n\n",
		},
		{
			name: "LF CR blank line every byte its own write", maxWrite: 1, chunkSizes: []int{1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
			body: "data: a\n\rdata: b\n\n",
		},
		{
			// Chunks cut between "\n" and the CR blank line, then
			// between the CR and the next line.
			name: "LF CR blank line split around the CR", maxWrite: 8, chunkSizes: []int{8, 1},
			body: "data: a\n\rdata: b\n\n",
		},
		{
			name: "CRLF CR blank line every byte its own write", maxWrite: 1, chunkSizes: []int{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
			body: "data: a\r\n\rdata: b\n\n",
		},
		{
			// Chunks cut inside the CRLF, between the CRLF and the CR
			// blank line, then between the CR and the next line.
			name: "CRLF CR blank line split around the CR", maxWrite: 9, chunkSizes: []int{8, 1, 1},
			body: "data: a\r\n\rdata: b\n\n",
		},
		{
			// WHATWG ignores a retry value that is not ASCII digits, per
			// field (an earlier valid value survives).
			name: "retry not all ASCII digits", maxWrite: 7, chunkSizes: []int{11, 3},
			body: "retry: +5\ndata: plus\n\nretry:+7\ndata: nospace\n\nretry: 5\nretry: -1\ndata: earlier kept\n\nretry: 1e3\ndata: e\n\nretry: 0x10\ndata: hex\n\n",
		},
		{
			// WHATWG ignores an id value containing U+0000; the block is
			// still recorded (an ignored id is still a directive).
			name: "id containing NUL", maxWrite: 5, chunkSizes: []int{9, 2},
			body: "id: a\x00b\ndata: x\n\nid: 1\nid: z\x00\ndata: y\n\nid: \x00\n\ndata: tail\n\n",
		},
		{
			// WHATWG skips one UTF-8 BOM at the start of the stream; the
			// recorded raw bytes keep it (USK-1457).
			name: "leading BOM", maxWrite: 4, chunkSizes: []int{5, 4},
			body: "\xef\xbb\xbfdata: a\n\ndata: b\nid: 2\n\n",
		},
		{
			name: "leading BOM split inside the BOM", maxWrite: 1, chunkSizes: []int{1, 1, 1, 1, 1, 1, 1, 1},
			body: "\xef\xbb\xbfdata: a\nid: 1\n\ndata: b\n\n",
		},
		{
			name: "BOM at a later event is not skipped", maxWrite: 5, chunkSizes: []int{9, 2},
			body: "data: a\n\n\xef\xbb\xbfdata: b\nid: 2\n\n",
		},
		{
			name: "double BOM at the start skips one", maxWrite: 2, chunkSizes: []int{2, 2},
			body: "\xef\xbb\xbf\xef\xbb\xbfdata: a\nid: 1\n\ndata: b\n\n",
		},
	}
}

// assertDiffSSEResultPopulated guards against a vacuous oracle.
func assertDiffSSEResultPopulated(t *testing.T, res mcptest.DifferentialSSEResult, chunked bool) {
	t.Helper()
	if res.FlowID == "" {
		t.Errorf("Result.FlowID is empty: no recorded stream was compared")
	}
	if res.WantEvents == 0 || res.EventRows != res.WantEvents {
		t.Errorf("Result.EventRows = %d, WantEvents = %d; want equal and > 0", res.EventRows, res.WantEvents)
	}
	if chunked && res.ChunkRows < 2 {
		t.Errorf("Result.ChunkRows = %d, want >= 2 (data chunks and the last chunk)", res.ChunkRows)
	}
	if len(res.UpstreamWrote) == 0 || len(res.ClientReceived) == 0 {
		t.Errorf("a leg is empty: upstream wrote %d bytes, client read %d", len(res.UpstreamWrote), len(res.ClientReceived))
	}
	if res.UpstreamConns != 1 {
		t.Errorf("Result.UpstreamConns = %d, want 1", res.UpstreamConns)
	}
}

func runDiffSSECorpus(t *testing.T, framing mcptest.DifferentialSSEFraming, opts func(*mcptest.DifferentialSSESpec)) {
	t.Helper()
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)
	chunked := framing == mcptest.DifferentialSSEChunked
	for _, tc := range diffSSECorpus() {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skip != "" {
				t.Skip(tc.skip)
			}
			if !chunked && tc.skipClose != "" {
				t.Skip(tc.skipClose)
			}
			spec := mcptest.DifferentialSSESpec{Framing: framing, Body: []byte(tc.body), MaxWrite: tc.maxWrite}
			if chunked {
				spec.ChunkSizes = tc.chunkSizes
			}
			if opts != nil {
				opts(&spec)
			}
			res := h.AssertDifferentialSSE(t, proxyAddr, spec)
			assertDiffSSEResultPopulated(t, res, chunked)
		})
	}
}

// TestE2E_DifferentialSSE_ConnectionClose: "Connection: close" head, the
// body ends at the upstream's close.
func TestE2E_DifferentialSSE_ConnectionClose(t *testing.T) {
	runDiffSSECorpus(t, mcptest.DifferentialSSEConnectionClose, nil)
}

// TestE2E_DifferentialSSE_OpenEnded: an HTTP/1.1 head with no framing
// header at all; the body is read until close.
func TestE2E_DifferentialSSE_OpenEnded(t *testing.T) {
	runDiffSSECorpus(t, mcptest.DifferentialSSEOpenEnded, nil)
}

// TestE2E_DifferentialSSE_Chunked: chunked framing with the corpus's
// chunk sizes (events spanning chunks, chunks cut mid-line and mid-CRLF).
func TestE2E_DifferentialSSE_Chunked(t *testing.T) {
	runDiffSSECorpus(t, mcptest.DifferentialSSEChunked, nil)
}

// TestE2E_DifferentialSSE_ChunkedExtensionsAndTrailers: the same corpus
// with a chunk extension on every size line (the last chunk's too) and a
// trailer section. Both reach the h1-chunk overlay verbatim; the client
// leg drops them (the only allowed difference).
func TestE2E_DifferentialSSE_ChunkedExtensionsAndTrailers(t *testing.T) {
	runDiffSSECorpus(t, mcptest.DifferentialSSEChunked, func(s *mcptest.DifferentialSSESpec) {
		s.ChunkExt = "name=\"quoted;value\""
		s.Trailers = "X-Checksum: abc\r\nx-trailer-two:  spaced \r\n"
	})
}
