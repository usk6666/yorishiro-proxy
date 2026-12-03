//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1432: the raw TCP differential oracle over a tcp_forwards listener
// pinned to protocol "raw" (bytechunk relay). Each case plays a scripted
// exchange between a real TCP client and a scripted upstream, and
// AssertDifferentialRaw checks invariants (i)–(iii) on the concatenated
// bytes per direction. Chunk boundaries are the only allowed difference.

import (
	"bytes"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// assertDiffRawResultPopulated guards against a vacuous oracle: the
// recording is identified, each non-empty direction has at least one
// recorded chunk, and the upstream saw exactly one connection.
func assertDiffRawResultPopulated(t *testing.T, res mcptest.DifferentialRawResult) {
	t.Helper()
	if res.FlowID == "" {
		t.Errorf("Result.FlowID is empty: no recorded flow was compared")
	}
	if len(res.ClientSent) > 0 && res.SendChunks < 1 {
		t.Errorf("Result.SendChunks = %d, want >= 1", res.SendChunks)
	}
	if len(res.UpstreamSent) > 0 && res.ReceiveChunks < 1 {
		t.Errorf("Result.ReceiveChunks = %d, want >= 1", res.ReceiveChunks)
	}
	if res.UpstreamConns != 1 {
		t.Errorf("Result.UpstreamConns = %d, want 1", res.UpstreamConns)
	}
	if !bytes.Equal(res.RecordedSend, res.ClientSent) || !bytes.Equal(res.RecordedReceive, res.UpstreamSent) {
		t.Errorf("Result.Recorded* do not match the script (mismatch reported above)")
	}
}

// TestE2E_DifferentialRaw_MultiRoundTrip: three rounds of short text,
// the second client message written in several small writes.
func TestE2E_DifferentialRaw_MultiRoundTrip(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	res := h.AssertDifferentialRaw(t, mcptest.DifferentialRawSpec{
		Steps: []mcptest.DifferentialRawStep{
			{ClientSends: []byte("HELO client.example\r\n"), UpstreamSends: []byte("250 hello\r\n")},
			{ClientSends: []byte("DATA line one\r\nline two\r\n.\r\n"), UpstreamSends: []byte("250 queued as 42\r\n")},
			{ClientSends: []byte("QUIT\r\n"), UpstreamSends: []byte("221 bye\r\n")},
		},
		MaxClientWrite: 4,
	})
	assertDiffRawResultPopulated(t, res)
}

// TestE2E_DifferentialRaw_AllByteValues: every byte value 0x00..0xFF from
// the client, the reverse from the upstream, so nothing in the path or
// the recording may treat any byte specially.
func TestE2E_DifferentialRaw_AllByteValues(t *testing.T) {
	up := make([]byte, 256)
	down := make([]byte, 256)
	for i := range 256 {
		up[i] = byte(i)
		down[i] = byte(255 - i)
	}
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	res := h.AssertDifferentialRaw(t, mcptest.DifferentialRawSpec{
		Steps: []mcptest.DifferentialRawStep{
			{ClientSends: up, UpstreamSends: down},
			{ClientSends: append(append([]byte(nil), up...), up...), UpstreamSends: append(append([]byte(nil), down...), down...)},
		},
		MaxUpstreamWrite: 100,
	})
	assertDiffRawResultPopulated(t, res)
}

// TestE2E_DifferentialRaw_SmugglingLookalike: HTTP-looking, malformed
// input — duplicate Content-Length, CL+TE, a bare LF, an obs-fold header
// and a pipelined second request — and a malformed HTTP-looking response
// pass through the raw relay byte-for-byte, unparsed and unnormalised.
func TestE2E_DifferentialRaw_SmugglingLookalike(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	res := h.AssertDifferentialRaw(t, mcptest.DifferentialRawSpec{
		Steps: []mcptest.DifferentialRawStep{
			{
				ClientSends: []byte("POST /a HTTP/1.1\r\n" +
					"Host: smuggle.example\r\n" +
					"Content-Length: 6\r\n" +
					"content-length: 11\r\n" +
					"Transfer-Encoding: chunked\r\n" +
					"X-Fold: first\r\n" +
					"  continued\n" +
					"\r\n" +
					"0\r\n\r\n" +
					"GET /admin HTTP/1.1\nHost: internal\n\n"),
				UpstreamSends: []byte("HTTP/1.1 200 OK\r\n" +
					"Content-Length: 2\r\n" +
					"Content-Length: 5\r\n" +
					"Transfer-Encoding: identity, chunked\n" +
					"\r\n" +
					"hi\r\nHTTP/1.1 404 Nope\n\n"),
			},
			{
				ClientSends:   []byte("GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\nzz\r\n"),
				UpstreamSends: []byte("HTTP/1.0 999\r\n\r\n"),
			},
		},
	})
	assertDiffRawResultPopulated(t, res)
}
