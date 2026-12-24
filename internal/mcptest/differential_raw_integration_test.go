//go:build e2e

package mcptest_test

// USK-1432: the raw TCP differential oracle over a tcp_forwards listener
// pinned to protocol "raw" (bytechunk relay). Each case plays a scripted
// exchange between a real TCP client and a scripted upstream, and
// AssertDifferentialRaw checks invariants (i)–(iii) on the concatenated
// bytes per direction. Chunk boundaries are the only allowed difference.
//
// This file is in the smoke tier (merge gate). Only its representative
// case is here; the other cases are in
// differential_raw_exhaustive_integration_test.go (full tier only).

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
