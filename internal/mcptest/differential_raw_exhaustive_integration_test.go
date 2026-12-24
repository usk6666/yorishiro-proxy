//go:build e2e && !e2e_smoke

package mcptest_test

// The raw TCP differential cases other than the smoke-tier
// representative, which stays in differential_raw_integration_test.go
// with the helpers these cases share. Everything here runs only in the
// full e2e tier (make test-e2e).

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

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
