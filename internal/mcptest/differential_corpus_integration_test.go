//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1023: the diverse upstream corpus (compressed bodies, chunked
// framing with and without trailers, Set-Cookie casing, header variance,
// redirects, 4xx/5xx and bodyless statuses) through the USK-1022
// differential oracle on the plain-HTTP forward proxy. Every case must
// hold (i)–(iv) byte-for-byte: the proxy relays, records and resends the
// upstream's real behavior without normalizing it.

import (
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// diffCorpusMustGreen are the case-name prefixes the Issue requires to be
// green; dropping one of them from the corpus fails this test.
var diffCorpusMustGreen = []string{"gzip", "chunked", "set-cookie", "redirect-"}

func TestE2E_DifferentialHTTP1_DiverseUpstreamCorpus(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := diffStartForwardProxy(t, h)

	corpus := mcptest.DifferentialHTTP1Corpus()
	covered := map[string]int{}
	for _, c := range corpus {
		for _, p := range diffCorpusMustGreen {
			if strings.HasPrefix(c.Name, p) {
				covered[p]++
			}
		}
		// Sequential on purpose: AssertDifferentialHTTP1 must be the only
		// proxy traffic on h while it runs.
		t.Run(c.Name, func(t *testing.T) {
			res := h.AssertDifferentialHTTP1(t, proxyAddr, c.Spec())
			assertDiffResultPopulated(t, res, c.SkipResend == "")
		})
	}
	for _, p := range diffCorpusMustGreen {
		if covered[p] == 0 {
			t.Errorf("corpus has no %q case; the Issue requires it to be checked", p)
		}
	}
}
