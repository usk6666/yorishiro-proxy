//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1023: the diverse upstream corpus (compressed bodies, chunked
// framing with and without trailers, Set-Cookie casing, header variance,
// redirects, 4xx/5xx and bodyless statuses; since USK-1453 also 1xx
// interim responses, close-delimited bodies, obs-fold, duplicate
// Content-Length, Transfer-Encoding beside Content-Length, HEAD and a
// chunked request) through the USK-1022
// differential oracle on the plain-HTTP forward proxy. Every case must
// hold (i)–(iv) byte-for-byte: the proxy relays, records and resends the
// upstream's real behavior without normalizing it.

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/config"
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
			if c.Skip != "" {
				t.Skip(c.Skip)
			}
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

// diffSpillMargin is how far the large-body cases go past the live
// body_spill_threshold.
const diffSpillMargin = 64 << 10

// diffLiveBodyLimits returns the running proxy's body_spill_threshold
// (config.DefaultBodySpillThreshold when unreported) and max_body_size
// from query(resource=config).
func diffLiveBodyLimits(t *testing.T, h *mcptest.Harness) (threshold, maxBody int64) {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{"resource": "config"})
	th, _ := res.Decoded["body_spill_threshold"].(float64)
	mb, _ := res.Decoded["max_body_size"].(float64)
	threshold = int64(th)
	if threshold <= 0 {
		threshold = config.DefaultBodySpillThreshold
	}
	if mb <= 0 {
		t.Fatalf("query(config) reports no max_body_size: %s", res.Text)
	}
	return threshold, int64(mb)
}

// diffWantOverThreshold fails the test unless n is past threshold and
// within maxBody, so a large-body case cannot silently shrink below what
// it claims to exercise.
func diffWantOverThreshold(t *testing.T, n int, threshold, maxBody int64) {
	t.Helper()
	if int64(n) <= threshold {
		t.Fatalf("body of %d bytes is not over body_spill_threshold %d", n, threshold)
	}
	if int64(n) > maxBody {
		t.Fatalf("body of %d bytes exceeds max_body_size %d", n, maxBody)
	}
}

// diffLargeBodyCallTimeout bounds each MCP tool call of the large-body
// tests: query(flow) and resend_http move a body past the 10 MiB spill
// threshold through JSON, which takes close to the default 30 s under -race.
const diffLargeBodyCallTimeout = 3 * time.Minute

// TestE2E_DifferentialHTTP1_BodyOverSpillThreshold_Streamed: in the
// default harness request and response bodies stream; a POST whose bodies
// are both past body_spill_threshold is relayed and recorded byte-for-byte.
func TestE2E_DifferentialHTTP1_BodyOverSpillThreshold_Streamed(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{ToolCallTimeout: diffLargeBodyCallTimeout})
	proxyAddr := diffStartForwardProxy(t, h)
	threshold, maxBody := diffLiveBodyLimits(t, h)
	n := int(threshold) + diffSpillMargin
	diffWantOverThreshold(t, n, threshold, maxBody)

	res := h.AssertDifferentialHTTP1(t, proxyAddr, mcptest.DifferentialHTTP1LargeBodySpec(n))
	assertDiffResultPopulated(t, res, true)
}

// pluginScriptFailOnWholeBody fails (a counted hook error that forwards the
// response unchanged) only when the hook sees the whole %d-byte body, so
// one hook_error fail-open proves the response was buffered whole.
const pluginScriptFailOnWholeBody = `
def on_response(msg, ctx):
    if len(msg["body"]) == %d:
        fail("whole body seen")

register_hook("http", "on_response", on_response, phase="pre_pipeline")
`

// TestE2E_DifferentialHTTP1_BodyOverSpillThreshold_BufferedSpill: an
// http on_response hook with plugin_max_body_size above the body makes the
// proxy buffer the whole response past body_spill_threshold (spilling it
// to disk) before relaying it; it is still relayed and recorded
// byte-for-byte. body_spill_threshold cannot be set from the harness
// config, so the default is assumed up front and checked after start.
func TestE2E_DifferentialHTTP1_BodyOverSpillThreshold_BufferedSpill(t *testing.T) {
	n := int(config.DefaultBodySpillThreshold) + diffSpillMargin
	scriptPath := writePluginScript(t, "fail_on_whole_body.star", fmt.Sprintf(pluginScriptFailOnWholeBody, n))
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{
		ConfigJSON: bodyLimitConfigJSON(t, map[string]any{
			"plugin_max_body_size": n + 1<<20,
			"plugins": []map[string]any{
				{"name": "fail_on_whole_body", "path": scriptPath},
			},
		}),
		ToolCallTimeout: diffLargeBodyCallTimeout,
	})
	proxyAddr := diffStartForwardProxy(t, h)
	threshold, maxBody := diffLiveBodyLimits(t, h)
	diffWantOverThreshold(t, n, threshold, maxBody)

	// resend_http skips the pre-pipeline plugin step, so only the proxy
	// leg reaches the hook.
	res := h.AssertDifferentialHTTP1(t, proxyAddr, mcptest.DifferentialHTTP1LargeBodySpec(n))
	assertDiffResultPopulated(t, res, true)
	// A body over plugin_max_body_size is also counted as fail-open (kind
	// body_too_large, hook not run), so the kind is what proves the hook
	// ran on the whole body.
	p := introspectFailOpen(t, h)
	byKind, _ := p["fail_open_by_kind"].(map[string]any)
	if p["fail_open_count"] != float64(1) || len(byKind) != 1 || byKind["hook_error"] != float64(1) {
		t.Errorf("fail_open_count = %v, fail_open_by_kind = %v, want exactly one hook_error: "+
			"the hook did not see the whole %d-byte response body", p["fail_open_count"], byKind, n)
	}
}

// TestE2E_DifferentialHTTP1_EOFDelimited_Buffered (USK-1470): the two
// close-delimited corpus cases with an http on_response hook that makes the
// proxy buffer the response whole before relaying it (the default harness
// streams it; DiverseUpstreamCorpus covers that path). The response is still
// relayed and recorded byte-for-byte, the client connection ends after it,
// and the hook saw the whole body.
func TestE2E_DifferentialHTTP1_EOFDelimited_Buffered(t *testing.T) {
	for _, name := range []string{"eof-delimited", "eof-delimited-connection-close"} {
		t.Run(name, func(t *testing.T) {
			var c *mcptest.DifferentialHTTP1Case
			for _, cc := range mcptest.DifferentialHTTP1Corpus() {
				if cc.Name == name {
					c = &cc
				}
			}
			if c == nil {
				t.Fatalf("corpus has no %q case", name)
			}
			i := bytes.Index(c.Response, []byte("\r\n\r\n"))
			if i < 0 {
				t.Fatalf("case %q response has no header terminator", name)
			}
			n := len(c.Response) - (i + 4)
			scriptPath := writePluginScript(t, "fail_on_whole_body.star", fmt.Sprintf(pluginScriptFailOnWholeBody, n))
			h := mcptest.StartHarness(t, mcptest.HarnessOptions{
				ConfigJSON: bodyLimitConfigJSON(t, map[string]any{
					"plugins": []map[string]any{
						{"name": "fail_on_whole_body", "path": scriptPath},
					},
				}),
			})
			proxyAddr := diffStartForwardProxy(t, h)

			res := h.AssertDifferentialHTTP1(t, proxyAddr, c.Spec())
			assertDiffResultPopulated(t, res, c.SkipResend == "")
			p := introspectFailOpen(t, h)
			byKind, _ := p["fail_open_by_kind"].(map[string]any)
			if p["fail_open_count"] != float64(1) || len(byKind) != 1 || byKind["hook_error"] != float64(1) {
				t.Errorf("fail_open_count = %v, fail_open_by_kind = %v, want exactly one hook_error: "+
					"the hook did not see the whole %d-byte close-delimited body", p["fail_open_count"], byKind, n)
			}
		})
	}
}
