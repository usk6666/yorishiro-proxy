//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1026 (M49 P2): scripted MCP sessions replayed against golden
// transcripts. A change to the shape or content of a tool's output shows
// up as a diff against testdata/transcripts/<session>.json.
//
// Regenerate the goldens (each session runs twice; the file is written
// only if both runs agree):
//
//	MCPTEST_UPDATE_GOLDEN=1 make test-pkg PKG=./internal/mcptest/... TAGS=e2e RUN=TestE2E_Transcript

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

var transcriptSessions = []string{
	"capture_query_resend",
	"intercept_modify",
	"fuzz_path",
}

func transcriptPath(session string) string {
	return filepath.Join("testdata", "transcripts", session+".json")
}

func transcriptUpdating() bool { return os.Getenv("MCPTEST_UPDATE_GOLDEN") == "1" }

// requireTranscriptResponses fails when a step that records a response
// has none.
func requireTranscriptResponses(t *testing.T, label string, tr *mcptest.Transcript) {
	t.Helper()
	if len(tr.Steps) == 0 {
		t.Fatalf("%s: transcript has no steps", label)
	}
	for i, s := range tr.Steps {
		switch {
		case s.Kind == mcptest.TranscriptStepTool,
			s.Kind == mcptest.TranscriptStepAwaitProxyHTTP,
			s.Kind == mcptest.TranscriptStepProxyHTTP && s.Async == "":
			if len(s.Response) == 0 {
				t.Fatalf("%s: step %d (%s) has no recorded response; run with MCPTEST_UPDATE_GOLDEN=1", label, i, s.Kind)
			}
		}
	}
}

func loadTranscriptOrFatal(t *testing.T, session string) *mcptest.Transcript {
	t.Helper()
	tr, err := mcptest.LoadTranscript(transcriptPath(session))
	if err != nil {
		t.Fatalf("load %s: %v", session, err)
	}
	return tr
}

// T7: every session replays green against its golden.
func TestE2E_TranscriptGolden(t *testing.T) {
	for _, s := range transcriptSessions {
		t.Run(s, func(t *testing.T) {
			if !transcriptUpdating() {
				requireTranscriptResponses(t, transcriptPath(s), loadTranscriptOrFatal(t, s))
			}
			mcptest.AssertTranscriptGolden(t, transcriptPath(s))
		})
	}
}

// T8: two replays on fresh Harnesses normalize to byte-identical
// transcripts, so the normalization leaves nothing volatile behind.
func TestE2E_TranscriptReplayIsStable(t *testing.T) {
	if transcriptUpdating() {
		t.Skip("golden update run (MCPTEST_UPDATE_GOLDEN=1): replay comparisons are skipped while goldens are rewritten")
	}
	for _, s := range transcriptSessions {
		t.Run(s, func(t *testing.T) {
			in := loadTranscriptOrFatal(t, s)
			var outs [2][]byte
			for i := range outs {
				got := mcptest.ReplayTranscript(t, in)
				requireTranscriptResponses(t, "replay", got)
				b, err := mcptest.MarshalTranscript(got)
				if err != nil {
					t.Fatalf("marshal replay %d: %v", i, err)
				}
				outs[i] = b
			}
			if !bytes.Equal(outs[0], outs[1]) {
				t.Errorf("two replays of %s differ:\n--- first\n%s\n--- second\n%s", s, outs[0], outs[1])
			}
		})
	}
}

// T9: changing a request of the capture session (the proxied path, or a
// payload the request carries) changes the replayed output, and the
// comparison reports it.
func TestE2E_TranscriptDetectsChangedOutput(t *testing.T) {
	if transcriptUpdating() {
		t.Skip("golden update run (MCPTEST_UPDATE_GOLDEN=1): replay comparisons are skipped while goldens are rewritten")
	}
	const from, to = "/transcript/capture", "/transcript/perturbed"
	golden := loadTranscriptOrFatal(t, "capture_query_resend")
	requireTranscriptResponses(t, "golden", golden)

	raw, err := json.Marshal(golden)
	if err != nil {
		t.Fatalf("marshal golden: %v", err)
	}
	var perturbed mcptest.Transcript
	if err := json.Unmarshal(raw, &perturbed); err != nil {
		t.Fatalf("copy golden: %v", err)
	}
	changed := false
	for i, s := range perturbed.Steps {
		if s.Kind == mcptest.TranscriptStepProxyHTTP && strings.Contains(s.HTTP, from) {
			perturbed.Steps[i].HTTP = strings.ReplaceAll(s.HTTP, from, to)
			changed = true
		}
	}
	if !changed {
		t.Fatalf("golden has no proxy_http step requesting %s", from)
	}

	ms := mcptest.CompareTranscripts(golden, mcptest.ReplayTranscript(t, &perturbed))
	if len(ms) == 0 {
		t.Fatalf("replaying a perturbed request reported no mismatch")
	}
	found := false
	for _, m := range ms {
		if strings.Contains(m.Got, to) {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("no mismatch shows the perturbed path %s: %+v", to, ms)
	}
}
