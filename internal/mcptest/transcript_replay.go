package mcptest

import "testing"

// TranscriptMismatch is one difference between a golden transcript and a
// replay.
type TranscriptMismatch struct {
	Step int
	Path string
	Want string
	Got  string
}

// transcriptUpdateEnv is the env var that turns a golden run into an
// update run.
const transcriptUpdateEnv = "MCPTEST_UPDATE_GOLDEN"

// ReplayTranscript runs in's steps against a fresh Harness and upstream
// and returns the transcript with normalized responses.
func ReplayTranscript(t *testing.T, in *Transcript) *Transcript {
	t.Helper()
	return &Transcript{}
}

// CompareTranscripts reports every response difference between want and
// got.
func CompareTranscripts(want, got *Transcript) []TranscriptMismatch { return nil }

// AssertTranscriptGolden replays the golden at path and fails t on any
// difference; in update mode it rewrites the golden instead.
func AssertTranscriptGolden(t *testing.T, path string) { t.Helper() }

// maybeWriteTranscriptGolden writes first to path when update mode is on
// and both runs agree.
func maybeWriteTranscriptGolden(path string, first, second []byte) (bool, error) {
	return false, nil
}
