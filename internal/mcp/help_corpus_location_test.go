package mcp

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// helpCorpusDir is the on-disk home of the help corpus, relative to this
// package. docs/help/<topic>.md is the single source the docs CLI, the MCP
// docs tool, the MCP help resources and GitHub all read.
const helpCorpusDir = "../../docs/help"

// TestHelpCorpus_ServedFromDocsHelp pins where the help corpus lives: every
// registered topic is the on-disk file docs/help/<topic>.md, and that file's
// bytes are exactly what DocsDocument, the MCP docs tool and resources/read
// return. Editing one file under docs/help therefore changes every surface.
func TestHelpCorpus_ServedFromDocsHelp(t *testing.T) {
	cs := setupResourceTestSession(t)

	for _, rd := range helpResources {
		t.Run(rd.topic, func(t *testing.T) {
			path := filepath.Join(helpCorpusDir, rd.topic+".md")
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("help topic %q must live at %s: %v", rd.topic, path, err)
			}

			doc, err := DocsDocument(rd.topic)
			if err != nil {
				t.Fatalf("DocsDocument(%q): %v", rd.topic, err)
			}
			if doc != string(want) {
				t.Errorf("DocsDocument(%q) differs from %s (%d bytes vs %d)", rd.topic, path, len(doc), len(want))
			}

			if got := callDocsOK(t, cs, map[string]any{"topic": rd.topic}); got != string(want) {
				t.Errorf("docs tool topic=%q differs from %s (%d bytes vs %d)", rd.topic, path, len(got), len(want))
			}

			res, err := cs.ReadResource(context.Background(), &gomcp.ReadResourceParams{URI: rd.uri})
			if err != nil {
				t.Fatalf("ReadResource(%s): %v", rd.uri, err)
			}
			if len(res.Contents) != 1 || res.Contents[0].Text != string(want) {
				t.Errorf("resources/read %s differs from %s", rd.uri, path)
			}
		})
	}
}

// TestHelpCorpus_NoCopyLeftInPackage guards against the corpus drifting back
// into a second copy: this package's old resources/ directory must not
// exist, and docs/help holds exactly one *.md per registered topic.
func TestHelpCorpus_NoCopyLeftInPackage(t *testing.T) {
	if _, err := os.Stat("resources"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the old resources/ directory under internal/mcp must not exist (the corpus lives in docs/help): stat err = %v", err)
	}

	matches, err := filepath.Glob(filepath.Join(helpCorpusDir, "*.md"))
	if err != nil {
		t.Fatalf("glob %s: %v", helpCorpusDir, err)
	}
	if len(matches) != len(helpResources) {
		t.Errorf("%s holds %d *.md files, helpResources has %d entries", helpCorpusDir, len(matches), len(helpResources))
	}
}
