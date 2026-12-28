package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcp"
)

// TestDocsCLI_PrintsDocsHelpFile pins the CLI half of the single-source
// guarantee: `yorishiro-proxy docs <topic>` prints the on-disk file
// docs/help/<topic>.md byte for byte (runDocs adds one trailing newline, as
// fmt.Fprintln does for every document).
func TestDocsCLI_PrintsDocsHelpFile(t *testing.T) {
	topics := mcp.DocsIndex()
	if len(topics) == 0 {
		t.Fatal("mcp.DocsIndex() is empty")
	}
	for _, tp := range topics {
		t.Run(tp.Name, func(t *testing.T) {
			path := filepath.Join("..", "..", "docs", "help", tp.Name+".md")
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("help topic %q must live at %s: %v", tp.Name, path, err)
			}
			if got := runDocsOK(t, tp.Name); got != string(want)+"\n" {
				t.Errorf("docs %s output differs from %s (%d bytes vs %d+1)", tp.Name, path, len(got), len(want))
			}
		})
	}
}
