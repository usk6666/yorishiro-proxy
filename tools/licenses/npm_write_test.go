package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// npmWriteTo runs `write` with a passing Go half and returns the listing.
func npmWriteTo(t *testing.T, dir string, npm NpmLister, table string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "THIRD_PARTY")
	code, _, stderr := runNpm(t, []string{"write", "-o", out}, dir, npm, table)
	if code != 0 {
		t.Fatalf("write exit = %d, want 0; stderr:\n%s", code, stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	return string(data)
}

// N10: write emits an npm section after the Go section, with each package's
// version and verbatim license text, the same bytes whatever order pnpm lists
// packages in, and no host path.
func TestRun_WriteNpmSection(t *testing.T) {
	dir, _, table := goodNpm(t)
	writePkg(t, dir, "zod", "4.3.6", map[string]string{"LICENSE": "zod license\n"})
	table += nrow("zod", "LICENSE", "MIT", "zod license\n")
	full := devListing(dir, nil, dep("vite", "8.0.0", dep("rolldown", "1.0.0")))
	fullRev := devListing(dir, nil, dep("vite", "8.0.0", dep("rolldown", "1.0.0")), dep("typescript", "5.8.3"))
	first := npmWriteTo(t, dir, fakeNpm(listing(dir, dep("react", "19.0.0"), dep("zod", "4.3.6")), full), table)
	second := npmWriteTo(t, dir, fakeNpm(listing(dir, dep("zod", "4.3.6"), dep("react", "19.0.0")), fullRev), table)
	if first != second {
		t.Fatalf("output differs with the listing order:\n--- first\n%s\n--- second\n%s", first, second)
	}
	for _, want := range []string{"npm:react 19.0.0\n", "npm:zod 4.3.6\n", "npm:vite 8.0.0\n", "npm:rolldown 1.0.0\n",
		mitText, "zod license\n", viteText, rolldownText, "--- LICENSE.md ---"} {
		if !strings.Contains(first, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	goAt, npmAt := strings.Index(first, "example.com/a v1.0.0"), strings.Index(first, "npm:react ")
	header := strings.Index(first, "npm packages")
	if goAt < 0 || header < goAt || npmAt < header {
		t.Errorf("want the Go section, then an npm section header, then npm entries (go=%d header=%d npm=%d)", goAt, header, npmAt)
	}
	if strings.Contains(first, dir) || strings.Contains(first, "registry.example") {
		t.Errorf("output contains a pnpm path or resolved URL")
	}
	if strings.Contains(first, "typescript") {
		t.Errorf("output lists typescript, a dev package that does not reach dist/")
	}
}

// N12: each table holds only its own kind of row, and a misplaced row is a
// parse error with its line number.
func TestParseTable_KindMismatch(t *testing.T) {
	h := strings.Repeat("a", 64)
	if _, err := ParseTable([]byte("# c\nnpm:react LICENSE MIT " + h + "\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("ParseTable with an npm: row: err = %v, want an error on line 2", err)
	}
	if _, err := ParseNpmTable([]byte("\n\nexample.com/a LICENSE MIT " + h + "\n")); err == nil ||
		!strings.Contains(err.Error(), "npm-licenses.txt line 3") {
		t.Errorf("ParseNpmTable with a Go row: err = %v, want an error on npm-licenses.txt line 3", err)
	}
	rows, err := ParseNpmTable([]byte("npm:@modelcontextprotocol/sdk LICENSE MIT " + h + "\n"))
	if err != nil || len(rows) != 1 || rows[0].Module != "npm:@modelcontextprotocol/sdk" {
		t.Errorf("ParseNpmTable valid row = %+v, %v", rows, err)
	}
}
