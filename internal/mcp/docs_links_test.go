package mcp

// docs_links_test.go — USK-1101.
//
// Why this test exists: the documentation used to be a separate site that
// checked its own links at build time. It now lives in docs/ and is read on
// GitHub and, for docs/help, through the docs tool and the docs CLI. Nothing
// renders it as a whole any more, so a renamed heading or a moved page would
// leave a dead link that nobody notices until a reader follows it. These
// tests check every relative link in docs/**/*.md and in both READMEs:
//
//   - the target file exists, and an #anchor names a heading in it;
//   - a link inside docs/help stays inside docs/help, because a help topic is
//     read through docs(topic=...) where only another topic is reachable;
//   - the old documentation site URL is gone from the repository;
//   - every docs/**/*.md is reachable from docs/README.md.

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// docsRepoRoot is the repository root, relative to this package.
const docsRepoRoot = "../.."

// docsIndexFile is the table of contents every document must be reachable
// from, relative to the repository root.
const docsIndexFile = "docs/README.md"

// oldDocsSiteURL is the retired documentation site. It is built by
// concatenation so this file does not itself hold the string it forbids.
var oldDocsSiteURL = "usk6666.github.io/" + "yorishiro-proxy-docs"

// docsMarkdownLink matches an inline markdown link or image target: the part
// in parentheses after "](". The target ends at the first space (a title may
// follow) or the closing parenthesis.
var docsMarkdownLink = regexp.MustCompile(`\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)`)

// docsHTMLImage matches the src of an HTML <img> tag, which the READMEs use
// to size their logo and screenshot.
var docsHTMLImage = regexp.MustCompile(`<img\b[^>]*\bsrc="([^"]+)"`)

// docsInlineCode matches a backtick code span, so a link written as an
// example (docs/writing-guide.md shows `[macro](macro.md)`) is not checked.
var docsInlineCode = regexp.MustCompile("``.*?``|`[^`]*`")

// docsLink is one relative link found in a document.
type docsLink struct {
	from   string // repository-relative path of the linking document
	line   int    // 1-based line number
	target string // the link target as written
}

func (l docsLink) String() string {
	return fmt.Sprintf("%s:%d: link %q", l.from, l.line, l.target)
}

// extractDocsLinks returns every link target in doc outside fenced code
// blocks and inline code spans. from is recorded on each link.
func extractDocsLinks(from, doc string) []docsLink {
	var out []docsLink
	var fenceChar byte
	var fenceLen int
	for i, line := range strings.Split(doc, "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if c, n := docsFenceMarker(trimmed); n > 0 {
			switch {
			case fenceChar == 0:
				fenceChar, fenceLen = c, n
			case c == fenceChar && n >= fenceLen:
				fenceChar, fenceLen = 0, 0
			}
			continue
		}
		if fenceChar != 0 {
			continue
		}
		line = docsInlineCode.ReplaceAllString(line, "")
		for _, re := range []*regexp.Regexp{docsMarkdownLink, docsHTMLImage} {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				out = append(out, docsLink{from: from, line: i + 1, target: m[1]})
			}
		}
	}
	return out
}

// isExternalDocsLink reports whether target leaves the repository.
func isExternalDocsLink(target string) bool {
	lower := strings.ToLower(target)
	for _, p := range []string{"http://", "https://", "mailto:"} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// docsHeadingSlugs returns the GitHub anchor of every heading in doc.
// Repeated headings get GitHub's -1, -2 suffixes.
func docsHeadingSlugs(doc string) map[string]bool {
	slugs := make(map[string]bool)
	seen := make(map[string]int)
	for _, h := range scanDocsHeadings(strings.Split(doc, "\n")) {
		slug := slugifyDocsHeading(h.text)
		if n := seen[slug]; n > 0 {
			slugs[fmt.Sprintf("%s-%d", slug, n)] = true
		} else {
			slugs[slug] = true
		}
		seen[slug]++
	}
	return slugs
}

// docsLinkCorpus lists the documents whose links are checked, as
// repository-relative slash paths: docs/**/*.md and both READMEs.
func docsLinkCorpus(t *testing.T, root string) []string {
	t.Helper()
	files := []string{"README.md", "README-ja.md"}
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".md") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatalf("walk docs/: %v", err)
	}
	sort.Strings(files)
	return files
}

// docsLinkProblems checks every link of every file in files under root and
// returns one message per broken link. It also returns, for each file, the
// .md documents it links to (repository-relative), for the reachability
// check.
func docsLinkProblems(root string, files []string) (problems []string, edges map[string][]string) {
	edges = make(map[string][]string)
	slugCache := make(map[string]map[string]bool)
	slugsOf := func(rel string) (map[string]bool, error) {
		if s, ok := slugCache[rel]; ok {
			return s, nil
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		s := docsHeadingSlugs(string(data))
		slugCache[rel] = s
		return s, nil
	}

	for _, from := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(from)))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: cannot read: %v", from, err))
			continue
		}
		inHelp := strings.HasPrefix(from, "docs/help/")
		for _, l := range extractDocsLinks(from, string(data)) {
			if isExternalDocsLink(l.target) {
				continue
			}
			file, anchor, _ := strings.Cut(l.target, "#")
			if inHelp && (strings.Contains(file, "/") || (file != "" && !strings.HasSuffix(file, ".md"))) {
				problems = append(problems, fmt.Sprintf("%s: leaves docs/help; a help topic may link only to another topic as [name](name.md) or name.md#slug", l))
				continue
			}
			target := from
			if file != "" {
				target = path.Clean(path.Join(path.Dir(from), file))
				if target == ".." || strings.HasPrefix(target, "../") {
					problems = append(problems, fmt.Sprintf("%s: points outside the repository", l))
					continue
				}
				if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(target))); err != nil {
					problems = append(problems, fmt.Sprintf("%s: %s does not exist", l, target))
					continue
				}
			}
			if strings.HasSuffix(target, ".md") {
				if target != from {
					edges[from] = append(edges[from], target)
				}
				if anchor != "" {
					slugs, err := slugsOf(target)
					if err != nil {
						problems = append(problems, fmt.Sprintf("%s: cannot read %s: %v", l, target, err))
						continue
					}
					if !slugs[strings.ToLower(anchor)] {
						problems = append(problems, fmt.Sprintf("%s: no heading in %s has the anchor #%s", l, target, anchor))
					}
				}
			}
		}
	}
	return problems, edges
}

// docsUnreachable returns the docs/**/*.md files that cannot be reached by
// following links from start.
func docsUnreachable(files []string, edges map[string][]string, start string) []string {
	seen := map[string]bool{start: true}
	queue := []string{start}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, next := range edges[cur] {
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	var out []string
	for _, f := range files {
		if strings.HasPrefix(f, "docs/") && !seen[f] {
			out = append(out, f)
		}
	}
	return out
}

// TestDocsLinks_RelativeLinksResolve: every relative link in docs/ and the
// READMEs points at a file that exists and, with an anchor, at a heading in
// it; and no link in docs/help leaves docs/help.
func TestDocsLinks_RelativeLinksResolve(t *testing.T) {
	files := docsLinkCorpus(t, docsRepoRoot)
	problems, edges := docsLinkProblems(docsRepoRoot, files)
	for _, p := range problems {
		t.Error(p)
	}
	links := 0
	for _, e := range edges {
		links += len(e)
	}
	// Non-vacuity: the topics moved in from the former documentation site
	// alone link to each other well over 100 times.
	if links < 100 {
		t.Errorf("found %d links between documents, want >= 100 (is the link extractor still matching?)", links)
	}
}

// TestDocsLinks_EveryDocumentReachableFromIndex: docs/README.md is the
// table of contents, so every docs/**/*.md must be reachable from it.
func TestDocsLinks_EveryDocumentReachableFromIndex(t *testing.T) {
	if _, err := os.Stat(filepath.Join(docsRepoRoot, docsIndexFile)); err != nil {
		t.Fatalf("%s must exist as the documentation table of contents: %v", docsIndexFile, err)
	}
	files := docsLinkCorpus(t, docsRepoRoot)
	_, edges := docsLinkProblems(docsRepoRoot, files)
	for _, f := range docsUnreachable(files, edges, docsIndexFile) {
		t.Errorf("%s is not reachable by following links from %s; link it from the table of contents", f, docsIndexFile)
	}
}

// TestDocsLinks_NoOldSiteURL: the retired documentation site is not linked
// from anywhere in the repository.
func TestDocsLinks_NoOldSiteURL(t *testing.T) {
	scanned := 0
	err := filepath.WalkDir(docsRepoRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "dist", "worktrees":
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(p) {
		case ".md", ".go", ".yml", ".yaml", ".json", ".toml", ".ts", ".tsx", ".sh", ".txt":
		default:
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		scanned++
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, oldDocsSiteURL) {
				t.Errorf("%s:%d still points at the retired documentation site; point it at docs/README.md or `yorishiro-proxy docs` instead", p, i+1)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}
	if scanned < 100 {
		t.Errorf("scanned %d files, want >= 100 (is the repository root right?)", scanned)
	}
}

// TestDocsLinks_Controls pins the checker on a synthetic tree: each kind of
// broken link is reported, and links in code blocks and code spans are not
// read at all.
func TestDocsLinks_Controls(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("docs/README.md", "# Docs\n\n- [a](help/a.md)\n")
	write("docs/help/a.md", strings.Join([]string{
		"# a",
		"",
		"## Good heading",
		"",
		"## Good heading",
		"",
		"[ok](b.md) [ok anchor](b.md#section-one) [self](#good-heading) [dup](#good-heading-1)",
		"[missing file](nope.md)",
		"[missing anchor](b.md#no-such)",
		"[leaves help](../webui/x.md)",
		"[external](https://example.com/x.md)",
		"`[in code span](ignored.md)`",
		"```",
		"[in fence](ignored-too.md)",
		"```",
	}, "\n"))
	write("docs/help/b.md", "# b\n\n## Section one\n")
	write("docs/webui/x.md", "# x\n\n![shot](images/missing.png)\n")
	write("docs/orphan.md", "# orphan\n")

	files := []string{"docs/README.md", "docs/help/a.md", "docs/help/b.md", "docs/orphan.md", "docs/webui/x.md"}
	problems, edges := docsLinkProblems(root, files)
	joined := strings.Join(problems, "\n")

	for _, want := range []string{
		`"nope.md": docs/help/nope.md does not exist`,
		`"b.md#no-such": no heading in docs/help/b.md has the anchor #no-such`,
		`"../webui/x.md": leaves docs/help`,
		`"images/missing.png": docs/webui/images/missing.png does not exist`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems do not report %s\n--- problems ---\n%s", want, joined)
		}
	}
	for _, unwanted := range []string{"ignored", "example.com", `"b.md"`, "#section-one", "#good-heading"} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("problems report %q, which should pass or not be read\n--- problems ---\n%s", unwanted, joined)
		}
	}
	if len(problems) != 4 {
		t.Errorf("got %d problems, want 4\n%s", len(problems), joined)
	}

	unreachable := docsUnreachable(files, edges, "docs/README.md")
	if strings.Join(unreachable, ",") != "docs/orphan.md,docs/webui/x.md" {
		t.Errorf("unreachable = %v, want [docs/orphan.md docs/webui/x.md]", unreachable)
	}
}
