package mcp

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// docsSearchOracle is the in-test reference for DocsSearch: a plain per-line
// case-folded contains over every embedded document, in index order. It is
// deliberately a different mechanism from the implementation (lower-casing
// both sides rather than a case-insensitive regexp) so the two cannot share a
// bug. Only ASCII terms are passed to it, where the two agree by definition.
func docsSearchOracle(t *testing.T, topic, term string) (total int, perTopic []DocsSearchTopicCount) {
	t.Helper()
	needle := strings.ToLower(term)
	for _, tp := range DocsIndex() {
		if topic != "" && tp.Name != topic {
			continue
		}
		doc, err := DocsDocument(tp.Name)
		if err != nil {
			t.Fatalf("DocsDocument(%q): %v", tp.Name, err)
		}
		n := 0
		for _, line := range strings.Split(doc, "\n") {
			if strings.Contains(strings.ToLower(line), needle) {
				n++
			}
		}
		if n > 0 {
			perTopic = append(perTopic, DocsSearchTopicCount{Topic: tp.Name, Count: n})
			total += n
		}
	}
	return total, perTopic
}

// renderedHitCount counts the hit entries in a rendered search result.
func renderedHitCount(rendered string) int {
	n := 0
	for _, line := range strings.Split(rendered, "\n") {
		if strings.HasPrefix(line, "- **") {
			n++
		}
	}
	return n
}

func mustDocsSearch(t *testing.T, topic, term string) DocsSearchResult {
	t.Helper()
	res, err := DocsSearch(topic, term)
	if err != nil {
		t.Fatalf("DocsSearch(%q, %q): %v", topic, term, err)
	}
	return res
}

// TestDocsSearch_CountsMatchOracle is T1: totals and per-topic counts equal
// an independent scan of the real corpus, the hit list is capped, and the
// per-topic counts are in index order.
func TestDocsSearch_CountsMatchOracle(t *testing.T) {
	const term = "blocked_by"
	wantTotal, wantPer := docsSearchOracle(t, "", term)
	if wantTotal <= docsSearchMaxHits {
		t.Fatalf("corpus precondition: %q has %d matching lines, need more than %d to exercise the cap",
			term, wantTotal, docsSearchMaxHits)
	}

	res := mustDocsSearch(t, "", term)
	if res.Total != wantTotal {
		t.Errorf("Total = %d, want %d", res.Total, wantTotal)
	}
	if len(res.Hits) != wantTotal {
		t.Errorf("len(Hits) = %d, want every hit (%d)", len(res.Hits), wantTotal)
	}
	if len(res.PerTopic) != len(wantPer) {
		t.Fatalf("PerTopic = %v, want %v", res.PerTopic, wantPer)
	}
	for i := range wantPer {
		if res.PerTopic[i] != wantPer[i] {
			t.Errorf("PerTopic[%d] = %v, want %v", i, res.PerTopic[i], wantPer[i])
		}
	}

	// Hits are in index order, then line order: the topic sequence of Hits
	// must follow PerTopic exactly.
	idx := 0
	for _, pc := range wantPer {
		for j := 0; j < pc.Count; j++ {
			if idx >= len(res.Hits) || res.Hits[idx].Topic != pc.Topic {
				t.Fatalf("Hits[%d] is not in index order (want topic %q)", idx, pc.Topic)
			}
			idx++
		}
	}

	rendered := RenderDocsSearchHits(res)
	if got := renderedHitCount(rendered); got != docsSearchMaxHits {
		t.Errorf("rendered %d hits, want the cap %d:\n%s", got, docsSearchMaxHits, rendered)
	}
	if !strings.Contains(rendered, strconv.Itoa(wantTotal)) {
		t.Errorf("rendered result does not state the total %d:\n%s", wantTotal, rendered)
	}
	for _, pc := range wantPer {
		if !strings.Contains(rendered, pc.Topic+" "+strconv.Itoa(pc.Count)) {
			t.Errorf("rendered result does not state per-topic count %q:\n%s",
				pc.Topic+" "+strconv.Itoa(pc.Count), rendered)
		}
	}
}

// TestDocsTool_SearchCountsMatchOracle is the MCP half of T1.
func TestDocsTool_SearchCountsMatchOracle(t *testing.T) {
	cs := setupResourceTestSession(t)
	text := callDocsOK(t, cs, map[string]any{"search": "blocked_by"})
	want := RenderDocsSearchHits(mustDocsSearch(t, "", "blocked_by"))
	if want == "" || !strings.Contains(text, want) {
		t.Errorf("docs(search=blocked_by) does not contain the shared rendering\n--- got ---\n%s\n--- want contained ---\n%s",
			text, want)
	}
	if got := renderedHitCount(text); got != docsSearchMaxHits {
		t.Errorf("docs(search=blocked_by) lists %d hits, want %d", got, docsSearchMaxHits)
	}
}

// TestDocsSearch_CaseInsensitiveAndLiteral is T2.
func TestDocsSearch_CaseInsensitiveAndLiteral(t *testing.T) {
	lower := mustDocsSearch(t, "", "blocked_by")
	upper := mustDocsSearch(t, "", "BLOCKED_BY")
	if lower.Total == 0 {
		t.Fatal("blocked_by matched nothing")
	}
	if upper.Total != lower.Total {
		t.Errorf("BLOCKED_BY Total = %d, blocked_by Total = %d; want equal", upper.Total, lower.Total)
	}

	// Regexp metacharacters are matched literally: no panic, and only lines
	// that contain the literal text are hits.
	for _, term := range []string{"(?", ".", "[", "a.b", `\d`, "*"} {
		t.Run(term, func(t *testing.T) {
			res := mustDocsSearch(t, "", term)
			wantTotal, _ := docsSearchOracle(t, "", term)
			if res.Total != wantTotal {
				t.Errorf("DocsSearch(%q) Total = %d, want literal-match count %d", term, res.Total, wantTotal)
			}
		})
	}
}

// TestDocsSearch_HeadingsRoundTripToSection is T3: every reported heading
// can be passed straight back to DocsSection, and that section contains the
// term.
func TestDocsSearch_HeadingsRoundTripToSection(t *testing.T) {
	for _, term := range []string{"blocked_by", "loop prevention", "section="} {
		res := mustDocsSearch(t, "", term)
		if res.Total == 0 {
			t.Fatalf("%q matched nothing", term)
		}
		withHeading := 0
		for _, h := range res.Hits {
			if h.Heading == "" {
				continue
			}
			withHeading++
			body, err := DocsSection(h.Topic, h.Heading)
			if err != nil {
				t.Errorf("DocsSection(%q, %q) for a %q hit: %v", h.Topic, h.Heading, term, err)
				continue
			}
			if !strings.Contains(strings.ToLower(body), strings.ToLower(term)) {
				t.Errorf("DocsSection(%q, %q) does not contain %q", h.Topic, h.Heading, term)
			}
		}
		if withHeading == 0 {
			t.Errorf("no %q hit carried a heading", term)
		}
	}
}

// TestDocsSearch_FenceCommentIsNotAHeading is T4: the nftables example in
// proxy_start.md has "# to it (loop prevention)." inside a code block.
func TestDocsSearch_FenceCommentIsNotAHeading(t *testing.T) {
	res := mustDocsSearch(t, "proxy_start", "loop prevention")
	found := false
	for _, h := range res.Hits {
		if strings.HasPrefix(h.Heading, "#") || strings.Contains(strings.ToLower(h.Heading), "loop prevention") {
			t.Errorf("hit attributed to a code-comment heading %q", h.Heading)
		}
		if strings.Contains(h.Snippet, "# to it (loop prevention).") {
			found = true
			if h.Heading != "nftables conventions (operator example)" {
				t.Errorf("code-block hit heading = %q, want %q", h.Heading, "nftables conventions (operator example)")
			}
		}
	}
	if !found {
		t.Errorf("no hit for the nftables comment line; hits: %+v", res.Hits)
	}
}

// TestDocsSearch_WithTopic is T5.
func TestDocsSearch_WithTopic(t *testing.T) {
	wantTotal, _ := docsSearchOracle(t, "macro", "blocked_by")
	if wantTotal == 0 {
		t.Fatal("corpus precondition: macro has no blocked_by line")
	}
	res := mustDocsSearch(t, "macro", "blocked_by")
	if res.Total != wantTotal {
		t.Errorf("Total = %d, want %d", res.Total, wantTotal)
	}
	for _, h := range res.Hits {
		if h.Topic != "macro" {
			t.Errorf("hit from topic %q, want only macro", h.Topic)
		}
	}

	cs := setupResourceTestSession(t)
	text := callDocsOK(t, cs, map[string]any{"topic": "macro", "search": "blocked_by"})
	if !strings.Contains(text, RenderDocsSearchHits(res)) {
		t.Errorf("docs(topic=macro, search=blocked_by) does not contain the shared rendering:\n%s", text)
	}
}

// TestDocsTool_SearchWithSectionIsAnError is T6 (MCP half).
func TestDocsTool_SearchWithSectionIsAnError(t *testing.T) {
	cs := setupResourceTestSession(t)
	for _, args := range []map[string]any{
		{"topic": "macro", "section": "Parameters", "search": "x"},
		{"section": "Parameters", "search": "x"},
	} {
		res := callDocs(t, cs, args)
		if !res.IsError {
			t.Errorf("docs(%v) succeeded, want an error", args)
			continue
		}
		msg := textContent(res)
		for _, want := range []string{"search", "section", "cannot be combined", "drop section"} {
			if !strings.Contains(msg, want) {
				t.Errorf("docs(%v) error missing %q: %s", args, want, msg)
			}
		}
		if strings.Contains(msg, "requires a topic") {
			t.Errorf("docs(%v) reported the section-without-topic rule instead: %s", args, msg)
		}
	}
}

// TestDocsTool_SearchZeroHits is T7 (MCP half).
func TestDocsTool_SearchZeroHits(t *testing.T) {
	const term = "zz-no-such-term-anywhere-zz"
	cs := setupResourceTestSession(t)

	res := callDocs(t, cs, map[string]any{"search": term})
	if res.IsError {
		t.Fatalf("zero-hit search returned an error: %s", textContent(res))
	}
	text := textContent(res)
	for _, want := range []string{"0 matches", strconv.Quote(term), "docs()"} {
		if !strings.Contains(text, want) {
			t.Errorf("zero-hit result missing %q:\n%s", want, text)
		}
	}

	text = callDocsOK(t, cs, map[string]any{"topic": "macro", "search": term})
	if !strings.Contains(text, `docs(search=`+strconv.Quote(term)+`)`) {
		t.Errorf("zero-hit result with a topic does not suggest searching every topic:\n%s", text)
	}
}

// TestDocsSearch_LongLineSnippet is T8.
func TestDocsSearch_LongLineSnippet(t *testing.T) {
	doc, err := DocsDocument("query")
	if err != nil {
		t.Fatal(err)
	}
	// Take the longest line of query.md and a short substring of it from the
	// middle that occurs exactly once in the document.
	var long string
	for _, line := range strings.Split(doc, "\n") {
		if len(line) > len(long) {
			long = line
		}
	}
	if len(long) < 4*docsSearchSnippetMaxBytes {
		t.Fatalf("corpus precondition: longest query.md line is only %d bytes", len(long))
	}
	var term string
	for off := len(long) / 2; off+16 < len(long); off++ {
		cand := long[off : off+16]
		if utf8.ValidString(cand) && strings.TrimSpace(cand) == cand &&
			strings.Count(strings.ToLower(doc), strings.ToLower(cand)) == 1 {
			term = cand
			break
		}
	}
	if term == "" {
		t.Fatal("could not derive a unique term from the long line")
	}

	res := mustDocsSearch(t, "query", term)
	if res.Total != 1 {
		t.Fatalf("Total = %d for unique term %q, want 1", res.Total, term)
	}
	snip := res.Hits[0].Snippet
	if max := docsSearchSnippetMaxBytes + 2*len(docsSearchEllipsis); len(snip) > max {
		t.Errorf("snippet is %d bytes, want at most %d: %q", len(snip), max, snip)
	}
	if !strings.Contains(snip, term) {
		t.Errorf("snippet %q does not contain %q", snip, term)
	}
	if !utf8.ValidString(snip) {
		t.Errorf("snippet is not valid UTF-8: %q", snip)
	}
	if !strings.HasPrefix(snip, docsSearchEllipsis) || !strings.HasSuffix(snip, docsSearchEllipsis) {
		t.Errorf("snippet cut on both sides is not marked with %q: %q", docsSearchEllipsis, snip)
	}

	// Short lines come back whole, after TrimSpace.
	short := map[string]bool{}
	for _, tp := range DocsIndex() {
		d, _ := DocsDocument(tp.Name)
		for _, line := range strings.Split(d, "\n") {
			tl := strings.TrimSpace(line)
			if len(tl) <= docsSearchSnippetMaxBytes {
				short[tp.Name+"\x00"+tl] = true
			}
		}
	}
	all := mustDocsSearch(t, "", "blocked_by")
	whole := 0
	for _, h := range all.Hits {
		if short[h.Topic+"\x00"+h.Snippet] {
			whole++
		} else if !strings.Contains(h.Snippet, docsSearchEllipsis) {
			t.Errorf("snippet is neither a whole short line nor marked as cut: %q", h.Snippet)
		}
	}
	if whole == 0 {
		t.Error("no blocked_by hit was returned as a whole short line")
	}
}

// TestDocsSearch_UnknownTopic is T9.
func TestDocsSearch_UnknownTopic(t *testing.T) {
	_, err := DocsSearch("macroz", "blocked_by")
	if err == nil {
		t.Fatal("DocsSearch(macroz) succeeded, want an error")
	}
	if !strings.Contains(err.Error(), `unknown docs topic "macroz"`) {
		t.Errorf("error does not name the bad topic: %v", err)
	}
	for _, tp := range DocsIndex() {
		if !strings.Contains(err.Error(), tp.Name) {
			t.Errorf("error does not list topic %q: %v", tp.Name, err)
		}
	}

	cs := setupResourceTestSession(t)
	res := callDocs(t, cs, map[string]any{"topic": "macroz", "search": "blocked_by"})
	if !res.IsError || !strings.Contains(textContent(res), `unknown docs topic "macroz"`) {
		t.Errorf("docs(topic=macroz, search=...) = %q (IsError=%v), want the unknown-topic error",
			textContent(res), res.IsError)
	}
}

// TestDocsBody_WhitespaceSearchFallsThrough checks decision 4: an empty or
// whitespace-only search is absent.
func TestDocsBody_WhitespaceSearchFallsThrough(t *testing.T) {
	got, err := docsBody("", "", "   ")
	if err != nil {
		t.Fatal(err)
	}
	if got != renderDocsIndex() {
		t.Error("whitespace-only search with no topic did not return the index")
	}
	full, _ := DocsDocument("proxy_stop")
	got, err = docsBody("proxy_stop", "", " \t")
	if err != nil {
		t.Fatal(err)
	}
	if got != full {
		t.Error("whitespace-only search with a topic did not return the whole document")
	}
}

// TestDocsSection_DocsTopicDocumentsSearch is part of T12.
func TestDocsSection_DocsTopicDocumentsSearch(t *testing.T) {
	// The heading follows the "### topic (string, optional)" pattern of the
	// other parameters (design decision 20); its slug is accepted too.
	body, err := DocsSection("docs", "search-string-optional")
	if err != nil {
		t.Fatalf("topic docs has no search section: %v", err)
	}
	if !strings.Contains(body, "section") {
		t.Errorf("search section does not explain the section rule:\n%s", body)
	}
	if !strings.Contains(renderDocsIndex(), "search=") {
		t.Error("the MCP index header does not mention search")
	}
}

// TestDocsSearch_InvalidUTF8TermIsAnError: the offline CLI passes os.Args
// straight through, so a term that is not valid UTF-8 must come back as an
// error rather than a panic from regexp compilation.
func TestDocsSearch_InvalidUTF8TermIsAnError(t *testing.T) {
	for _, term := range []string{"\xff", "ab\xc3", "\xed\xa0\x80"} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("DocsSearch(%q) panicked: %v", term, r)
				}
			}()
			if _, err := DocsSearch("", term); err == nil {
				t.Errorf("DocsSearch(%q) returned no error", term)
			}
		}()
	}
}

// TestDocsSearch_DuplicateHeadingHitIsMarked: section= resolves a heading
// shared by several sections to the first one, so a hit under a later
// duplicate must say so instead of pointing at a section that does not
// contain it. A hit under the first occurrence is not marked.
func TestDocsSearch_DuplicateHeadingHitIsMarked(t *testing.T) {
	const doc = "# T\n\n## Usage Examples\n\nalpha one\n\n## Other\n\n## usage examples\n\nalpha two\n"
	var hits []DocsSearchHit
	searchDocsDocument("synthetic", doc, regexpForDocsSearchTest(t, "alpha"), &hits)
	if len(hits) != 2 {
		t.Fatalf("hits = %+v, want 2", hits)
	}
	rendered := RenderDocsSearchHits(DocsSearchResult{Query: "alpha", Hits: hits, Total: len(hits)})
	var first, second string
	for _, line := range strings.Split(rendered, "\n") {
		if !strings.HasPrefix(line, "- **") {
			continue
		}
		if first == "" {
			first = line
		} else {
			second = line
		}
	}
	if strings.Contains(first, "shared by") {
		t.Errorf("hit under the first occurrence is marked: %q", first)
	}
	if !strings.Contains(second, "shared by 2 sections") {
		t.Errorf("hit under the later duplicate is not marked as shared by 2 sections: %q", second)
	}
	// The mark must name the escape hatch: the whole topic contains the hit.
	if !strings.Contains(second, `docs(topic="synthetic")`) {
		t.Errorf("duplicate-heading mark does not point at the whole topic: %q", second)
	}
}

func regexpForDocsSearchTest(t *testing.T, term string) *regexp.Regexp {
	t.Helper()
	return regexp.MustCompile("(?i)" + regexp.QuoteMeta(term))
}
