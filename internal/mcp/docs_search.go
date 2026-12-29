package mcp

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// docsSearch*: the docs tool's body-text search (USK-1517).
//
// The index lists names, summaries and H2 headings only, so a word that lives
// only in a document's body (blocked_by, for instance) had no entrance. The
// search is a plain case-insensitive substring scan over the embedded corpus:
// no regexp syntax for the user, no ranking, no cached index — the corpus is
// a few thousand lines, compile-time bounded, and a scan per call is cheaper
// than keeping an index coherent. Both the MCP tool and the offline CLI call
// DocsSearch and RenderDocsSearchHits, so the hit list cannot differ between
// them; only the surrounding guidance is surface-specific.

// docsSearchMaxHits caps how many hits a rendered search result lists. Every
// hit is still collected and counted, so the total and the per-topic counts
// tell the caller how much was left out.
const docsSearchMaxHits = 20

// docsSearchSnippetMaxBytes is the longest matching line returned whole. A
// longer line (the corpus has single-paragraph lines over 5 KB) is cut down to
// the text around the first match, at most this many bytes plus the ellipsis
// markers.
const docsSearchSnippetMaxBytes = 160

// docsSearchSnippetContextBytes is how much text is kept on each side of the
// match in a cut snippet, reduced when the match itself is long so the window
// still fits in docsSearchSnippetMaxBytes.
const docsSearchSnippetContextBytes = 60

// docsSearchEllipsis marks a snippet end that was cut.
const docsSearchEllipsis = "…"

// DocsSearchHit is one matching line of a docs search.
type DocsSearchHit struct {
	// Topic is the document the line is in; a valid docs(topic=...) value.
	Topic string
	// Heading is the nearest preceding ## – #### heading, verbatim, so it can
	// be passed back as section=. Empty for a line before the first such
	// heading.
	Heading string
	// HeadingShared is how many addressable sections share Heading when the
	// hit sits under a later one of them, and 0 otherwise. section= resolves
	// a shared heading to the first section only, so such a hit is reachable
	// only through the whole topic.
	HeadingShared int
	// Snippet is the matching line with surrounding whitespace trimmed, or,
	// for a long line, the text around the first match with "…" marking each
	// cut end.
	Snippet string
}

// DocsSearchTopicCount is the number of hits in one topic.
type DocsSearchTopicCount struct {
	Topic string
	Count int
}

// DocsSearchResult is the outcome of DocsSearch.
type DocsSearchResult struct {
	// Query is the trimmed search term.
	Query string
	// Topic is the topic the search was limited to; empty for every topic.
	Topic string
	// Hits holds every hit, in index order and then line order. Renderers
	// list at most docsSearchMaxHits of them.
	Hits []DocsSearchHit
	// Total is len(Hits).
	Total int
	// PerTopic counts hits per topic, in index order, matched topics only.
	PerTopic []DocsSearchTopicCount
}

// Truncated reports whether the rendered result lists fewer hits than were
// found, i.e. whether a surface should suggest narrowing the search.
func (r DocsSearchResult) Truncated() bool {
	return r.Total > docsSearchMaxHits
}

// DocsSearch searches the body of every documentation topic — or only topic,
// when it is non-empty — for query, case-insensitively and literally. Each
// matching line is one hit; lines inside code blocks are searched too. An
// unknown topic yields the same error as DocsDocument.
//
// The caller is expected to have routed an empty query elsewhere; an empty
// query here matches nothing.
func DocsSearch(topic, query string) (DocsSearchResult, error) {
	topic = strings.TrimSpace(topic)
	query = strings.TrimSpace(query)
	res := DocsSearchResult{Query: query, Topic: topic}

	topics := docsRegistryOnce().order
	if topic != "" {
		// Validate up front so an unknown topic errors even when nothing
		// would have matched.
		if _, err := DocsDocument(topic); err != nil {
			return DocsSearchResult{}, err
		}
		topics = []string{topic}
	}
	if query == "" {
		return res, nil
	}
	// RE2 rejects invalid UTF-8 and QuoteMeta does not repair it. MCP input
	// is always valid (encoding/json replaces bad bytes), but the offline CLI
	// passes os.Args through verbatim.
	if !utf8.ValidString(query) {
		return DocsSearchResult{}, fmt.Errorf("docs search term %q is not valid UTF-8", query)
	}

	// QuoteMeta makes the term literal; (?i) folds case. Matching on the
	// original line keeps the returned byte offsets valid for that line,
	// which lower-casing both sides would not (some runes change length when
	// folded, e.g. U+212A KELVIN SIGN).
	re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(query))
	if err != nil {
		return DocsSearchResult{}, fmt.Errorf("docs search term %q: %w", query, err)
	}

	for _, name := range topics {
		doc, err := DocsDocument(name)
		if err != nil {
			return DocsSearchResult{}, err
		}
		n := searchDocsDocument(name, doc, re, &res.Hits)
		if n > 0 {
			res.PerTopic = append(res.PerTopic, DocsSearchTopicCount{Topic: name, Count: n})
		}
	}
	res.Total = len(res.Hits)
	return res, nil
}

// searchDocsDocument appends one hit per line of doc that re matches and
// returns how many it appended.
func searchDocsDocument(topic, doc string, re *regexp.Regexp, hits *[]DocsSearchHit) int {
	lines := strings.Split(doc, "\n")
	headings := scanDocsHeadings(lines)

	n := 0
	next := 0 // index into headings of the first heading not yet passed
	current := ""
	shared := 0
	for i, line := range lines {
		// scanDocsHeadings is fence-aware, so a "#" comment inside a code
		// block never becomes the current heading. A match on a heading
		// line itself takes that heading.
		for next < len(headings) && headings[next].start <= i {
			if h := headings[next]; h.level >= 2 && h.level <= docsOutlineMaxLevel {
				current = h.text
				shared = docsLaterDuplicateCount(headings, next)
			}
			next++
		}
		text := strings.TrimSpace(line)
		loc := re.FindStringIndex(text)
		if loc == nil {
			continue
		}
		*hits = append(*hits, DocsSearchHit{
			Topic:         topic,
			Heading:       current,
			HeadingShared: shared,
			Snippet:       docsSearchSnippet(text, loc[0], loc[1]),
		})
		n++
	}
	return n
}

// docsLaterDuplicateCount returns how many addressable (level >= 2) headings
// the selector headings[idx].text matches, when headings[idx] is not the first
// of them, and 0 otherwise. It uses the same matcher as extractDocsSection, so
// a non-zero count means section= with this heading returns another section.
func docsLaterDuplicateCount(headings []docsHeading, idx int) int {
	text := headings[idx].text
	selLower := strings.ToLower(strings.TrimSpace(text))
	selSlug := slugifyDocsHeading(text)
	count, later := 0, false
	for i, h := range headings {
		if h.level < 2 || !docsSelectorMatches(selLower, selSlug, h.text) {
			continue
		}
		if count == 0 && i != idx {
			later = true
		}
		count++
	}
	if !later {
		return 0
	}
	return count
}

// docsSearchSnippet returns line whole when it is short, or the window around
// line[start:end] otherwise, with its ends moved onto rune boundaries and
// marked with docsSearchEllipsis where text was cut.
func docsSearchSnippet(line string, start, end int) string {
	if len(line) <= docsSearchSnippetMaxBytes {
		return line
	}
	side := docsSearchSnippetContextBytes
	if room := (docsSearchSnippetMaxBytes - (end - start)) / 2; room < side {
		side = max(room, 0)
	}
	from := max(start-side, 0)
	to := min(end+side, len(line))
	// Shrink inwards onto rune starts so the window never splits a rune and
	// never grows past the budget.
	for from < start && !utf8.RuneStart(line[from]) {
		from++
	}
	for to > end && to < len(line) && !utf8.RuneStart(line[to]) {
		to--
	}

	var b strings.Builder
	if from > 0 {
		b.WriteString(docsSearchEllipsis)
	}
	b.WriteString(line[from:to])
	if to < len(line) {
		b.WriteString(docsSearchEllipsis)
	}
	return b.String()
}

// RenderDocsSearchHits formats a search result as markdown: the match count,
// at most docsSearchMaxHits hits, and — when hits were left out — the count
// per topic. It is shared verbatim by the MCP tool and the CLI; each surface
// appends only its own follow-up instructions.
func RenderDocsSearchHits(res DocsSearchResult) string {
	var b strings.Builder
	scope := "every topic"
	if res.Topic != "" {
		scope = fmt.Sprintf("topic %q", res.Topic)
	}
	noun := "matches"
	if res.Total == 1 {
		noun = "match"
	}
	fmt.Fprintf(&b, "# docs search\n\n%d %s for %q in %s", res.Total, noun, res.Query, scope)
	if res.Truncated() {
		fmt.Fprintf(&b, "; showing the first %d", docsSearchMaxHits)
	}
	b.WriteString(".\n")

	if res.Total == 0 {
		return b.String()
	}
	b.WriteString("\n")
	for i, h := range res.Hits {
		if i == docsSearchMaxHits {
			break
		}
		if h.Heading == "" {
			fmt.Fprintf(&b, "- **%s**\n", h.Topic)
		} else {
			fmt.Fprintf(&b, "- **%s** › %s", h.Topic, h.Heading)
			if h.HeadingShared > 0 {
				fmt.Fprintf(&b, " (heading shared by %d sections; section= returns the first, "+
					"so read docs(topic=%q) for this one)", h.HeadingShared, h.Topic)
			}
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "  > %s\n", h.Snippet)
	}

	if res.Truncated() {
		parts := make([]string, 0, len(res.PerTopic))
		for _, pc := range res.PerTopic {
			parts = append(parts, fmt.Sprintf("%s %d", pc.Topic, pc.Count))
		}
		fmt.Fprintf(&b, "\nMatches per topic: %s\n", strings.Join(parts, ", "))
	}
	return b.String()
}
