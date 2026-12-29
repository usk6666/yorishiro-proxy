package mcp

// docsSearchMaxHits caps how many hits a rendered search result lists.
const docsSearchMaxHits = 20

// docsSearchSnippetMaxBytes is the length above which a matching line is cut
// down to the text around the match.
const docsSearchSnippetMaxBytes = 160

// docsSearchEllipsis marks a snippet end that was cut.
const docsSearchEllipsis = "…"

// DocsSearchHit is one matching line of a docs search.
type DocsSearchHit struct {
	Topic   string
	Heading string
	Snippet string
}

// DocsSearchTopicCount is the number of hits in one topic.
type DocsSearchTopicCount struct {
	Topic string
	Count int
}

// DocsSearchResult is the outcome of DocsSearch.
type DocsSearchResult struct {
	Query    string
	Topic    string
	Hits     []DocsSearchHit
	Total    int
	PerTopic []DocsSearchTopicCount
}

// DocsSearch is not implemented yet.
func DocsSearch(topic, query string) (DocsSearchResult, error) {
	return DocsSearchResult{}, nil
}

// RenderDocsSearchHits is not implemented yet.
func RenderDocsSearchHits(res DocsSearchResult) string {
	return ""
}
