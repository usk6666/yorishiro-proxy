package main

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcp"
)

func mustSearch(t *testing.T, topic, term string) mcp.DocsSearchResult {
	t.Helper()
	res, err := mcp.DocsSearch(topic, term)
	if err != nil {
		t.Fatalf("mcp.DocsSearch(%q, %q): %v", topic, term, err)
	}
	return res
}

// TestRunDocs_SearchGrammar is T11 (with T10's shared-rendering oracle): every
// accepted spelling of --search prints the same hit list as the MCP tool.
func TestRunDocs_SearchGrammar(t *testing.T) {
	all := mcp.RenderDocsSearchHits(mustSearch(t, "", "blocked_by"))
	macro := mcp.RenderDocsSearchHits(mustSearch(t, "macro", "blocked_by"))
	if all == "" || macro == "" {
		t.Fatal("RenderDocsSearchHits returned nothing")
	}

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "flag with value", args: []string{"--search", "blocked_by"}, want: all},
		{name: "flag equals form", args: []string{"--search=blocked_by"}, want: all},
		{name: "topic then flag", args: []string{"macro", "--search", "blocked_by"}, want: macro},
		{name: "flag then topic", args: []string{"--search", "blocked_by", "macro"}, want: macro},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runDocsOK(t, tt.args...)
			if !strings.Contains(got, tt.want) {
				t.Errorf("runDocs(%q) does not contain the shared rendering\n--- got ---\n%s\n--- want contained ---\n%s",
					tt.args, got, tt.want)
			}
			if strings.Contains(got, "docs(") {
				t.Errorf("runDocs(%q) prints MCP call syntax to a CLI user:\n%s", tt.args, got)
			}
			if !strings.HasSuffix(got, "\n") {
				t.Errorf("runDocs(%q) output does not end with a newline", tt.args)
			}
		})
	}

	// A whitespace-only search is absent.
	if got := runDocsOK(t, "--search", "  "); got != renderDocsCLIIndex()+"\n" {
		t.Error("whitespace-only --search did not print the index")
	}
	wantDoc, _ := mcp.DocsDocument("macro")
	if got := runDocsOK(t, "macro", "--search", " "); got != wantDoc+"\n" {
		t.Error("whitespace-only --search with a topic did not print the document")
	}
}

// TestRunDocs_SearchHeadingsRoundTrip is the CLI half of T3: a hit's topic and
// heading can be passed straight to `yorishiro-proxy docs <topic> "<heading>"`.
func TestRunDocs_SearchHeadingsRoundTrip(t *testing.T) {
	for _, term := range []string{"blocked_by", "loop prevention"} {
		res := mustSearch(t, "", term)
		n := 0
		for _, h := range res.Hits {
			if h.Heading == "" {
				continue
			}
			n++
			body := runDocsOK(t, h.Topic, h.Heading)
			if !strings.Contains(strings.ToLower(body), strings.ToLower(term)) {
				t.Errorf("'docs %s %q' does not contain %q", h.Topic, h.Heading, term)
			}
		}
		if n == 0 {
			t.Errorf("no %q hit carried a heading", term)
		}
	}
}

// TestRunDocs_SearchWithSectionIsAnError is the CLI half of T6.
func TestRunDocs_SearchWithSectionIsAnError(t *testing.T) {
	for _, args := range [][]string{
		{"macro", "Parameters", "--search", "y"},
		{"--section", "Parameters", "--search", "y"},
		{"macro", "--section", "Parameters", "--search", "y"},
	} {
		err := runDocsErr(t, args...)
		for _, want := range []string{"--search", "cannot be combined"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("runDocs(%q) error %q does not contain %q", args, err, want)
			}
		}
		if strings.Contains(err.Error(), "requires a topic") {
			t.Errorf("runDocs(%q) reported the section-without-topic rule instead: %v", args, err)
		}
	}
}

// TestRunDocs_SearchZeroHits is the CLI half of T7.
func TestRunDocs_SearchZeroHits(t *testing.T) {
	const term = "zz-no-such-term-anywhere-zz"
	var buf bytes.Buffer
	if err := runDocs(&buf, []string{"--search", term}); err != nil {
		t.Fatalf("zero-hit search returned an error (non-zero exit): %v", err)
	}
	out := buf.String()
	for _, want := range []string{"0 matches", strconv.Quote(term), "yorishiro-proxy docs"} {
		if !strings.Contains(out, want) {
			t.Errorf("zero-hit output missing %q:\n%s", want, out)
		}
	}

	out = runDocsOK(t, "macro", "--search", term)
	if !strings.Contains(out, "yorishiro-proxy docs --search "+strconv.Quote(term)) {
		t.Errorf("zero-hit output with a topic does not suggest searching every topic:\n%s", out)
	}
}

// TestRunDocs_SearchUnknownTopic is the CLI half of T9.
func TestRunDocs_SearchUnknownTopic(t *testing.T) {
	err := runDocsErr(t, "macroz", "--search", "x")
	if !strings.Contains(err.Error(), `unknown docs topic "macroz"`) {
		t.Errorf("error does not name the bad topic: %v", err)
	}
}

// TestRunDocs_SearchWorksOffline extends the offline oracle (T18) to search.
func TestRunDocs_SearchWorksOffline(t *testing.T) {
	var buf bytes.Buffer
	if err := runDocs(&buf, []string{"--search", "blocked_by"}); err != nil {
		t.Fatalf("runDocs(--search) with no server running: %v", err)
	}
	if !strings.Contains(buf.String(), "blocked_by") {
		t.Fatalf("runDocs(--search blocked_by) printed no hit:\n%s", buf.String())
	}
}

// TestDocsSearch_Documented is the CLI part of T12.
func TestDocsSearch_Documented(t *testing.T) {
	var buf bytes.Buffer
	if err := runDocs(&buf, []string{"--help"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "--search") {
		t.Errorf("docs --help does not mention --search:\n%s", buf.String())
	}
	if !strings.Contains(clientToolHelp["docs"], "search=") {
		t.Errorf("clientToolHelp[docs] does not mention search=:\n%s", clientToolHelp["docs"])
	}
	if !strings.Contains(renderDocsCLIIndex(), "--search") {
		t.Error("the CLI index header does not mention --search")
	}
}
