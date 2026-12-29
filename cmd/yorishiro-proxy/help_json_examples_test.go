package main

// help_json_examples_test.go — USK-1099.
//
// Why this test exists: a help topic is added by dropping a Markdown file in
// docs/help and adding one helpResources entry. Its tool call examples — a
// ```json block whose first line is `// <tool>` (docs/writing-guide.md) —
// are what an agent copies into a tool call, but until now only the
// unmarked blocks of docs/help/intercept.md were checked against the server
// (TestHelpInterceptJSONExamples_AcceptedByLiveSchema). Every other example
// could go stale when a schema changed, and nothing caught it before an
// agent sent it and got a validation error back.
//
// The test walks the real registry (mcp.DocsIndex / mcp.DocsDocument), so a
// new topic is covered as soon as it is registered, and sends every marked
// example through newValidationSession: the live InputSchemas behind a noop
// handler, so only JSON Schema validation runs (required, types,
// additionalProperties) and nothing has side effects.
//
// Note on `params`: security, manage, intercept and macro declare their
// Params field without omitempty, so the schema marks params required and a
// read-only action needs `"params": {}`. Making params optional for those
// actions would be a server-side change and is out of scope here.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/usk6666/yorishiro-proxy/internal/mcp"
)

// helpNonCallMarkers lists `// <marker>` first lines that do not mark a tool
// call, with the reason. Blocks with these markers are skipped. A marker
// here that no document uses any more fails the test, so the list cannot
// rot.
var helpNonCallMarkers = map[string]string{
	// examples.md shows fragments of the config file passed with -config.
	// docs/writing-guide.md reserves `// <tool>` for tool calls; these keep
	// their `// config.json` label because they are not tool calls at all.
	"config.json": "config-file fragment, not a tool call",
	// proxy_start.md's anti-pattern section narrates a sequence of
	// JSON-RPC requests with inline comments; it is not parseable JSON.
	"Step": "narrative pseudo JSON-RPC sequence, not a single tool call",
}

// minHelpToolExamples is the non-vacuity floor: well below the 45 marked
// tool call examples the help has today, far above what a broken fence
// regex or marker parser would still find.
const minHelpToolExamples = 30

// helpJSONExample is one ```json block whose first line is a `//` comment.
type helpJSONExample struct {
	Topic  string
	Line   int    // 1-based line of the opening fence
	Marker string // first token after "//", trailing ":" trimmed
	Body   string // block without its first line
}

func (e helpJSONExample) String() string {
	return fmt.Sprintf("%s:%d (// %s)", e.Topic, e.Line, e.Marker)
}

// helpJSONExamples extracts every ```json block of doc whose first line
// starts with "//". Unmarked blocks are left alone.
func helpJSONExamples(topic, doc string) []helpJSONExample {
	var out []helpJSONExample
	for _, loc := range jsonFence.FindAllStringSubmatchIndex(doc, -1) {
		block := doc[loc[2]:loc[3]]
		first, body, _ := strings.Cut(block, "\n")
		rest, ok := strings.CutPrefix(strings.TrimSpace(first), "//")
		if !ok {
			continue
		}
		marker := ""
		if f := strings.Fields(rest); len(f) > 0 {
			marker = strings.TrimSuffix(f[0], ":")
		}
		out = append(out, helpJSONExample{
			Topic:  topic,
			Line:   strings.Count(doc[:loc[0]], "\n") + 1,
			Marker: marker,
			Body:   body,
		})
	}
	return out
}

// checkHelpToolExample reports why the server would not accept ex as a call
// of the tool its marker names, or "" when it would. tools is the set of
// tool names in the live tools/list.
func checkHelpToolExample(ctx context.Context, session *gomcp.ClientSession, tools map[string]bool, ex helpJSONExample) string {
	if !tools[ex.Marker] {
		return fmt.Sprintf("marker %q is neither a tool in tools/list nor listed in helpNonCallMarkers", ex.Marker)
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(ex.Body), &args); err != nil {
		return fmt.Sprintf("body is not a single JSON object (only the first line may be a comment): %v\n%s", err, ex.Body)
	}
	res, err := session.CallTool(ctx, &gomcp.CallToolParams{Name: ex.Marker, Arguments: args})
	if err != nil {
		return fmt.Sprintf("server rejects the example: %v\n%s", err, ex.Body)
	}
	if res.IsError {
		return fmt.Sprintf("server reports an error for the example\n%s", ex.Body)
	}
	return ""
}

// liveToolNames returns the names in the validation session's tools/list.
func liveToolNames(ctx context.Context, t *testing.T, session *gomcp.ClientSession) map[string]bool {
	t.Helper()
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	names := make(map[string]bool, len(list.Tools))
	for _, tool := range list.Tools {
		names[tool.Name] = true
	}
	return names
}

// TestHelpToolJSONExamples_AcceptedByLiveSchema: every `// <tool>` example in
// every registered help topic must pass that tool's live InputSchema.
func TestHelpToolJSONExamples_AcceptedByLiveSchema(t *testing.T) {
	ctx, session := newValidationSession(t)
	tools := liveToolNames(ctx, t, session)

	checked := 0
	seenNonCall := make(map[string]bool)
	for _, topic := range mcp.DocsIndex() {
		doc, err := mcp.DocsDocument(topic.Name)
		if err != nil {
			t.Fatalf("DocsDocument(%q): %v", topic.Name, err)
		}
		for _, ex := range helpJSONExamples(topic.Name, doc) {
			if _, ok := helpNonCallMarkers[ex.Marker]; ok {
				seenNonCall[ex.Marker] = true
				continue
			}
			checked++
			if why := checkHelpToolExample(ctx, session, tools, ex); why != "" {
				t.Errorf("%s: %s", ex, why)
			}
		}
	}

	if checked < minHelpToolExamples {
		t.Errorf("checked %d `// <tool>` JSON examples across the help, want >= %d (is the fence regex or marker parsing still matching?)", checked, minHelpToolExamples)
	}
	var stale []string
	for marker := range helpNonCallMarkers {
		if !seenNonCall[marker] {
			stale = append(stale, marker)
		}
	}
	sort.Strings(stale)
	for _, marker := range stale {
		t.Errorf("helpNonCallMarkers lists %q, but no help document uses it any more; remove the entry", marker)
	}
}

// TestHelpToolJSONExamples_Controls pins the extractor and the checker with a
// synthetic document: examples the server would reject, an unknown marker
// and a non-JSON body are flagged; a valid call is not; unmarked blocks are
// not extracted.
func TestHelpToolJSONExamples_Controls(t *testing.T) {
	ctx, session := newValidationSession(t)
	tools := liveToolNames(ctx, t, session)

	doc := strings.Join([]string{
		"# Fixture",
		"",
		"```json",
		"// query",
		`{"resource": "flows"}`,
		"```",
		"",
		"```json",
		"// query",
		`{"resource": "flows", "bogus_field": 1}`,
		"```",
		"",
		"```json",
		"// security",
		`{"action": "get_safety_filter"}`,
		"```",
		"",
		"```json",
		"// no_such_tool",
		`{"x": 1}`,
		"```",
		"",
		"```json",
		"// query",
		`{"resource": "config"}`,
		"// → trailing response note",
		"```",
		"",
		"```json",
		"// security:",
		`{"action": "get_safety_filter", "params": {}}`,
		"```",
		"",
		"```json",
		`{"resource": "unmarked, not extracted"}`,
		"```",
	}, "\n")

	exs := helpJSONExamples("fixture", doc)
	var got []string
	for _, ex := range exs {
		got = append(got, fmt.Sprintf("%d:%s", ex.Line, ex.Marker))
	}
	if g, w := strings.Join(got, " "), "3:query 8:query 13:security 18:no_such_tool 23:query 29:security"; g != w {
		t.Fatalf("helpJSONExamples = %q, want %q", g, w)
	}

	wantFlagged := []bool{false, true, true, true, true, false}
	for i, ex := range exs {
		why := checkHelpToolExample(ctx, session, tools, ex)
		if flagged := why != ""; flagged != wantFlagged[i] {
			t.Errorf("%s: flagged = %v (%q), want %v", ex, flagged, why, wantFlagged[i])
		}
	}

	if len(helpJSONExamples("fixture", "no fences here")) != 0 {
		t.Error("a document without fences yielded examples")
	}
}
