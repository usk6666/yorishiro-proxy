package pluginv2

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/docs/help"
)

// These tests check the plugin help topics in docs/help against the hook
// surface registered in surface.go. The help corpus is embedded into the
// binary (MCP resources and the offline `docs` subcommand), so a drift
// between the table and SurfaceEntries reaches users directly.

// pluginHelpTopics are the plugin help topics whose prose quotes the
// surface size.
var pluginHelpTopics = []string{
	"plugins.md",
	"plugin-writing.md",
	"plugin-hooks.md",
	"plugin-data.md",
	"plugin-examples.md",
}

func readPluginHelpTopic(t *testing.T, name string) string {
	t.Helper()
	b, err := help.FS.ReadFile(name)
	if err != nil {
		t.Fatalf("read help topic %s: %v", name, err)
	}
	return string(b)
}

// docSurfaceRow is one row of the plugin-hooks.md surface table.
type docSurfaceRow struct {
	line     int
	protocol string
	event    string
	phases   []string
	actions  []string
}

// parseSurfaceTable returns the rows of the first Markdown table after the
// "## The N-entry surface table" heading in plugin-hooks.md.
func parseSurfaceTable(t *testing.T, doc string) []docSurfaceRow {
	t.Helper()
	lines := strings.Split(doc, "\n")
	start := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "## ") && strings.Contains(l, "surface table") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatal("plugin-hooks.md: no \"## ... surface table\" heading")
	}

	var rows []docSurfaceRow
	inTable := false
	for i := start + 1; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		if strings.HasPrefix(l, "## ") {
			break
		}
		if !strings.HasPrefix(l, "|") {
			if inTable {
				break
			}
			continue
		}
		inTable = true
		cells := splitTableRow(l)
		if len(cells) < 4 {
			t.Fatalf("plugin-hooks.md:%d: table row has %d cells, want at least 4: %q", i+1, len(cells), l)
		}
		// Header row and the |---|---| separator.
		if cells[0] == "Protocol" || strings.Trim(cells[0], "-: ") == "" {
			continue
		}
		rows = append(rows, docSurfaceRow{
			line:     i + 1,
			protocol: stripCode(cells[0]),
			event:    stripCode(cells[1]),
			phases:   splitCodeList(cells[2]),
			actions:  splitCodeList(cells[3]),
		})
	}
	return rows
}

func splitTableRow(l string) []string {
	l = strings.TrimPrefix(strings.TrimSuffix(l, "|"), "|")
	parts := strings.Split(l, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func stripCode(s string) string {
	return strings.Trim(strings.TrimSpace(s), "`")
}

// parenthetical matches a trailing "(lifecycle)"-style note in a cell.
var parenthetical = regexp.MustCompile(`\s*\([^)]*\)`)

// splitCodeList turns "`a`, `b` (note)" into ["a", "b"].
func splitCodeList(cell string) []string {
	cell = parenthetical.ReplaceAllString(cell, "")
	var out []string
	for _, p := range strings.Split(cell, ",") {
		if p = stripCode(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func surfacePhaseNames(p PhaseSupport) []string {
	if p == PhaseSupportNone {
		return []string{string(PhaseNone)}
	}
	return []string{string(PhasePrePipeline), string(PhasePostPipeline)}
}

func surfaceActionNames(m ActionMask) []string {
	var out []string
	for _, a := range []Action{ActionContinue, ActionDrop, ActionRespond} {
		if m.Has(a) {
			out = append(out, a.String())
		}
	}
	return out
}

func TestPluginHooksDoc_TableMatchesSurface(t *testing.T) {
	rows := parseSurfaceTable(t, readPluginHelpTopic(t, "plugin-hooks.md"))

	want := map[string]SurfaceRow{}
	for _, r := range SurfaceEntries() {
		want[r.Protocol+"."+r.Event] = r
	}

	seen := map[string]bool{}
	for _, row := range rows {
		key := row.protocol + "." + row.event
		if seen[key] {
			t.Errorf("plugin-hooks.md:%d: (%s, %s) listed twice", row.line, row.protocol, row.event)
			continue
		}
		seen[key] = true
		entry, ok := want[key]
		if !ok {
			t.Errorf("plugin-hooks.md:%d: (%s, %s) is not in the hook surface", row.line, row.protocol, row.event)
			continue
		}
		if got, exp := strings.Join(row.phases, ", "), strings.Join(surfacePhaseNames(entry.Spec.Phases), ", "); got != exp {
			t.Errorf("plugin-hooks.md:%d: (%s, %s) phases = %q, surface has %q", row.line, row.protocol, row.event, got, exp)
		}
		if got, exp := strings.Join(row.actions, ", "), strings.Join(surfaceActionNames(entry.Spec.Actions), ", "); got != exp {
			t.Errorf("plugin-hooks.md:%d: (%s, %s) actions = %q, surface has %q", row.line, row.protocol, row.event, got, exp)
		}
	}
	for key := range want {
		if !seen[key] {
			t.Errorf("plugin-hooks.md: surface entry %s is missing from the table", key)
		}
	}
}

var numberWords = map[string]int{
	"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
	"seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
}

func parseDocCount(s string) (int, bool) {
	if n, err := strconv.Atoi(s); err == nil {
		return n, true
	}
	n, ok := numberWords[strings.ToLower(s)]
	return n, ok
}

var (
	// "17-entry surface", "17 rows"
	entryCountRe = regexp.MustCompile(`\b(\d+)[- ](?:entry|entries|rows)\b`)
	// "The seven lifecycle events", "7 lifecycle events"
	lifecycleCountRe = regexp.MustCompile(`(?i)\b(\w+) lifecycle events\b`)
)

func TestPluginHooksDoc_CountsMatchSurface(t *testing.T) {
	entries := SurfaceEntries()
	lifecycle := 0
	for _, r := range entries {
		if r.Spec.Phases == PhaseSupportNone {
			lifecycle++
		}
	}

	foundEntryCount, foundLifecycleCount := false, false
	for _, name := range pluginHelpTopics {
		for i, l := range strings.Split(readPluginHelpTopic(t, name), "\n") {
			for _, m := range entryCountRe.FindAllStringSubmatch(l, -1) {
				foundEntryCount = true
				if n, _ := strconv.Atoi(m[1]); n != len(entries) {
					t.Errorf("%s:%d: %q, but the hook surface has %d entries", name, i+1, m[0], len(entries))
				}
			}
			for _, m := range lifecycleCountRe.FindAllStringSubmatch(l, -1) {
				n, ok := parseDocCount(m[1])
				if !ok {
					continue // "The lifecycle events", "All lifecycle events", ...
				}
				foundLifecycleCount = true
				if n != lifecycle {
					t.Errorf("%s:%d: %q, but the hook surface has %d lifecycle events", name, i+1, m[0], lifecycle)
				}
			}
		}
	}
	if !foundEntryCount {
		t.Error("no plugin help topic states the hook surface size (\"N-entry\" / \"N rows\")")
	}
	if !foundLifecycleCount {
		t.Error("no plugin help topic states the number of lifecycle events")
	}
}
