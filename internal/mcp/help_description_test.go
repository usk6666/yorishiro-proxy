package mcp

// help_description_test.go — USK-1099.
//
// Why this test exists: the description in helpResources is all an agent
// sees (in the docs() index and in resources/list) when it decides whether
// to open a topic. A topic is added by dropping a Markdown file in
// docs/help and adding one helpResources entry; TestResourceDefinitions_*
// checks that the entry and the file line up, and
// TestDocsTool_IndexListsEveryTopic only checks that the description is not
// empty. Nothing else looks at what the description says, so a one-word
// description, or one that names the subject instead of the reader's
// symptoms, would ship unnoticed. These tests enforce the machine-checkable
// part of the format fixed in docs/writing-guide.md:
//
//	<what it is>. Use when <symptom>, <symptom>.

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

// descriptionGuideRef is appended to every problem so a failing run points
// at the rule, not only at the symptom.
const descriptionGuideRef = `see docs/writing-guide.md "The description: symptoms, not subject"`

// descriptionUseWhen is the format marker that starts the second sentence.
const descriptionUseWhen = ". Use when "

// minDescriptionRunes is the shortest description accepted. The shortest
// real one is about 170 runes; a first sentence plus a "Use when" clause
// naming a single short situation cannot reasonably be shorter than this.
const minDescriptionRunes = 60

// descriptionProblems returns one message per helpResources-style entry
// whose description breaks the format. Each message names the topic, the
// description, the rule it breaks and docs/writing-guide.md.
func descriptionProblems(defs []resourceDef) []string {
	var out []string
	for _, d := range defs {
		for _, rule := range descriptionRuleViolations(d.description) {
			out = append(out, fmt.Sprintf("topic %q: description %q: %s; %s", d.topic, d.description, rule, descriptionGuideRef))
		}
	}
	return out
}

// descriptionRuleViolations lists the rules one description breaks.
func descriptionRuleViolations(desc string) []string {
	d := strings.TrimSpace(desc)
	if d == "" {
		return []string{"is empty"}
	}
	var out []string
	if n := utf8.RuneCountInString(d); n < minDescriptionRunes {
		out = append(out, fmt.Sprintf("is %d characters, want >= %d", n, minDescriptionRunes))
	}
	if !strings.HasSuffix(d, ".") {
		out = append(out, `does not end with "."`)
	}
	i := strings.Index(d, descriptionUseWhen)
	if i < 0 {
		out = append(out, `has no "<what it is>. Use when ..." sentence (the "Use when" marker must start the second sentence)`)
		return out
	}
	first := d[:i]
	switch {
	case strings.TrimSpace(first) == "":
		out = append(out, `has no "<what it is>" sentence before "Use when"`)
	case strings.Contains(first, ". "):
		out = append(out, `has more than one sentence before "Use when"; the first sentence names what the topic is`)
	}
	if clause := strings.TrimSuffix(d[i+len(descriptionUseWhen):], "."); strings.TrimSpace(clause) == "" {
		out = append(out, `has an empty "Use when" clause`)
	}
	return out
}

// TestHelpResources_DescriptionFormat runs the format check over the real
// registry, so a new helpResources entry is checked as soon as it is added.
func TestHelpResources_DescriptionFormat(t *testing.T) {
	if len(helpResources) == 0 {
		t.Fatal("helpResources is empty")
	}
	for _, p := range descriptionProblems(helpResources) {
		t.Error(p)
	}
}

// TestHelpResources_DescriptionFormat_Controls pins the check in both
// directions: synthetic entries appended to a copy of the real registry are
// each flagged (with the guide path in the message), and conforming
// descriptions — including a real one verbatim — are not.
func TestHelpResources_DescriptionFormat_Controls(t *testing.T) {
	realEntry := helpResources[0]

	bad := []struct {
		name string
		desc string
		rule string // substring of the expected violation
	}{
		{"empty", "", "is empty"},
		{"blank", "   ", "is empty"},
		{"one word", "Docs.", "Use when"},
		{"subject only", "Documentation for the proxy_stop tool, its parameters, and its return values in detail.", `"Use when"`},
		{"use when without first sentence", "Use when the proxy will not start, or the port is already taken by another process.", `"Use when"`},
		{"two sentences before use when", "Stops the proxy. Covers listeners. Use when the port stays bound after shutdown, or a listener lingers.", "more than one sentence"},
		{"too short", "Stop it. Use when stuck.", "characters"},
		{"no final period", "Stopping listeners and the proxy. Use when the port stays bound after shutdown, or a listener lingers", `end with "."`},
		{"empty use when clause", "Stopping listeners and the proxy and every running listener at once. Use when .", "empty"},
	}

	for _, tc := range bad {
		t.Run("flags/"+tc.name, func(t *testing.T) {
			defs := append(append([]resourceDef(nil), helpResources...), resourceDef{topic: "synthetic", description: tc.desc})
			problems := descriptionProblems(defs)
			if len(problems) == 0 {
				t.Fatalf("description %q was not flagged", tc.desc)
			}
			for _, p := range problems {
				if !strings.Contains(p, `"synthetic"`) {
					t.Errorf("a real entry was flagged: %s", p)
					continue
				}
				if !strings.Contains(p, "docs/writing-guide.md") {
					t.Errorf("problem does not name docs/writing-guide.md: %s", p)
				}
			}
			if !strings.Contains(strings.Join(problems, "\n"), tc.rule) {
				t.Errorf("problems %q do not mention %q", problems, tc.rule)
			}
		})
	}

	good := []string{
		realEntry.description,
		"Stopping the proxy and its listeners. Use when the port stays bound after shutdown.",
		"Stopping the proxy and its listeners. Use when the port stays bound after shutdown, or a listener lingers.",
		"  Stopping the proxy (all listeners at once). Use when the port stays bound after shutdown, or a listener lingers.  ",
	}
	for i, desc := range good {
		t.Run(fmt.Sprintf("accepts/%d", i), func(t *testing.T) {
			defs := []resourceDef{{topic: "synthetic", description: desc}}
			if problems := descriptionProblems(defs); len(problems) != 0 {
				t.Errorf("conforming description was flagged: %q", problems)
			}
		})
	}
}
