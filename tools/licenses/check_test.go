package main

import (
	"strings"
	"testing"
)

// T1: a linked module with no row fails `check`, naming the module.
func TestRun_CheckFailsOnModuleMissingFromTable(t *testing.T) {
	a := makeTree(t, map[string]string{"LICENSE": mitText})
	b := makeTree(t, map[string]string{"LICENSE": mitText})
	list := listerAll(
		modPkg("example.com/a", "v1.0.0", a, ""),
		modPkg("example.com/b", "v1.0.0", b, ""),
	)
	table := trow("example.com/a", "LICENSE", "MIT", mitText)

	code, _, stderr := runTool(t, []string{"check"}, list, fakeEnv("", ""), table)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "example.com/b") {
		t.Errorf("stderr does not name example.com/b:\n%s", stderr)
	}
	if strings.Contains(stderr, "example.com/a:") {
		t.Errorf("stderr reports the listed module example.com/a:\n%s", stderr)
	}
}

// The happy path: every module and file listed, hashes match.
func TestRun_CheckPassesWhenTableMatches(t *testing.T) {
	a := makeTree(t, map[string]string{"LICENSE": mitText})
	list := listerAll(modPkg("example.com/a", "v1.0.0", a, ""))
	table := "# comment\n\n" + trow("example.com/a", "LICENSE", "MIT", mitText)

	code, stdout, stderr := runTool(t, []string{"check"}, list, fakeEnv("", ""), table)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr:\n%s", code, stderr)
	}
	if stdout == "" {
		t.Errorf("check printed no summary on success")
	}
}

// T2: an id outside the allowlist fails, naming module and id; every id of a
// comma list must be allowed.
func TestCheck_DisallowedLicenseFails(t *testing.T) {
	tests := []struct {
		name string
		ids  string
		bad  string
	}{
		{"single GPL", "GPL-3.0", "GPL-3.0"},
		{"GPL inside a list", "MIT,GPL-2.0-only", "GPL-2.0-only"},
		{"LGPL", "LGPL-2.1", "LGPL-2.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := makeTree(t, map[string]string{"LICENSE": mitText})
			list := listerAll(modPkg("example.com/a", "v1.0.0", a, ""))
			problems := checkProblems(t, list, fakeEnv("", ""), trow("example.com/a", "LICENSE", tt.ids, mitText))
			if !hasProblem(problems, "example.com/a", tt.bad) {
				t.Fatalf("problems %q do not name example.com/a and %s", problems, tt.bad)
			}
		})
	}
}

func TestCheck_AllowedLicensesPass(t *testing.T) {
	for _, id := range []string{"MIT", "MIT-0", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "MPL-2.0", "CC0-1.0", "0BSD"} {
		t.Run(id, func(t *testing.T) {
			a := makeTree(t, map[string]string{"LICENSE": mitText})
			list := listerAll(modPkg("example.com/a", "v1.0.0", a, ""))
			if p := checkProblems(t, list, fakeEnv("", ""), trow("example.com/a", "LICENSE", id, mitText)); len(p) != 0 {
				t.Fatalf("problems = %q, want none", p)
			}
		})
	}
}

// T3: a module with no license file at all, or only non-grant (`-`) files,
// has no license text.
func TestCheck_NoLicenseTextFails(t *testing.T) {
	t.Run("no license file", func(t *testing.T) {
		a := makeTree(t, map[string]string{"a.go": "package a\n"})
		list := listerAll(modPkg("example.com/a", "v1.0.0", a, ""))
		problems := checkProblems(t, list, fakeEnv("", ""), "")
		if !hasProblem(problems, "example.com/a", "no license text") {
			t.Fatalf("problems %q lack `example.com/a ... no license text`", problems)
		}
	})
	t.Run("only PATENTS", func(t *testing.T) {
		const patents = "Additional IP Rights Grant (Patents)\n"
		a := makeTree(t, map[string]string{"PATENTS": patents})
		list := listerAll(modPkg("example.com/a", "v1.0.0", a, ""))
		problems := checkProblems(t, list, fakeEnv("", ""), trow("example.com/a", "PATENTS", "-", patents))
		if !hasProblem(problems, "example.com/a", "no license text") {
			t.Fatalf("problems %q lack `example.com/a ... no license text`", problems)
		}
	})
}

// T4: a row for a module that is linked on no target is stale.
func TestCheck_StaleModuleRowFails(t *testing.T) {
	a := makeTree(t, map[string]string{"LICENSE": mitText})
	list := listerAll(modPkg("example.com/a", "v1.0.0", a, ""))
	table := trow("example.com/a", "LICENSE", "MIT", mitText) + trow("example.com/gone", "LICENSE", "MIT", mitText)
	problems := checkProblems(t, list, fakeEnv("", ""), table)
	if !hasProblem(problems, "example.com/gone", "not linked") {
		t.Fatalf("problems %q do not report example.com/gone as not linked", problems)
	}
	if hasProblem(problems, "example.com/a") {
		t.Errorf("problems %q report the in-use module example.com/a", problems)
	}
}

// T5: file-level drift — stale file row, unlisted license file, hash mismatch.
func TestCheck_FileDriftFails(t *testing.T) {
	a := makeTree(t, map[string]string{
		"LICENSE":     mitText,
		"sub/LICENSE": mitText,
		"sub/x.go":    "package sub\n",
	})
	list := listerAll(modPkg("example.com/a", "v1.0.0", a, "sub"))
	table := trow("example.com/a", "LICENSE", "MIT", "different text\n") +
		trow("example.com/a", "COPYING", "MIT", mitText)
	problems := checkProblems(t, list, fakeEnv("", ""), table)

	if !hasProblem(problems, "example.com/a", "LICENSE", "sha256", sum(mitText), sum("different text\n")) {
		t.Errorf("no hash-mismatch problem naming expected and actual sha256: %q", problems)
	}
	if !hasProblem(problems, "example.com/a", "COPYING", "not found") {
		t.Errorf("no stale-file-row problem for COPYING: %q", problems)
	}
	if !hasProblem(problems, "example.com/a", "sub/LICENSE", "no row") {
		t.Errorf("no unlisted-file problem for sub/LICENSE: %q", problems)
	}
}

// T6: the module set is the union over the five targets.
func TestCheck_TargetUnion(t *testing.T) {
	a := makeTree(t, map[string]string{"LICENSE": mitText})
	d := makeTree(t, map[string]string{"LICENSE": mitText})
	list := listerByGOOS(map[string][]Package{
		"linux":  {modPkg("example.com/a", "v1.0.0", a, "")},
		"darwin": {modPkg("example.com/a", "v1.0.0", a, ""), modPkg("example.com/darwinonly", "v0.1.0", d, "")},
	})
	full := trow("example.com/a", "LICENSE", "MIT", mitText) + trow("example.com/darwinonly", "LICENSE", "MIT", mitText)
	if p := checkProblems(t, list, fakeEnv("", ""), full); len(p) != 0 {
		t.Fatalf("darwin-only module flagged although listed: %q", p)
	}
	p := checkProblems(t, list, fakeEnv("", ""), trow("example.com/a", "LICENSE", "MIT", mitText))
	if !hasProblem(p, "example.com/darwinonly") {
		t.Fatalf("darwin-only module without a row not reported: %q", p)
	}
}

// Problems come out sorted, so the report is stable.
func TestCheck_ProblemsSorted(t *testing.T) {
	a := makeTree(t, map[string]string{"LICENSE": mitText})
	b := makeTree(t, map[string]string{"LICENSE": mitText})
	list := listerAll(modPkg("example.com/b", "v1", b, ""), modPkg("example.com/a", "v1", a, ""))
	p := checkProblems(t, list, fakeEnv("", ""), "")
	if len(p) < 2 {
		t.Fatalf("problems = %q, want at least one per module", p)
	}
	for i := 1; i < len(p); i++ {
		if p[i-1] > p[i] {
			t.Fatalf("problems not sorted: %q", p)
		}
	}
}
