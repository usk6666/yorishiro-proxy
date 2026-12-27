package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	apacheText = "                                 Apache License\n                           Version 2.0, January 2004\n"
	noticeText = "Copyright 2014 gRPC authors.\n\nThis product includes software developed at\n"
)

func apacheFixture(t *testing.T) (Lister, Env, string) {
	t.Helper()
	ap := makeTree(t, map[string]string{"LICENSE": apacheText, "NOTICE.txt": noticeText})
	mt := makeTree(t, map[string]string{"LICENSE": mitText})
	goroot := makeTree(t, map[string]string{"LICENSE": "go license\n", "PATENTS": "go patents\n"})
	list := listerAll(
		modPkg("example.com/mit", "v0.3.0", mt, ""),
		modPkg("example.com/ap", "v1.2.3", ap, ""),
		Package{ImportPath: "fmt", Dir: filepath.Join(goroot, "src", "fmt"), Standard: true},
	)
	table := trow("example.com/ap", "LICENSE", "Apache-2.0", apacheText) +
		trow("example.com/ap", "NOTICE.txt", "-", noticeText) +
		trow("example.com/mit", "LICENSE", "MIT", mitText) +
		trow("std", "LICENSE", "BSD-3-Clause", "go license\n") +
		trow("std", "PATENTS", "-", "go patents\n")
	return list, fakeEnv(goroot, "go1.99.1"), table
}

func writeTo(t *testing.T, list Lister, env Env, table string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "THIRD_PARTY")
	code, _, stderr := runTool(t, []string{"write", "-o", out}, list, env, table)
	if code != 0 {
		t.Fatalf("write exit = %d, want 0; stderr:\n%s", code, stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	return string(data)
}

// T9: the listing carries each module's version and verbatim license text,
// including an Apache-2.0 module's NOTICE.
func TestRun_WriteContainsVersionsAndTexts(t *testing.T) {
	list, env, table := apacheFixture(t)
	got := writeTo(t, list, env, table)
	for _, want := range []string{
		"example.com/ap v1.2.3", "example.com/mit v0.3.0", "std go1.99.1",
		apacheText, noticeText, mitText, "go license\n", "go patents\n",
		"Apache-2.0", "--- NOTICE.txt ---",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Index(got, "example.com/ap ") > strings.Index(got, "example.com/mit ") {
		t.Errorf("modules not sorted by path")
	}
}

// T10: the same input always gives the same bytes, regardless of the order
// go list reports packages in, and no host path leaks into the output.
func TestRun_WriteIsDeterministic(t *testing.T) {
	list, env, table := apacheFixture(t)
	reversed := func(ctx2 context.Context, dir, goos, goarch string) ([]Package, error) {
		p, err := list(ctx2, dir, goos, goarch)
		for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
			p[i], p[j] = p[j], p[i]
		}
		return p, err
	}
	first := writeTo(t, list, env, table)
	second := writeTo(t, reversed, env, table)
	if first != second {
		t.Fatalf("output differs between runs:\n--- first\n%s\n--- second\n%s", first, second)
	}
	tmp := os.TempDir()
	if strings.Contains(first, tmp) {
		t.Errorf("output contains a temp path (%s)", tmp)
	}
}

// T11: write refuses when check fails and leaves no file behind; usage
// errors exit 2.
func TestRun_WriteRefusesOnCheckFailure(t *testing.T) {
	list, env, table := apacheFixture(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "THIRD_PARTY")
	code, _, stderr := runTool(t, []string{"write", "-o", out}, list, env, strings.SplitN(table, "\n", 2)[1])
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stderr:\n%s", code, stderr)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("output file exists after a failed check (stat err = %v)", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("leftover files in output dir: %v", entries)
	}
}

func TestRun_UsageErrors(t *testing.T) {
	list, env, table := apacheFixture(t)
	for _, args := range [][]string{
		nil, {"bogus"}, {"write"}, {"check", "extra"}, {"check", "-nope"}, {"write", "-o"},
	} {
		code, _, _ := runTool(t, args, list, env, table)
		if code != 2 {
			t.Errorf("run(%q) = %d, want 2", args, code)
		}
	}
}

// T12: table syntax errors are reported with their line.
func TestParseTable_Errors(t *testing.T) {
	h := strings.Repeat("a", 64)
	tests := []struct {
		name  string
		table string
		want  string
	}{
		{"too few fields", "example.com/a LICENSE MIT\n", "line 1"},
		{"too many fields", "example.com/a LICENSE MIT " + h + " x\n", "line 1"},
		{"duplicate row", "# c\nexample.com/a LICENSE MIT " + h + "\nexample.com/a LICENSE MIT " + h + "\n", "line 3"},
		{"dash mixed with ids", "example.com/a LICENSE MIT,- " + h + "\n", "line 1"},
		{"empty id", "example.com/a LICENSE MIT,,ISC " + h + "\n", "line 1"},
		{"short hash", "example.com/a LICENSE MIT abcd\n", "line 1"},
		{"non-hex hash", "example.com/a LICENSE MIT " + strings.Repeat("z", 64) + "\n", "line 1"},
		{"absolute path", "example.com/a /LICENSE MIT " + h + "\n", "line 1"},
		{"dotdot path", "example.com/a ../LICENSE MIT " + h + "\n", "line 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseTable([]byte(tt.table))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParseTable err = %v, want an error mentioning %q", err, tt.want)
			}
		})
	}
}

func TestParseTable_Valid(t *testing.T) {
	h := strings.Repeat("ab", 32)
	rows, err := ParseTable([]byte("# header\n\nexample.com/a LICENSE BSD-3-Clause,MIT " + h + "\nexample.com/a sub/PATENTS - " + h + "\n"))
	if err != nil {
		t.Fatalf("ParseTable: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want 2", rows)
	}
	if rows[0].Module != "example.com/a" || rows[0].Path != "LICENSE" || len(rows[0].IDs) != 2 || rows[0].SHA256 != h || rows[0].Line != 3 {
		t.Errorf("row 0 = %+v", rows[0])
	}
	if rows[1].IDs != nil || rows[1].Path != "sub/PATENTS" {
		t.Errorf("row 1 = %+v, want nil IDs for `-`", rows[1])
	}
}
