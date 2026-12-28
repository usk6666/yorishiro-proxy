package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// hermeticGo isolates the real `go list` from the caller's environment so the
// testdata modules are listed exactly as checked in.
func hermeticGo(t *testing.T) {
	t.Helper()
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOWORK", "off")
}

// T13: the real GoList reports Module / Dir / Standard for a module tree that
// needs no network (testdata/mod requires example.com/dep, replaced by
// ../dep).
func TestGoList_ParsesRealOutput(t *testing.T) {
	hermeticGo(t)
	dir, err := filepath.Abs(filepath.Join("testdata", "mod"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs, err := GoList(context.Background(), dir, "linux", "amd64")
	if err != nil {
		t.Fatalf("GoList: %v", err)
	}
	var dep, std, mainSeen bool
	for _, p := range pkgs {
		switch {
		case p.ImportPath == "example.com/dep":
			dep = p.Module != nil && p.Module.Path == "example.com/dep" &&
				p.Module.Replace != nil && filepath.Base(p.Module.Replace.Dir) == "dep" &&
				filepath.Base(p.Dir) == "dep"
		case p.ImportPath == "strings":
			std = p.Standard && p.Module == nil
		case p.Module != nil && p.Module.Main:
			mainSeen = true
		}
	}
	if !dep || !std || !mainSeen {
		t.Fatalf("dep=%v std=%v main=%v in %d packages, want all true", dep, std, mainSeen, len(pkgs))
	}

	goroot, version, err := GoEnv(context.Background(), dir)
	if err != nil || goroot == "" || !strings.HasPrefix(version, "go") {
		t.Fatalf("GoEnv = %q, %q, %v; want GOROOT and a go version", goroot, version, err)
	}

	inv, err := Collect(context.Background(), GoList, GoEnv, dir, Targets)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	files, err := Scan(inv)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var depLicense bool
	for _, f := range files {
		if f.Module == "example.com/dep" && f.Path == "LICENSE" {
			depLicense = true
		}
	}
	if !depLicense {
		t.Errorf("example.com/dep LICENSE not found in %d files", len(files))
	}
}

// T14: the checked-in licenses.txt matches what the shipped binary links
// today. This makes `make test` a license gate: a dependency change that adds
// or drops a module, or changes a license file's bytes, must update
// licenses.txt in the same change.
//
// Only the Go half is checked here (verifyGo), so this stays a gate where
// web/node_modules does not exist, as in CI's test job; the npm half has its
// own repository test (TestRun_RepositoryNpmTableMatches).
func TestRun_RepositoryTableMatches(t *testing.T) {
	var stderr strings.Builder
	if _, ok := verifyGo(context.Background(), GoList, GoEnv, "../..", tableData, &stderr); !ok {
		t.Fatalf("Go half of check on the repository failed\nstderr:\n%s", stderr.String())
	}
	inv, err := Collect(context.Background(), GoList, GoEnv, "../..", Targets)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if _, ok := inv.Modules["go.uber.org/goleak"]; ok {
		t.Errorf("test-only go.uber.org/goleak is in the shipped module set")
	}
	if _, ok := inv.Modules[stdModule]; !ok {
		t.Errorf("standard library missing from the inventory")
	}
}
