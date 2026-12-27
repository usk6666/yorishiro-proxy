package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func scanPaths(t *testing.T, list Lister, env Env) map[string][]string {
	t.Helper()
	inv, err := Collect(context.Background(), list, env, ".", Targets)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	files, err := Scan(inv)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	out := map[string][]string{}
	for _, f := range files {
		out[f.Module] = append(out[f.Module], f.Path)
	}
	for _, v := range out {
		sort.Strings(v)
	}
	return out
}

// T7: license files are found in each linked package dir and its ancestors up
// to the module root, but not in unlinked sibling dirs.
func TestScan_WalksLinkedDirsUpToModuleRoot(t *testing.T) {
	a := makeTree(t, map[string]string{
		"LICENSE":           mitText,
		"a/LICENSE.txt":     mitText,
		"a/deep/x.go":       "package deep\n",
		"a/deep/NOTICE":     "notice\n",
		"b/LICENSE":         mitText,
		"AUTHORS":           "someone\n",
		"CONTRIBUTORS":      "someone\n",
		"copyright_test.go": "package a\n",
		"COPYING-docs.md":   "text\n",
		"license-check.go":  "package a\n",
	})
	list := listerAll(modPkg("example.com/a", "v1.0.0", a, "a/deep"))
	got := scanPaths(t, list, fakeEnv("", ""))["example.com/a"]
	want := []string{"COPYING-docs.md", "LICENSE", "a/LICENSE.txt", "a/deep/NOTICE"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scanned = %q, want %q", got, want)
	}
}

func TestIsLicenseName(t *testing.T) {
	tests := map[string]bool{
		"LICENSE": true, "license": true, "LICENCE": true, "LICENSE.md": true,
		"LICENSE-3RD-PARTY.md": true, "LICENSE_GO": true, "COPYING": true, "COPYRIGHT": true,
		"NOTICE.txt": true, "PATENTS": true, "UNLICENSE": true,
		"AUTHORS": false, "CONTRIBUTORS": false, "CONTRIBUTORS_GUIDE.md": false,
		"copyright_test.go": false, "license.go": false, "LICENSES": false, "licenses.txt": false,
		"README": false,
		// A prefix before LICENSE / COPYING, after a separator (plural allowed).
		"SQLITE-LICENSE": true, "GO-LICENSE": true, "GPL-LICENSE": true, "foo.LICENSE": true,
		"THIRD_PARTY_LICENSES": true, "third_party_licenses.txt": true, "GPL-LICENCE.md": true,
		"gnu_copying": true, "x-license_test.go": false,
		"MYLICENSE": false, "sublicense": false, "x-licenser": false, "-LICENSE": false,
	}
	for name, want := range tests {
		if got := isLicenseName(name); got != want {
			t.Errorf("isLicenseName(%q) = %v, want %v", name, got, want)
		}
	}
}

// A license-like entry that is not a regular file (a symlink) is not
// followed, but it is reported instead of silently dropped.
func TestScan_NonRegularLicenseFileIsAnError(t *testing.T) {
	a := makeTree(t, map[string]string{"LICENSE": mitText, "real-notice": "notice\n"})
	if err := os.Symlink(filepath.Join(a, "real-notice"), filepath.Join(a, "NOTICE")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	inv, err := Collect(context.Background(), listerAll(modPkg("example.com/a", "v1.0.0", a, "")), fakeEnv("", ""), ".", Targets)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	_, err = Scan(inv)
	if err == nil || !strings.Contains(err.Error(), "example.com/a") || !strings.Contains(err.Error(), "NOTICE") {
		t.Fatalf("Scan err = %v, want an error naming example.com/a and NOTICE", err)
	}
}

// T8: the standard library is the pseudo-module "std" at GOVERSION, and only
// the GOROOT root LICENSE / PATENTS are scanned.
func TestCollect_StdFromGOROOTRootOnly(t *testing.T) {
	goroot := makeTree(t, map[string]string{
		"LICENSE":           "go license\n",
		"PATENTS":           "go patents\n",
		"src/x/LICENSE":     "vendored\n",
		"src/x/x.go":        "package x\n",
		"src/crypto/NOTICE": "n\n",
	})
	list := listerAll(Package{ImportPath: "x", Dir: filepath.Join(goroot, "src", "x"), Standard: true})
	env := fakeEnv(goroot, "go1.99.1")

	inv, err := Collect(context.Background(), list, env, ".", Targets)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if inv == nil || inv.Modules[stdModule] == nil {
		t.Fatalf("inventory has no %q module", stdModule)
	}
	if v := inv.Modules[stdModule].Version; v != "go1.99.1" {
		t.Errorf("std version = %q, want go1.99.1", v)
	}
	got := scanPaths(t, list, env)[stdModule]
	if want := []string{"LICENSE", "PATENTS"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("std files = %q, want %q", got, want)
	}
}

// The main module is never part of the inventory, and replaced modules are
// read from the replacement directory under the original path.
func TestCollect_ExcludesMainAndFollowsReplace(t *testing.T) {
	repl := makeTree(t, map[string]string{"LICENSE": mitText})
	p := Package{
		ImportPath: "example.com/r",
		Dir:        repl,
		Module: &Module{Path: "example.com/r", Version: "v1.0.0", Dir: repl,
			Replace: &Module{Path: "example.com/fork", Version: "v1.0.1", Dir: repl}},
	}
	inv, err := Collect(context.Background(), listerAll(p), fakeEnv("", ""), ".", Targets)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if inv == nil {
		t.Fatal("Collect returned nil inventory")
	}
	if _, ok := inv.Modules["example.com/main"]; ok {
		t.Errorf("main module is in the inventory")
	}
	m := inv.Modules["example.com/r"]
	if m == nil || m.Version != "v1.0.1" || m.Root != repl {
		t.Fatalf("replaced module = %+v, want version v1.0.1 rooted at %s", m, repl)
	}
}

// Package errors and modules with no directory are fatal and named.
func TestCollect_FatalInputs(t *testing.T) {
	tests := []struct {
		name string
		pkg  Package
		want string
	}{
		{"package error", Package{ImportPath: "example.com/bad", Error: &PackageError{Err: "boom"}}, "example.com/bad"},
		{"module not downloaded", Package{ImportPath: "example.com/nd/p", Dir: "/x",
			Module: &Module{Path: "example.com/nd", Version: "v1.0.0"}}, "example.com/nd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Collect(context.Background(), listerAll(tt.pkg), fakeEnv("", ""), ".", Targets)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Collect err = %v, want an error naming %s", err, tt.want)
			}
		})
	}
}
