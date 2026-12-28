package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeTree writes files (relative path -> content) under a fresh temp dir and
// returns the dir.
func makeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// modPkg is a package of module path@version rooted at root, in subdir rel
// ("" = the module root), shaped like a `go list -json` record.
func modPkg(path, version, root, rel string) Package {
	return Package{
		ImportPath: strings.TrimSuffix(path+"/"+rel, "/"),
		Dir:        filepath.Join(root, filepath.FromSlash(rel)),
		Module:     &Module{Path: path, Version: version, Dir: root},
	}
}

// mainPkg is the main module's command package.
func mainPkg() Package {
	return Package{
		ImportPath: "example.com/main/cmd/yorishiro-proxy",
		Dir:        "/nonexistent/main/cmd/yorishiro-proxy",
		Module:     &Module{Path: "example.com/main", Main: true, Dir: "/nonexistent/main"},
	}
}

// listerByGOOS returns the same packages for every GOARCH of a GOOS; a GOOS
// without an entry yields only the main package.
func listerByGOOS(m map[string][]Package) Lister {
	return func(_ context.Context, _, goos, _ string) ([]Package, error) {
		out := []Package{mainPkg()}
		return append(out, m[goos]...), nil
	}
}

// listerAll returns pkgs on every target.
func listerAll(pkgs ...Package) Lister {
	return func(context.Context, string, string, string) ([]Package, error) {
		return append([]Package{mainPkg()}, pkgs...), nil
	}
}

func fakeEnv(goroot, version string) Env {
	return func(context.Context, string) (string, string, error) {
		return goroot, version, nil
	}
}

func sum(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

// trow is one licenses.txt row whose hash matches content.
func trow(module, rel, ids, content string) string {
	return fmt.Sprintf("%s %s %s %s\n", module, rel, ids, sum(content))
}

// runTool runs the tool over the given Go half and a passing npm half
// (goodNpm), and returns exit code, stdout and stderr. Unless args already
// set -C, the npm fixture's dir is passed as -C after the subcommand; the
// fake Go listers ignore it.
func runTool(t *testing.T, args []string, list Lister, env Env, table string) (int, string, string) {
	t.Helper()
	dir, npm, npmTable := goodNpm(t)
	hasC := false
	for _, a := range args {
		hasC = hasC || a == "-C"
	}
	if len(args) > 0 && !hasC {
		args = append([]string{args[0], "-C", dir}, args[1:]...)
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, sources{goList: list, goEnv: env, goTable: []byte(table),
		npmList: npm, npmTable: []byte(npmTable)}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// checkProblems runs Collect, Scan and Check over the fakes.
func checkProblems(t *testing.T, list Lister, env Env, table string) []string {
	t.Helper()
	rows, err := ParseTable([]byte(table))
	if err != nil {
		t.Fatalf("ParseTable: %v", err)
	}
	inv, err := Collect(context.Background(), list, env, ".", Targets)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	files, err := Scan(inv)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return Check(inv, files, rows)
}

// hasProblem reports whether one problem contains every part.
func hasProblem(problems []string, parts ...string) bool {
	for _, p := range problems {
		ok := true
		for _, part := range parts {
			if !strings.Contains(p, part) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

const mitText = "MIT License\n\nPermission is hereby granted...\n"
