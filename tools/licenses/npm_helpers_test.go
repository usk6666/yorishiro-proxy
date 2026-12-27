package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The pnpm fixtures below follow the shape `pnpm list [--prod] --json --depth
// Infinity` printed for web/ with pnpm 10.33 (2026-12-28): a one-element array
// {name, version, path, private, dependencies}; every node carries from,
// version, resolved and path, and a deduped node has deduped /
// dedupedDependenciesCount instead of dependencies. Paths are absolute and
// point into web/node_modules/.pnpm/<name>@<version>/node_modules/<name>.

// pkgDir is where pnpm puts name@version inside the -C dir's web/.
func pkgDir(dir, name, version string) string {
	return filepath.Join(dir, "web", "node_modules", ".pnpm",
		strings.ReplaceAll(name, "/", "+")+"@"+version, "node_modules", filepath.FromSlash(name))
}

// writePkg writes files (name -> content) into name@version's package root.
func writePkg(t *testing.T, dir, name, version string, files map[string]string) {
	t.Helper()
	root := pkgDir(dir, name, version)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for f, content := range files {
		if err := os.WriteFile(filepath.Join(root, f), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// jn is one node of a pnpm listing. path "" means pkgDir(dir, name, version).
type jn struct {
	name, version, path string
	deduped             bool
	deps                []jn
}

func dep(name, version string, deps ...jn) jn { return jn{name: name, version: version, deps: deps} }

func stub(name, version string) jn { return jn{name: name, version: version, deduped: true} }

func encodeNodes(b *bytes.Buffer, dir string, nodes []jn) {
	b.WriteString("{")
	for i, n := range nodes {
		if i > 0 {
			b.WriteString(",")
		}
		p := n.path
		if p == "" {
			p = pkgDir(dir, n.name, n.version)
		}
		key, _ := json.Marshal(n.name)
		obj, _ := json.Marshal(map[string]string{
			"from": n.name, "version": n.version, "path": p,
			"resolved": "https://registry.example/" + n.name + "/-/" + n.version + ".tgz",
		})
		b.Write(key)
		b.WriteString(":")
		b.Write(obj[:len(obj)-1])
		switch {
		case n.deduped:
			b.WriteString(`,"deduped":true,"dedupedDependenciesCount":1`)
		case len(n.deps) > 0:
			b.WriteString(`,"dependencies":`)
			encodeNodes(b, dir, n.deps)
		}
		b.WriteString("}")
	}
	b.WriteString("}")
}

// listing renders a pnpm --prod listing of web/ under dir, keeping the node
// order given (pnpm's own order is not relied on).
func listing(dir string, deps ...jn) []byte { return devListing(dir, deps) }

// devListing renders a full (non --prod) listing: pnpm puts the top-level
// devDependencies under the root's "devDependencies", next to
// "dependencies".
func devListing(dir string, deps []jn, devDeps ...jn) []byte {
	var b bytes.Buffer
	head, _ := json.Marshal(filepath.Join(dir, "web"))
	b.WriteString(`[{"name":"yorishiro-proxy-webui","version":"0.0.0","path":`)
	b.Write(head)
	b.WriteString(`,"private":true`)
	if len(deps) > 0 {
		b.WriteString(`,"dependencies":`)
		encodeNodes(&b, dir, deps)
	}
	if len(devDeps) > 0 {
		b.WriteString(`,"devDependencies":`)
		encodeNodes(&b, dir, devDeps)
	}
	b.WriteString("}]")
	return b.Bytes()
}

// emptyListing is what pnpm prints (exit 0) when web/node_modules is absent.
func emptyListing(dir string) []byte { return listing(dir) }

// fakeNpm returns prod for `pnpm list --prod` and full otherwise.
func fakeNpm(prod, full []byte) NpmLister {
	return func(_ context.Context, _ string, p bool) ([]byte, error) {
		if p {
			return prod, nil
		}
		return full, nil
	}
}

// nrow is one npm-licenses.txt row for npm:<name>.
func nrow(name, rel, ids, content string) string { return trow("npm:"+name, rel, ids, content) }

const (
	viteText     = "# Vite core license\nVite is released under the MIT license:\n"
	rolldownText = "MIT License\n\nCopyright (c) 2024-present VoidZero Inc. & Contributors\n"
)

// goodNpm is a passing npm half: react (prod), vite and rolldown (dist dev
// packages; rolldown only as vite's dependency). It returns the -C dir, the
// lister and the table.
func goodNpm(t *testing.T) (string, NpmLister, string) {
	t.Helper()
	dir := t.TempDir()
	writePkg(t, dir, "react", "19.0.0", map[string]string{"LICENSE": mitText, "package.json": "{}"})
	writePkg(t, dir, "vite", "8.0.0", map[string]string{"LICENSE.md": viteText})
	writePkg(t, dir, "rolldown", "1.0.0", map[string]string{"LICENSE": rolldownText})
	prod := listing(dir, dep("react", "19.0.0"))
	full := devListing(dir, []jn{dep("react", "19.0.0")}, dep("typescript", "5.8.3"), dep("vite", "8.0.0", dep("rolldown", "1.0.0")))
	table := nrow("react", "LICENSE", "MIT", mitText) +
		nrow("rolldown", "LICENSE", "MIT", rolldownText) +
		nrow("vite", "LICENSE.md", "MIT", viteText)
	return dir, fakeNpm(prod, full), table
}

// goodGo is a passing Go half for the npm tests.
func goodGo(t *testing.T) (Lister, Env, string) {
	t.Helper()
	a := makeTree(t, map[string]string{"LICENSE": mitText})
	return listerAll(modPkg("example.com/a", "v1.0.0", a, "")), fakeEnv("", ""), trow("example.com/a", "LICENSE", "MIT", mitText)
}

// runNpm runs the tool with a passing Go half and the given npm half; dir is
// passed as -C right after the subcommand.
func runNpm(t *testing.T, args []string, dir string, npm NpmLister, npmTable string) (int, string, string) {
	t.Helper()
	list, env, table := goodGo(t)
	var stdout, stderr bytes.Buffer
	args = append([]string{args[0], "-C", dir}, args[1:]...)
	code := run(context.Background(), args, sources{goList: list, goEnv: env, goTable: []byte(table),
		npmList: npm, npmTable: []byte(npmTable)}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}
