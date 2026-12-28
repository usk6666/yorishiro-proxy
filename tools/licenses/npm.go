package main

import (
	"context"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed npm-licenses.txt
var npmTableData []byte

// installHint is appended to every error that a fresh install fixes.
const installHint = "run pnpm install --frozen-lockfile in web/"

// distDevPackages are the devDependencies whose own code ends up in web's
// dist/. Verified with `vite build --sourcemap` (2026-12-28): the sourcemap
// sources are only production packages and web/src, plus code with no source
// entry: vite's modulepreload polyfill (`relList` / `supports("modulepreload")`)
// and rolldown's CJS interop runtime (the `__commonJS` / `__toESM` helpers,
// minified). That runtime is compiled into the host-specific
// @rolldown/binding-<os>-<arch> package, which ships no license file and whose
// name depends on the build host, so it is represented by npm:rolldown (same
// project, LICENSE + THIRD-PARTY-LICENSE). Only the packages themselves are
// taken, not their dependencies. Re-check when the bundler changes.
var distDevPackages = []string{"vite", "rolldown"}

// npmPkg is one npm package name, possibly installed in several versions.
type npmPkg struct {
	name string
	// roots maps each package root (resolved, absolute) to its version.
	roots map[string]string
}

// npmCollector gathers packages whose roots lie inside one node_modules.
type npmCollector struct {
	nm     string // web/node_modules as given, for messages
	nmReal string // the same, absolute with symlinks resolved
	pkgs   map[string]*npmPkg
}

// add records one listed node. Its path must be absolute and, once resolved,
// lie below node_modules.
func (c *npmCollector) add(name string, n pnpmNode) error {
	if !filepath.IsAbs(n.Path) {
		return fmt.Errorf("npm:%s %s: path %q is not absolute", name, n.Version, n.Path)
	}
	root, err := filepath.EvalSymlinks(n.Path)
	if err != nil {
		return fmt.Errorf("npm:%s %s: %w (%s)", name, n.Version, err, installHint)
	}
	rel, err := filepath.Rel(c.nmReal, root)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("npm:%s %s: path %s is outside %s", name, n.Version, n.Path, c.nm)
	}
	p := c.pkgs[name]
	if p == nil {
		p = &npmPkg{name: name, roots: map[string]string{}}
		c.pkgs[name] = p
	}
	p.roots[root] = n.Version
	return nil
}

// collectNpm lists the production packages of webDir plus distDevPackages.
// web/node_modules is checked first: without it pnpm prints an empty listing
// and exits 0.
func collectNpm(ctx context.Context, list NpmLister, webDir string) (map[string]*npmPkg, error) {
	nm := filepath.Join(webDir, "node_modules")
	if fi, err := os.Stat(nm); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory (%s)", nm, installHint)
	}
	nmAbs, err := filepath.Abs(nm)
	if err != nil {
		return nil, err
	}
	nmReal, err := filepath.EvalSymlinks(nmAbs)
	if err != nil {
		return nil, err
	}
	c := &npmCollector{nm: nm, nmReal: nmReal, pkgs: map[string]*npmPkg{}}

	// Production: every node of the --prod listing.
	if err := walkListing(ctx, list, webDir, true, c.add); err != nil {
		return nil, err
	}
	// Dev packages in dist/: only those names, wherever they appear in the
	// full listing (deduped stubs included), without their dependencies.
	seen := map[string]bool{}
	err = walkListing(ctx, list, webDir, false, func(name string, n pnpmNode) error {
		for _, d := range distDevPackages {
			if name == d {
				seen[d] = true
				return c.add(name, n)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, d := range distDevPackages {
		if !seen[d] {
			return nil, fmt.Errorf("npm:%s (bundled into dist/) not found in pnpm list output", d)
		}
	}
	return c.pkgs, nil
}

// walkListing runs list and calls fn for every node of its output.
func walkListing(ctx context.Context, list NpmLister, webDir string, prod bool, fn func(string, pnpmNode) error) error {
	out, err := list(ctx, webDir, prod)
	if err != nil {
		return err
	}
	tops, err := parsePnpmList(out)
	if err != nil {
		return err
	}
	for _, deps := range tops {
		if err := walkPnpm(deps, fn); err != nil {
			return err
		}
	}
	return nil
}

// scanNpm reads each package root's license files and projects the packages
// into an Inventory keyed npm:<name>. Versions of one name share a file only
// if its bytes are equal; otherwise a problem names both versions. Every
// version must also ship every path any version ships (see missingInVersions).
func scanNpm(pkgs map[string]*npmPkg) (*Inventory, []File, []string, error) {
	inv := &Inventory{Modules: map[string]*ModuleInfo{}}
	var files []File
	var problems []string
	for _, p := range pkgs {
		mod := "npm:" + p.name
		roots := make([]string, 0, len(p.roots))
		versions := map[string]bool{}
		for r, v := range p.roots {
			roots = append(roots, r)
			versions[v] = true
		}
		sort.Slice(roots, func(i, j int) bool {
			vi, vj := p.roots[roots[i]], p.roots[roots[j]]
			return vi < vj || (vi == vj && roots[i] < roots[j])
		})
		vs := make([]string, 0, len(versions))
		for v := range versions {
			vs = append(vs, v)
		}
		sort.Strings(vs)
		inv.Modules[mod] = &ModuleInfo{Path: mod, Version: strings.Join(vs, ", ")}

		byPath := map[string]File{}
		firstVersion := map[string]string{}
		inRoot := map[string]map[string]bool{} // root -> license-file paths found there
		for _, r := range roots {
			found, err := scanDir(&ModuleInfo{Path: mod, Root: r}, r)
			if err != nil {
				return nil, nil, nil, err
			}
			inRoot[r] = map[string]bool{}
			for _, f := range found {
				inRoot[r][f.Path] = true
				prev, ok := byPath[f.Path]
				if !ok {
					byPath[f.Path], firstVersion[f.Path] = f, p.roots[r]
					files = append(files, f)
				} else if prev.SHA256 != f.SHA256 {
					problems = append(problems, fmt.Sprintf("%s: %s: differs between versions %s and %s",
						mod, f.Path, firstVersion[f.Path], p.roots[r]))
				}
			}
		}
		problems = append(problems, missingInVersions(mod, roots, p.roots, inRoot)...)
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].Module != files[j].Module {
			return files[i].Module < files[j].Module
		}
		return files[i].Path < files[j].Path
	})
	return inv, files, problems, nil
}

// missingInVersions reports each license-file path that some roots of mod
// have and others lack, naming the versions lacking it: one version's text
// does not cover another version that ships no such file. inRoot maps each
// root to the paths found there; version maps each root to its version.
func missingInVersions(mod string, roots []string, version map[string]string, inRoot map[string]map[string]bool) []string {
	all := map[string]bool{}
	for _, r := range roots {
		for rel := range inRoot[r] {
			all[rel] = true
		}
	}
	paths := make([]string, 0, len(all))
	for rel := range all {
		paths = append(paths, rel)
	}
	sort.Strings(paths)
	var problems []string
	for _, rel := range paths {
		missing := map[string]bool{}
		for _, r := range roots {
			if !inRoot[r][rel] {
				missing[version[r]] = true
			}
		}
		if len(missing) == 0 {
			continue
		}
		mv := make([]string, 0, len(missing))
		for v := range missing {
			mv = append(mv, v)
		}
		sort.Strings(mv)
		problems = append(problems, fmt.Sprintf("%s: %s: missing in version %s (present in another version)",
			mod, rel, strings.Join(mv, ", ")))
	}
	return problems
}

// verifyNpm runs the npm half of the check (packages of dir/web), printing
// any problem to stderr.
func verifyNpm(ctx context.Context, list NpmLister, dir string, table []byte, stderr io.Writer) (part, bool) {
	fail := func(err error) (part, bool) {
		fmt.Fprintf(stderr, "licenses: npm: %v\n", err)
		return part{}, false
	}
	rows, err := ParseNpmTable(table)
	if err != nil {
		return fail(err)
	}
	pkgs, err := collectNpm(ctx, list, filepath.Join(dir, "web"))
	if err != nil {
		return fail(err)
	}
	inv, files, problems, err := scanNpm(pkgs)
	if err != nil {
		return fail(err)
	}
	problems = append(problems, checkTable(inv, files, rows, npmTableName, "used by the Web UI")...)
	sort.Strings(problems)
	for _, p := range problems {
		fmt.Fprintf(stderr, "licenses: %s\n", p)
	}
	return part{inv, files, rows}, len(problems) == 0
}
