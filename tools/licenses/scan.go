package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// stdModule is the pseudo-module that stands for the Go standard library.
//
// Its version is `go env GOVERSION` and its root is `go env GOROOT`. Only
// the files in the GOROOT root (LICENSE, PATENTS) are scanned, not the std
// package dirs: the license-like files below GOROOT/src are either vendored
// copies identical to the root text or, like crypto/internal/boring's OpenSSL
// LICENSE, apply only under GOEXPERIMENT=boringcrypto, which the release does
// not use.
const stdModule = "std"

// ModuleInfo is one module linked into the binary on at least one target.
type ModuleInfo struct {
	Path    string
	Version string
	// Root is the module's directory on disk (GOROOT for std).
	Root string
	// dirs are the absolute directories scanned for license files.
	dirs map[string]bool
}

// Inventory is the union of the modules linked on every target.
type Inventory struct {
	Modules map[string]*ModuleInfo
}

// Sorted returns the modules ordered by path.
func (inv *Inventory) Sorted() []*ModuleInfo {
	out := make([]*ModuleInfo, 0, len(inv.Modules))
	for _, m := range inv.Modules {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// File is one license-like file found in a linked module.
type File struct {
	Module string
	// Path is relative to the module root, with '/' separators.
	Path   string
	Data   []byte
	SHA256 string
}

// Collect lists the linked packages on every target and folds them into an
// Inventory. The main module is left out. A package error, a non-std package
// without a module, or a module without a directory on disk is fatal; the
// tool never downloads anything itself.
func Collect(ctx context.Context, list Lister, env Env, dir string, targets []Target) (*Inventory, error) {
	inv := &Inventory{Modules: map[string]*ModuleInfo{}}
	needStd := false
	for _, t := range targets {
		pkgs, err := list(ctx, dir, t.GOOS, t.GOARCH)
		if err != nil {
			return nil, err
		}
		for _, p := range pkgs {
			std, err := inv.add(p)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", t.GOOS, t.GOARCH, err)
			}
			needStd = needStd || std
		}
	}
	if needStd {
		goroot, version, err := env(ctx, dir)
		if err != nil {
			return nil, err
		}
		inv.Modules[stdModule] = &ModuleInfo{Path: stdModule, Version: version, Root: goroot,
			dirs: map[string]bool{filepath.Clean(goroot): true}}
	}
	return inv, nil
}

// add records the module of one package. It reports whether p is a standard
// library package.
func (inv *Inventory) add(p Package) (bool, error) {
	if p.Error != nil {
		return false, fmt.Errorf("package %s: %s", p.ImportPath, p.Error.Err)
	}
	if p.Standard {
		return true, nil
	}
	if p.Module == nil {
		return false, fmt.Errorf("package %s belongs to no module", p.ImportPath)
	}
	if p.Module.Main {
		return false, nil
	}
	version, root := p.Module.Version, p.Module.Dir
	if r := p.Module.Replace; r != nil {
		version, root = r.Version, r.Dir
	}
	if root == "" {
		return false, fmt.Errorf("module %s: no directory on disk (run `go mod download`)", p.Module.Path)
	}
	m := inv.Modules[p.Module.Path]
	if m == nil {
		m = &ModuleInfo{Path: p.Module.Path, Version: version, Root: root, dirs: map[string]bool{}}
		inv.Modules[m.Path] = m
	} else if m.Version != version || m.Root != root {
		return false, fmt.Errorf("module %s: seen as %s at %s and as %s at %s", m.Path, m.Version, m.Root, version, root)
	}
	return false, m.addDirs(p.ImportPath, p.Dir)
}

// addDirs records dir and each of its ancestors up to the module root.
func (m *ModuleInfo) addDirs(importPath, dir string) error {
	root := filepath.Clean(m.Root)
	d := filepath.Clean(dir)
	for {
		rel, err := filepath.Rel(root, d)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("package %s: dir %q is outside module %s root", importPath, dir, m.Path)
		}
		m.dirs[d] = true
		if d == root {
			return nil
		}
		d = filepath.Dir(d)
	}
}

// Scan reads the license-like files of every module in inv. Each recorded
// directory is read non-recursively. The result is sorted by module and path.
func Scan(inv *Inventory) ([]File, error) {
	var out []File
	for _, m := range inv.Sorted() {
		for d := range m.dirs {
			files, err := scanDir(m, d)
			if err != nil {
				return nil, err
			}
			out = append(out, files...)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Module != out[j].Module {
			return out[i].Module < out[j].Module
		}
		return out[i].Path < out[j].Path
	})
	return out, nil
}

func scanDir(m *ModuleInfo, dir string) ([]File, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("module %s: %w", m.Path, err)
	}
	var out []File
	for _, e := range entries {
		if e.IsDir() || !isLicenseName(e.Name()) {
			continue
		}
		if !e.Type().IsRegular() {
			// Never follow a symlink (or read a device / pipe), but do not
			// drop it silently either: the listing would miss its text.
			return nil, fmt.Errorf("module %s: %s: license-like file is not a regular file (%s); not followed",
				m.Path, filepath.Join(dir, e.Name()), e.Type())
		}
		p := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("module %s: %w", m.Path, err)
		}
		rel, err := filepath.Rel(filepath.Clean(m.Root), p)
		if err != nil {
			return nil, fmt.Errorf("module %s: %w", m.Path, err)
		}
		h := sha256.Sum256(data)
		out = append(out, File{Module: m.Path, Path: filepath.ToSlash(rel), Data: data, SHA256: hex.EncodeToString(h[:])})
	}
	return out, nil
}

// licenseName matches the base names treated as license text. AUTHORS and
// CONTRIBUTORS are deliberately not matched: they name people, not terms.
var licenseName = regexp.MustCompile(`(?i)^(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|PATENTS|UNLICENSE)([-._].*)?$`)

// prefixedLicenseName matches LICENSE / COPYING after a prefix and a
// separator, e.g. SQLITE-LICENSE, GO-LICENSE, THIRD_PARTY_LICENSES.
var prefixedLicenseName = regexp.MustCompile(`(?i)^.+[-._](LICEN[CS]E|COPYING)S?([-._].*)?$`)

// isLicenseName reports whether a file name looks like license text. Go
// source files (e.g. copyright_test.go) never are.
func isLicenseName(name string) bool {
	return !strings.HasSuffix(strings.ToLower(name), ".go") && (licenseName.MatchString(name) || prefixedLicenseName.MatchString(name))
}
