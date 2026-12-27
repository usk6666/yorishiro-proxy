package main

import (
	"fmt"
	"sort"
)

// Allowed is the SPDX allowlist. It is the Allowed list of the Dependency
// License Policy in CLAUDE.md, plus MIT-0, which goes beyond that list: the
// owner approved it for github.com/segmentio/asm, and the CLAUDE.md update is
// made separately.
var Allowed = map[string]bool{
	"MIT":          true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"Apache-2.0":   true,
	"ISC":          true,
	"MPL-2.0":      true,
	"MIT-0":        true, // beyond CLAUDE.md's list; owner decision
}

// Check compares what is linked with the table and returns every problem,
// sorted. Each problem starts with the module path.
func Check(inv *Inventory, files []File, rows []Row) []string {
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	rowsByModule := map[string][]Row{}
	for _, r := range rows {
		rowsByModule[r.Module] = append(rowsByModule[r.Module], r)
	}
	filesByModule := map[string][]File{}
	for _, f := range files {
		filesByModule[f.Module] = append(filesByModule[f.Module], f)
	}

	for mod := range rowsByModule {
		if inv.Modules[mod] == nil {
			add("%s: has rows in licenses.txt but is not linked on any target (stale row)", mod)
		}
	}
	for _, m := range inv.Sorted() {
		problems = append(problems, checkModule(m.Path, filesByModule[m.Path], rowsByModule[m.Path])...)
	}
	sort.Strings(problems)
	return problems
}

// checkModule checks one linked module's files against its rows.
func checkModule(mod string, files []File, rows []Row) []string {
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	if len(rows) == 0 && len(files) > 0 {
		add("%s: linked into the binary but has no row in licenses.txt", mod)
	}
	byPath := map[string]Row{}
	for _, r := range rows {
		byPath[r.Path] = r
		for _, id := range r.IDs {
			if !Allowed[id] {
				add("%s: %s: license %s is not in the allowlist", mod, r.Path, id)
			}
		}
	}
	found := map[string]bool{}
	grants := false
	for _, f := range files {
		found[f.Path] = true
		r, ok := byPath[f.Path]
		if !ok {
			add("%s: %s: license file has no row in licenses.txt", mod, f.Path)
			continue
		}
		if r.SHA256 != f.SHA256 {
			add("%s: %s: sha256 is %s, licenses.txt says %s", mod, f.Path, f.SHA256, r.SHA256)
		}
		grants = grants || r.IDs != nil
	}
	for _, r := range rows {
		if !found[r.Path] {
			add("%s: %s: listed in licenses.txt (line %d) but not found", mod, r.Path, r.Line)
		}
	}
	if !grants && !(len(rows) == 0 && len(files) > 0) {
		add("%s: no license text (no license file, or only files marked `-`)", mod)
	}
	return problems
}
