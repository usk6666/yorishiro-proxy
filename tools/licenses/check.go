package main

import (
	"fmt"
	"sort"
)

// Allowed is the SPDX allowlist: the Allowed list of the Dependency License
// Policy in CLAUDE.md. MIT-0, CC0-1.0 and 0BSD are on it by the owner's
// decision (MIT-0 for github.com/segmentio/asm; CC0-1.0 and 0BSD for license
// texts bundled by vite and rolldown into the Web UI's build tooling).
var Allowed = map[string]bool{
	"MIT":          true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"Apache-2.0":   true,
	"ISC":          true,
	"MPL-2.0":      true,
	"MIT-0":        true, // owner decision
	"CC0-1.0":      true, // owner decision
	"0BSD":         true, // owner decision
}

// Table names, as they appear in problems.
const (
	goTableName  = "licenses.txt"
	npmTableName = "npm-licenses.txt"
)

// Check compares what is linked with the table and returns every problem,
// sorted. Each problem starts with the module path.
func Check(inv *Inventory, files []File, rows []Row) []string {
	return checkTable(inv, files, rows, goTableName, "linked into the binary")
}

// checkTable is Check for the table named table, whose entries are used
// (e.g. "linked into the binary") when they are in inv.
func checkTable(inv *Inventory, files []File, rows []Row, table, used string) []string {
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
			add("%s: has rows in %s but is not %s (stale row)", mod, table, used)
		}
	}
	for _, m := range inv.Sorted() {
		problems = append(problems, checkModule(m.Path, filesByModule[m.Path], rowsByModule[m.Path], table, used)...)
	}
	sort.Strings(problems)
	return problems
}

// checkModule checks one linked module's files against its rows.
func checkModule(mod string, files []File, rows []Row, table, used string) []string {
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	if len(rows) == 0 && len(files) > 0 {
		add("%s: %s but has no row in %s", mod, used, table)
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
			add("%s: %s: license file has no row in %s", mod, f.Path, table)
			continue
		}
		if r.SHA256 != f.SHA256 {
			add("%s: %s: sha256 is %s, %s says %s", mod, f.Path, f.SHA256, table, r.SHA256)
		}
		grants = grants || r.IDs != nil
	}
	for _, r := range rows {
		if !found[r.Path] {
			add("%s: %s: listed in %s (line %d) but not found", mod, r.Path, table, r.Line)
		}
	}
	if !grants && !(len(rows) == 0 && len(files) > 0) {
		add("%s: no license text (no license file, or only files marked `-`)", mod)
	}
	return problems
}
