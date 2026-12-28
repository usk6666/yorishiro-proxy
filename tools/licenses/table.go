package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
)

// Row is one line of licenses.txt:
//
//	<module> <relpath> <spdx[,spdx...]|-> <sha256-hex>
//
// relpath is relative to the module root with '/' separators. `-` marks a
// file that grants no license by itself (PATENTS, NOTICE, a logo notice): it
// is still hashed and written out, but does not count as license text.
// Blank lines and lines starting with '#' are ignored. There is no version
// column: a module bump that leaves the license bytes alone needs no edit.
type Row struct {
	Module string
	Path   string
	// IDs are the SPDX identifiers the file grants; nil for `-`.
	IDs    []string
	SHA256 string
	Line   int
}

// npmPrefix starts every module of npm-licenses.txt and no module of
// licenses.txt.
const npmPrefix = "npm:"

// ParseTable parses licenses.txt. Every syntax error is reported, each with
// its line number. An npm: row belongs in npm-licenses.txt and is an error.
func ParseTable(data []byte) ([]Row, error) {
	return parseTable(data, goTableName, false)
}

// ParseNpmTable parses npm-licenses.txt: the same format, holding only npm:
// rows.
func ParseNpmTable(data []byte) ([]Row, error) {
	return parseTable(data, npmTableName, true)
}

func parseTable(data []byte, name string, npm bool) ([]Row, error) {
	var rows []Row
	var errs []error
	seen := map[string]int{}
	for i, line := range strings.Split(string(data), "\n") {
		n := i + 1
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, err := parseRow(line)
		if err == nil && strings.HasPrefix(r.Module, npmPrefix) != npm {
			err = fmt.Errorf("module %s does not belong in %s (npm: rows go in %s, others in %s)", r.Module, name, npmTableName, goTableName)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s line %d: %w", name, n, err))
			continue
		}
		key := r.Module + " " + r.Path
		if prev, dup := seen[key]; dup {
			errs = append(errs, fmt.Errorf("%s line %d: duplicate row for %s %s (first on line %d)", name, n, r.Module, r.Path, prev))
			continue
		}
		seen[key] = n
		r.Line = n
		rows = append(rows, r)
	}
	return rows, errors.Join(errs...)
}

func parseRow(line string) (Row, error) {
	f := strings.Fields(line)
	if len(f) != 4 {
		return Row{}, fmt.Errorf("want 4 fields (module relpath ids sha256), got %d", len(f))
	}
	r := Row{Module: f[0], Path: f[1], SHA256: f[3]}
	if path.IsAbs(r.Path) || path.Clean(r.Path) != r.Path || r.Path == ".." || strings.HasPrefix(r.Path, "../") {
		return Row{}, fmt.Errorf("relpath %q must be a clean path inside the module", r.Path)
	}
	if b, err := hex.DecodeString(r.SHA256); err != nil || len(b) != 32 || strings.ToLower(r.SHA256) != r.SHA256 {
		return Row{}, fmt.Errorf("sha256 %q must be 64 lowercase hex digits", r.SHA256)
	}
	if f[2] == "-" {
		return r, nil
	}
	for _, id := range strings.Split(f[2], ",") {
		if id == "" || id == "-" {
			return Row{}, fmt.Errorf("ids %q: empty id, or `-` combined with ids", f[2])
		}
		r.IDs = append(r.IDs, id)
	}
	return r, nil
}
