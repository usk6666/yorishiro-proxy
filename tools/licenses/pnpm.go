package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// NpmLister returns the raw stdout of `pnpm list [--prod] --json --depth
// Infinity` run in webDir.
type NpmLister func(ctx context.Context, webDir string, prod bool) ([]byte, error)

// PnpmList is the production NpmLister. It runs pnpm in webDir with the
// caller's environment.
func PnpmList(ctx context.Context, webDir string, prod bool) ([]byte, error) {
	args := []string{"list", "--json", "--depth", "Infinity"}
	if prod {
		args = append(args, "--prod")
	}
	cmd := exec.CommandContext(ctx, "pnpm", args...)
	cmd.Dir = webDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("pnpm %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// pnpmNode is one node of a pnpm listing: {from, version, resolved, path,
// dependencies?, deduped?, dedupedDependenciesCount?}. A deduped node has a
// path but no dependencies. resolved is not read: it is a registry URL, and
// nothing host-specific goes into the listing.
type pnpmNode struct {
	From         string              `json:"from"`
	Version      string              `json:"version"`
	Path         string              `json:"path"`
	Deduped      bool                `json:"deduped"`
	Dependencies map[string]pnpmNode `json:"dependencies"`
}

// pnpmRoot is the one element of a listing: web/ itself. The top-level
// packages are split by kind; --prod leaves devDependencies out.
type pnpmRoot struct {
	Dependencies         map[string]pnpmNode `json:"dependencies"`
	OptionalDependencies map[string]pnpmNode `json:"optionalDependencies"`
	DevDependencies      map[string]pnpmNode `json:"devDependencies"`
}

// parsePnpmList decodes a pnpm listing and returns the root's top-level
// package maps. Anything but exactly one root with at least one package is an
// error: pnpm prints a root without packages, and exits 0, when nothing is
// installed.
func parsePnpmList(data []byte) ([]map[string]pnpmNode, error) {
	var roots []pnpmRoot
	if err := json.Unmarshal(data, &roots); err != nil {
		return nil, fmt.Errorf("decode pnpm list output: %w", err)
	}
	if len(roots) != 1 {
		return nil, fmt.Errorf("pnpm list output has %d roots, want 1", len(roots))
	}
	r := roots[0]
	if len(r.Dependencies)+len(r.OptionalDependencies)+len(r.DevDependencies) == 0 {
		return nil, fmt.Errorf("pnpm list output has no dependencies (%s)", installHint)
	}
	return []map[string]pnpmNode{r.Dependencies, r.OptionalDependencies, r.DevDependencies}, nil
}

// walkPnpm calls fn for every node below deps, deduped stubs included.
func walkPnpm(deps map[string]pnpmNode, fn func(name string, n pnpmNode) error) error {
	for key, n := range deps {
		name := n.From
		if name == "" {
			name = key
		}
		if err := fn(name, n); err != nil {
			return err
		}
		if err := walkPnpm(n.Dependencies, fn); err != nil {
			return err
		}
	}
	return nil
}
