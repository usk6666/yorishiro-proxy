package main

import (
	"context"
	_ "embed"
	"errors"
	"io"
)

//go:embed npm-licenses.txt
var npmTableData []byte

// NpmLister returns the raw stdout of `pnpm list [--prod] --json --depth
// Infinity` run in webDir.
type NpmLister func(ctx context.Context, webDir string, prod bool) ([]byte, error)

// PnpmList is the production NpmLister.
func PnpmList(ctx context.Context, webDir string, prod bool) ([]byte, error) {
	return nil, errors.New("not implemented")
}

// verifyNpm runs the npm half of the check.
func verifyNpm(ctx context.Context, list NpmLister, dir string, table []byte, stderr io.Writer) (part, bool) {
	return part{inv: &Inventory{Modules: map[string]*ModuleInfo{}}}, true
}
