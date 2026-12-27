package main

import "context"

// stdModule is the pseudo-module that stands for the Go standard library.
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

// File is one license-like file found in a linked module.
type File struct {
	Module string
	// Path is relative to the module root, with '/' separators.
	Path   string
	Data   []byte
	SHA256 string
}

// Collect lists the linked packages on every target and folds them into an
// Inventory.
func Collect(ctx context.Context, list Lister, env Env, dir string, targets []Target) (*Inventory, error) {
	return &Inventory{}, nil
}

// Scan reads the license-like files of every module in inv.
func Scan(inv *Inventory) ([]File, error) {
	return nil, nil
}

// isLicenseName reports whether a file name looks like license text.
func isLicenseName(name string) bool {
	return false
}
