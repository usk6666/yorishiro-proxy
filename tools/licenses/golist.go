package main

import "context"

// Target is one GOOS/GOARCH pair the release ships.
type Target struct {
	GOOS, GOARCH string
}

// Targets are the five platforms the release builds `./cmd/yorishiro-proxy`
// for. Keep this list in step with the build matrix in
// .github/workflows/release.yml.
var Targets = []Target{
	{"linux", "amd64"},
	{"linux", "arm64"},
	{"darwin", "amd64"},
	{"darwin", "arm64"},
	{"windows", "amd64"},
}

// Module mirrors the Module field of `go list -json`.
type Module struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *Module
}

// PackageError mirrors the Error field of `go list -json`.
type PackageError struct {
	Err string
}

// Package is the subset of a `go list -json` record the tool needs.
type Package struct {
	ImportPath string
	Dir        string
	Standard   bool
	Module     *Module
	Error      *PackageError
}

// Lister lists every package linked into ./cmd/yorishiro-proxy, as seen from
// module directory dir when building for goos/goarch.
type Lister func(ctx context.Context, dir, goos, goarch string) ([]Package, error)

// Env reports the GOROOT and GOVERSION of the toolchain used in dir.
type Env func(ctx context.Context, dir string) (goroot, goversion string, err error)

// GoList is the production Lister.
func GoList(ctx context.Context, dir, goos, goarch string) ([]Package, error) {
	return nil, nil
}

// GoEnv is the production Env.
func GoEnv(ctx context.Context, dir string) (string, string, error) {
	return "", "", nil
}
