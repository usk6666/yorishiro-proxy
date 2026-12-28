package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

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

// listFields are the `go list -json` fields the tool reads. The list is
// explicit on purpose: asking for the embed fields (EmbedPatterns /
// EmbedFiles), or using -f, makes go list resolve the Web UI's
// `//go:embed dist/*`, which fails in a clone where the UI has not been built.
// Without them, listing needs no dist/.
const listFields = "ImportPath,Dir,Standard,Module,Error"

// GoList is the production Lister. It runs
// `go list -e -deps -json=<listFields> ./cmd/yorishiro-proxy` in dir with only
// GOOS / GOARCH overridden, so the rest of the environment (GOFLAGS, GOWORK,
// GOPROXY, ...) is the caller's. No -test: test-only dependencies are not
// shipped. With -e, per-package problems arrive in Package.Error, which
// Collect treats as fatal.
func GoList(ctx context.Context, dir, goos, goarch string) ([]Package, error) {
	args := []string{"list", "-e", "-deps", "-json=" + listFields, "--", "./cmd/yorishiro-proxy"}
	out, err := runGo(ctx, dir, []string{"GOOS=" + goos, "GOARCH=" + goarch}, args)
	if err != nil {
		return nil, err
	}
	var pkgs []Package
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p Package
		err := dec.Decode(&p)
		if errors.Is(err, io.EOF) {
			return pkgs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode go list output for %s/%s: %w", goos, goarch, err)
		}
		pkgs = append(pkgs, p)
	}
}

// GoEnv is the production Env: `go env GOROOT GOVERSION` in dir, so a
// toolchain switch selected by dir's go.mod is honoured.
func GoEnv(ctx context.Context, dir string) (string, string, error) {
	out, err := runGo(ctx, dir, nil, []string{"env", "GOROOT", "GOVERSION"})
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 || lines[0] == "" || lines[1] == "" {
		return "", "", fmt.Errorf("go env GOROOT GOVERSION: unexpected output %q", out)
	}
	return strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1]), nil
}

func runGo(ctx context.Context, dir string, env, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s go %s: %w: %s", strings.Join(env, " "), strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}
