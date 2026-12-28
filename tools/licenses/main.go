// Command licenses checks and lists the licenses of the third-party code
// shipped with yorishiro-proxy: the Go modules linked into the binary and the
// npm packages of the Web UI bundled into it.
//
// The Go module set is the union, over the five release targets (see
// Targets), of the modules `go list -deps ./cmd/yorishiro-proxy` reports, plus
// the Go standard library as the pseudo-module "std". Test-only dependencies
// are not included.
//
// The npm package set is every package of `pnpm list --prod --json --depth
// Infinity` in web/ (production dependencies and everything below them), plus
// the build-tool packages whose code reaches dist/ (distDevPackages in
// npm.go). Each is keyed npm:<name>; one name installed in several versions is
// one entry. It is read from web/node_modules, which must exist (`pnpm install
// --frozen-lockfile` in web/); a missing web/node_modules is an error, never a
// skip. A node_modules that is stale against pnpm-lock.yaml is not detected.
//
// The license type of each file is never guessed: licenses.txt (Go) and
// npm-licenses.txt (npm), both embedded, map every license file to its SPDX
// ids and sha256, and any drift between a table and what is on disk is a
// failure.
//
// Usage:
//
//	go run ./tools/licenses check [-C dir]
//	go run ./tools/licenses write -o FILE [-C dir]
//
// dir is the repository root: go list runs there and pnpm in dir/web. Both
// commands always cover Go and npm. check only verifies: an entry with no
// row, a row for an entry or file that is no longer there, an unlisted license
// file, a sha256 mismatch, an id outside Allowed, and an entry with no license
// text are all reported (sorted, one per line on stderr) and exit 1. write
// runs the same check and, only if it passes, writes the listing (version and
// verbatim license text of every entry, NOTICE files included; Go first, then
// npm) to FILE. Exit status: 0 ok, 1 problems or I/O error, 2 usage error.
//
// Neither command needs the Web UI's dist/ to exist.
package main

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"io"
	"os"
)

//go:embed licenses.txt
var tableData []byte

func main() {
	src := sources{goList: GoList, goEnv: GoEnv, goTable: tableData, npmList: PnpmList, npmTable: npmTableData}
	os.Exit(run(context.Background(), os.Args[1:], src, os.Stdout, os.Stderr))
}

// sources are the listers and tables run checks against; tests swap them.
type sources struct {
	goList   Lister
	goEnv    Env
	goTable  []byte
	npmList  NpmLister
	npmTable []byte
}

// part is one verified half (Go or npm) of the listing.
type part struct {
	inv   *Inventory
	files []File
	rows  []Row
}

const usage = "usage: licenses check [-C dir] | licenses write -o FILE [-C dir]"

// run is main without the process exit, for testing.
func run(ctx context.Context, args []string, src sources, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "check" && args[0] != "write") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	cmd := args[0]
	fs := flag.NewFlagSet("licenses "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("C", ".", "repository directory: `go list` runs here, pnpm in its web/")
	var out *string
	if cmd == "write" {
		out = fs.String("o", "", "file to write the listing to (required)")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 || (out != nil && *out == "") {
		fmt.Fprintln(stderr, usage)
		return 2
	}

	goPart, goOK := verifyGo(ctx, src.goList, src.goEnv, *dir, src.goTable, stderr)
	npmPart, npmOK := verifyNpm(ctx, src.npmList, *dir, src.npmTable, stderr)
	if !goOK || !npmOK {
		return 1
	}
	if out == nil {
		fmt.Fprintf(stdout, "licenses: ok: %d modules, %d license files; %d npm packages, %d npm license files\n",
			len(goPart.inv.Modules), len(goPart.files), len(npmPart.inv.Modules), len(npmPart.files))
		return 0
	}
	if err := writeFileAtomic(*out, Write(goPart, npmPart)); err != nil {
		fmt.Fprintf(stderr, "licenses: write %s: %v\n", *out, err)
		return 1
	}
	return 0
}

// verifyGo runs the Go half of the check, printing any problem to stderr.
func verifyGo(ctx context.Context, list Lister, env Env, dir string, table []byte, stderr io.Writer) (part, bool) {
	rows, err := ParseTable(table)
	if err != nil {
		fmt.Fprintf(stderr, "licenses: %v\n", err)
		return part{}, false
	}
	inv, err := Collect(ctx, list, env, dir, Targets)
	if err != nil {
		fmt.Fprintf(stderr, "licenses: %v\n", err)
		return part{}, false
	}
	files, err := Scan(inv)
	if err != nil {
		fmt.Fprintf(stderr, "licenses: %v\n", err)
		return part{}, false
	}
	problems := Check(inv, files, rows)
	for _, p := range problems {
		fmt.Fprintf(stderr, "licenses: %s\n", p)
	}
	return part{inv, files, rows}, len(problems) == 0
}
