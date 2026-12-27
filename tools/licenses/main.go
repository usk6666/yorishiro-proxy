// Command licenses checks and lists the licenses of the Go modules linked
// into the shipped yorishiro-proxy binary.
//
// The module set is the union, over the five release targets (see Targets),
// of the modules `go list -deps ./cmd/yorishiro-proxy` reports, plus the Go
// standard library as the pseudo-module "std". Test-only dependencies are not
// included. The license type of each file is never guessed: licenses.txt
// (embedded) maps every license file to its SPDX ids and sha256, and any drift
// between that table and what is on disk is a failure.
//
// Usage:
//
//	go run ./tools/licenses check [-C dir]
//	go run ./tools/licenses write -o FILE [-C dir]
//
// check only verifies: a linked module with no row, a row for a module or
// file that is no longer there, an unlisted license file, a sha256 mismatch,
// an id outside Allowed, and a module with no license text are all reported
// (sorted, one per line on stderr) and exit 1. write runs the same check and,
// only if it passes, writes the listing (version and verbatim license text of
// every module, NOTICE files included) to FILE. Exit status: 0 ok, 1 problems
// or I/O error, 2 usage error.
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
	dir := fs.String("C", ".", "module directory to run `go list` in")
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
	_, npmOK := verifyNpm(ctx, src.npmList, *dir, src.npmTable, stderr)
	if !goOK || !npmOK {
		return 1
	}
	if out == nil {
		fmt.Fprintf(stdout, "licenses: ok: %d modules, %d license files\n", len(goPart.inv.Modules), len(goPart.files))
		return 0
	}
	if err := writeFileAtomic(*out, Write(goPart.inv, goPart.files, goPart.rows)); err != nil {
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
