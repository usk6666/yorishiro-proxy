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
	os.Exit(run(context.Background(), os.Args[1:], GoList, GoEnv, tableData, os.Stdout, os.Stderr))
}

const usage = "usage: licenses check [-C dir] | licenses write -o FILE [-C dir]"

// run is main without the process exit, for testing.
func run(ctx context.Context, args []string, list Lister, env Env, table []byte, stdout, stderr io.Writer) int {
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

	inv, files, rows, ok := verify(ctx, list, env, *dir, table, stderr)
	if !ok {
		return 1
	}
	if out == nil {
		fmt.Fprintf(stdout, "licenses: ok: %d modules, %d license files\n", len(inv.Modules), len(files))
		return 0
	}
	if err := writeFileAtomic(*out, Write(inv, files, rows)); err != nil {
		fmt.Fprintf(stderr, "licenses: write %s: %v\n", *out, err)
		return 1
	}
	return 0
}

// verify runs the full check, printing any problem to stderr.
func verify(ctx context.Context, list Lister, env Env, dir string, table []byte, stderr io.Writer) (*Inventory, []File, []Row, bool) {
	rows, err := ParseTable(table)
	if err != nil {
		fmt.Fprintf(stderr, "licenses: %v\n", err)
		return nil, nil, nil, false
	}
	inv, err := Collect(ctx, list, env, dir, Targets)
	if err != nil {
		fmt.Fprintf(stderr, "licenses: %v\n", err)
		return nil, nil, nil, false
	}
	files, err := Scan(inv)
	if err != nil {
		fmt.Fprintf(stderr, "licenses: %v\n", err)
		return nil, nil, nil, false
	}
	problems := Check(inv, files, rows)
	for _, p := range problems {
		fmt.Fprintf(stderr, "licenses: %s\n", p)
	}
	return inv, files, rows, len(problems) == 0
}
