// Command licenses checks and lists the licenses of the Go modules linked
// into the shipped yorishiro-proxy binary.
package main

import (
	"context"
	_ "embed"
	"io"
	"os"
)

//go:embed licenses.txt
var tableData []byte

func main() {
	os.Exit(run(context.Background(), os.Args[1:], GoList, GoEnv, tableData, os.Stdout, os.Stderr))
}

// run is main without the process exit, for testing.
func run(ctx context.Context, args []string, list Lister, env Env, table []byte, stdout, stderr io.Writer) int {
	return 0
}
