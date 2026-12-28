package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

// N14: the checked-in npm-licenses.txt matches what web/node_modules holds.
// It needs pnpm and an installed web/ (`pnpm install --frozen-lockfile`), so
// it is skipped only when web/node_modules does not exist; every other
// failure, a missing pnpm included, fails.
func TestRun_RepositoryNpmTableMatches(t *testing.T) {
	if fi, err := os.Stat("../../web/node_modules"); err != nil || !fi.IsDir() {
		t.Skip("web/node_modules not installed; run pnpm install --frozen-lockfile in web/")
	}
	var stdout, stderr strings.Builder
	src := sources{goList: GoList, goEnv: GoEnv, goTable: tableData, npmList: PnpmList, npmTable: npmTableData}
	if code := run(context.Background(), []string{"check", "-C", "../.."}, src, &stdout, &stderr); code != 0 {
		t.Fatalf("check on the repository exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}

	var errs strings.Builder
	npm, ok := verifyNpm(context.Background(), PnpmList, "../..", npmTableData, &errs)
	if !ok {
		t.Fatalf("verifyNpm failed:\n%s", errs.String())
	}
	for _, name := range []string{"react", "react-dom", "react-router-dom", "highlight.js", "@modelcontextprotocol/sdk",
		"zod", "scheduler", "vite", "rolldown"} {
		if npm.inv.Modules["npm:"+name] == nil {
			t.Errorf("npm:%s missing from the inventory", name)
		}
	}
	for _, name := range []string{"typescript", "eslint", "vitest"} {
		if npm.inv.Modules["npm:"+name] != nil {
			t.Errorf("dev package npm:%s is in the inventory", name)
		}
	}
}
