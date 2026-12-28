package main

import (
	"strings"
	"testing"
)

// N1: a production package with no row fails `check`, naming npm:<name>,
// also when it is reached only transitively.
func TestRun_NpmCheckFailsOnPackageMissingFromTable(t *testing.T) {
	dir, _, table := goodNpm(t)
	writePkg(t, dir, "scheduler", "0.28.0", map[string]string{"LICENSE": mitText})
	writePkg(t, dir, "react-dom", "19.0.0", map[string]string{"LICENSE": mitText})
	prod := listing(dir, dep("react", "19.0.0"), dep("react-dom", "19.0.0", dep("scheduler", "0.28.0")))
	full := devListing(dir, []jn{dep("react", "19.0.0")}, dep("vite", "8.0.0", dep("rolldown", "1.0.0")))
	table += nrow("react-dom", "LICENSE", "MIT", mitText)

	code, _, stderr := runNpm(t, []string{"check"}, dir, fakeNpm(prod, full), table)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "npm:scheduler") {
		t.Errorf("stderr does not name transitive npm:scheduler:\n%s", stderr)
	}
	if strings.Contains(stderr, "npm:react-dom:") || strings.Contains(stderr, "npm:react:") {
		t.Errorf("stderr reports a listed package:\n%s", stderr)
	}
}

// N2: an id outside the allowlist fails, naming package and id.
func TestRun_NpmCheckFailsOnDisallowedLicense(t *testing.T) {
	dir, npm, table := goodNpm(t)
	table = strings.Replace(table, nrow("react", "LICENSE", "MIT", mitText), nrow("react", "LICENSE", "GPL-3.0", mitText), 1)
	code, _, stderr := runNpm(t, []string{"check"}, dir, npm, table)
	if code != 1 || !hasProblem(strings.Split(stderr, "\n"), "npm:react", "GPL-3.0") {
		t.Fatalf("exit = %d, want 1 with a problem naming npm:react and GPL-3.0; stderr:\n%s", code, stderr)
	}
}

// N3: a matching table passes and the ok line reports the npm counts.
func TestRun_NpmCheckPassesAndReportsCounts(t *testing.T) {
	dir, npm, table := goodNpm(t)
	code, stdout, stderr := runNpm(t, []string{"check"}, dir, npm, table)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "3 npm packages, 3 npm license files") {
		t.Errorf("ok line lacks the npm counts (3 npm packages, 3 npm license files):\n%s", stdout)
	}
}

// N4: a missing web/node_modules fails before pnpm's (exit 0, empty) output
// can be mistaken for "no dependencies".
func TestRun_NpmMissingNodeModulesFails(t *testing.T) {
	dir := t.TempDir()
	empty := emptyListing(dir)
	code, _, stderr := runNpm(t, []string{"check"}, dir, fakeNpm(empty, empty), "")
	if code != 1 || !strings.Contains(stderr, "node_modules") || !strings.Contains(stderr, "pnpm install --frozen-lockfile") {
		t.Fatalf("exit = %d, want 1 mentioning node_modules and the install hint; stderr:\n%s", code, stderr)
	}
}

// N5: pnpm output that is not one root with dependencies fails.
func TestRun_NpmBadListingFails(t *testing.T) {
	for name, mk := range map[string]func(dir string) []byte{
		"no dependencies": emptyListing,
		"empty dependencies": func(dir string) []byte {
			return []byte(strings.Replace(string(emptyListing(dir)), "}]", `,"dependencies":{}}]`, 1))
		},
		"two roots": func(dir string) []byte {
			l := string(listing(dir, dep("react", "19.0.0")))
			return []byte(l[:len(l)-1] + "," + l[1:])
		},
		"malformed": func(string) []byte { return []byte(`[{"name":`) },
	} {
		t.Run(name, func(t *testing.T) {
			dir, _, table := goodNpm(t)
			bad := mk(dir)
			full := devListing(dir, nil, dep("vite", "8.0.0", dep("rolldown", "1.0.0")))
			code, _, stderr := runNpm(t, []string{"check"}, dir, fakeNpm(bad, full), table)
			if code != 1 || !strings.Contains(stderr, "pnpm list") {
				t.Fatalf("exit = %d, want 1 with an error about the pnpm list output; stderr:\n%s", code, stderr)
			}
		})
	}
}

// N6: a package seen in full and as a deduped stub is one package.
func TestRun_NpmDedupedStubIsSamePackage(t *testing.T) {
	dir, _, table := goodNpm(t)
	writePkg(t, dir, "react-dom", "19.0.0", map[string]string{"LICENSE": mitText})
	prod := listing(dir, dep("react", "19.0.0"), dep("react-dom", "19.0.0", stub("react", "19.0.0")))
	full := devListing(dir, nil, dep("vite", "8.0.0", dep("rolldown", "1.0.0")))
	table += nrow("react-dom", "LICENSE", "MIT", mitText)
	code, stdout, stderr := runNpm(t, []string{"check"}, dir, fakeNpm(prod, full), table)
	if code != 0 || !strings.Contains(stdout, "4 npm packages, 4 npm license files") {
		t.Fatalf("exit = %d, want 0 with 4 npm packages / 4 files; stdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
}

// N7: one name in two versions is one entry; different bytes at the same
// path are a problem naming both versions.
func TestRun_NpmTwoVersions(t *testing.T) {
	setup := func(t *testing.T, second string) (string, NpmLister, string) {
		dir, _, table := goodNpm(t)
		writePkg(t, dir, "cookie", "0.7.2", map[string]string{"LICENSE": mitText})
		writePkg(t, dir, "cookie", "1.1.1", map[string]string{"LICENSE": second})
		prod := listing(dir, dep("react", "19.0.0", dep("cookie", "1.1.1")), dep("cookie", "0.7.2"))
		full := devListing(dir, nil, dep("vite", "8.0.0", dep("rolldown", "1.0.0")))
		return dir, fakeNpm(prod, full), table + nrow("cookie", "LICENSE", "MIT", mitText)
	}
	t.Run("same text", func(t *testing.T) {
		dir, npm, table := setup(t, mitText)
		got := npmWriteTo(t, dir, npm, table)
		if !strings.Contains(got, "npm:cookie 0.7.2, 1.1.1\n") || strings.Count(got, "npm:cookie ") != 1 {
			t.Errorf("output lacks one `npm:cookie 0.7.2, 1.1.1` entry:\n%s", got)
		}
	})
	t.Run("different text", func(t *testing.T) {
		dir, npm, table := setup(t, "other text\n")
		code, _, stderr := runNpm(t, []string{"check"}, dir, npm, table)
		if code != 1 || !hasProblem(strings.Split(stderr, "\n"), "npm:cookie", "LICENSE", "0.7.2", "1.1.1") {
			t.Fatalf("exit = %d, want 1 naming npm:cookie LICENSE 0.7.2 and 1.1.1; stderr:\n%s", code, stderr)
		}
	})
}

// N7b: every version of one name must ship the same set of license-file
// paths; a version lacking a path another version has (including a version
// with no license file at all) is a problem naming the path and that version.
func TestRun_NpmVersionMissingLicenseFile(t *testing.T) {
	setup := func(t *testing.T, older, newer map[string]string) (string, NpmLister, string) {
		dir, _, table := goodNpm(t)
		writePkg(t, dir, "cookie", "0.7.2", older)
		writePkg(t, dir, "cookie", "1.1.1", newer)
		prod := listing(dir, dep("react", "19.0.0", dep("cookie", "1.1.1")), dep("cookie", "0.7.2"))
		full := devListing(dir, nil, dep("vite", "8.0.0", dep("rolldown", "1.0.0")))
		return dir, fakeNpm(prod, full), table
	}
	t.Run("version with no license file", func(t *testing.T) {
		dir, npm, table := setup(t, map[string]string{"LICENSE": mitText}, map[string]string{"package.json": "{}"})
		table += nrow("cookie", "LICENSE", "MIT", mitText)
		code, _, stderr := runNpm(t, []string{"check"}, dir, npm, table)
		if code != 1 || !hasProblem(strings.Split(stderr, "\n"), "npm:cookie", "LICENSE", "missing in version 1.1.1") {
			t.Fatalf("exit = %d, want 1 naming npm:cookie LICENSE missing in version 1.1.1; stderr:\n%s", code, stderr)
		}
	})
	t.Run("version lacking one path", func(t *testing.T) {
		dir, npm, table := setup(t, map[string]string{"LICENSE": mitText},
			map[string]string{"LICENSE": mitText, "NOTICE": "notice\n"})
		table += nrow("cookie", "LICENSE", "MIT", mitText) + nrow("cookie", "NOTICE", "MIT", "notice\n")
		code, _, stderr := runNpm(t, []string{"check"}, dir, npm, table)
		lines := strings.Split(stderr, "\n")
		if code != 1 || !hasProblem(lines, "npm:cookie", "NOTICE", "missing in version 0.7.2") {
			t.Fatalf("exit = %d, want 1 naming npm:cookie NOTICE missing in version 0.7.2; stderr:\n%s", code, stderr)
		}
		if hasProblem(lines, "npm:cookie", "LICENSE", "missing") {
			t.Errorf("stderr reports LICENSE, present in both versions, as missing:\n%s", stderr)
		}
	})
}

// N8: vite and rolldown come from the full listing (rolldown only through a
// deduped stub); other dev packages and vite's own dependencies do not.
func TestRun_NpmDistDevPackages(t *testing.T) {
	t.Run("taken from the full listing", func(t *testing.T) {
		dir, _, table := goodNpm(t)
		writePkg(t, dir, "picomatch", "4.0.0", map[string]string{"LICENSE": mitText})
		prod := listing(dir, dep("react", "19.0.0"))
		full := devListing(dir, []jn{dep("react", "19.0.0")}, dep("typescript", "5.8.3"),
			dep("@vitejs/plugin-react", "4.7.0", dep("vite", "8.0.0", stub("rolldown", "1.0.0"), dep("picomatch", "4.0.0"))),
			stub("vite", "8.0.0"))
		code, stdout, stderr := runNpm(t, []string{"check"}, dir, fakeNpm(prod, full), table)
		if code != 0 || !strings.Contains(stdout, "3 npm packages") {
			t.Fatalf("exit = %d, want 0 with 3 npm packages (react, vite, rolldown); stdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
	})
	t.Run("missing vite", func(t *testing.T) {
		dir, _, table := goodNpm(t)
		prod := listing(dir, dep("react", "19.0.0"))
		full := devListing(dir, []jn{dep("react", "19.0.0")}, dep("rolldown", "1.0.0"))
		code, _, stderr := runNpm(t, []string{"check"}, dir, fakeNpm(prod, full), table)
		if code != 1 || !strings.Contains(stderr, "vite") {
			t.Fatalf("exit = %d, want 1 naming vite; stderr:\n%s", code, stderr)
		}
	})
}

// N9: a pnpm path outside web/node_modules is fatal.
func TestRun_NpmPathOutsideNodeModulesFails(t *testing.T) {
	dir, _, table := goodNpm(t)
	outside := makeTree(t, map[string]string{"LICENSE": mitText})
	prod := listing(dir, dep("react", "19.0.0"), jn{name: "evil", version: "1.0.0", path: outside})
	full := devListing(dir, nil, dep("vite", "8.0.0", dep("rolldown", "1.0.0")))
	code, _, stderr := runNpm(t, []string{"check"}, dir, fakeNpm(prod, full), table+nrow("evil", "LICENSE", "MIT", mitText))
	if code != 1 || !strings.Contains(stderr, "outside") {
		t.Fatalf("exit = %d, want 1 reporting a path outside node_modules; stderr:\n%s", code, stderr)
	}
}
