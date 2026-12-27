package gitleaks

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	formattedGo   = "package x\n\nfunc f() {}\n"
	unformattedGo = "package x\n\nfunc  f(){}\n"
)

// hookRepo is a throwaway git repository wired the way `make install-hooks`
// wires a clone: core.hooksPath points at a directory whose pre-commit is the
// real hook-wrapper.sh, which runs the real pre-commit.sh copied into the
// repository's tools/gitleaks/. gitleaks itself is replaced by a fake that
// records its argv and exits with $FAKE_GITLEAKS_RC, served by a stub
// tools/lint-workflows/install.sh, so no download happens.
type hookRepo struct {
	t       *testing.T
	dir     string
	git     string // absolute path, so a PATH without go still finds git
	argv    string // file the fake gitleaks appends its argv to
	path    string // PATH for the git process (and so for the hook)
	gitlRC  string
	scratch string
}

func newHookRepo(t *testing.T) *hookRepo {
	t.Helper()
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("git not found: %v", err)
	}
	scratch := t.TempDir()
	r := &hookRepo{
		t:       t,
		dir:     filepath.Join(scratch, "repo"),
		git:     gitBin,
		argv:    filepath.Join(scratch, "gitleaks.argv"),
		path:    os.Getenv("PATH"),
		gitlRC:  "0",
		scratch: scratch,
	}

	fake := filepath.Join(scratch, "fake-gitleaks")
	writeFile(t, fake, "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$FAKE_GITLEAKS_ARGV\"\nexit \"${FAKE_GITLEAKS_RC:-0}\"\n", 0o755)

	hooks := filepath.Join(scratch, "hooks")
	writeFile(t, filepath.Join(hooks, "pre-commit"), readFile(t, "hook-wrapper.sh"), 0o755)

	r.run("init", "-q", "-b", "main", r.dir)
	r.run("config", "user.name", "test")
	r.run("config", "user.email", "test@example.invalid")
	r.run("config", "core.hooksPath", hooks)

	// The hook's own files stay untracked (and excluded) so that they never
	// appear in the staged diff under test.
	writeFile(t, filepath.Join(r.dir, "tools", "gitleaks", "pre-commit.sh"), readFile(t, "pre-commit.sh"), 0o644)
	writeFile(t, filepath.Join(r.dir, "tools", "lint-workflows", "install.sh"), "printf '%s\\n' '"+fake+"'\n", 0o644)
	writeFile(t, filepath.Join(r.dir, ".git", "info", "exclude"), "/tools/\n", 0o644)
	return r
}

// withBaseCommit creates a first commit (hook skipped) so HEAD exists.
func (r *hookRepo) withBaseCommit() *hookRepo {
	r.t.Helper()
	r.write("README.txt", "base\n")
	r.run("add", "README.txt")
	r.run("commit", "-q", "--no-verify", "-m", "base")
	return r
}

func (r *hookRepo) env() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_") || strings.HasPrefix(kv, "PATH=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"PATH="+r.path,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"FAKE_GITLEAKS_ARGV="+r.argv,
		"FAKE_GITLEAKS_RC="+r.gitlRC,
	)
}

// exec runs git in the repository and returns its combined output and exit
// error.
func (r *hookRepo) exec(args ...string) (string, error) {
	r.t.Helper()
	cmd := exec.Command(r.git, args...)
	cmd.Dir = r.dir
	if args[0] == "init" {
		cmd.Dir = r.scratch
	}
	cmd.Env = r.env()
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	err := cmd.Run()
	return output.String(), err
}

func (r *hookRepo) run(args ...string) string {
	r.t.Helper()
	out, err := r.exec(args...)
	if err != nil {
		r.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (r *hookRepo) write(rel, content string) {
	r.t.Helper()
	writeFile(r.t, filepath.Join(r.dir, rel), content, 0o644)
}

func (r *hookRepo) head() string {
	r.t.Helper()
	out, _ := r.exec("rev-parse", "-q", "--verify", "HEAD")
	return strings.TrimSpace(out)
}

// commit runs `git commit -q -m x <args...>` through the hook and reports
// whether HEAD moved, with the combined output. -q keeps git's own summary,
// which names the committed files, out of that output.
func (r *hookRepo) commit(args ...string) (bool, string) {
	r.t.Helper()
	before := r.head()
	out, err := r.exec(append([]string{"commit", "-q", "-m", "x"}, args...)...)
	after := r.head()
	moved := before != after
	if moved != (err == nil) {
		r.t.Fatalf("git commit exit %v but HEAD moved=%v\n%s", err, moved, out)
	}
	return moved, out
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// pathWithoutGo returns a PATH made of one fresh directory holding symlinks to
// the commands the hook (hook-wrapper.sh, pre-commit.sh and the stub
// install.sh) runs before it reaches the "go not found" branch: git and sh.
// printf and command are sh builtins, and the fake gitleaks is called by
// absolute path. Building the PATH this way, rather than dropping every PATH
// entry that holds go, still works where go shares a directory with git or sh
// (e.g. a distro package that installs /usr/bin/go).
func pathWithoutGo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "nogo-bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"git", "sh"} {
		target, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("%s not found: %v", name, err)
		}
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if isExecutable(filepath.Join(dir, "go")) {
		t.Fatalf("go is reachable on the go-less PATH %s", dir)
	}
	return dir
}

func isExecutable(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

func assertBlocked(t *testing.T, moved bool, out string, files ...string) {
	t.Helper()
	if moved {
		t.Fatalf("commit went through; want it blocked by gofmt\n%s", out)
	}
	for _, want := range append([]string{"gofmt", "-w", "not gofmt-formatted"}, files...) {
		if !strings.Contains(out, want) {
			t.Errorf("hook output lacks %q\n%s", want, out)
		}
	}
}

func assertPassed(t *testing.T, moved bool, out string) {
	t.Helper()
	if !moved {
		t.Fatalf("commit was blocked; want it to go through\n%s", out)
	}
}

func TestPreCommit_UnformattedStagedGoIsBlocked(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t).withBaseCommit()
	r.write("pkg/a.go", unformattedGo)
	r.write("pkg/ok.go", formattedGo)
	r.run("add", "pkg/a.go", "pkg/ok.go")
	moved, out := r.commit()
	assertBlocked(t, moved, out, "pkg/a.go")
	if strings.Contains(out, "pkg/ok.go") {
		t.Errorf("formatted pkg/ok.go was reported\n%s", out)
	}
}

func TestPreCommit_AllUnformattedFilesAreListed(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t).withBaseCommit()
	r.write("a.go", unformattedGo)
	r.write("b.go", unformattedGo)
	r.run("add", "a.go", "b.go")
	moved, out := r.commit()
	assertBlocked(t, moved, out, "a.go", "b.go")
}

func TestPreCommit_FormattedStagedWithUnformattedWorkTreePasses(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t).withBaseCommit()
	for _, p := range []string{"pkg/a.go", "a b/c.go"} {
		r.write(p, formattedGo)
		r.run("add", p)
		r.write(p, unformattedGo)
	}
	moved, out := r.commit()
	assertPassed(t, moved, out)
}

func TestPreCommit_UnformattedStagedWithFixedWorkTreeIsBlocked(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t).withBaseCommit()
	r.write("pkg/a.go", unformattedGo)
	r.run("add", "pkg/a.go")
	r.write("pkg/a.go", formattedGo)
	moved, out := r.commit()
	assertBlocked(t, moved, out, "pkg/a.go")
}

func TestPreCommit_TemporaryIndexIsChecked(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"commit -a":     {"-a"},
		"commit <path>": {"pkg/a.go"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newHookRepo(t).withBaseCommit()
			r.write("pkg/a.go", formattedGo)
			r.run("add", "pkg/a.go")
			r.run("commit", "-q", "--no-verify", "-m", "add a.go")
			r.write("pkg/a.go", unformattedGo)
			moved, out := r.commit(args...)
			assertBlocked(t, moved, out, "pkg/a.go")
		})
	}
}

func TestPreCommit_NonGoCommitDoesNotRunGo(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t).withBaseCommit()
	realGo, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go not found: %v", err)
	}
	wrapDir := filepath.Join(r.scratch, "gowrap")
	marker := filepath.Join(r.scratch, "go.invoked")
	writeFile(t, filepath.Join(wrapDir, "go"), "#!/bin/sh\n: >>'"+marker+"'\nexec '"+realGo+"' \"$@\"\n", 0o755)
	r.path = wrapDir + string(os.PathListSeparator) + r.path

	r.write("README.txt", "changed\n")
	r.run("add", "README.txt")
	moved, out := r.commit()
	assertPassed(t, moved, out)
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("go was invoked for a commit with no .go files\n%s", out)
	}

	// Control: the wrapper is on PATH and does record a call when a .go file
	// is staged, so the check above is not vacuous.
	r.write("a.go", formattedGo)
	r.run("add", "a.go")
	moved, out = r.commit()
	assertPassed(t, moved, out)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("go wrapper was not invoked for a .go commit; control failed\n%s", out)
	}
}

func TestPreCommit_GoMissingWarnsAndPasses(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t).withBaseCommit()
	r.path = pathWithoutGo(t)
	r.write("pkg/a.go", unformattedGo)
	r.run("add", "pkg/a.go")
	moved, out := r.commit()
	assertPassed(t, moved, out)
	for _, want := range []string{"go not found", "skipped"} {
		if !strings.Contains(out, want) {
			t.Errorf("hook output lacks %q\n%s", want, out)
		}
	}
}

func TestPreCommit_DeletingUnformattedGoPasses(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t).withBaseCommit()
	r.write("bad.go", unformattedGo)
	r.run("add", "bad.go")
	r.run("commit", "-q", "--no-verify", "-m", "add bad.go")
	r.run("rm", "-q", "bad.go")
	moved, out := r.commit()
	assertPassed(t, moved, out)
	// The fake gitleaks prints nothing, so any output came from the gofmt
	// step looking at the deleted file (e.g. git cat-file on the zero SHA).
	if out != "" {
		t.Errorf("hook printed output for a deletion-only commit\n%s", out)
	}
}

func TestPreCommit_SymlinkNamedGoIsNotChecked(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t).withBaseCommit()
	// The blob of a symlink is its target. gofmt reads "lib/real.txt" as the
	// expression lib / real.txt and would report it as unformatted, so this
	// fails if the hook ever feeds a symlink to gofmt.
	r.write("lib/real.txt", "not go\n")
	if err := os.Symlink("lib/real.txt", filepath.Join(r.dir, "link.go")); err != nil {
		t.Fatal(err)
	}
	r.run("add", "link.go", "lib/real.txt")
	moved, out := r.commit()
	assertPassed(t, moved, out)
	if strings.Contains(out, "link.go") {
		t.Errorf("symlink link.go was examined as Go source\n%s", out)
	}
}

func TestPreCommit_UnparseableGoWarnsAndPasses(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t).withBaseCommit()
	r.write("broken.go", "package x\n\nfunc {\n")
	r.run("add", "broken.go")
	moved, out := r.commit()
	assertPassed(t, moved, out)
	for _, want := range []string{"broken.go", "could not parse"} {
		if !strings.Contains(out, want) {
			t.Errorf("hook output lacks %q\n%s", want, out)
		}
	}
}

func TestPreCommit_GitleaksStillRuns(t *testing.T) {
	t.Parallel()
	t.Run("finding blocks", func(t *testing.T) {
		t.Parallel()
		r := newHookRepo(t).withBaseCommit()
		r.gitlRC = "1"
		r.write("README.txt", "changed\n")
		r.run("add", "README.txt")
		moved, out := r.commit()
		if moved {
			t.Fatalf("commit went through; want it blocked by gitleaks\n%s", out)
		}
		if !strings.Contains(out, "gitleaks found a possible credential") {
			t.Errorf("hook output lacks the gitleaks block message\n%s", out)
		}
	})
	t.Run("clean passes and scans the staged diff", func(t *testing.T) {
		t.Parallel()
		r := newHookRepo(t).withBaseCommit()
		r.write("a.go", formattedGo)
		r.run("add", "a.go")
		moved, out := r.commit()
		assertPassed(t, moved, out)
		if argv := readFile(t, r.argv); !strings.Contains(argv, "git --pre-commit --staged") {
			t.Errorf("gitleaks argv = %q, want it to contain %q", argv, "git --pre-commit --staged")
		}
	})
}

func TestPreCommit_UnbornBranchIsChecked(t *testing.T) {
	t.Parallel()
	r := newHookRepo(t)
	r.write("pkg/a.go", unformattedGo)
	r.run("add", "pkg/a.go")
	moved, out := r.commit()
	assertBlocked(t, moved, out, "pkg/a.go")
}
