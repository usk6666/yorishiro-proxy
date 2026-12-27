#!/bin/sh
# pre-commit.sh -- two checks on what is about to be committed:
#   1. gitleaks scans the staged diff and blocks the commit if it adds anything
#      that looks like a credential;
#   2. gofmt checks the staged content of every staged .go file and blocks the
#      commit if any of it is not gofmt-formatted.
# Run by the hook that `make install-hooks` puts in the shared git dir
# (tools/gitleaks/hook-wrapper.sh), which calls the copy in the worktree being
# committed to. Keep this path: installed hooks call it.
#
# The repository is public, so a secret that is pushed is already published:
# CI's `secrets-scan` job can only tell you afterwards. This hook is the step
# that actually prevents it. `git commit --no-verify` skips it; CI does not.
#
# gitleaks is the version pinned in .workflow-lint-tools, fetched and
# checksum-verified by tools/lint-workflows/install.sh. TOOLS_DIR puts the
# download inside the shared git dir, so all worktrees (including the ones
# /autopilot creates for every Issue) reuse one copy instead of each fetching
# its own into bin/. If the download fails the commit is blocked: an unchecked
# commit is the one thing this hook must not let through silently.
#
# False positive? Put `gitleaks:allow` in a comment on that line, or (for a
# whole class of them) add a narrow allowlist to .gitleaks.toml.
#
# gofmt reads the blob in the index, never the work tree, so unstaged edits do
# not affect the result, and the temporary index of `git commit -a` /
# `git commit <path>` (GIT_INDEX_FILE, set by git) is what gets checked. The
# gofmt is the one of the `go` on PATH ($(go env GOROOT)/bin/gofmt), so a Go
# version other than CI's can disagree on a file. If there is no usable go, the
# check is skipped with a warning; CI's lint job runs the same check. A staged
# file gofmt cannot parse is reported but does not block, as `gofmt -l .` in
# `make lint` does.
set -eu

top=$(git rev-parse --show-toplevel)
cd "$top"
common=$(git rev-parse --path-format=absolute --git-common-dir)

if ! gitleaks=$(TOOLS_DIR="$common/yorishiro-tools" sh tools/lint-workflows/install.sh gitleaks); then
	echo "pre-commit: could not install gitleaks (see above); commit blocked." >&2
	echo "pre-commit: fix the download, or commit with --no-verify and rely on CI's secrets-scan." >&2
	exit 1
fi

if ! "$gitleaks" git --pre-commit --staged --no-banner --redact -v -c .gitleaks.toml .; then
	echo "" >&2
	echo "pre-commit: gitleaks found a possible credential in the staged changes; commit blocked." >&2
	echo "pre-commit: if it is a false positive, add a 'gitleaks:allow' comment on that line." >&2
	exit 1
fi

# --- gofmt on the staged content of staged .go files --------------------------
# --raw gives ":<oldmode> <newmode> <oldsha> <newsha> <status>\t<path>";
# deletions are filtered out, and with --no-renames a rename is an addition.
tab=$(printf '\t')
staged=$(git -c core.quotePath=false diff --cached --raw --no-renames --no-abbrev --diff-filter=d -- '*.go')
if [ -z "$staged" ]; then
	exit 0
fi

gofmt=
if ! command -v go >/dev/null 2>&1; then
	echo "pre-commit: go not found; gofmt check skipped (CI's lint job runs it)." >&2
elif ! goenv=$(go env GOROOT GOVERSION); then
	echo "pre-commit: 'go env' failed; gofmt check skipped (CI's lint job runs it)." >&2
else
	goroot=$(printf '%s\n' "$goenv" | sed -n 1p)
	goversion=$(printf '%s\n' "$goenv" | sed -n 2p)
	gofmt="$goroot/bin/gofmt"
	if [ ! -x "$gofmt" ]; then
		echo "pre-commit: $gofmt is not executable; gofmt check skipped (CI's lint job runs it)." >&2
		gofmt=
	fi
fi
if [ -z "$gofmt" ]; then
	exit 0
fi

bad=
while IFS= read -r line; do
	meta=${line%%"$tab"*}
	path=${line#*"$tab"}
	# shellcheck disable=SC2086 # deliberate field splitting
	set -- $meta
	case "$2" in 100644 | 100755) ;; *) continue ;; esac # skip symlinks, submodules
	# gofmt -l on stdin prints "<standard input>" (exit 0) when the content is
	# not formatted, and exits non-zero with a message when it cannot parse it.
	if out=$(git cat-file blob "$4" | "$gofmt" -l 2>&1); then
		if [ -n "$out" ]; then
			bad="$bad  $path
"
		fi
	else
		echo "pre-commit: $path: gofmt could not parse the staged content:" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
	fi
done <<STAGED
$staged
STAGED

if [ -n "$bad" ]; then
	echo "pre-commit: staged .go files are not gofmt-formatted (gofmt from $goversion); commit blocked." >&2
	printf '%s' "$bad" >&2
	echo "pre-commit: fix: \"$gofmt\" -w <file> && git add <file>" >&2
	echo "pre-commit: if <file> also has unstaged edits, stage only the formatting with 'git add -p <file>'." >&2
	exit 1
fi
