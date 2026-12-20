#!/bin/sh
# pre-commit.sh -- scan the staged diff with gitleaks and block the commit if it
# adds anything that looks like a credential. Run by the hook that
# `make install-hooks` puts in the shared git dir (tools/gitleaks/hook-wrapper.sh),
# which calls the copy in the worktree being committed to.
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
