#!/bin/sh
# yorishiro-proxy: gitleaks pre-commit hook (installed by `make install-hooks`).
#
# Hooks live in the shared git dir, so this one file serves every worktree.
# It runs the worktree's own tools/gitleaks/pre-commit.sh rather than a copy,
# so a change to the scan reaches every worktree as soon as its branch has it.
hook="$(git rev-parse --show-toplevel)/tools/gitleaks/pre-commit.sh"
if [ -f "$hook" ]; then
	exec sh "$hook"
fi
# A branch created before the hook existed has no script to run. Let the commit
# through and say so; CI's secrets-scan job still scans the PR.
echo "pre-commit: $hook not found (branch predates the gitleaks hook); secret scan skipped." >&2
