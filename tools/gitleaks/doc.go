// Package gitleaks holds the tests for the pre-commit hook scripts in this
// directory (pre-commit.sh and hook-wrapper.sh). It has no Go code of its own:
// the tests drive the real scripts through `git commit` in a temporary
// repository, so they run as part of `make test`.
package gitleaks
