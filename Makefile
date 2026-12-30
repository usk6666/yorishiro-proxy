BINARY := yorishiro-proxy
BINDIR := bin
MODULE := github.com/usk6666/yorishiro-proxy
DIST_DIR := internal/mcp/webui/dist

VERSION ?= dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

# Pinned golangci-lint version. Single source of truth: .golangci-lint-version,
# which CI consumes via golangci-lint-action's `version-file` input, so the
# local and CI rule sets cannot drift.
#
# The `lint` recipe validates the file's shape (`vX.Y[.Z]`, one line) before
# using this value, so a missing / empty / CRLF / malformed file produces a
# named error instead of an empty substitution. The check lives in the recipe
# rather than a parse-time `$(error ...)` so that an unrelated target such as
# `make clean` still works when the file is broken.
GOLANGCI_LINT_VERSION := $(shell cat .golangci-lint-version 2>/dev/null)

.PHONY: build build-ui ensure-ui dev-ui test test-fast test-pkg test-depsec test-ui lint-ui test-e2e test-e2e-smoke test-cover vet lint check-licenses lint-workflows secrets-scan install-hooks fmt clean bench bench-compare

build: build-ui vet
	go build -ldflags "$(LDFLAGS)" -o $(BINDIR)/$(BINARY) ./cmd/yorishiro-proxy

build-ui:
	cd web && pnpm install --frozen-lockfile && pnpm run build

ensure-ui:
	@if [ ! -d $(DIST_DIR) ]; then $(MAKE) build-ui; fi

dev-ui:
	cd web && pnpm run dev

test-ui:
	cd web && pnpm install --frozen-lockfile && pnpm test

# lint-ui runs eslint over web/. The --max-warnings 0 gate lives in
# web/package.json's "lint" script so a local `pnpm run lint` and CI agree.
# `make lint` stays Go-only.
lint-ui:
	cd web && pnpm install --frozen-lockfile && pnpm run lint

# test runs the fast tier: untagged unit tests only. Used as the per-PR gate.
test: ensure-ui
	go test -race -v -timeout 4m ./...

# test-fast is an alias for `test` to make the 3-tier naming (fast/smoke/full)
# explicit at the call site (see USK-728).
test-fast: test

# test-pkg runs a single package (or package pattern) for the TDD red/green
# loop, so a failing test can be observed without the full 4-minute tier.
#   make test-pkg PKG=./internal/layer/http1/... [RUN='TestFoo|TestBar'] [TAGS=e2e]
# The values reach go test through the environment rather than recipe text,
# so shell metacharacters in them are never executed, and a PKG word that
# starts with `-` is rejected so it cannot smuggle in a go test flag (-exec).
test-pkg: export PKG := $(PKG)
test-pkg: export RUN := $(RUN)
test-pkg: export TAGS := $(TAGS)
test-pkg: ensure-ui
	@if [ -z "$$PKG" ]; then echo "usage: make test-pkg PKG=./internal/<pkg>/... [RUN=<regexp>] [TAGS=<build tags>]" >&2; exit 2; fi
	@for p in $$PKG; do case "$$p" in -*) echo "test-pkg: PKG must list packages, not flags: $$p" >&2; exit 2;; esac; done
	GODEBUG=http2xconnect=1 go test -race -v -timeout 10m -tags "$$TAGS" -run "$$RUN" $$PKG

# test-depsec gates tools/depsec, the separate stdlib-only Go module that drives
# the weekly Dependabot security-update workflow (not shipped in the binary).
# Run by ci.yml's `depsec-tool` job. Deliberately no `ensure-ui` prerequisite:
# that job installs only Go, and depsec does not embed the Web UI. The gofmt
# check is scoped to tools/depsec; the root `lint` target covers the rest.
test-depsec:
	@echo "==> gofmt check (tools/depsec)"
	@cd tools/depsec && { test -z "$$(gofmt -l .)" || (echo "not gofmt-clean:" && gofmt -l . && exit 1); }
	cd tools/depsec && go vet ./...
	cd tools/depsec && go test -race ./...

# test-e2e-smoke is the merge-gate tier: M46 harness scenarios (USK-722–USK-727),
# the differential representatives of each protocol (internal/mcptest), and a
# representative subset of connector / layer e2e tests covering each critical
# protocol path. The `e2e_smoke` build tag is an EXCLUSION filter:
# files marked `//go:build e2e && !e2e_smoke` are excluded from the smoke
# tier (they run only under `make test-e2e`). Files in the smoke tier keep
# the plain `//go:build e2e` constraint.
#
# It runs ONLY the tests declared in smoke files (USK-1209). Building with
# `-tags 'e2e e2e_smoke'` also compiles every untagged test, so a bare
# `go test ./...` here would re-run the whole fast tier, which CI already runs
# in the `test` job. tools/smokeselect derives the selection from `go list`
# and the Go parser -- nothing is hard-coded -- and prints an anchored -run
# regexp on line 1 followed by the packages that declare smoke tests. It exits
# non-zero on any go list error or an empty selection, and the recipe stops
# there rather than falling through to an unfiltered or empty go test.
# For the old "untagged + smoke" coverage, run `make test test-e2e-smoke`.
test-e2e-smoke: ensure-ui
	@sel=$$(go run ./tools/smokeselect) || { echo "test-e2e-smoke: smoke test selection failed" >&2; exit 1; }; \
	 run=$$(printf '%s\n' "$$sel" | sed -n 1p); \
	 pkgs=$$(printf '%s\n' "$$sel" | sed 1d); \
	 if [ -z "$$run" ] || [ -z "$$pkgs" ]; then echo "test-e2e-smoke: empty smoke test selection" >&2; exit 1; fi; \
	 echo "==> smoke tier: $$(printf '%s\n' "$$run" | tr '|' '\n' | wc -l | tr -d ' ') top-level tests in $$(printf '%s\n' "$$pkgs" | wc -l | tr -d ' ') packages"; \
	 echo "go test -race -v -timeout 10m -tags 'e2e e2e_smoke' -run '<selection>' "$$pkgs; \
	 go test -race -v -timeout 10m -tags 'e2e e2e_smoke' -run "$$run" $$pkgs

# test-e2e is the full tier: every test guarded by `//go:build e2e` (smoke
# files included). Run nightly via the `nightly-e2e.yml` workflow; not part
# of the per-PR gate.
#
# GODEBUG=http2xconnect=1 enables RFC 8441 extended CONNECT in the
# golang.org/x/net/http2 transport AND server (read at package init).
# Required by the wss-over-h2 e2e tests (USK-781 in connector,
# TestE2E_ConnectModes_WSSOverH2_Full in mcptest); the proxy itself uses
# its own HTTP/2 layer and does not need this flag.
test-e2e: ensure-ui
	GODEBUG=http2xconnect=1 go test -race -v -timeout 30m -tags e2e ./...

test-cover: ensure-ui
	go test -race -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

vet: ensure-ui
	go vet ./...

fmt:
	gofmt -w .

# lint = the Go toolchain's own gofmt over the whole tree, plus golangci-lint for
# govet / staticcheck / unused / ineffassign / gocyclo (see .golangci.yml for why
# gofmt is deliberately NOT delegated to golangci-lint).
lint: ensure-ui
	@echo "==> gofmt check"
	@test -z "$$(gofmt -l .)" || (echo "Files not formatted:" && gofmt -l . && exit 1)
	@raw=$$(cat .golangci-lint-version 2>/dev/null); \
	 lines=$$(printf '%s\n' "$$raw" | grep -c ''); \
	 if [ "$$lines" -ne 1 ] || ! printf '%s' "$$raw" | grep -Eq '^v[0-9]+\.[0-9]+(\.[0-9]+)?$$'; then \
		echo ".golangci-lint-version must hold exactly one version tag, e.g. v2.13.2."; \
		if [ ! -f .golangci-lint-version ]; then \
			echo "  -> the file is missing."; \
		elif [ -z "$$raw" ]; then \
			echo "  -> the file is empty."; \
		elif [ "$$lines" -ne 1 ]; then \
			echo "  -> it holds $$lines lines; expected exactly one."; \
		elif printf '%s' "$$raw" | tr -d '\r' | grep -Eq '^v[0-9]+\.[0-9]+(\.[0-9]+)?$$'; then \
			echo "  -> it has CRLF line endings; re-check it out with LF (.gitattributes pins this)."; \
		else \
			echo "  -> got: $$raw"; \
		fi; \
		echo "golangci-lint-action's version-file input enforces the same vX.Y[.Z] shape in CI,"; \
		echo "though it trims surrounding whitespace first, so this check is the stricter of the two."; \
		exit 1; \
	 fi
	@pinned='$(GOLANGCI_LINT_VERSION)'; bad=0; \
	 if ! command -v golangci-lint >/dev/null 2>&1; then \
		echo "golangci-lint not found on PATH."; \
		bad=1; \
	 else \
		have="v$$(golangci-lint version --short)"; \
		if [ "$$have" != "$$pinned" ]; then \
			echo "golangci-lint version mismatch: have $$have, pinned $$pinned."; \
			echo "Local results can diverge from CI."; \
			bad=1; \
		fi; \
	 fi; \
	 if [ "$$bad" -eq 1 ]; then \
		echo "Install the pinned version -- do NOT use 'go install ...@latest':"; \
		echo "golangci-lint $$pinned declares 'go 1.26.0', so building it from source"; \
		echo "needs go1.26+, which is exactly the breakage USK-1043 removes."; \
		echo ""; \
		echo "  curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/$$pinned/install.sh \\"; \
		echo "    | sh -s -- -b $$(go env GOPATH)/bin $$pinned"; \
		exit 1; \
	 fi
	@echo "==> golangci-lint $(GOLANGCI_LINT_VERSION)"
	golangci-lint run

# check-licenses = the licenses of everything that ships (Go modules in the
# binary, npm packages in the Web UI) against tools/licenses' tables and Allowed
# list. Run by ci.yml's `licenses` job. When it fails, read the license file it
# names and update that row in tools/licenses/{licenses,npm-licenses}.txt; the
# ids are never generated. No `ensure-ui` prerequisite: it reads
# web/node_modules, not dist/. The release writes the listing itself with
# `go run ./tools/licenses write -o FILE`.
check-licenses:
	cd web && pnpm install --frozen-lockfile
	go run ./tools/licenses check

# lint-workflows = static checks on .github/workflows, kept OUT of `lint`
# because it needs the network (tool downloads, GitHub API) and none of the Go /
# UI toolchain. CI runs it as ci.yml's `lint-workflows` job.
#
# Every tool is pinned -- version and sha256 -- in .workflow-lint-tools and
# fetched into bin/tools/<tool>-<version>/ by tools/lint-workflows/install.sh,
# which re-verifies the cached download on every run. All five are installed
# before anything runs, so a checksum mismatch stops the target first. The
# checks themselves all run even when an earlier one fails (each failure is
# reported in one pass), and the target exits non-zero if any of them failed.
#
#   needs guard  every ci.yml job is in status-check's `needs:` (yq)
#   permissions  every job in every workflow declares its own `permissions:`
#   guard        (yq). ghalint's job_permissions cannot: it only fires when a
#                top-level grant exists, and our workflows set `permissions: {}`.
#   pinact       full-SHA pins whose `# vX.Y.Z` comment names that commit, and
#                no action younger than 7 days. --verify-comment calls the
#                GitHub API: CI passes PINACT_GITHUB_TOKEN; locally pinact
#                picks up a token from its usual sources (e.g. GITHUB_TOKEN).
#   ghalint      permissions / timeout / persist-credentials / secret policies
#                (.github/ghalint.yaml hands pinning to pinact)
#   actionlint   expressions, contexts and `run:` scripts. actionlint silently
#                skips shellcheck when it cannot find it -- both when it is not
#                on PATH and when an explicit -shellcheck=<path> does not exist
#                -- so the pinned binary is passed explicitly AND checked with
#                `[ -x ]` first, failing loudly instead of losing the shell
#                check. -pyflakes= disables the python check for the same
#                determinism reason (no workflow has a python `run:` step).
#   shellcheck   the helper scripts in tools/lint-workflows/ and tools/gitleaks/.
lint-workflows:
	@set -e; i=tools/lint-workflows/install.sh; \
	 yq=$$(sh $$i yq); pinact=$$(sh $$i pinact); ghalint=$$(sh $$i ghalint); \
	 actionlint=$$(sh $$i actionlint); shellcheck=$$(sh $$i shellcheck); \
	 [ -x "$$shellcheck" ] || { echo "lint-workflows: shellcheck is not executable: $$shellcheck" >&2; exit 1; }; \
	 set +e; rc=0; \
	 echo "==> status-check needs guard"; sh tools/lint-workflows/check-status-needs.sh "$$yq" .github/workflows/ci.yml || rc=1; \
	 echo "==> job permissions guard"; sh tools/lint-workflows/check-job-permissions.sh "$$yq" .github/workflows/*.yml || rc=1; \
	 echo "==> pinact run --check --verify-comment --min-age 7"; "$$pinact" run --check --verify-comment --min-age 7 || rc=1; \
	 echo "==> ghalint run"; "$$ghalint" run || rc=1; \
	 echo "==> actionlint (shellcheck $$("$$shellcheck" --version | sed -n 's/^version: //p'))"; \
	 "$$actionlint" -shellcheck="$$shellcheck" -pyflakes= || rc=1; \
	 echo "==> shellcheck tools/lint-workflows tools/gitleaks"; "$$shellcheck" tools/lint-workflows/*.sh tools/gitleaks/*.sh || rc=1; \
	 [ "$$rc" -eq 0 ] || echo "lint-workflows: one or more checks failed (see above)" >&2; \
	 exit $$rc

# secrets-scan = gitleaks over the commits in GITLEAKS_RANGE (a `git log`
# range; default: what this branch adds on top of origin/main), with the rules
# in .gitleaks.toml. Only lines those commits ADD are scanned, so findings
# already on main never fail it. CI runs it as ci.yml's `secrets-scan` job with
# the PR's base..head. gitleaks is pinned in .workflow-lint-tools and fetched
# by tools/lint-workflows/install.sh, like the workflow-lint tools.
GITLEAKS_RANGE ?= origin/main..HEAD
secrets-scan:
	@set -e; gitleaks=$$(sh tools/lint-workflows/install.sh gitleaks); \
	 echo "==> gitleaks git --log-opts=$(GITLEAKS_RANGE)"; \
	 "$$gitleaks" git --no-banner --redact -v -c .gitleaks.toml --log-opts="$(GITLEAKS_RANGE)" .

# install-hooks = put the gitleaks pre-commit hook (tools/gitleaks/hook-wrapper.sh)
# into the hooks dir that `git commit` uses. That dir is shared by the main
# clone and every worktree, so one run covers all of them, /autopilot's
# included; run it once per clone. An existing pre-commit hook that is not
# ours is left alone and the target fails, rather than being overwritten.
install-hooks:
	@set -e; hooks=$$(git rev-parse --path-format=absolute --git-path hooks); f="$$hooks/pre-commit"; \
	 if [ -e "$$f" ] && ! grep -q 'yorishiro-proxy: gitleaks pre-commit hook' "$$f"; then \
		echo "install-hooks: $$f exists and is not the gitleaks hook; not overwriting it." >&2; \
		echo "install-hooks: call tools/gitleaks/pre-commit.sh from it by hand instead." >&2; \
		exit 1; \
	 fi; \
	 mkdir -p "$$hooks"; install -m 0755 tools/gitleaks/hook-wrapper.sh "$$f"; \
	 echo "install-hooks: installed $$f"

bench: ensure-ui
	go test -bench=. -benchmem -run=^$$ ./...

bench-compare:
	@echo "Usage: run benchmarks before and after changes, then compare with benchstat."
	@echo ""
	@echo "  make bench > old.txt"
	@echo "  # ... apply changes ..."
	@echo "  make bench > new.txt"
	@echo "  benchstat old.txt new.txt"
	@echo ""
	@echo "Install benchstat: go install golang.org/x/perf/cmd/benchstat@latest"

clean:
	rm -rf $(BINDIR) coverage.out coverage.html
