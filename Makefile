GO ?= go
VERSION ?= dev
LDFLAGS := -X github.com/relux-works/curator-rs/internal/version.value=$(VERSION)

# Compiled-build CI gates. EVIDENCE is where each gate writes its raw
# `go test -json` stream, its suite plan and its platform-case report, so a
# claim about a gate can always be checked against the run that produced it.
EVIDENCE ?= .temp/ci-evidence
GO_TEST_TIMEOUT ?= 60m
TEST_GATE := .github/ci/test-gate.sh
CANDIDATE := .github/ci/candidate-suite.sh
CAPTURE_SOURCE_REV := 44ff5d16c7dc6d2382981b83e14b0efd9ffddb85
CAPTURE_SOURCE_REMOTE := https://github.com/relux-works/curator.git
CAPTURE_SOURCE_DIR := $(CURDIR)/.temp/capture-source-44ff
CAPTURE_WORKFLOW_PATH := $(CAPTURE_SOURCE_DIR)/.github/workflows/original-capture-native.yml

.PHONY: build test fmt lint vet check \
	require-pin-root ci-test race race-full check-ci \
	gate-selftest ledger-check no-broad-suppression \
	verify-spec-pin candidate-verify-ref candidate-record candidate-test \
	capture-source capture-source-revision spec-sync \
	rust-lint rust-test rust-prop rust-security rust-proof rust-proof-tree rust-verify

build:
	cargo build --release --bin curator --bin curator-configurator --bin curator-skill-runtime
	mkdir -p bin
	cp target/release/curator target/release/curator-configurator target/release/curator-skill-runtime bin/
	$(GO) build -ldflags '$(LDFLAGS)' -o bin/curator-seat ./cmd/curator-seat
	$(GO) build -ldflags '$(LDFLAGS)' -o bin/curator-proxy ./cmd/curator-proxy
	$(GO) build -ldflags '$(LDFLAGS)' -o bin/curator-firewall ./cmd/curator-firewall

capture-source-revision:
	@printf '%s\n' '$(CAPTURE_SOURCE_REV)'

capture-source:
	@git check-ignore -q .temp/capture-source-44ff || { \
		echo '.temp/capture-source-44ff must be ignored before materializing capture sources'; \
		exit 1; \
	}
	$(GO) run ./internal/harnessparity/cmd/capture-source materialize \
		--revision '$(CAPTURE_SOURCE_REV)' \
		--remote '$(CAPTURE_SOURCE_REMOTE)' \
		--destination '$(CAPTURE_SOURCE_DIR)'

test: capture-source
	CAPTURE_WORKFLOW_PATH='$(CAPTURE_WORKFLOW_PATH)' $(GO) test ./...

fmt:
	gofmt -l -w .

vet:
	$(GO) vet ./...

lint:
	golangci-lint run

check: capture-source vet test
	@test -z "$$(gofmt -l .)" || { echo 'gofmt: files need formatting:'; gofmt -l .; exit 1; }

# --- CI gates ---------------------------------------------------------------
#
# These targets are the local mirror of the workflow. CI calls the scripts
# directly rather than through `make`, because `make` is not a guaranteed tool
# on windows-latest; the recipes below invoke exactly the same scripts with
# exactly the same environment, so a green `make check-ci` means the same thing
# the job does.
#
# Every gate consumes a protocol suite root. CI exports it from the committed
# pin; a local run must supply it explicitly, because a gate that quietly runs
# with the conformance suite unset is a smaller gate wearing the same name.
require-pin-root:
	@test -n "$(CURATOR_CONFORMANCE_ROOT)" || { \
		echo 'CURATOR_CONFORMANCE_ROOT is required by this gate.'; \
		echo 'CI exports it from the committed SPEC_PIN checkout; locally, point it'; \
		echo 'at a materialised <curator-spec>/conformance/v1 directory.'; \
		exit 1; }

# Mirrors the `test` job's gate step: plan from the root, run the planned
# package set, enforce the platform-case ledger.
ci-test: require-pin-root
	GO='$(GO)' GO_TEST_TIMEOUT='$(GO_TEST_TIMEOUT)' \
		bash $(TEST_GATE) '$(EVIDENCE)/test'

# Mirrors the `race` job. The package set is not narrowed by hand: the same
# plan decides it, so no maintained list can drift out of coverage.
race: require-pin-root
	GO='$(GO)' GO_TEST_TIMEOUT='$(GO_TEST_TIMEOUT)' GO_TEST_FLAGS='-race' \
		bash $(TEST_GATE) '$(EVIDENCE)/race'

race-full: race

# Proves the ledger's per-platform claims against the real per-GOOS builds.
ledger-check:
	bash .github/ci/ledger-consistency.sh '$(EVIDENCE)/ledger'

no-broad-suppression:
	bash .github/ci/no-broad-suppression.sh

# Proves the gates reject what they claim to reject. Needs no conformance
# root, no network and no Go build.
gate-selftest:
	bash .github/ci/gate-selftest.sh

verify-spec-pin: require-pin-root
	$(GO) run ./cmd/curator-spec-pin \
		--root "$$(cd '$(CURATOR_CONFORMANCE_ROOT)/../..' && pwd)" \
		--revision '$(SPEC_PIN)'

# Mirrors the `test` job end to end, in order, over the same paths CI checks
# (`check` keeps its wider `.` scope, which additionally walks the skills
# submodule).
check-ci: require-pin-root
	@test -z "$$(gofmt -l cmd internal)" || { echo 'gofmt: files need formatting:'; gofmt -l cmd internal; exit 1; }
	$(GO) vet ./...
	$(MAKE) ledger-check
	$(MAKE) ci-test

# --- Candidate protocol suite ----------------------------------------------
#
# Non-default by construction: nothing here reads or writes the committed pin.
# `candidate-test` sets CI_REQUIRE_FULL_ROOT=1, exactly as the workflow's
# candidate job does, so a candidate root that cannot serve a package fails
# instead of quietly deferring it.
candidate-verify-ref:
	@test -n "$(CANDIDATE_REF)" || { echo 'CANDIDATE_REF is required'; exit 1; }
	bash $(CANDIDATE) verify-ref '$(CANDIDATE_REF)'

candidate-record:
	@test -n "$(CANDIDATE_ROOT)" || { echo 'CANDIDATE_ROOT is required'; exit 1; }
	bash $(CANDIDATE) record '$(CANDIDATE_ROOT)' '$(EVIDENCE)/candidate'

candidate-test:
	@test -n "$(CANDIDATE_ROOT)" || { echo 'CANDIDATE_ROOT is required'; exit 1; }
	CURATOR_CONFORMANCE_ROOT='$(CANDIDATE_ROOT)' CI_REQUIRE_FULL_ROOT=1 \
	GO='$(GO)' GO_TEST_TIMEOUT='$(GO_TEST_TIMEOUT)' \
		bash $(TEST_GATE) '$(EVIDENCE)/candidate-test'

spec-sync:
	axiloom spec sync --commit

RUST_TEST ?= rust-test
REMOTE ?=
RUST_TEST_TIMEOUT ?= 300
SSH_FORWARD_AGENT ?= 0
PROOF_REV ?= $(shell jq -r .source_rev lean/proof-attestation.json)
ifneq ($(strip $(RUST_TEST_WORKER_MANIFEST)),)
export RUST_TEST_WORKER_MANIFEST
MANIFEST_ENV = RUST_TEST_WORKER_MANIFEST="$(RUST_TEST_WORKER_MANIFEST)"
endif
WORKER_SHA ?= $(shell $(MANIFEST_ENV) $(RUST_TEST) proof-tree --print-verifier-sha256)
RUST_REMOTE = $(RUST_TEST) --remote $(REMOTE) --worker-sha256 $(WORKER_SHA) --timeout $(RUST_TEST_TIMEOUT) $(if $(filter 1,$(SSH_FORWARD_AGENT)),--ssh-forward-agent)

ifneq ($(filter rust-%,$(MAKECMDGOALS)),)
ifeq ($(strip $(REMOTE)),)
$(error REMOTE=<ssh-alias> is required; see AGENTS.md)
endif
WORKER_SHA := $(strip $(WORKER_SHA))
ifeq ($(strip $(WORKER_SHA)),)
$(error Cannot determine verifier SHA-256. Set WORKER_SHA or RUST_TEST_WORKER_MANIFEST)
endif
endif

rust-lint rust-test rust-prop rust-security rust-proof:
	$(RUST_REMOTE) $(patsubst rust-%,%,$@)

rust-proof-tree:
	@test -n "$(PROOF_REV)" || { echo 'missing source_rev in lean/proof-attestation.json'; exit 1; }
	@git --no-replace-objects rev-parse --verify "$(PROOF_REV)^{commit}" >/dev/null
	@git --no-replace-objects diff --exit-code --quiet "$(PROOF_REV)" HEAD -- . ':(exclude)lean/proof-attestation.json' || { \
		echo "HEAD differs from attested PROOF_REV $(PROOF_REV); regenerate lean/proof-attestation.json"; \
		exit 1; \
	}
	@git --no-replace-objects diff --cached --exit-code --quiet -- . ':(exclude)lean/proof-attestation.json' || { \
		echo "staged changes outside lean/proof-attestation.json; commit source and regenerate lean/proof-attestation.json"; \
		exit 1; \
	}
	@git --no-replace-objects diff --exit-code --quiet -- . ':(exclude)lean/proof-attestation.json' || { \
		echo "unstaged changes outside lean/proof-attestation.json; commit source and regenerate lean/proof-attestation.json"; \
		exit 1; \
	}
	@UNTRACKED=$$(git --no-replace-objects ls-files --others --exclude-standard -- . ':(exclude)lean/proof-attestation.json') && test -z "$$UNTRACKED" || { \
		echo "untracked files outside lean/proof-attestation.json; commit source and regenerate lean/proof-attestation.json"; \
		exit 1; \
	}
	@FLAGS=$$(git --no-replace-objects ls-files -v) && ! printf '%s\n' "$$FLAGS" | grep -q '^[a-zS]' || { \
		echo "unchecked git index flags (assume-unchanged/skip-worktree) present; clear before proof offload"; \
		exit 1; \
	}
	$(RUST_TEST) proof-tree --validate-attestation-stdin < lean/proof-attestation.json
	$(RUST_REMOTE) --rev $(PROOF_REV) proof-tree --strict-fspec --strict-shell-seam --compare-attestation lean/proof-attestation.json

rust-verify: rust-lint rust-test rust-prop rust-security rust-proof-tree
