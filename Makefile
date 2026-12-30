GO ?= go
VERSION ?= dev
LDFLAGS := -X github.com/relux-works/curator-rs/internal/version.value=$(VERSION)

.PHONY: build test fmt lint vet naming-gate check spec-sync \
	rust-lint rust-test rust-prop rust-security rust-proof rust-proof-tree rust-verify

build:
	cargo build --release --locked --bin curator --bin curator-configurator --bin curator-skill-runtime
	mkdir -p bin
	cp target/release/curator target/release/curator-configurator target/release/curator-skill-runtime bin/
	$(GO) build -ldflags '$(LDFLAGS)' -o bin/curator-seat ./cmd/curator-seat
	CGO_ENABLED=0 $(GO) build -ldflags '$(LDFLAGS)' -o bin/curator-proxy ./cmd/curator-proxy
	CGO_ENABLED=0 $(GO) build -ldflags '$(LDFLAGS)' -o bin/curator-firewall ./cmd/curator-firewall

test:
	$(GO) test -race -count=1 ./...

fmt:
	gofmt -l -w cmd internal pkg tools

vet:
	$(GO) vet ./...

lint:
	golangci-lint run

naming-gate:
	bash .github/ci/naming-gate.sh

check: vet test
	@rc=0; \
	if [ -n "$$(gofmt -l cmd internal pkg tools)" ]; then echo 'gofmt: files need formatting:'; gofmt -l cmd internal pkg tools; rc=1; fi; \
	bash .github/ci/release-source-gate.sh || rc=1; \
	bash .github/ci/release-workflow-gate.sh || rc=1; \
	bash .github/ci/naming-gate.sh || rc=1; \
	exit $$rc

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
