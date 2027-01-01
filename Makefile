# SPDX-License-Identifier: MIT
# Copyright (c) 2027 eshu-hq

GO ?= go
GOTOOLCHAIN ?= go1.26.12
export GOTOOLCHAIN

INDEX ?= dist/community-extension-index.yaml
BASE ?= origin/main
# Path to a checkout of eshu-hq/eshu, used by verify-core. make verify runs the
# core verifier only when this is set.
ESHU_CORE ?=
# Optional CI verification records (a JSON file or directory) for compile and
# verify-core. Without them every published entry compiles as missing_proof.
VERIFICATION_RESULTS ?=
VERIFICATION_FLAG = $(if $(VERIFICATION_RESULTS),--verification-results $(VERIFICATION_RESULTS))

.PHONY: all build test vet fmt fmt-check compile check check-drift check-append-only conformance-plan verify-core verify

all: verify

build:
	$(GO) build -o dist/registry-index ./cmd/registry-index

test:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

fmt-check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "gofmt needed"; exit 1; }

compile:
	$(GO) run ./cmd/registry-index compile $(VERIFICATION_FLAG) --out $(INDEX)

check:
	$(GO) run ./cmd/registry-index check

# Compiles twice and requires identical bytes.
check-drift:
	$(GO) run ./cmd/registry-index check-drift $(VERIFICATION_FLAG)

check-append-only:
	$(GO) run ./cmd/registry-index check-append-only --base $(BASE)

conformance-plan:
	$(GO) run ./cmd/registry-index conformance-plan

# Runs the shipped offline verifier from a core checkout against the compiled index.
verify-core: compile
	@test -n "$(ESHU_CORE)" || { echo "set ESHU_CORE=<eshu-checkout-dir>, a checkout of eshu-hq/eshu"; exit 1; }
	cd "$(ESHU_CORE)/go" && $(GO) run ./cmd/eshu-admin component index verify "$(CURDIR)/$(INDEX)"

# Local checks only: format, vet, race tests, entry validation, and compile
# reproducibility always run. Append-only runs when $(BASE) resolves, and the
# core verifier runs when ESHU_CORE is set; each prints SKIPPED otherwise.
# Cosign and SLSA provenance and collector or rule-pack conformance need
# published artifacts and publisher source, so they run only in CI and the
# badges this target derives stay missing_proof for published entries.
verify: fmt-check vet test check check-drift
	@if git rev-parse --verify --quiet "$(BASE)^{commit}" >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory check-append-only; \
	else \
		echo "SKIPPED append-only: base ref $(BASE) not found; fetch it or set BASE="; \
	fi
	@if [ -n "$(ESHU_CORE)" ]; then \
		$(MAKE) --no-print-directory verify-core; \
	else \
		echo "SKIPPED core verifier: set ESHU_CORE=<eshu-checkout-dir>"; \
	fi
	@echo "NOT RUN locally: Cosign/SLSA provenance and conformance (CI only: pr-verify.yml)"
