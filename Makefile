.DEFAULT_GOAL := test

export GO111MODULE := on
export SHELL := /bin/bash

GOPKG := github.com/veraison/psatoken
GOPKG += github.com/veraison/psatoken/encoding

include mk/cover.mk
include mk/lint.mk


ifeq ($(MAKECMDGOALS),test)
GOTEST_ARGS ?= -v -race $(GOPKG)
endif

COVER_THRESHOLD := $(shell grep '^name: cover' .github/workflows/ci-go-cover.yml | cut -c13-)

.PHONY: test
test: ; go test $(GOTEST_ARGS)

FUZZTIME ?= 30s
FUZZ_TARGETS ?= FuzzClaimsCBOR FuzzClaimsJSON FuzzEvidence

# go only supports fuzzing one target at a time
.PHONY: fuzz
fuzz:
	@set -e; for target in $(FUZZ_TARGETS); do \
		go test -run '^$$' -fuzz "^$$target\$$" -fuzztime $(FUZZTIME) .; \
	done

presubmit:
	@echo
	@echo ">>> Check that the reported coverage figures are $(COVER_THRESHOLD)"
	@echo
	$(MAKE) test-cover
	@echo
	@echo ">>> Fix any lint error"
	@echo
	$(MAKE) lint

.PHONY: licenses
licenses: ; @./scripts/licenses.sh

.PHONY: help
help:
	@echo "Available targets:"
	@echo "  * test:       run unit tests for $(GOPKG)"
	@echo "  * test-cover: run unit tests and measure coverage for $(GOPKG)"
	@echo "  * fuzz:       run each fuzz target for FUZZTIME (default: 30s)"
	@echo "  * licenses:   check licenses of dependent packages"
	@echo "  * lint:       lint sources using default configuration"
	@echo "  * presubmit:  check you are ready to push your local branch to remote"
	@echo "  * help:       print this menu"
