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

.PHONY: test
test: ; go test $(GOTEST_ARGS)

presubmit:
	@echo
	@echo ">>> Check that the reported coverage figures are above the threshold"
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
	@echo "  * test-cover: run unit tests and check coverage against .testcoverage.yml"
	@echo "  * licenses:   check licenses of dependent packages"
	@echo "  * lint:       lint sources using .golangci.yml"
	@echo "  * presubmit:  check you are ready to push your local branch to remote"
	@echo "  * help:       print this menu"
