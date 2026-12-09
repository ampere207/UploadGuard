SHELL := /bin/bash
COMPOSE := docker compose -f deploy/docker-compose.yml
FUZZTIME ?= 30s
# package:target pairs run by fuzz-short
FUZZ_TARGETS := ./internal/detect:FuzzDetect ./internal/detect:FuzzPNGWalk \
	./internal/handlers/image:FuzzImage ./internal/verdict/tb3:FuzzTB3
STATICCHECK := $(shell command -v staticcheck 2>/dev/null || ls $$(go env GOPATH)/bin/staticcheck 2>/dev/null)
# Runs a command as the only process of a systemd scope with a delegated cgroup
# (cpu/memory/pids), which the sandbox needs to create per-job cgroups.
DELEGATED := systemd-run --user --scope -q -p Delegate=yes
DEV_ENV := set -a && source deploy/dev.env && set +a

.PHONY: build test lint fuzz-short compose-up compose-down migrate workers selftest test-sandbox demo

build:
	go build ./...

test:
	go test -race ./...

lint:
	go vet ./...
	go vet -tags selftest ./cmd/ug-worker
ifneq ($(STATICCHECK),)
	$(STATICCHECK) ./...
else
	@echo "staticcheck not installed; skipped (go install honnef.co/go/tools/cmd/staticcheck@latest)"
endif

fuzz-short:
	@set -e; for t in $(FUZZ_TARGETS); do pkg=$${t%%:*}; fn=$${t##*:}; \
	echo "== $$fn ($$pkg) for $(FUZZTIME)"; \
	go test $$pkg -run '^$$' -fuzz "^$$fn$$" -fuzztime $(FUZZTIME); done

# Worker binaries MUST be CGO_ENABLED=0 (all-thread no_new_privs/Landlock).
workers:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/ug-worker ./cmd/ug-worker
	CGO_ENABLED=0 go build -trimpath -tags selftest -o bin/ug-worker-canary ./cmd/ug-worker
	go build -o bin/ug-orchestrator ./cmd/ug-orchestrator
	go build -o bin/ugctl ./cmd/ugctl

selftest: workers
	$(DELEGATED) bin/ug-orchestrator selftest

# Sandbox + end-to-end tests: compiled test binaries run directly in a delegated
# scope (the `go` tool itself must not sit in that cgroup). The e2e test needs
# `make compose-up migrate`; it skips with a message if they are not reachable.
test-sandbox: workers
	go test -c -race -tags sandbox -o bin/sandbox.test ./internal/sandbox
	go test -c -race -tags sandbox -o bin/jobs.test ./internal/jobs
	$(DEV_ENV) && UG_WORKER_BIN=$(CURDIR)/bin/ug-worker UG_CANARY_BIN=$(CURDIR)/bin/ug-worker-canary \
		$(DELEGATED) bin/sandbox.test -test.v -test.count=1
	$(DEV_ENV) && UG_WORKER_BIN=$(CURDIR)/bin/ug-worker UG_CANARY_BIN=$(CURDIR)/bin/ug-worker-canary \
		UG_POLICY_DIR=$(CURDIR)/policies $(DELEGATED) bin/jobs.test -test.v -test.count=1

# Process one file end to end: make demo FILE=path PROFILE=media
demo: workers
	$(DEV_ENV) && bin/ugctl ingest $(FILE) --profile $(PROFILE) | $(DELEGATED) bin/ug-orchestrator run-job

compose-up:
	$(COMPOSE) up -d --wait postgres redis minio
	$(COMPOSE) run --rm minio-init

compose-down:
	$(COMPOSE) down

migrate:
	bash deploy/migrate.sh
