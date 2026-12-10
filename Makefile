SHELL := /bin/bash
COMPOSE := docker compose -f deploy/docker-compose.yml
FUZZTIME ?= 30s
# package:target pairs run by fuzz-short
FUZZ_TARGETS := ./internal/detect:FuzzDetect ./internal/detect:FuzzPNGWalk \
	./internal/handlers/image:FuzzImage ./internal/verdict/tb3:FuzzTB3 \
	./internal/handlers/svg:FuzzSVGSanitize ./internal/handlers/archive:FuzzZIP \
	./internal/handlers/pdf:FuzzPDFValidate ./internal/handlers/pdf:FuzzContentStream \
	./internal/handlers/ooxml:FuzzOOXMLParts ./internal/handlers/text:FuzzText ./internal/ingest:FuzzEnvelope
STATICCHECK := $(shell command -v staticcheck 2>/dev/null || ls $$(go env GOPATH)/bin/staticcheck 2>/dev/null)
# Runs a command as the only process of a systemd scope with a delegated cgroup
# (cpu/memory/pids), which the sandbox needs to create per-job cgroups.
DELEGATED := systemd-run --user --scope -q -p Delegate=yes
DEV_ENV := set -a && source deploy/dev.env && set +a
DEV_ENV_ABS := set -a && source $(CURDIR)/deploy/dev.env && set +a

.PHONY: corpus eval oracle fuzz-long test-resource build test lint fuzz-short compose-up compose-down migrate tools workers selftest test-integration test-sandbox demo

# Native tools, pinned by version and digest (spec §13). Downloaded into
# third_party/bin (git-ignored); never installed system-wide.
RESVG_VERSION := 0.51.0
RESVG_ARCH := $(shell uname -m | sed 's/arm64/aarch64/')
RESVG_SHA256_aarch64 := 1446361095f6adec060b7fdab67aa41c3fc223d370fb99e3974d117c5dbe24cd
RESVG_SHA256_x86_64 := e2a3e1fd663fe4d1bb9569b8080dd86115194a47cdf3462c98bdcb2f1c453bb8
RESVG_TARBALL := third_party/dl/resvg-$(RESVG_VERSION)-linux-$(RESVG_ARCH).tar.gz

build:
	go build ./...

test:
	go test -race ./...

lint:
	go vet ./...
	go vet -tags selftest ./cmd/ug-worker
	go vet -tags sandbox,integration ./internal/... ./eval/...
ifneq ($(STATICCHECK),)
	$(STATICCHECK) ./...
else
	@echo "staticcheck not installed; skipped (go install honnef.co/go/tools/cmd/staticcheck@latest)"
endif

fuzz-short:
	@set -e; for t in $(FUZZ_TARGETS); do pkg=$${t%%:*}; fn=$${t##*:}; \
	echo "== $$fn ($$pkg) for $(FUZZTIME)"; \
	go test $$pkg -run '^$$' -fuzz "^$$fn$$" -fuzztime $(FUZZTIME); done

tools: third_party/bin/resvg

third_party/bin/resvg:
	@mkdir -p third_party/dl third_party/bin
	curl -fsSL -o $(RESVG_TARBALL) https://github.com/linebender/resvg/releases/download/v$(RESVG_VERSION)/resvg-linux-$(RESVG_ARCH).tar.gz
	echo "$(RESVG_SHA256_$(RESVG_ARCH))  $(RESVG_TARBALL)" | sha256sum -c -
	tar -xzf $(RESVG_TARBALL) -C third_party/bin resvg
	chmod 0555 third_party/bin/resvg

# Worker binaries MUST be CGO_ENABLED=0 (all-thread no_new_privs/Landlock).
workers: tools
	@mkdir -p bin
	install -m 0555 third_party/bin/resvg bin/resvg
	CGO_ENABLED=0 go build -trimpath -o bin/ug-worker ./cmd/ug-worker
	CGO_ENABLED=0 go build -trimpath -tags selftest -o bin/ug-worker-canary ./cmd/ug-worker
	go build -o bin/ug-orchestrator ./cmd/ug-orchestrator
	go build -o bin/ugctl ./cmd/ugctl
	go build -o bin/ug-api ./cmd/ug-api
	go build -o bin/ug-serve ./cmd/ug-serve

selftest: workers
	$(DELEGATED) bin/ug-orchestrator selftest

# Sandbox + end-to-end tests: compiled test binaries run directly in a delegated
# scope (the `go` tool itself must not sit in that cgroup). The e2e test needs
# `make compose-up migrate`; it skips with a message if they are not reachable.
test-sandbox: workers
	go test -c -race -tags sandbox -o bin/sandbox.test ./internal/sandbox
	go test -c -race -tags sandbox -o bin/jobs.test ./internal/jobs
	go test -c -race -tags sandbox -o bin/api.test ./internal/api
	go test -c -tags sandbox -o bin/resource.test ./eval/resource
	$(DEV_ENV) && UG_WORKER_BIN=$(CURDIR)/bin/ug-worker UG_CANARY_BIN=$(CURDIR)/bin/ug-worker-canary UG_RESVG_BIN=$(CURDIR)/bin/resvg \
		$(DELEGATED) bin/sandbox.test -test.v -test.count=1
	$(DEV_ENV) && UG_WORKER_BIN=$(CURDIR)/bin/ug-worker UG_CANARY_BIN=$(CURDIR)/bin/ug-worker-canary UG_RESVG_BIN=$(CURDIR)/bin/resvg \
		UG_POLICY_DIR=$(CURDIR)/policies $(DELEGATED) bin/jobs.test -test.v -test.count=1
	cd internal/api && $(DEV_ENV_ABS) && UG_WORKER_BIN=$(CURDIR)/bin/ug-worker UG_CANARY_BIN=$(CURDIR)/bin/ug-worker-canary \
		UG_RESVG_BIN=$(CURDIR)/bin/resvg $(DELEGATED) $(CURDIR)/bin/api.test -test.v -test.count=1
	cd eval/resource && $(DEV_ENV_ABS) && UG_WORKER_BIN=$(CURDIR)/bin/ug-worker UG_CANARY_BIN=$(CURDIR)/bin/ug-worker-canary \
		UG_RESVG_BIN=$(CURDIR)/bin/resvg $(DELEGATED) $(CURDIR)/bin/resource.test -test.v -test.count=1

# Burp-style API tampering tests against real Postgres/Redis/MinIO (no sandbox needed).
test-integration:
	$(DEV_ENV) && go test -race -count=1 -tags integration ./internal/api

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

# Phase 4 evaluation ---------------------------------------------------------------
corpus:
	go run ./eval/corpus/gen -out eval/corpus

# Full-stack corpus evaluation → eval/report/{results.json,REPORT.md}.
eval: workers corpus
	eval/stack.sh start
	$(DEV_ENV) && UG_EVAL_KEY=$$(eval/stack.sh key) go run ./eval/runner -api http://127.0.0.1:8080 ; s=$$?; eval/stack.sh stop; exit $$s

# Browser execution oracle (spec §14.3): needs Chromium and a previous `make eval`.
oracle: workers
	eval/stack.sh start
	$(DEV_ENV) && UG_EVAL_KEY=$$(eval/stack.sh key) go run ./eval/oracle ; s=$$?; eval/stack.sh stop; exit $$s

# Nightly-length fuzzing (spec §14.2): make fuzz-long FUZZTIME=10m
fuzz-long:
	$(MAKE) fuzz-short FUZZTIME=$(or $(FUZZTIME_LONG),10m)
