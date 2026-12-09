SHELL := /bin/bash
COMPOSE := docker compose -f deploy/docker-compose.yml
FUZZTIME ?= 30s
# package:target pairs run by fuzz-short
FUZZ_TARGETS := ./internal/detect:FuzzDetect ./internal/detect:FuzzPNGWalk
STATICCHECK := $(shell command -v staticcheck 2>/dev/null || ls $$(go env GOPATH)/bin/staticcheck 2>/dev/null)

.PHONY: build test lint fuzz-short compose-up compose-down migrate

build:
	go build ./...

test:
	go test -race ./...

lint:
	go vet ./...
ifneq ($(STATICCHECK),)
	$(STATICCHECK) ./...
else
	@echo "staticcheck not installed; skipped (go install honnef.co/go/tools/cmd/staticcheck@latest)"
endif

fuzz-short:
	@set -e; for t in $(FUZZ_TARGETS); do pkg=$${t%%:*}; fn=$${t##*:}; \
	echo "== $$fn ($$pkg) for $(FUZZTIME)"; \
	go test $$pkg -run '^$$' -fuzz "^$$fn$$" -fuzztime $(FUZZTIME); done

compose-up:
	$(COMPOSE) up -d --wait postgres redis minio
	$(COMPOSE) run --rm minio-init

compose-down:
	$(COMPOSE) down

migrate:
	bash deploy/migrate.sh
