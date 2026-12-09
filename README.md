# UploadGuard

A fail-closed file-upload trust-boundary service in Go. It detects real file types, rejects ambiguous
files, rebuilds files into canonical safe outputs inside sandboxed single-shot workers, and serves
results from an isolated site. The full specification is in [`upload_guard-specs.md`](upload_guard-specs.md).

## Architecture

```
                          ┌──────────────────────────────────────────────────────┐
                          │                    UploadGuard                       │
                          │                                                      │
 Client / App ──HTTPS──►  │  ┌────────────┐   presigned POST   ┌──────────────┐  │
  (sync multipart or      │  │ ug-api     │───────────────────►│ Quarantine   │◄─┼── Client direct upload
   presign request)       │  │ (Ingest)   │──put (sync mode)──►│ bucket       │  │   (presigned POST)
                          │  └─────┬──────┘                    └──────┬───────┘  │
                          │        │ enqueue                    object-created   │
                          │        ▼                              event │        │
                          │  ┌────────────┐◄───────────────────────────┘        │
                          │  │ Queue      │  (Redis Streams / SQS)               │
                          │  └─────┬──────┘                                      │
                          │        ▼                                             │
                          │  ┌──────────────────┐   spawn (fd-passing)   ┌─────────────────┐
                          │  │ ug-orchestrator  │───────────────────────►│ ug-worker       │
                          │  │ - detect type    │◄── result JSON + out ──│ (one per job)   │
                          │  │ - policy engine  │                        │ seccomp+landlock│
                          │  │ - validate result│                        │ netns(empty)    │
                          │  │ - promote        │                        │ cgroup limits   │
                          │  └───┬─────────┬────┘                        └─────────────────┘
                          │      │         │                                     │
                          │      ▼         ▼                                     │
                          │ ┌─────────┐ ┌──────────────┐  ┌──────────────────┐   │
                          │ │Postgres │ │ Clean bucket │  │ Forensics bucket │   │
                          │ │verdicts │ │ (orch-only   │  │ (rejected,       │   │
                          │ │audit    │ │  write)      │  │  encrypted, TTL) │   │
                          │ └─────────┘ └──────┬───────┘  └──────────────────┘   │
                          │                    │                                 │
                          │             ┌──────▼───────┐    signed webhooks      │
                          │             │ ug-serve     │    ──────────────────►  App backend
                          │             │ content site │                         │
                          │             └──────┬───────┘                         │
                          └────────────────────┼─────────────────────────────────┘
                                               ▼
                                  https://<id>.ugcontent.example  (separate registrable domain)
```

## Status

Phase 0 (foundations) is done: repo skeleton, compose stack, migrations, policy engine, the bounded
type detector, and `ugctl`. Spec clarifications are in [`docs/adr/0001-phase0-decisions.md`](docs/adr/0001-phase0-decisions.md).

## Running Phase 0

Requirements: Go 1.24+ and Docker with Compose v2. Install staticcheck (optional) with
`go install honnef.co/go/tools/cmd/staticcheck@latest`.

```bash
make build test lint
make fuzz-short                      # each fuzz target for 30s
make compose-up                      # postgres, redis, minio + bucket bootstrap (127.0.0.1 only)
make migrate                         # idempotent
go run ./eval/corpus/gen /tmp/ugfx   # generate benign fixtures
go run ./cmd/ugctl scan /tmp/ugfx/valid.png --profile media
go run ./cmd/ugctl scan /tmp/ugfx/appended-zip.png --profile media   # REJECTED UG-TYPE-002
go run ./cmd/ugctl policy lint policies/media.yaml
make compose-down
```

Default host ports are Postgres 55432, Redis 56379, MinIO 59000 (console 59001). Override them with
`UG_PG_PORT`, `UG_REDIS_PORT`, `UG_MINIO_PORT` and `UG_MINIO_CONSOLE_PORT`.

`ugctl scan` exit codes: 0 = allowed to the handler, 2 = rejected, 1 = usage or I/O error.
