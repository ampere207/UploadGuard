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

- **Phase 0** (foundations): skeleton, compose stack, migrations, policy engine, bounded detector, `ugctl`.
- **Phase 1** (sandbox and image CDR): single-shot `ug-worker` (rlimits → no_new_privs → Landlock →
  seccomp TSYNC → input), per-job cgroup v2, wall-clock kill, canary self-test, image CDR, and the
  orchestrator pipeline with TB3 validation and promotion to `ug-clean`.

- **Phase 2** (API, storage flow, SVG, ZIP, serving): `ug-api` (streaming multipart, presigned POST,
  API keys, rate limits, idempotency), Redis Streams queue, SVG sanitize/rasterize (resvg in the
  sandbox), ZIP validation and canonical re-pack, `ug-serve` with the header policy and signed URLs.

- **Phase 3** (PDF and AI ingestion): PDF strict validation and rasterize (pdfcpu + sandboxed
  poppler), text/CSV/Markdown, OOXML validation with DOCX/XLSX extraction, and the AI Ingest Envelope
  (invisible Unicode, hidden PDF/DOCX/XLSX content, defanged images, explainable risk score).

- **Phase 4** (evaluation): deterministic corpus (`make corpus`, 240 benign + 64 adversarial files with
  a manifest), the manifest-driven eval runner with a confusion matrix (`make eval` →
  [`eval/report/REPORT.md`](eval/report/REPORT.md)), fuzz properties (§14.2, `make fuzz-long`),
  resource tests (`make test-sandbox`), the chromedp execution oracle (`make oracle`), the
  [threat model](docs/threat-model.md) and the [verification runbook](docs/evidence/VERIFICATION.md).

Decisions: [ADR 0001](docs/adr/0001-phase0-decisions.md), [ADR 0002](docs/adr/0002-phase1-sandbox-decisions.md),
[ADR 0003](docs/adr/0003-phase2-api-svg-zip-serve.md), [ADR 0004](docs/adr/0004-phase3-pdf-ooxml-text-ingest.md),
spec ADR-01…12 as [0005–0016](docs/adr/README.md), [ADR 0017](docs/adr/0017-phase4-evaluation-decisions.md).

Phase 3 needs `poppler-utils` (`pdftoppm`, `pdftotext`) on the host; they run only inside the sandbox.
Read an envelope with a key that has the `ingest:read` scope:
`curl -H "Authorization: Bearer $KEY" http://127.0.0.1:8080/v1/files/$FILE_ID/ingest`

## Running Phase 1

The orchestrator needs a delegated cgroup v2 subtree. The Makefile runs it via
`systemd-run --user --scope -p Delegate=yes`; without one, it refuses to process jobs.

```bash
make compose-up migrate
make selftest                                     # canary probes; must report "ok": true
make corpus
make demo FILE=eval/corpus/benign/gen/screenshots/screen_00.png PROFILE=media  # → CLEAN
make test-sandbox                                 # sandbox, resource and end-to-end tests
```

## Running Phase 0

Requirements: Go 1.24+ and Docker with Compose v2. Install staticcheck (optional) with
`go install honnef.co/go/tools/cmd/staticcheck@latest`.

```bash
make build test lint
make fuzz-short                      # each fuzz target for 30s
make compose-up                      # postgres, redis, minio + bucket bootstrap (127.0.0.1 only)
make migrate                         # idempotent
make corpus                          # deterministic benign + adversarial corpus
go run ./cmd/ugctl scan eval/corpus/benign/gen/screenshots/screen_00.png --profile media
go run ./cmd/ugctl scan eval/corpus/adversarial/gen/polyglot/png_plus_zip.png --profile media   # REJECTED UG-TYPE-002
go run ./cmd/ugctl policy lint policies/media.yaml
make compose-down
```

Default host ports are Postgres 55432, Redis 56379, MinIO 59000 (console 59001). Override them with
`UG_PG_PORT`, `UG_REDIS_PORT`, `UG_MINIO_PORT` and `UG_MINIO_CONSOLE_PORT`.

`ugctl scan` exit codes: 0 = allowed to the handler, 2 = rejected, 1 = usage or I/O error.

## Running Phase 2

Add `127.0.0.1 ugcontent.test app.test` to `/etc/hosts` (separate registrable test domains).

```bash
make compose-up migrate workers
set -a; source deploy/dev.env; set +a
bin/ugctl apikey create --tenant t_dev                      # prints the key once
systemd-run --user --scope -p Delegate=yes bin/ug-orchestrator serve &
bin/ug-api &    # 0.0.0.0:8080 (ops: 127.0.0.1:8090)
bin/ug-serve &  # 0.0.0.0:8081
curl -H "Authorization: Bearer $KEY" -F profile=media -F file=@photo.png http://127.0.0.1:8080/v1/files
curl -H "Authorization: Bearer $KEY" "http://127.0.0.1:8080/v1/files/$FILE_ID/content-url"
make test-integration   # Burp-style multipart tampering cases
make test-sandbox       # sandbox, resource and end-to-end tests
```
