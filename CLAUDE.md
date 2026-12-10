# CLAUDE.md: UploadGuard

## What this project is
UploadGuard is a fail-closed file-upload trust-boundary service written in Go. It detects real file
types, rejects ambiguous files, rebuilds files into canonical safe outputs (CDR) inside sandboxed
single-shot worker processes, and serves results from an isolated site. Profiles: `media`,
`document`, `ai_ingest`.

**Source of truth:** `upload_guard-specs.md`. Read the relevant sections before any task. If code and
spec disagree, stop and ask. Never silently diverge.

## Current status
<!-- Update this block at the end of every phase -->
- Current phase: **Phase 4: evaluation and verification** (spec §14, §17), implemented
- Completed phases: Phase 0, Phase 1, Phase 2, Phase 3
- Open spec deviations / decisions: see `docs/adr/`

## Commands
```bash
make build          # go build ./...
make test           # go test ./... -race
make lint           # go vet ./... + staticcheck (if installed)
make fuzz-short     # each fuzz target for 30s
make compose-up     # postgres, redis, minio (+ bucket bootstrap)
make compose-down
make migrate        # apply SQL migrations
make workers        # CGO_ENABLED=0 ug-worker + ug-worker-canary, ug-orchestrator, ugctl into bin/
make selftest       # sandbox self-test inside a delegated cgroup scope
make tools          # pinned resvg (version + sha256) into third_party/bin
make test-integration # Burp-style API tampering tests (needs compose-up + migrate)
make test-sandbox   # sandbox/resource/e2e tests (needs compose-up + migrate)
make demo FILE=x PROFILE=media   # ingest + process one file end to end
go run ./cmd/ugctl scan <file> --profile <media|document|ai_ingest>
go run ./cmd/ugctl policy lint <policy.yaml>
```
Always run `make build test lint` before saying a task is done, and show the output.

## Environment
- **Ubuntu WSL** is the build/run host. Install only the project toolchain here: Go, Docker,
  resvg, poppler-utils, Chromium (needed by the chromedp oracle in `eval/oracle`).
- **Kali WSL** is the attacker/verification host used in Phase 4. Burp Suite, Nmap, Wireshark,
  and tcpdump live there. **Never add install steps for these tools to Ubuntu**, the Makefile,
  docker-compose, or CI.
- Services that must be reachable from Kali (`ug-api`, `ug-serve`) bind to `0.0.0.0` in dev.
  Everything else (Postgres, Redis, MinIO API/console, `/metrics`, orchestrator) binds to
  `127.0.0.1` or stays on the internal Docker network, so Kali's scan of Ubuntu's routable IP
  proves the exposure model.
- When writing verification instructions, target Ubuntu's routable IP, never `localhost`: WSL
  distros share a network stack, so loopback scans are misleading. This host runs WSL in
  **mirrored** networking mode (no `eth0`; the interface mirrors the Windows LAN adapter), so get
  the IP from the default route: `ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}'`.
  In mirrored mode, `0.0.0.0` binds are reachable from the LAN (subject to the Hyper-V firewall).

## Repository map (spec §12)
- `cmd/`: `ug-api`, `ug-orchestrator`, `ug-worker`, `ug-serve`, `ugctl`
- `internal/detect`: signature table, bounded structural walkers, ambiguity scanner
- `internal/policy`: YAML policy schema, validation, versioning, resolution
- `internal/verdict`: verdicts, reason codes (spec §8.9), result validation (TB3)
- `internal/sandbox`: namespaces, cgroup v2, rlimits, seccomp, Landlock, self-test
- `internal/handlers/{image,svg,pdf,archive,ooxml,text}`: per-format CDR
- `internal/ingest`: AI Ingest Envelope, Unicode, hidden content, risk scoring
- `internal/{api,auth,ratelimit,storage,queue,jobs,serve,webhook,audit,telemetry}`
- `policies/`: profile YAMLs · `eval/`: corpus, oracle, resource tests · `fuzz/` · `docs/`

## Security invariants (never violate; these matter more than any feature)
1. **Fail closed.** Any error, panic, timeout, unknown type, ambiguity, or limit breach → `REJECTED`
   with a reason code from `internal/verdict`. There is no code path that defaults to accept.
2. **User metadata is never trusted.** Filename, extension, and declared Content-Type are recorded for
   audit and mismatch reporting only. They never drive type detection, storage keys, or serving headers.
3. **Original bytes are never served or forwarded.** Only canonical outputs produced by our own
   encoders and serializers.
4. **Everything is bounded.** Every reader of untrusted data has a byte budget (byte counter /
   `io.LimitReader`); every recursion has a depth limit; every loop over attacker data has a count limit.
   Declared sizes inside files (ZIP, PDF, image headers) are hints, never trusted budgets.
5. **Deep parsing only happens in `ug-worker`.** The orchestrator and API may only run the
   lightweight, strictly bounded walkers in `internal/detect`.
6. **Worker startup order is fixed:** rlimits → `no_new_privs` → Landlock → seccomp (TSYNC) → only then
   read fd 3. Do not reorder, and do not touch input before the sandbox is applied.
7. **Worker output is untrusted (TB3).** The orchestrator validates the result schema, output size,
   re-detected output type, and hash before promotion. Only the orchestrator writes to `ug-clean`.
8. **Workers have no network, no credentials, no secrets in env, and live for exactly one job.**
   Never add a worker pool that reuses processes.
9. **Ambiguity is rejected, never guessed.** No "repair" of malformed files.
10. **Never log** file contents, extracted text, secrets, API keys, or full filenames.
11. **Tenant isolation:** every DB query and cache key is scoped by `tenant_id`.
12. **No XML DTDs anywhere:** any `<!DOCTYPE` / `<!ENTITY` directive in any XML (SVG, OOXML parts) → reject.

If a requested change would weaken an invariant, stop and explain the trade-off instead of implementing it.

## Go conventions
- Go 1.24+. Standard library first; justify every new dependency in one line in the PR/commit message.
- Errors: return wrapped errors (`fmt.Errorf("...: %w", err)`); no panics in library code. Handlers
  recover panics at the worker boundary and map them to `REJECTED`.
- Logging: `log/slog`, structured, with `job_id`, `file_id`, `tenant_id`, `handler` fields.
- Limits and thresholds come from policy structs, never hard-coded magic numbers in handlers
  (sane package-level defaults are fine as fallbacks, clearly named).
- Keep handlers pure: `Process(ctx, in io.ReaderAt, size int64, out io.Writer) (Result, error)`.
  No global state, no filesystem access except through passed fds or an `os.Root` scoped to the job dir.
- Reason codes are stable: never rename or reuse one; only add new ones (and update spec §8.9).
- Exported identifiers get doc comments. Package-level `doc.go` explains the package's trust level
  (handles untrusted input: yes/no).

## Testing rules
- Every function that touches untrusted input gets **table-driven tests** covering valid, truncated,
  malformed, oversized, and adversarial cases.
- Generate fixtures **in test code or in `eval/corpus/gen/`**, not as unexplained binary blobs.
  Adversarial fixtures use **benign test payloads only** (e.g., alert-style test scripts, dummy
  `example.invalid` URLs). No real malware.
- Every handler has a fuzz target asserting: no panic escapes, output (if any) re-detects as the
  canonical type, idempotence where applicable, output within size cap.
- Use `-race` in tests. Sandbox tests that need Linux features use build tags and skip with a clear
  message when the feature is unavailable. They must never silently pass.
- New reason code ⇒ at least one test that produces it.

## How to work with me
- **Plan before code.** For any non-trivial task, list the files to touch, key types, and open
  questions, then wait for confirmation.
- **Stay inside the current phase** (see "Current status"). Don't build ahead.
- **Verify APIs, don't invent them.** If a stdlib feature or library (`os.Root`, `SysProcAttr.UseCgroupFD`,
  pdfcpu, excelize, go-landlock, go-seccomp-bpf, resvg, poppler) doesn't exist or behaves differently
  than the spec says, tell me and propose an alternative.
- **Flag spec problems.** If the spec looks technically wrong or underspecified, say so explicitly.
  When we decide, record it as an ADR in `docs/adr/` and update the spec.
- Small, reviewable steps; conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`, `refactor:`).
- When a task is done, report: what changed, test/lint output, and anything left unresolved.

## Never do
- Use `ParseMultipartForm` with large memory, or read whole uploads into memory in the API.
- Extract archives to disk with paths built from entry names.
- Use filenames or user input in storage keys, paths, or headers.
- Rely on `context.WithTimeout` as the only protection for a decoder (hard kill is process-level).
- Use `RLIMIT_AS` to cap Go processes (use cgroup `memory.max` + `GOMEMLIMIT`).
- Disable or weaken the sandbox self-test, or let the orchestrator run jobs when it fails.
- Add network access, mounts, or secrets to workers "temporarily".
- Mark a task complete without running `make build test lint`.