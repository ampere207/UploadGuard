# ADR 0002: Phase 1 sandbox decisions

Status: Accepted (2026-12-09)

Host verified: kernel 6.6 (WSL2, arm64), cgroup v2, Landlock ABI 3, seccomp with
KILL_PROCESS and TSYNC, unprivileged user namespaces (no AppArmor restriction).

| # | Issue | Decision |
|---|---|---|
| 1 | The orchestrator needs a writable cgroup v2 subtree. A login shell sits in root-owned `init.scope`, and cgroup migration needs write access to a common ancestor. | The orchestrator runs as the only process of `systemd-run --user --scope -p Delegate=yes` (Makefile `DELEGATED`), or as root, or in a container with a writable cgroupns. At startup it moves into `<scope>/orchestrator` and creates job cgroups `<scope>/job-<random>`. No delegation → self-test fails → it refuses jobs. |
| 2 | `RLIMIT_NPROC` (§8.6) counts every process of the *host* uid the user namespace maps to, including the user's shell and Go threads. A value of 16 crashes the worker. | `RLIMIT_NPROC` is not set. cgroup `pids.max` is the per-job cap. Hitting it produces new code `UG-SBX-005`. |
| 3 | Variants need more outputs than the single fd 4 in §8.6. Generating them in the orchestrator would decode images outside the sandbox (invariant 5). | Fds 4..4+n-1 are pre-opened `O_EXCL` outputs, one per variant (`original`, `w512`, …). Each is validated at TB3 on its own. |
| 4 | §14.5 builds the canary only with a `selftest` tag, but §8.6 runs the self-test at orchestrator startup. | Separate binary `ug-worker-canary` (`-tags selftest`). It shares all sandbox code; the production `ug-worker` contains no canary. A `noop` probe must succeed, so a sandbox that kills everything cannot pass. A `landlock_only` probe (canary build only) confines without seccomp, proving Landlock denies opens by itself. |
| 5 | go-landlock v0.11 pulls in libcap `psx`. | Landlock is implemented directly with `x/sys/unix` plus `syscall.AllThreadsSyscall`: a ruleset handling every FS right of the kernel's ABI, with no rules. The worker must be `CGO_ENABLED=0`; with cgo the syscall returns ENOTSUP and the worker fails closed. |
| 6 | seccomp profile. | Default `KILL_PROCESS`. A Go-runtime allowlist per arch. `clone` is allowed only with `CLONE_THREAD`, so fork is killed. `openat` and friends return EPERM, with Landlock as a second layer. The profile lives in `internal/sandbox/confine`. |
| 7 | Kill classification. | Wall timer or CPU rlimit → `UG-SBX-001`. `memory.events` oom_kill → `UG-SBX-002`. SIGSYS → `UG-SBX-003`. `pids.events` max → `UG-SBX-005`. SIGXFSZ or an invalid result → `UG-SBX-004`. The kill uses `cgroup.kill`, falling back to SIGKILL of the worker (pid 1 of its pid namespace). |
| 8 | No reason code for "allowed type with no handler yet". | New stable code `UG-TYPE-005`. |
| 9 | JPEG re-encoding is not byte-idempotent (§14.2 property 3). | Idempotence is asserted for PNG output only. |
| 10 | Storage and DB were Phase 2 in §17, but Phase 1 promotes and stores verdicts. | Phase 1 adds `internal/storage` (minio-go) and Postgres access (pgx). The queue consumer, verdict cache, audit chain and webhooks stay in Phase 2. `ugctl ingest` stands in for ug-api, using the API principal. |
| 11 | IAM write separation (§8.2) locally. | MinIO principals `ug-api` (PutObject on quarantine only) and `ug-orchestrator` (read quarantine; write clean and forensics), created by `minio-init`. A test proves the API principal cannot write `ug-clean`. |
