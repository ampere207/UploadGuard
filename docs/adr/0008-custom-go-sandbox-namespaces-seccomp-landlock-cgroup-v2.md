# ADR 0008 (ADR-04): Custom Go sandbox (namespaces + seccomp + Landlock + cgroup v2)

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-04.

## Context

The sandbox is the core control and must be understood and verified end to end.

## Decision

Implement it: user/net/mount/pid/ipc/uts/cgroup namespaces, cgroup v2 limits via `CLONE_INTO_CGROUP`, rlimits → no_new_privs → Landlock (direct syscalls, deny-all or per-tool path rules) → seccomp with TSYNC (default `KILL_PROCESS`), and only then read fd 3. A canary binary proves every layer at startup and every 10 minutes; the orchestrator refuses jobs if any probe fails.

Alternatives considered: nsjail, bubblewrap, gVisor.

## Consequences

Requires a delegated cgroup v2 subtree (systemd `Delegate=yes`, root, or cgroupns) and unprivileged user namespaces. gVisor stays the documented hardening option for hostile multi-tenant hosts.

## Evidence

`internal/sandbox`, `internal/sandbox/confine`, `cmd/ug-worker` (startup order), `canary.go`; ADR 0002.
