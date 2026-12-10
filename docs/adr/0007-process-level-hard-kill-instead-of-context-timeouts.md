# ADR 0007 (ADR-03): Process-level hard kill instead of context timeouts

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-03.

## Context

Go cannot preempt a goroutine stuck in a decoder, and decoders do not poll contexts.

## Decision

Enforce time with `RLIMIT_CPU`, cgroup `cpu.max` and an orchestrator wall-clock timer that writes `cgroup.kill` (fallback: SIGKILL of the worker, PID 1 of its namespace). Kills map to `UG-SBX-001` and are never retried.

Alternatives considered: `context.WithTimeout`.

## Consequences

Hangs cost at most `wall_seconds` per step. Classification uses `memory.events`, `pids.events` and `cpu.stat`.

## Evidence

`classify()` in `internal/sandbox/manager_linux.go`; self-test probes `cpu`, `hang`; resource test `pdf render hang` (killed within budget).
