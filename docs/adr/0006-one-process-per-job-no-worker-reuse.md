# ADR 0006 (ADR-02): One process per job (no worker reuse)

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-02.

## Context

A compromised parser in a reused process could persist across jobs and read other tenants' data.

## Decision

Spawn a fresh `ug-worker` for every sandboxed step, in its own namespaces and job cgroup, and destroy the cgroup afterwards.

Alternatives considered: Pre-forked worker pool.

## Consequences

No cross-job state. Spawn cost is a few to tens of ms per step (measured in `eval/report/REPORT.md`, latency and per-step stats); multi-step plans (SVG rasterize, PDF rasterize) pay it per step.

## Evidence

`internal/sandbox/manager_linux.go` (`Run`, `newJobCgroup`, `removeCgroup`); self-test asserts no leaked job cgroups; resource tests assert zero orphans.
