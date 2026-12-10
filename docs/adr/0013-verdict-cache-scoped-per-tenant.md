# ADR 0013 (ADR-09): Verdict cache scoped per tenant

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-09.

## Context

Global deduplication is an existence oracle: a tenant could learn that someone else uploaded a file.

## Decision

Any reuse of verdicts is keyed by `(tenant_id, input_sha256, policy_version, handler_version)`; storage keys, queries and completion channels are tenant-scoped. (The cache itself is deferred; no cross-tenant lookup exists.)

Alternatives considered: Global dedup.

## Consequences

Identical uploads from different tenants are processed independently.

## Evidence

`files (tenant_id, input_sha256)` index; `queue.DoneChannel(tenant, file)`; `TestTenantIsolationAndPresign`.
