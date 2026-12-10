# ADR 0012 (ADR-08): Quarantine → clean promotion with IAM write separation

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-08.

## Context

A tag mistake in a single bucket could make raw uploads servable.

## Decision

Three buckets and three storage principals: `ug-api` may only put to `ug-quarantine` (and read envelope objects), `ug-orchestrator` reads quarantine and writes `ug-clean`/`ug-forensics`, `ug-serve` only reads `ug-clean`. Only the orchestrator promotes, after TB3.

Alternatives considered: Single bucket with tags.

## Consequences

Nothing unsanitized is ever in the servable bucket, structurally.

## Evidence

`deploy/minio/*.json`, `deploy/docker-compose.yml` (`minio-init`); `TestBucketSeparation`.
