# ADR 0015 (ADR-11): Presigned POST over PUT

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-11.

## Context

Browser-direct uploads must be size-limited by the storage layer itself.

## Decision

`/v1/files/presign` issues a presigned POST with an exact key, `content-length-range [1, max_input_bytes]` and a 5-minute expiry; MinIO object-created events are bridged to jobs only for files in `AWAITING_UPLOAD` with that exact key; stale presigns expire.

Alternatives considered: Presigned PUT.

## Consequences

Oversized uploads are refused by storage before UploadGuard sees them.

## Evidence

`internal/storage.PresignPost`, `internal/jobs/runner.go` (`Bridge`, `Sweep`); `TestTenantIsolationAndPresign`, `TestEndToEnd/presigned_upload…`.
