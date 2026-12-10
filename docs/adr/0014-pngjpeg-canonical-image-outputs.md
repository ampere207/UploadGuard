# ADR 0014 (ADR-10): PNG/JPEG canonical image outputs

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-10.

## Context

There is no WebP encoder in the Go stdlib or `x/image`; a native encoder would add attack surface.

## Decision

Outputs are PNG (alpha or `output: png`) or JPEG (opaque, `output: auto`); WebP is decode-only.

Alternatives considered: WebP output.

## Consequences

PNG outputs are byte-idempotent; JPEG re-encodes are lossy and not byte-idempotent (ADR 0002).

## Evidence

`internal/handlers/image`; `TestPNGIdempotent`, `FuzzImage` (idempotence + re-detection).
