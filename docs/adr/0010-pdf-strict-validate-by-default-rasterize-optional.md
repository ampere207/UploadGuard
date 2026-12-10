# ADR 0010 (ADR-06): PDF strict-validate by default, rasterize optional

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-06.

## Context

In-place PDF sanitization has a high false-negative risk; full rasterization loses text.

## Decision

Default: strict pdfcpu parse (no repair), a walk of every object for active/embedded content → reject, metadata-stripped rewrite, verified by a second sandboxed pass. Rasterize mode: render each page with poppler in the sandbox, re-encode through image CDR, rebuild an image-only PDF and verify it.

Alternatives considered: Always rasterize; in-place sanitize.

## Consequences

Predictable rejects for active PDFs; rasterize trades text selectability for removal of everything but pixels.

## Evidence

`internal/handlers/pdf`, `internal/jobs/plans.go`; corpus `pdf/*`; `TestPhase3EndToEnd/rasterize`; ADR 0004.
