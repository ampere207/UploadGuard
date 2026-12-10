# ADR 0009 (ADR-05): Rasterize SVG by default for media

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-05.

## Context

SVG is a scripting-capable document format; sanitizers have a long bypass history.

## Decision

`media` rasterizes: the SVG is first sanitized, resvg renders the sanitized document in the sandbox (no scripting engine, no fonts dir, no resources dir), and the PNG goes through image CDR. Sanitize mode (allowlist rebuild + independent validator + byte-idempotence) is opt-in (e.g. the `icons` eval profile) and is always served with CSP `sandbox` and as an attachment.

Alternatives considered: Sanitize-only.

## Consequences

Icons lose vector fidelity in media; text in SVG is not rendered without fonts (ADR 0003).

## Evidence

`internal/handlers/svg`, `internal/jobs/pipeline.go` (SVG plans); corpus `svg/*`; `TestEndToEnd`; `make oracle`.
