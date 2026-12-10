# ADR 0005 (ADR-01): Go for orchestrator, API and workers

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-01.

## Context

UploadGuard parses hostile input and must ship small, auditable binaries for a multi-process sandbox design.

## Decision

Write the API, orchestrator, workers, serve and CLI in Go (1.24+ toolchain).

Alternatives considered: Rust, Python.

## Consequences

Memory-safe parsing for everything implemented in Go (image, SVG, ZIP, OOXML, text, PDF via pdfcpu); strong stdlib for HTTP/XML/ZIP/crypto; static `CGO_ENABLED=0` workers, which the all-thread Landlock/no_new_privs path requires. Native parsers (resvg, poppler) are the remaining memory-unsafe surface and run only inside the sandbox. Trade-off: no pure-Go WebP encoder or PDF renderer, so outputs are PNG/JPEG and rasterization uses poppler.

## Evidence

`cmd/*`, `Makefile` (`workers` builds CGO-free); `internal/sandbox/confine` (ENOTSUP with cgo fails closed).
