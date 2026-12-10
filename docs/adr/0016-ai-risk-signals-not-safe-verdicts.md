# ADR 0016 (ADR-12): AI risk signals, not "safe" verdicts

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-12.

## Context

Prompt injection cannot be reliably prevented by input filtering.

## Decision

The Ingest Envelope is always labelled `trust: untrusted_user_content` and carries normalized text with provenance, removals, and an explainable heuristic score (versioned patterns, evidence by pattern id and segment, never matched text). Policy thresholds map high scores to `REVIEW` or `REJECTED` (`UG-AI-003`); the score is recomputed independently by `envelope_finalize` and can only be raised.

Alternatives considered: Claiming injection prevention.

## Consequences

Consumers must still delimit envelope text as untrusted and gate tool use by `level` (spec §8.8 integration guidance).

## Evidence

`internal/ingest`; `TestFinalize`, `FuzzEnvelope`; corpus `ai/*`.
