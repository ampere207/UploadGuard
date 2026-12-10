# ADR 0011 (ADR-07): Separate registrable domain for serving

Status: Accepted (2026-12-10). Source: spec §7.5 ADR-07.

## Context

A subdomain is same-site: SameSite cookies are sent and parent-domain cookies are shared.

## Decision

Serve outputs only from `ug-serve` on a different registrable domain (dev: `ugcontent.test`), with `nosniff`, CSP `sandbox`, CORP, `Referrer-Policy: no-referrer`, frame denial for non-images and attachment for documents/SVG.

Alternatives considered: Subdomain of the app.

## Consequences

Integrators must configure a second domain (and TLS) in production. `.localhost` hosts are not separate sites (ADR 0003).

## Evidence

`internal/serve` (`Headers`, `TestHeaders`); `TestEndToEnd`; Burp B28–B30.
