# ADR 0001: Phase 0 spec clarifications

Status: Accepted (2026-12-09)

| # | Issue in spec | Decision |
|---|---|---|
| 1 | §8.4 limits detection to head 4 KB + tail 64 KB, but the PNG CRC walk, JPEG walk to EOI and GIF frame count need the whole file. | Head/tail drive signatures and the ambiguity scan. Walkers read the full input through `io.ReaderAt`, capped at `max_input_bytes`, with count limits (chunks, segments, frames, ZIP entries). They are linear and never allocate based on declared sizes. |
| 2 | No reason code given for trailing data, and the JPEG "strip" option has no policy key. | Data after PNG `IEND`, JPEG `EOI`, GIF trailer, the WebP RIFF length, the final PDF `%%EOF` or the ZIP EOCD comment → `UG-TYPE-002`. Bad CRC, bad chunk/marker order or truncation → `UG-IMG-003`. No strip mode in Phase 0. |
| 3 | TXT, CSV and Markdown can't be told apart structurally. | Detect returns `text/plain` for any valid UTF-8. A profile accepts it if it allows any of `text/plain`, `text/csv` or `text/markdown`. Phase 3 picks the specific text handler. C0 control characters other than TAB/LF/CR/FF are rejected: in the first 4 KB → `UG-TYPE-004` (binary); later → `UG-TXT-001`. |
| 4 | `%PDF-` "within the first 1024 bytes" is a classic polyglot opening. | `%PDF-` must be at offset 0. A ZIP with `%PDF-` in its first 1024 bytes → `UG-TYPE-002`. |
| 5 | §11 gaps. | `on_declared_type_mismatch` defaults to `reject`. `serving.access` enum adds `none`. `sync_max_bytes` defaults to min(10 MiB, `max_input_bytes`). Global maximums are named constants in `internal/policy/limits.go`. A tenant override may not add a block its base profile lacks, and untagged fields can't be overridden. |
| 6 | §9 `UNIQUE (profile, tenant_id, version)` allows duplicate global versions (NULLs are distinct). | `UNIQUE NULLS NOT DISTINCT` (PG 15+), plus a `CHECK` on `verdicts.verdict` and an FK on `verdicts.tenant_id`. |
| 7 | ZIP64 has no policy key and no reason code. | Rejected with `UG-ZIP-003` (unsupported). A gap between the central directory and EOCD (prepended data) → `UG-TYPE-002`. |
| 8 | Migration tooling. | Numbered `.sql` files applied by `deploy/migrate.sh` via `psql` in the compose container. No Go DB driver is needed until Phase 2. |
| 9 | `minio/minio` and `quay.io/minio` images are no longer publicly pullable. | `cgr.dev/chainguard/minio` (includes `mc`). Host ports default to 55432/56379/59000/59001 to avoid clashing with host-native services, and are overridable via env. |
| 10 | Fuzz target location (§12 `fuzz/`). | Detector fuzz targets live in `internal/detect` because they need package internals. `fuzz/` holds cross-package targets later. |
