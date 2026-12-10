# UploadGuard threat model

This expands spec §5 with what is implemented and how each control is verified. Code paths are
repo-relative; "tests" are automated (`make test`, `test-integration`, `test-sandbox`,
`fuzz-short`, `eval`).

## 1. Scope and assumptions

UploadGuard sits between "a user uploaded something" and "the application uses it". It
assumes (spec §5.5): a patched, trustworthy host kernel and container runtime; TLS between
components in production; correctly enforced object-storage IAM; and integrators that consume
only UploadGuard outputs (verdict keys, served URLs, envelopes), never the original upload.

Out of scope: malware classification (NG1), guaranteed prompt-injection prevention (NG2),
document forgery detection (NG3), audio/video (NG4), full document fidelity (NG5), and an
attacker who already controls the host (NG6).

## 2. Assets

| Asset | Where it lives | Primary protections |
|---|---|---|
| A1 End-user sessions on the app | the integrating app's origin | outputs only on a separate site; CSP `sandbox`; `nosniff` |
| A2 UploadGuard hosts and credentials | orchestrator, API, serve processes | parsing only in sandboxed workers; workers hold no credentials or network |
| A3 Other tenants' content | `ug-quarantine`, `ug-clean`, Postgres | tenant-scoped queries, keys and channels; random IDs |
| A4 Privacy metadata (GPS, device, author) | inside uploads | reconstruction drops all metadata |
| A5 Downstream AI behavior | Ingest Envelope consumers | hidden-content removal, invisible-Unicode stripping, risk score, `trust` label |
| A6 Availability | all services | byte, count and depth caps; cgroup limits; rate limits |
| A7 Audit and verdict integrity | `verdicts`, `audit_log` | TB3 validation; orchestrator-only promotion; hash-chained audit log |

## 3. Actors

| Actor | Capability | Notes |
|---|---|---|
| T1 End user | arbitrary bytes, filenames, headers, multipart structure | the default adversary for every parser |
| T2 Malicious tenant | T1 + API keys; probes other tenants | isolation tests in `internal/api` |
| T3 Content author targeting AI | crafts documents with hidden instructions | envelope pipeline, §8.8 |
| T4 Network attacker | observes or modifies traffic | TLS in production; dev is loopback/LAN HTTP |
| T5 Compromised worker | code execution inside a parser | assumed possible: contained by the sandbox and TB3 |

## 4. Trust boundaries

```
TB1  Internet ─► ug-api            untrusted bytes + metadata
TB2  quarantine ─► ug-worker       untrusted bytes → parser (sandboxed)
TB3  ug-worker ─► orchestrator     worker output untrusted until validated
TB4  ug-clean ─► ug-serve ─► browser
TB5  Ingest Envelope ─► AI pipeline (still untrusted content)
```

| Boundary | Enforcement | Code |
|---|---|---|
| TB1 | auth, rate limits, idempotency, streaming multipart with part/header/size caps, metadata recorded but never trusted | `internal/api`, `internal/auth`, `internal/ratelimit` |
| TB2 | one process per job: user/net/pid/mount/ipc/uts/cgroup namespaces; cgroup v2 memory/pids/cpu; rlimits → no_new_privs → Landlock → seccomp (TSYNC) before reading fd 3; wall-clock kill | `internal/sandbox`, `internal/sandbox/confine`, `cmd/ug-worker` |
| TB3 | strict result schema, job id, known reason codes, size caps, orchestrator-computed SHA-256, re-detection of every output, header-only image config; SVG/ZIP/PDF/envelope outputs re-checked by a separate sandboxed verify step | `internal/verdict/tb3`, `internal/jobs/steps.go`, `internal/jobs/plans.go` |
| TB4 | separate registrable domain; only `CLEAN`/`SANITIZED`; recorded SHA-256 checked before sending; fixed header policy; HMAC URLs with a capped TTL; private access audited | `internal/serve`, `internal/audit` |
| TB5 | envelope labelled `untrusted_user_content`; hidden content excluded; external images defanged; explainable risk score; `REVIEW`/reject thresholds | `internal/ingest`, `envelope_finalize` step |

## 5. Threat catalogue

| ID | Threat | Mitigation (implemented) | Verification |
|---|---|---|---|
| TH1 | Type confusion / spoofing | Type comes only from structure (`internal/detect`); filename and Content-Type are audit-only; declared mismatch per policy (`UG-TYPE-001`, family-aware) | `internal/detect` tests; corpus `spoofing/*`; Burp B17 |
| TH2 | Polyglots / parser differentials | Trailing data after end markers → `UG-TYPE-002`; parse-accurate container checks (`%PDF-` within 1024 bytes, parseable ZIP EOCD, RAR/7z); markup only in metadata segments; ZIP central directory vs. sequential local-header walk (`UG-ZIP-005`); CDR re-encode | detect table tests; `FuzzDetect`; corpus `polyglot/*`, `zip/header_mismatch` |
| TH3 | Stored XSS via SVG/markup | SVG rasterized by default (resvg renders the *sanitized* SVG); sanitize mode rebuilds from an allowlist with a canonical writer and is verified by an independent validator; served with CSP `sandbox`, `nosniff`, attachment for SVG | `internal/handlers/svg` tests + `FuzzSVGSanitize`; corpus `svg/*`; `TestEndToEnd`; browser oracle (`make oracle`) |
| TH4 | XML entity attacks | Any `<!DOCTYPE`/`<!ENTITY` in SVG or any OOXML part → `UG-SVG-001` / `UG-OOXML-005`; `encoding/xml` never expands DTD entities | corpus `svg/dtd_entities`, `ooxml/dtd_part`; fuzz |
| TH5 | Decompression / pixel bombs | Header dimension checks before decode; actual-byte counting for ZIP entries and PDF streams; ratio caps; cgroup `memory.max` as the hard cap | resource tests (`eval/resource`): ZIP, Flate, pixel, frame, cell, SVG token/depth bombs |
| TH6 | Parser memory corruption | Pure-Go decoders; native tools (resvg, poppler) only inside the sandbox via exec with per-tool Landlock + seccomp profiles; no network, no credentials, single-shot | self-test (24 probes incl. per-tool exec probes); `make selftest` |
| TH7 | CPU exhaustion / hangs | `RLIMIT_CPU`, `cpu.max`, wall-clock timer with `cgroup.kill`; kills are never retried (`UG-SBX-001`) | self-test `cpu`/`hang`; resource test `pdf render hang` |
| TH8 | Archive traversal | Never extracted to disk; name rules (`..`, absolute, backslash, `:`, controls, CP437 ambiguity, case collisions) → `UG-ZIP-001`; symlinks/special → `UG-ZIP-002`; canonical re-pack | archive tests + `FuzzZIP`; corpus `zip/*` |
| TH9 | Active document content | PDF: walk of every object (names `#xx`-decoded) before pdfcpu validation; JS/actions → `UG-PDF-001`; embedded/XFA/RichMedia → `UG-PDF-003`; encrypted → `UG-PDF-002`; rasterize mode keeps only pixels. OOXML: macros, ActiveX/OLE, dangerous external relationships, DDE → reject | PDF/OOXML tests + fuzz; corpus `pdf/*`, `ooxml/*` |
| TH10 | SSRF via processing | Workers have an empty network namespace and seccomp kills `socket`/`connect`; resvg runs without a resources dir and with fonts only; poppler runs with read-only font paths | self-test `socket`/`connect`/`exec_socket[*]`; Kali egress capture (`docs/evidence/VERIFICATION.md` §2) |
| TH11 | Privacy leakage | Images re-encoded from pixels (EXIF/GPS/XMP/ICC/comments dropped); PDF Info/XMP removed; envelope excludes metadata | image tests (`removed: exif, gps`); PDF tests; corpus `photos/*` |
| TH12 | Same-origin abuse when serving | Separate registrable domain, `nosniff`, CSP `sandbox`, CORP, `X-Frame-Options: DENY` for non-images, attachment for documents/SVG, filename from the file id only | `internal/serve` header tests; `TestEndToEnd`; Burp B30 |
| TH13 | Cross-tenant inference | Every query, cache key, pub/sub channel and storage key is tenant-scoped; random UUIDv7 file ids; 404 for others' files; no global dedup | `TestTenantIsolationAndPresign` |
| TH14 | Worker result forgery | TB3 validation plus sandboxed verify steps; workers can't write `ug-clean` (only the orchestrator principal can); envelope scores can only be raised by `envelope_finalize` | self-test `forge`; `tb3` tests + `FuzzTB3`; `TestFinalize` |
| TH15 | Hidden instructions for AI | PDF render-mode-3/off-page/tiny text removed before extraction (OCR layers kept); DOCX `w:vanish`; XLSX hidden/veryHidden sheets, rows and columns; invisible Unicode stripped; risk indicators | ingest/ooxml/pdf tests; corpus `ai/*`, `text/*`; `TestPhase3EndToEnd` |
| TH16 | CSV / formula injection | Formula-leading cells prefixed with `'` in canonical CSV; counted in signals | text tests; corpus `text/formula_cells.csv` |
| TH17 | Ingest-layer DoS | `ReadHeaderTimeout`/`ReadTimeout`, `MaxBytesReader`, streaming multipart with ≤ 4 parts and 8 KB part headers, sync size cap, per-key/tenant request and byte rate limits | `TestMultipartTampering`, `TestChunkedAndSlowBodies`, `TestRateLimit`; Burp B5–B23 |
| TH18 | Stale verdicts after policy changes | `policy_version` and `handler_version` stored per verdict; reprocessing creates new verdict rows (`is_current`) | schema; reprocess admin API is future work (§8.11) |

## 6. Residual risks and limitations

- **Kernel exposure.** The sandbox shares the host kernel (NG6). Landlock ABI 3 lacks network
  rules; the empty network namespace and seccomp cover that. gVisor remains the stronger
  deployment option (spec §8.6).
- **Native tools.** resvg is pinned by digest; poppler comes from the distribution package. Their
  frozen syscall lists are tied to those versions (re-learn after upgrades).
- **Heuristics.** Prompt-injection scoring is a signal, not a guarantee (ADR-12). Style-inherited
  hidden DOCX text and clipping-path-hidden PDF text are not detected.
- **Serving in development.** HTTP on a LAN address; production requires TLS and a real
  separate registrable domain. In WSL mirrored mode, `0.0.0.0` binds are LAN-reachable.
- **Synthetic corpus.** False-positive rates come from generated look-alikes; measure on real
  benign files (`eval/corpus/benign/local/`).
- **Deferred controls.** Admin/reprocess API, `/metrics`, per-component database roles, and the
  per-tenant verdict cache (spec §8.11, §8.13, §13).
