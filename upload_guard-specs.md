# UploadGuard: Technical Specification & Project Proposal

> **A fail-closed trust-boundary service for untrusted file uploads.** It turns arbitrary user files into safe, canonical outputs for web apps, document portals, and AI/RAG ingestion pipelines.

| Field | Value |
|---|---|
| Version | 1.0 (Draft) |
| Status | Proposed |
| Author | `Aashrith M P` |
| Primary language | Go 1.24+ (orchestrator, API, workers), Python (evaluation tooling, optional SDK) |
| Target platform | Linux (cgroup v2, Landlock-capable kernel ≥ 5.13; ≥ 5.14 recommended) |
| License (suggested) | Apache-2.0 |

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Problem Statement](#2-problem-statement)
3. [Goals and Non-Goals](#3-goals-and-non-goals)
4. [Deployment Profiles (Use Cases)](#4-deployment-profiles-use-cases)
5. [Threat Model](#5-threat-model)
6. [Design Principles](#6-design-principles)
7. [System Architecture](#7-system-architecture)
8. [Component Specifications](#8-component-specifications)
9. [Data Model](#9-data-model)
10. [API Reference](#10-api-reference)
11. [Policy Configuration Reference](#11-policy-configuration-reference)
12. [Repository Layout](#12-repository-layout)
13. [Securing UploadGuard Itself](#13-securing-uploadguard-itself)
14. [Testing and Evaluation](#14-testing-and-evaluation)
15. [Performance and Resource Budgets](#15-performance-and-resource-budgets)
16. [Deployment](#16-deployment)
17. [Build Plan](#17-build-plan)
18. [Known Limitations and Future Work](#18-known-limitations-and-future-work)
19. [Interview Defense Guide](#19-interview-defense-guide)
20. [Resume Bullets](#20-resume-bullets)
21. [References](#21-references)

---

## 1. Executive Summary

Almost every modern application accepts files: profile pictures, KYC scans, invoices, resumes, spreadsheets, and documents for "chat with your files" AI features. Most implementations check the file extension or the `Content-Type` header, store the bytes, and serve them back. That leaves a wide set of vulnerabilities open: stored XSS through SVG, polyglot files, privacy leaks via EXIF GPS data, decompression bombs, archive path traversal, active PDF content, macro-laden Office documents, and, increasingly, hidden instructions in documents meant to manipulate LLM pipelines.

**UploadGuard** is a standalone service that sits between "a user uploaded something" and "the application uses it". It treats every file as hostile and:

1. **Identifies** the real file type from structure, not from user-supplied metadata, and rejects anything ambiguous.
2. **Rebuilds** the file into a canonical, minimal, safe form (Content Disarm & Reconstruction, CDR). The original bytes are never served.
3. **Isolates** all parsing in disposable, sandboxed worker processes: seccomp, namespaces, Landlock, cgroup v2 limits, no network, hard kill.
4. **Enforces** per-use-case policies (avatar, KYC document, AI ingestion) that are versioned and auditable.
5. **Separates** storage (quarantine → clean promotion with IAM write separation) and serving (a separate registrable domain with strict headers).
6. **Emits** explainable verdicts with reason codes. For AI pipelines it also produces a normalized, provenance-tagged *Ingest Envelope* with hidden-content and injection-risk signals.

**Why it matters:** UploadGuard turns a vulnerability class that every product reimplements badly into one reusable, measurable, fail-closed security control.

---

## 2. Problem Statement

### 2.1 File uploads are a trust boundary

An uploaded file crosses from attacker-controlled input into systems that **parse**, **store**, **render**, or **reason over** it. Each of those consumers has its own parser, and every disagreement between parsers is an opportunity for an attacker:

| Consumer | What can go wrong |
|---|---|
| Server-side processors (thumbnailers, PDF renderers, converters) | Memory-corruption bugs in native parsers (e.g., ImageTragick CVE-2016-3714, libwebp CVE-2023-4863), resource exhaustion, server-side fetches (SSRF) triggered by file references |
| Storage & serving | Files served from the main origin execute script in the app's security context; guessable keys; MIME sniffing |
| Browsers | SVG/HTML script execution, content sniffing, framing |
| Downstream users (support staff, reviewers) | Malicious PDFs/Office files opened on internal workstations |
| AI / RAG pipelines | Hidden text, invisible Unicode, hidden spreadsheet sheets, and metadata used to smuggle instructions into LLM context; oversized/malformed inputs that crash extractors |
| Privacy | EXIF GPS coordinates, device serials, author names, document revision history |

### 2.2 Why existing controls fail

| Existing control | Gap |
|---|---|
| Extension / `Content-Type` checks | Both are attacker-controlled |
| Magic-byte checks alone | Polyglots satisfy magic bytes while carrying a second format |
| Antivirus (signature-based) | Detects known malware, not stored XSS, polyglots, bombs, or prompt-injection carriers |
| WAF | Sees multipart bytes, not parsed file semantics |
| Image libraries in the app process | Native parser bugs run with app privileges; no hard resource kill |
| Serving from `uploads.example.com` | Same *site* as `example.com`: SameSite cookies are sent, parent-domain cookies are shared |
| Ad-hoc per-feature code | Every team reimplements it; no consistent policy, audit, or measurement |

---

## 3. Goals and Non-Goals

### 3.1 Goals

| ID | Goal |
|---|---|
| G1 | Never serve or forward original user bytes; only canonical, reconstructed outputs |
| G2 | Fail closed: any error, timeout, crash, unknown type, or ambiguity → `REJECTED` |
| G3 | Contain parser compromise: a parser bug must not grant network, filesystem, or host access |
| G4 | Bounded resource usage per file (CPU, memory, wall time, output size, process count) |
| G5 | Per-use-case policies, versioned, with retroactive reprocessing |
| G6 | Explainable verdicts with stable reason codes |
| G7 | Safe serving architecture (isolated site, strict headers, signed URLs) |
| G8 | AI-ingestion mode producing normalized text plus provenance plus risk signals |
| G9 | Measurable security: reproducible corpus, fuzzing, browser execution oracle, published metrics |
| G10 | Easy integration: REST API, presigned uploads, signed webhooks, Go client |

### 3.2 Non-Goals

| ID | Non-goal | Rationale |
|---|---|---|
| NG1 | Full antivirus / malware classification | Out of scope; optional plugin hook (ClamAV/YARA) as a *signal* only |
| NG2 | Guaranteed prompt-injection prevention | Not reliably solvable by input filtering; UploadGuard provides normalization and risk signals, not guarantees |
| NG3 | Document forgery / fraud detection for KYC | Only structural integrity *signals* (e.g., incremental updates) are emitted |
| NG4 | Video/audio processing | Rejected by default; future work |
| NG5 | Preserving full fidelity of complex documents | Security takes priority over fidelity; trade-offs are documented per profile |
| NG6 | Containing an attacker who has already compromised the host | Assumes a trustworthy host kernel |

---

## 4. Deployment Profiles (Use Cases)

UploadGuard ships with three built-in **profiles**. Each profile is a policy preset that decides allowed types, limits, transformations, output formats, and serving mode. Tenants can derive custom profiles from them.

### 4.1 Profile `media`: avatars, banners, community and profile media

**Scenarios:** social apps, forums, learning portals, collaborative workspaces: profile pictures, cover images, post attachments, icons.

**Behavior:**
- Accepts JPEG, PNG, GIF, WebP (decode), and SVG (rasterized by default).
- Decodes to pixels and re-encodes to PNG or JPEG. This drops trailing bytes, metadata chunks, and polyglot payloads.
- Applies EXIF orientation to pixels, then strips **all** metadata (GPS, camera serial, comments, XMP, IPTC, ICC profiles).
- Animated GIF → first frame (default) or rejected if frame count exceeds the policy.
- Optional resize to profile-defined max dimensions (e.g., avatar 1024×1024) plus variant generation (thumbnails).
- SVG → rasterized to PNG in the sandbox (default) or strictly sanitized (opt-in `svg_mode: sanitize`).
- Served **inline** from the isolated content domain, publicly cacheable via content-addressed keys.

**Security value:** eliminates SVG stored XSS, EXIF/GPS privacy leaks, and polyglot payloads; keeps user content off the application origin.

### 4.2 Profile `document`: verification and document portals (KYC, HR, EdTech, Healthcare, Fintech)

**Scenarios:** ID scans, address proofs, invoices, resumes, claim documents, supporting PDFs.

**Behavior:**
- Accepts JPEG, PNG, and PDF; optionally DOCX (validate-and-reject-risky mode).
- Images: same CDR as `media`, without resizing below a legibility floor (e.g., keep ≥ 1500 px on the long edge if the input is larger).
- PDF has two modes:
  - `pdf_mode: strict_validate` (default): parse the full object graph; **reject** on any active or embedded construct (JavaScript, OpenAction, additional actions, Launch, EmbeddedFiles, RichMedia, XFA, SubmitForm, ImportData, GoToR/GoToE). Reject encrypted PDFs.
  - `pdf_mode: rasterize`: render each page to PNG in the sandbox, rebuild a fresh PDF containing only page images. Removes all active content, at the cost of text selectability.
- Emits **integrity signals** (not fraud verdicts): incremental-update count, producer/creator metadata, creation vs. modification date mismatch, presence of digital signatures, page count.
- Served **privately** only: short-lived signed URLs, `Content-Disposition: attachment`, access audit-logged.
- Retention controls (e.g., forensic samples retained N days, encrypted).

**Security value:** catches spoofed or disguised types, removes or blocks risky PDF actions, keeps reviewers' workstations safer, supports compliance (data minimization, audit trails).

### 4.3 Profile `ai_ingest`: AI, LLM, agentic and RAG ingestion

**Scenarios:** "chat with your files", document Q&A, agents that read user-supplied PDFs, spreadsheets, archives, and images.

**Behavior:**
- Accepts PDF, DOCX, XLSX, CSV, TXT, Markdown, JPEG, PNG, and ZIP (containing allowed types, max depth 1).
- Acts as a **pre-ingestion gatekeeper**: size, page, cell, and entry limits; archive bomb protection; malformed-file rejection before any downstream extractor runs.
- Produces an **Ingest Envelope** (JSON) instead of (or in addition to) a sanitized file:
  - normalized UTF-8 text per page, sheet, or section, with provenance (source file, page, sheet, cell range)
  - invisible and control Unicode stripped (zero-width, bidi controls, Unicode Tag block)
  - **hidden-content detection**: PDF invisible text (render mode 3), DOCX hidden runs (`w:vanish`), XLSX hidden and very-hidden sheets, hidden rows and columns
  - spreadsheet formulas reported but **values only** extracted; CSV formula-injection neutralized
  - external links and markdown image links to external URLs flagged and defanged (a common data-exfiltration channel in LLM output)
  - heuristic **injection-risk indicators** with a risk score and explicit `trust: "untrusted_user_content"` label
- Images are re-encoded and metadata-stripped (metadata can carry instructions into multimodal pipelines), with an optional downscale to model-friendly dimensions.

**Security value:** protects fragile extractors from bombs and malformed inputs, removes the main *hidden* carriers of injected instructions, and gives the AI pipeline structured signals to make policy decisions with (for example, refusing tool use when risk is high).

### 4.4 Profile comparison

| Aspect | `media` | `document` | `ai_ingest` |
|---|---|---|---|
| Allowed types | JPEG, PNG, GIF, WebP, SVG | JPEG, PNG, PDF, (DOCX) | PDF, DOCX, XLSX, CSV, TXT, MD, JPEG, PNG, ZIP |
| Primary output | Canonical image(s) + variants | Canonical image / validated or rasterized PDF | Ingest Envelope (+ optional sanitized file) |
| Max input size (default) | 10 MB | 25 MB | 50 MB |
| SVG | Rasterize (default) | Rejected | Rejected |
| PDF | Rejected | Strict validate / rasterize | Strict validate + text extraction |
| Archives | Rejected | Rejected | ZIP, depth 1 |
| Serving | Public, inline, CDN-cacheable | Private, signed URL, attachment | Not served; envelope via API |
| Metadata | Strip all | Strip all; emit integrity signals | Strip all; emit as flags |

---

## 5. Threat Model

### 5.1 Assets

| Asset | Why it matters |
|---|---|
| A1 End-user browser sessions on the main app | Stored XSS → account takeover |
| A2 UploadGuard hosts and cloud credentials | Parser exploit → lateral movement |
| A3 Uploaded content of other users/tenants | Confidentiality (KYC documents are highly sensitive) |
| A4 Privacy metadata (location, device) | Doxxing, stalking risk |
| A5 Downstream AI pipeline behavior | Manipulated summaries, tool misuse, data exfiltration |
| A6 Service availability | Bombs and slow files → DoS |
| A7 Audit and verdict integrity | Compliance, incident response |

### 5.2 Threat actors

| Actor | Capability |
|---|---|
| T1 Anonymous / registered end user | Uploads arbitrary bytes, controls filenames, headers, multipart structure |
| T2 Malicious tenant (multi-tenant deployment) | Same as T1 plus API access; tries to read or infer other tenants' data |
| T3 Content author targeting AI pipelines | Crafts documents with hidden instructions |
| T4 Network attacker | Observes or modifies traffic between components (mitigated by TLS) |

### 5.3 Trust boundaries

```
TB1  Internet  ──►  Ingest API                (untrusted bytes + metadata)
TB2  Quarantine bucket  ──►  Sandboxed worker (untrusted bytes → parser)
TB3  Worker  ──►  Orchestrator                (worker output is untrusted until validated)
TB4  Clean bucket  ──►  Content domain  ──►  Browsers
TB5  Ingest Envelope  ──►  AI/RAG pipeline    (still untrusted user content)
```

**Key rule:** output from a worker is *also* untrusted. The orchestrator validates the result schema, output size, output type, and output hash before promotion (TB3). A compromised worker must not be able to declare an arbitrary file "clean".

### 5.4 Threat catalogue

| ID | Threat | Example class | Mitigation | Verification |
|---|---|---|---|---|
| TH1 | Type confusion / spoofing | `.jpg` that is HTML; wrong Content-Type | Structural type detection; user metadata ignored | Corpus + Burp tampering cases |
| TH2 | Polyglot / parser differential | File valid as two formats; ZIP local header vs central directory mismatch | Ambiguity detection → reject; CDR re-encode; archive re-pack | Polyglot fixtures; differential tests |
| TH3 | Stored XSS via SVG/markup | Script, event handlers, `javascript:` URIs, `foreignObject`, SMIL animation of `href` | Rasterize by default; strict allowlist rebuild; isolated serving site + CSP sandbox | Headless-browser execution oracle |
| TH4 | XML entity attacks | DTD-based entity expansion, external entities in downstream renderers | Reject any DOCTYPE/ENTITY directive; Go `encoding/xml` does not expand DTD entities | Fixtures; fuzzing |
| TH5 | Decompression / pixel bombs | Huge-dimension images, zip bombs, Flate bombs in PDF streams | Header-level dimension checks; byte-counting readers; ratio, entry, and depth caps; cgroup memory limits | Resource test suite |
| TH6 | Parser memory corruption | Native decoder CVEs | Pure-Go decoders where possible; native tools only inside sandbox; seccomp; no network; Landlock; unprivileged | Sandbox self-test; escape test handler |
| TH7 | CPU exhaustion / hangs | Pathological inputs looping in decoders | Process-level wall-clock kill; `cgroup.kill`; `RLIMIT_CPU` | Hang fixtures |
| TH8 | Archive traversal | `../` paths, absolute paths, symlinks, case collisions | Never extract to disk; name validation; symlink rejection; canonical re-pack | Zip-slip fixtures |
| TH9 | Active document content | PDF JavaScript, OpenAction, Launch, embedded files; Office macros, ActiveX, OLE, external templates | Strict object-graph validation → reject, or rasterize | PDF/OOXML fixtures |
| TH10 | SSRF via processing | SVG/PDF/OOXML references fetched by renderers | Workers run in an empty network namespace | Wireshark capture shows zero egress |
| TH11 | Privacy leakage | EXIF GPS, serials, author, revision history | Metadata stripped by reconstruction | Metadata diff tests |
| TH12 | Same-origin abuse when serving | User content on the app origin or the same site | Separate registrable domain, `nosniff`, CSP sandbox, CORP, attachment for risky types | Header tests; browser oracle |
| TH13 | Cross-tenant inference | Dedup cache reveals "someone already uploaded this file" | Verdict cache scoped per tenant; random object keys | Unit tests |
| TH14 | Worker result forgery | Compromised worker claims a malicious output is clean | Orchestrator validates result schema, re-checks output type/size/hash; workers cannot write to the clean bucket | Escape test handler |
| TH15 | Hidden instructions for AI | Invisible PDF text, hidden DOCX runs, hidden sheets, invisible Unicode, metadata | Hidden-content detection, Unicode stripping, metadata removal, risk flags | AI corpus |
| TH16 | CSV / formula injection | Cells starting with `=`, `+`, `-`, `@`, tab, CR | Neutralize (prefix `'`) in outputs; report formulas | CSV fixtures |
| TH17 | Ingest-layer DoS | Slowloris, huge multipart, many parts | Server timeouts, `MaxBytesReader`, streaming multipart with part/header caps, per-tenant rate limits | Burp + load tests |
| TH18 | Policy bypass via stale verdicts | A file accepted under an old policy that is now known-bad | Policy versioning; retroactive reprocessing | Reprocess tests |

### 5.5 Assumptions

- The host kernel and container runtime are patched and trustworthy.
- TLS protects all inter-component traffic in production.
- Object storage enforces IAM policies correctly.
- The integrating application only uses UploadGuard outputs (file keys from verdicts), never the original upload.

---

## 6. Design Principles

1. **Reconstruct, don't inspect.** Inspection asks "is this bad?"; reconstruction produces something that is good by construction. Default to rebuilding.
2. **Canonical outputs only.** Outputs are produced by UploadGuard's own encoders and serializers. Original bytes are never passed through.
3. **Reject ambiguity.** If two interpretations are possible, reject. Never guess what the sender meant.
4. **Fail closed.** Unknown type, parser error, timeout, OOM, sandbox failure, or a schema-invalid worker result → `REJECTED`.
5. **Parsers are attack surface.** Every parser runs in a disposable sandbox with no network and minimal privileges.
6. **Bound everything.** Every loop, stream, allocation, nesting level, and duration has an explicit budget declared in policy.
7. **Worker output is untrusted.** Validate at TB3 before promotion.
8. **Separation of duties.** Ingest cannot write clean; apps cannot write clean; only the orchestrator can promote.
9. **Explainability.** Every verdict carries stable reason codes and the policy version that produced it.
10. **Measure, don't claim.** Security properties are backed by a reproducible corpus, fuzzing, and an execution oracle.

---

## 7. System Architecture

### 7.1 Component diagram

```
                          ┌──────────────────────────────────────────────────────┐
                          │                    UploadGuard                       │
                          │                                                      │
 Client / App ──HTTPS──►  │  ┌────────────┐   presigned POST   ┌──────────────┐  │
  (sync multipart or      │  │ ug-api     │───────────────────►│ Quarantine   │◄─┼── Client direct upload
   presign request)       │  │ (Ingest)   │──put (sync mode)──►│ bucket       │  │   (presigned POST)
                          │  └─────┬──────┘                    └──────┬───────┘  │
                          │        │ enqueue                    object-created   │
                          │        ▼                              event │        │
                          │  ┌────────────┐◄───────────────────────────┘        │
                          │  │ Queue      │  (Redis Streams / SQS)               │
                          │  └─────┬──────┘                                      │
                          │        ▼                                             │
                          │  ┌──────────────────┐   spawn (fd-passing)   ┌─────────────────┐
                          │  │ ug-orchestrator  │───────────────────────►│ ug-worker       │
                          │  │ - detect type    │◄── result JSON + out ──│ (one per job)   │
                          │  │ - policy engine  │                        │ seccomp+landlock│
                          │  │ - validate result│                        │ netns(empty)    │
                          │  │ - promote        │                        │ cgroup limits   │
                          │  └───┬─────────┬────┘                        └─────────────────┘
                          │      │         │                                     │
                          │      ▼         ▼                                     │
                          │ ┌─────────┐ ┌──────────────┐  ┌──────────────────┐   │
                          │ │Postgres │ │ Clean bucket │  │ Forensics bucket │   │
                          │ │verdicts │ │ (orch-only   │  │ (rejected,       │   │
                          │ │audit    │ │  write)      │  │  encrypted, TTL) │   │
                          │ └─────────┘ └──────┬───────┘  └──────────────────┘   │
                          │                    │                                 │
                          │             ┌──────▼───────┐    signed webhooks      │
                          │             │ ug-serve     │    ──────────────────►  App backend
                          │             │ content site │                         │
                          │             └──────┬───────┘                         │
                          └────────────────────┼─────────────────────────────────┘
                                               ▼
                                  https://<id>.ugcontent.example  (separate registrable domain)
```

### 7.2 Components

| Component | Binary | Responsibility |
|---|---|---|
| Ingest API | `ug-api` | AuthN/Z, rate limiting, sync multipart uploads, presigned POST issuance, status/verdict queries, signed content URLs, admin endpoints |
| Orchestrator | `ug-orchestrator` | Consumes jobs, fetches from quarantine, hashes, detects type, resolves policy, spawns sandboxed workers, validates results, promotes outputs, writes verdicts, sends webhooks |
| Worker | `ug-worker` | Single-shot, sandboxed process running exactly one handler on one input fd; writes output to an output fd and result JSON to stdout |
| Content server | `ug-serve` | Serves clean objects on the isolated domain with strict headers (or configuration for CloudFront/CDN) |
| CLI | `ugctl` | Local scanning, policy linting, corpus evaluation, reprocess triggers, sandbox self-test |
| Storage | S3 / MinIO | Quarantine, clean, and forensics buckets |
| Database | PostgreSQL | Files, verdicts, policies, audit log, API keys |
| Queue | Redis Streams (local) / SQS (AWS) | Job dispatch, retries, dead-letter |

### 7.3 Upload flows

#### Flow A: Synchronous (small files, ≤ profile `sync_max_bytes`, default 10 MB)

```
1. App → POST /v1/files (multipart, profile=media, Idempotency-Key)
2. ug-api streams body with MaxBytesReader + part caps → computes SHA-256 while writing to quarantine
3. ug-api enqueues job, waits up to sync_wait (default 5 s) on a completion channel (Redis pub/sub)
4. Orchestrator processes → verdict
5. ug-api returns 200 {verdict, file_id, output} or 202 {file_id, status:"processing"} if wait expired
```

#### Flow B: Asynchronous presigned (large files, browser-direct uploads)

```
1. App backend → POST /v1/files/presign {profile, expected_size}
2. ug-api creates file record (status=AWAITING_UPLOAD) and returns S3 presigned POST
   with conditions: exact key, content-length-range [1, profile.max_bytes], short expiry (5 min)
3. Browser uploads directly to the quarantine bucket
4. Object-created event → queue → orchestrator
5. Orchestrator processes → verdict → signed webhook to app backend
6. App fetches signed content URL or Ingest Envelope via API
```

Presigned **POST** (not PUT) is used because it supports a `content-length-range` condition, so the size limit is enforced by the storage layer itself.

### 7.4 Job state machine

```
AWAITING_UPLOAD ──(object created)──► QUEUED ──► PROCESSING ──┬──► CLEAN        (passed, output == canonical re-encode)
        │                                          │            ├──► SANITIZED    (passed, content was removed/changed)
        └──(expiry)──► EXPIRED                     │            ├──► REJECTED     (policy violation, ambiguity, sandbox kill, error)
                                                   │            └──► REVIEW       (policy says hold for human review)
                                                   │
                                                   └──(infra error: storage/db/queue)──► retry (max 2, backoff) ──► REJECTED (UG-SYS-*)
```

Rules:
- **Sandbox kills (timeout, OOM, seccomp violation) are deterministic and never retried.** They map directly to `REJECTED`.
- Only infrastructure errors (storage, database, queue) are retried.
- Terminal states are immutable. Reprocessing creates a new verdict row linked to the same file.

### 7.5 Architectural decision records (ADR summary)

| ADR | Decision | Alternatives considered | Rationale |
|---|---|---|---|
| ADR-01 | Go for orchestrator, API, and workers | Rust, Python | Memory-safe, pure-Go image decoders, strong stdlib for HTTP/XML/ZIP, easy static binaries |
| ADR-02 | One process per job (no worker reuse) | Pre-forked worker pool | Reuse lets a compromised parser persist across jobs and leak data between tenants; spawn cost (ms) is acceptable |
| ADR-03 | Process-level hard kill instead of `context` timeouts | `context.WithTimeout` | Go cannot preempt-kill a goroutine; decoders do not check context |
| ADR-04 | Custom Go sandbox (namespaces + seccomp + Landlock + cgroup v2) | nsjail, bubblewrap, gVisor | Learning value plus fine control; gVisor documented as a deployment alternative |
| ADR-05 | Rasterize SVG by default for `media` | Sanitize-only | Rasterization removes the whole script surface; sanitize is opt-in for icon use cases |
| ADR-06 | PDF strict-validate by default, rasterize optional | Always rasterize; in-place sanitize | In-place PDF sanitization has a high false-negative risk; strict reject is predictable; rasterize trades fidelity for safety |
| ADR-07 | Separate registrable domain for serving | Subdomain | Subdomains are same-site (SameSite cookies sent, parent-domain cookies shared) |
| ADR-08 | Quarantine → clean promotion with IAM write separation | Single bucket with tags | Structural guarantee: nothing un-sanitized is ever in the servable bucket |
| ADR-09 | Verdict cache scoped per tenant | Global dedup | Global dedup creates a cross-tenant existence oracle |
| ADR-10 | PNG/JPEG canonical image outputs | WebP output | No WebP encoder in Go stdlib or `x/image`; avoids native dependencies |
| ADR-11 | Presigned POST over PUT | Presigned PUT | POST policies enforce `content-length-range` at storage |
| ADR-12 | AI risk signals, not "safe" verdicts | Claim injection prevention | Honest scope; downstream must still treat content as untrusted |

---

## 8. Component Specifications

### 8.1 Ingest API (`ug-api`)

**HTTP server hardening:**
- `ReadHeaderTimeout: 5s`, `ReadTimeout: 60s` (sync), `WriteTimeout: 30s`, `IdleTimeout: 60s`, `MaxHeaderBytes: 16 KB`.
- `http.MaxBytesReader` set to `profile.max_bytes + multipart_overhead`.
- Multipart parsed with `r.MultipartReader()` (streaming). **Never** `ParseMultipartForm` with large memory.
- Caps: max parts = 4 (one file plus small fields), max part header bytes = 8 KB, exactly one file part.
- Filename: recorded only for audit (truncated to 255 bytes, control characters stripped). **Never** used for storage keys, type detection, or serving.
- Declared `Content-Type`: recorded as `declared_type` only, for mismatch reporting.

**Authentication:**
- API keys formatted `ug_live_<8-char prefix>_<32-byte random base62>`. Stored as `prefix` plus Argon2id or SHA-256 hash (high-entropy keys make SHA-256 acceptable). Constant-time compare.
- Scopes: `files:write`, `files:read`, `ingest:read`, `admin`.
- Every query is filtered by `tenant_id` (and optionally enforced by Postgres row-level security).

**Rate limiting:** Redis token bucket per tenant and per API key: requests/min and bytes/min.

**Idempotency:** `Idempotency-Key` header, stored for 24 h; a replay returns the original response.

### 8.2 Storage and key management

| Bucket | Contents | Who can write | Who can read | Encryption | Lifecycle |
|---|---|---|---|---|---|
| `ug-quarantine` | Raw uploads | `ug-api` role, presigned POST | Orchestrator role only | SSE-KMS (key Q) | Expire after 7 days |
| `ug-clean` | Canonical outputs and Ingest Envelopes | **Orchestrator role only** | `ug-serve` / CDN (OAC), API for signed URLs | SSE-KMS (key C) | Per tenant retention |
| `ug-forensics` | Rejected samples (optional per policy) | Orchestrator role only | Security admin role only | SSE-KMS (key F) | Expire after 30 days |

**Object keys:** `t/<tenant_id>/<file_id>/<variant>`, where `file_id` is a UUIDv7 or random 128-bit ID. Never derived from user input. In the clean bucket, the output SHA-256 is stored in object metadata and in the database for integrity checks at serve time (optional).

**Bucket policies:**
- Deny requests where `aws:SecureTransport = false`.
- Block all public access (CDN access via CloudFront Origin Access Control).
- Explicit deny of `s3:PutObject` on `ug-clean` for every principal except the orchestrator role.

**Local development:** MinIO with equivalent buckets and access policies; bucket notifications routed to Redis.

### 8.3 Queue and orchestrator (`ug-orchestrator`)

**Queue:** Redis Streams with a consumer group (`ug-workers`), `XAUTOCLAIM` for stuck jobs, max delivery count 3, then a dead-letter stream. On AWS, SQS with a redrive policy.

**Job message:**
```json
{ "job_id": "…", "file_id": "…", "tenant_id": "…", "profile": "media",
  "policy_version": 7, "quarantine_key": "t/…/…/original", "attempt": 1 }
```

**Processing pipeline (per job):**
1. Load the file record; check status is `QUEUED` (optimistic lock / `SELECT … FOR UPDATE SKIP LOCKED` pattern or a status CAS).
2. Stream the object from quarantine into a job-private temp file (`O_EXCL`, mode `0600`, in a per-job directory) with a byte counter. Abort if the size exceeds the policy.
3. Compute SHA-256 → check the **per-tenant** verdict cache (`tenant_id`, `input_sha256`, `policy_version`, `handler_version`). On a hit, reuse the output (copy reference) and the verdict.
4. **Type identification** (§8.4) → `detected_type` or reject.
5. **Policy resolution** (§8.5) → handler, limits, and transformations for this type under this profile.
6. **Sandbox spawn** (§8.6) with input fd (read-only) and output fd (write, size-capped).
7. **Result validation (TB3):**
   - Result JSON ≤ 64 KB, schema-valid, `job_id` matches.
   - The output file exists, size ≤ policy output cap.
   - **Re-detect the output type** with the type identifier; it must equal the declared canonical output type.
   - For image outputs: `image.DecodeConfig` on the output, with dimensions within limits.
8. Upload the output to the clean bucket; write the verdict and file status in one DB transaction; append an audit event.
9. If rejected and the policy says so, copy the input to forensics.
10. Publish completion (Redis pub/sub for sync waiters), enqueue the webhook.
11. Securely delete the job temp directory (always, via `defer`, including on panic).

**Concurrency:** a bounded semaphore (`max_concurrent_jobs`, default = CPU cores) plus a per-tenant fairness cap.

### 8.4 Type identification (`internal/detect`)

**Inputs:** the first 4 KB, the last 64 KB, the file size. Never the filename or the declared type. Head and tail drive signatures and the ambiguity scan. Structural walkers read the full input through `io.ReaderAt`, capped at `max_input_bytes` and by per-format count limits (ADR 0001).

**Approach:**
1. **Signature table** with exact offsets (JPEG `FF D8 FF`, PNG 8-byte signature, GIF87a/89a, RIFF…WEBP, `%PDF-` at offset 0 (a prefix is treated as a polyglot, ADR 0001), ZIP local header `PK\x03\x04`, and so on).
2. **Multiple-signature scan** (structure-aware, ADR 0017): look for *additional* container signatures where another parser would honour them: `%PDF-` within the first 1024 bytes, a ZIP end-of-central-directory record whose comment ends exactly at EOF, RAR/7z signatures; and HTML/script/SVG markers inside image *metadata* only (JPEG APPn/COM segments, PNG ancillary chunks, GIF extension blocks, WebP non-image chunks), never in compressed pixel data where short byte sequences occur by chance. Any hit → `UG-TYPE-002 AMBIGUOUS`.
3. **Structural validation** per candidate type:
   - PNG: chunk walk (length/CRC), `IHDR` first, `IEND` last, **no trailing bytes after IEND**.
   - JPEG: marker walk to EOI; trailing data after EOI → ambiguous (configurable to "strip", since CDR removes it anyway, but report).
   - GIF: block walk (image descriptors, extensions, trailer `0x3B`); count frames.
   - ZIP: EOCD located exactly once; central directory parses; entries' local headers consistent (§8.7.4).
   - PDF: header, `startxref`, and `%%EOF` present; parse succeeds in the sandboxed handler (deep validation happens there).
   - OOXML: ZIP plus `[Content_Types].xml` plus the expected main part (`word/document.xml`, `xl/workbook.xml`, `ppt/presentation.xml`).
   - SVG: UTF-8 text, XML prolog optional, root element `svg` in the SVG namespace (validated inside the sandbox).
   - Text/CSV/MD: valid UTF-8 (BOM allowed and stripped), no NUL or C0 control bytes (except TAB/LF/CR/FF), line-length cap. Detected as `text/plain`; allowed if the profile allows any text type (ADR 0001).
   - Trailing data after any end marker → `UG-TYPE-002`; structural corruption → `UG-IMG-003`.
4. **Allowlist check:** the detected type must be in `profile.allowed_types`.
5. **Mismatch reporting:** if `declared_type` differs (ignoring MIME parameters; `text/plain`, `text/csv` and `text/markdown` are one family, ADR 0017) → reason `UG-TYPE-001` (reject or warn per policy; default reject for `document`, warn for `media`).

Lightweight structural checks run in the orchestrator because they are simple walkers with hard byte caps. **All deep parsing happens in workers.**

### 8.5 Policy engine (`internal/policy`)

- Policies are YAML files compiled into immutable Go structs; schema-validated on load (unknown keys are errors).
- Each change creates a new `policy_version` row (content SHA-256, author, timestamp) and an audit event.
- Resolution: `tenant override → profile → global defaults`. A tenant may only **tighten** limits relative to the global maximums (enforced at load).
- `ugctl policy lint` validates policies and prints the effective limits.
- See §11 for the full schema.

### 8.6 Sandbox (`internal/sandbox`, `cmd/ug-worker`)

**Process model:** the orchestrator spawns one `ug-worker` per job via `os/exec`:

```
ug-worker --handler=image --job=<id>
  fd 0: /dev/null
  fd 1: result pipe (JSON, capped at 64 KB by orchestrator reader)
  fd 2: log pipe (capped at 256 KB)
  fd 3: input file (opened O_RDONLY by orchestrator)
  fd 4: output file (opened O_WRONLY|O_CREAT|O_EXCL by orchestrator, in job dir)
  fd 5…: one additional output per variant (e.g. w512, w128), same flags (ADR 0002)
  env : minimal (GOMEMLIMIT, GOMAXPROCS=1, LANG=C) — no secrets, no credentials
```

**Isolation layers:**

| Layer | Mechanism | Configuration |
|---|---|---|
| Namespaces | `SysProcAttr.Cloneflags` | `CLONE_NEWUSER` (rootless, map to nobody), `CLONE_NEWNET` (empty: loopback only, down), `CLONE_NEWNS`, `CLONE_NEWPID`, `CLONE_NEWIPC`, `CLONE_NEWUTS` |
| cgroup v2 | Per-job cgroup `/sys/fs/cgroup/uploadguard/job-<id>`, attached at spawn via `SysProcAttr.UseCgroupFD` / `CgroupFD` (Go 1.20+) | `memory.max` (e.g., 256M media / 512M document), `memory.swap.max=0`, `pids.max=16`, `cpu.max` (e.g., `100000 100000` = 1 CPU) |
| rlimits | Set by the worker at startup before reading input | `RLIMIT_CPU` (s), `RLIMIT_NOFILE=16`, `RLIMIT_FSIZE` (output cap), `RLIMIT_CORE=0`. Not `RLIMIT_NPROC`: it counts all processes of the mapped host uid; `pids.max` is the cap (ADR 0002) |
| Go runtime | Env | `GOMEMLIMIT` slightly below `memory.max` (GC pressure; the hard cap is the cgroup). Do **not** rely on `RLIMIT_AS`: the Go runtime reserves large virtual address ranges |
| Privileges | `prctl(PR_SET_NO_NEW_PRIVS)` | Required for unprivileged seccomp; blocks setuid escalation |
| Filesystem | Landlock (e.g., `github.com/landlock-lsm/go-landlock`) | Pure-Go handlers: no filesystem access at all (fds only). Native-tool handlers: read-only access to the tool binary and its libraries, read/write to a private scratch dir |
| Syscalls | seccomp-bpf with TSYNC (e.g., `github.com/elastic/go-seccomp-bpf`) | Per-handler allowlist; default action `KILL_PROCESS`; deny `socket`, `connect`, `ptrace`, `mount`, `bpf`, `keyctl`, `perf_event_open`, `unshare`, `setns`, and others |
| Wall clock | Orchestrator timer | On expiry: write `1` to `cgroup.kill` (Linux 5.14+) or SIGKILL the process group; verdict `UG-SBX-001` |

**Startup order inside the worker:** set rlimits → `no_new_privs` → Landlock → seccomp (TSYNC) → **only then** read from fd 3. The input is never touched before the sandbox is fully applied.

**Native tools** (resvg for SVG rasterization; poppler `pdftoppm`/`pdftotext` for PDF): executed by the worker as children. They inherit seccomp (with `no_new_privs`), namespaces, cgroup, and Landlock. Each native handler has its own seccomp profile, generated in learning mode during development (strace/audit-log), then frozen and reviewed.

**Sandbox self-test (`ug-worker --selftest`, also run at orchestrator startup and in `/readyz`):** a canary handler attempts:
1. `socket()` / `connect()` to an external IP → must fail.
2. `open("/etc/passwd")` → must fail.
3. Fork beyond `pids.max` → must fail.
4. Allocate beyond `memory.max` → must be OOM-killed.
5. Spin beyond `RLIMIT_CPU` / wall clock → must be killed.

If any check unexpectedly succeeds, **the orchestrator refuses to process jobs** (fail closed) and reports unhealthy.

**Environment notes:**
- Unprivileged user namespaces may be restricted (e.g., Ubuntu 23.10+ AppArmor restriction). Document the required sysctl/AppArmor profile, or run the orchestrator with the needed capability in a dedicated host or container.
- Alternative deployment mode: run workers under gVisor (`runsc`) for an additional user-space kernel boundary.

### 8.7 Format handlers (`internal/handlers/*`)

Every handler implements:

```go
type Handler interface {
    Name() string
    Version() string                        // bumps invalidate verdict cache
    Process(ctx HandlerCtx, in io.ReaderAt, size int64, out io.Writer) (Result, error)
}

type Result struct {
    Verdict      Verdict            // CLEAN | SANITIZED | REJECTED | REVIEW
    Reasons      []ReasonCode
    OutputType   string             // canonical MIME of output
    Removed      []RemovedItem      // what was stripped (for explainability)
    Signals      map[string]any     // integrity / AI signals
    Stats        Stats              // decoded dims, pages, entries, bytes
}
```

#### 8.7.1 Raster images (JPEG, PNG, GIF, WebP-decode)

Libraries: `image/jpeg`, `image/png`, `image/gif`, `golang.org/x/image/webp` (decode only). All pure Go.

Steps:
1. `image.DecodeConfig` → width, height, color model. Reject if `w*h > max_pixels`, `w > max_width`, `h > max_height`, or zero dimensions.
2. GIF: pre-scan the block structure and count frames. If `frames > max_frames` → reject; otherwise decode the **first frame only** (policy `gif_mode: first_frame`).
3. JPEG: parse the APP1/EXIF **Orientation** tag only (minimal TIFF IFD reader with bounds checks; ignore everything else).
4. Decode into memory. Memory is bounded by the dimension check × bytes per pixel, and by the cgroup.
5. Convert to `image.NRGBA` (handles CMYK/YCbCr/paletted uniformly). Apply orientation rotation/flip to the pixels.
6. Optional resize (`golang.org/x/image/draw`, CatmullRom) to profile max dimensions; generate variants (e.g., 512, 128).
7. Encode:
   - PNG for inputs with alpha, or when `output: png`
   - JPEG (quality 85–90) for photos without alpha, when `output: auto`
8. Result: `SANITIZED` if anything was removed (metadata, trailing data, frames, orientation applied), otherwise `CLEAN`. `Removed` lists the categories: `exif`, `gps`, `xmp`, `icc`, `trailing_bytes`, `extra_frames`.

Documented trade-offs: ICC profiles are dropped (minor color shifts for wide-gamut images), and animation is lost in first-frame mode.

#### 8.7.2 SVG

**Mode `rasterize` (default for `media`):**
1. Pre-validate (as below, in reject-only form) to fail fast on DTDs and size limits.
2. Sanitize (as below), then render the **sanitized** SVG with resvg (no scripting engine) inside the sandbox, fitted within `raster_size`×`raster_size` → PNG. resvg is exec'd by the worker under a native-tool Landlock/seccomp profile (ADR 0003).
3. Re-run the raster image pipeline on the PNG (decode/re-encode) so the output is canonical.

**Mode `sanitize` (opt-in, e.g., icon libraries):**
1. Tokenize with `encoding/xml` (`Strict = true`). Limits: total tokens, depth (≤ 32), attribute count per element, attribute value length, total text length, path-data length.
2. **Reject** on any `Directive` token (`<!DOCTYPE`, `<!ENTITY`) and on processing instructions other than the XML declaration (e.g., `xml-stylesheet`).
3. Element allowlist (example): `svg, g, path, rect, circle, ellipse, line, polyline, polygon, defs, linearGradient, radialGradient, stop, clipPath, mask, title, desc, symbol, use`.
4. **Drop** (and report) everything else, including `script`, `foreignObject`, `style`, `image`, `a`, `iframe`, `animate`, `animateTransform`, `animateMotion`, `set` (SMIL can rewrite `href` attributes at runtime), and `feImage`.
5. Attribute allowlist per element (geometry, presentation, `id`, `class`, `viewBox`, `xmlns`, transforms, fill/stroke properties). Drop all `on*` attributes.
6. `href` / `xlink:href`: allowed **only** on `use`, and **only** as a same-document fragment `#id` that resolves to an existing element. Everything else is dropped.
7. `style` attribute: parsed into declarations; only allowlisted properties with values matching strict grammars; any `url(` other than `url(#id)`, `@import`, `expression`, or backslash escapes → drop the declaration.
8. **Re-serialize from scratch** with a canonical writer (fixed namespace declarations, escaped text). Original bytes are never copied.
9. Verify idempotence in tests: `sanitize(sanitize(x)) == sanitize(x)`.

Served with the `sandbox` CSP (§8.10), even after sanitization.

#### 8.7.3 PDF

Libraries: `pdfcpu` (pure-Go parse/validate/write); poppler (`pdftoppm`, `pdftotext`) as sandboxed native tools for rasterization and text extraction.

**Limits (pre-parse and during parse):** file size, page count, object count, total decompressed stream bytes (byte-counting readers around every filter), nesting depth of dictionaries and arrays, incremental update count.

**Mode `strict_validate`:**
1. Parse with pdfcpu in **strict** validation mode. Any structural error → `UG-PDF-010 MALFORMED` (reject; do not attempt repair).
2. Reject encrypted documents → `UG-PDF-002`.
3. Walk the **resolved object graph** (after object streams are decoded and names are normalized, which handles `#xx` escapes in names). Reject on presence of any of:
   - `/JavaScript`, `/JS`
   - `/OpenAction`, `/AA` (additional actions)
   - `/Launch`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`
   - `/EmbeddedFiles`, `/FileAttachment` annotations
   - `/RichMedia`, `/XFA`
   - `/URI` actions (configurable: allow, flag, or reject)
4. Emit integrity signals: `incremental_updates`, `has_signature_fields`, `producer`, `creator`, `created`, `modified`, `pages`.
5. Output: **re-written** PDF via pdfcpu (normalized xref, metadata stripped: Info dictionary and XMP removed), or rejection.

**Mode `rasterize`:**
1. Perform steps 1–2 of strict mode (reject malformed or encrypted).
2. `pdftoppm -r <dpi> -png` in the sandbox, page by page, within the page cap.
3. Run each page image through the raster pipeline (decode/re-encode).
4. Build a **new** PDF from the page images with pdfcpu.
5. Verdict `SANITIZED`; `Removed: ["text_layer","active_content_if_any","metadata"]`.

**Text extraction (for `ai_ingest`):** hidden text (render mode 3/7, off-page, < 1 pt) is first removed from a throwaway copy of the content streams by a bounded interpreter (OCR-layer pages kept and flagged), then `pdftotext -layout -enc UTF-8` runs on that copy in the sandbox (ADR 0004).

#### 8.7.4 ZIP archives

Library: `archive/zip` (reads the central directory). Archives are **never extracted to disk**. Entries are streamed into memory-bounded buffers, then handed to child handlers.

Checks:
1. Exactly one end-of-central-directory record; no data after the EOCD comment; no ZIP64 unless the policy allows it.
2. Entry count ≤ `max_entries`; nesting depth ≤ `max_depth` (default 1: archives inside archives rejected for most profiles).
3. **Local-header vs. central-directory consistency:** walk local file headers sequentially and compare name, compression method, and sizes with the central directory. Any mismatch → `UG-ZIP-005 AMBIGUOUS`.
4. Entry names: UTF-8 valid; no NUL or control characters; no backslashes; no absolute paths or drive letters; no `.` or `..` segments after `path.Clean`; length ≤ 255; no case-insensitive duplicates (`strings.EqualFold` collisions) → `UG-ZIP-001`.
5. Entry type: regular files and directories only. Symlinks (Unix mode `S_IFLNK` in external attributes), devices, and other special files → `UG-ZIP-002`.
6. Encrypted entries (general-purpose flag bit 0) → `UG-ZIP-003`. Compression methods other than Store/Deflate → reject.
7. Decompression: count **actual** bytes via a limiting reader (declared sizes are untrusted). Enforce per-entry max, total max, and per-entry and global compression ratio caps → `UG-ZIP-004`.
8. Each entry → type detection → policy check → child handler (same worker, with budgets reduced proportionally). Disallowed inner types → drop and report, or reject the whole archive (`archive_mode: strict | drop_disallowed`).
9. Output: a **fresh archive** written with `archive/zip` containing only sanitized outputs, with canonical names, fixed timestamps, no extra fields, and no comments. For `ai_ingest`, the output is a combined Ingest Envelope.

When a real filesystem path is ever needed (e.g., a native tool needs a file), use `os.Root` (Go 1.24+) scoped to the job scratch directory, and `filepath.IsLocal` for name checks.

#### 8.7.5 OOXML (DOCX, XLSX, PPTX)

OOXML is ZIP, so all §8.7.4 checks apply first. Then:
1. Parse `[Content_Types].xml` and `_rels/.rels` with `encoding/xml`; reject DTDs in **any** XML part.
2. Reject macro-enabled content types and `vbaProject.bin` → `UG-OOXML-001`.
3. Reject ActiveX parts (`activeX/`) and OLE embeddings (`embeddings/*.bin`) → `UG-OOXML-002`.
4. Inspect **all** `.rels` files: relationships with `TargetMode="External"` of types `attachedTemplate`, `oleObject`, `frame`, `subDocument`, or `externalLink` → reject (`UG-OOXML-003`). External `hyperlink` relationships → flag (or reject per policy).
5. DOCX: field codes in `w:instrText` / `w:fldSimple` containing DDE-style instructions → reject (`UG-OOXML-004`).
6. XLSX: `externalLinks/` parts and `xl/connections.xml` → reject; formulas → count and report; for `ai_ingest`, extract cached **values only** with a streaming `encoding/xml` reader inside the sandbox (excelize is not used: it writes temp files and cannot distinguish `veryHidden`; ADR 0004).
7. MVP strategy is **validate-and-reject** (no in-place reconstruction). Stretch: convert to PDF via headless LibreOffice in the sandbox, then rasterize.

#### 8.7.6 CSV, plain text, Markdown

1. Must be valid UTF-8 (strip the BOM); no NUL bytes; line length ≤ cap; row/column caps for CSV.
2. Unicode normalization: NFC (`golang.org/x/text/unicode/norm`).
3. Strip or flag invisible and control characters (§8.8).
4. CSV formula injection: any cell beginning with `=`, `+`, `-`, `@`, tab, or CR is prefixed with `'` in the canonical output and counted in signals.
5. Markdown (`ai_ingest`): external image links `![…](http…)` and raw HTML blocks are flagged and defanged in the envelope text.
6. Output: re-serialized canonical text / CSV (`encoding/csv` writer).

### 8.8 AI ingestion module (`internal/ingest`)

**Output: Ingest Envelope** (stored in the clean bucket, retrievable via API):

```json
{
  "schema": "uploadguard.ingest/v1",
  "file_id": "01J…",
  "tenant_id": "t_123",
  "input_sha256": "…",
  "policy_version": 7,
  "trust": "untrusted_user_content",
  "verdict": "SANITIZED",
  "source": { "detected_type": "application/pdf", "pages": 12 },
  "segments": [
    {
      "id": "p3",
      "kind": "page",
      "locator": { "page": 3 },
      "text": "…normalized visible text…",
      "flags": ["hidden_text_removed"]
    },
    {
      "id": "sheet:Revenue!A1:F40",
      "kind": "sheet_range",
      "locator": { "sheet": "Revenue", "range": "A1:F40" },
      "text": "…values as TSV…",
      "flags": ["formulas_present:14"]
    }
  ],
  "removed": [
    { "category": "invisible_unicode", "count": 37, "codepoint_classes": ["tag_block", "zero_width"] },
    { "category": "hidden_text", "count": 2, "locator": { "page": 3 } },
    { "category": "hidden_sheet", "name": "Sheet3", "state": "veryHidden" },
    { "category": "external_image_link", "count": 1 }
  ],
  "signals": {
    "injection_risk": { "score": 0.72, "level": "high", "indicators": ["instruction_override_phrase", "role_marker", "hidden_content"] },
    "external_urls": 3
  }
}
```

**Normalization and hidden-content detection:**

| Source | Detection | Default action |
|---|---|---|
| Any text | Zero-width (U+200B–U+200D, U+2060, U+FEFF), bidi controls (U+202A–U+202E, U+2066–U+2069; see CVE-2021-42574 "Trojan Source"), Unicode Tag block (U+E0000–U+E007F), other `Cf`/`Co` categories | Strip; count in `removed` |
| PDF | Text render mode 3 (`3 Tr`, invisible), text positioned outside the MediaBox/CropBox, near-zero font size | Exclude from `text`; report with page locator |
| PDF (stretch) | Visible-vs-extractable diff: OCR the rasterized page and compare with the text layer | Flag pages whose extractable text substantially exceeds visible text |
| DOCX | Runs with `w:vanish` (hidden text); comments; tracked insertions/deletions | Exclude hidden text; report; comments and tracked changes as separate flagged segments or excluded per policy |
| XLSX | `<sheet state="hidden">` / `state="veryHidden"`, hidden rows/columns, formulas | Exclude hidden content (configurable), values only, count formulas |
| Markdown / text | External image links (exfiltration channel), raw HTML | Defang (`[external image removed]`), flag |
| Images | EXIF/XMP comments and descriptions | Removed by CDR (never passed to multimodal models) |

**Injection-risk indicators (heuristic, explainable):**
- Instruction-override phrasing (e.g., patterns resembling "ignore previous instructions", "you are now", "system prompt"), matched case-insensitively after normalization.
- Chat-template role markers and tool-call-like syntax (e.g., `<|…|>` style tokens, `"role": "system"`, function-call JSON shapes).
- Presence of hidden or removed content (a strong signal, except OCR text layers of scanned pages, which are kept and not scored; ADR 0004).
- Density of external URLs and data-exfiltration patterns (URLs with long query strings, markdown images).
- Score = weighted sum, capped at 1.0. Weights are in policy and documented. **Optional hook** for an external classifier (HTTP plugin), off by default.

**Integration guidance (documented for consumers):** always place envelope text inside clearly delimited untrusted-content sections; restrict or require confirmation for tool use when `level ≥ medium`; never render model output containing external image links without sanitization.

### 8.9 Verdicts and reason codes

**Verdicts:** `CLEAN`, `SANITIZED`, `REJECTED`, `REVIEW`.

**Reason code format:** `UG-<AREA>-<NNN>`, stable across versions (never reused).

| Code | Meaning |
|---|---|
| UG-SIZE-001 | Input exceeds max size |
| UG-TYPE-001 | Declared type mismatch |
| UG-TYPE-002 | Ambiguous / polyglot structure |
| UG-TYPE-003 | Type not allowed by profile |
| UG-TYPE-004 | Unrecognized type |
| UG-TYPE-005 | No handler available for detected type |
| UG-IMG-001 | Dimensions / pixel count exceed limit |
| UG-IMG-002 | Frame count exceeds limit |
| UG-IMG-003 | Decode failure / corrupt image |
| UG-SVG-001 | DTD / entity declaration present |
| UG-SVG-002 | Structural limits exceeded (depth/tokens) |
| UG-SVG-003 | Disallowed content removed (informational, with SANITIZED) |
| UG-SVG-004 | Malformed XML, non-SVG root, or disallowed processing instruction |
| UG-PDF-001 | Active content present (JS/actions) |
| UG-PDF-002 | Encrypted PDF |
| UG-PDF-003 | Embedded files / rich media / XFA |
| UG-PDF-004 | Decompressed stream budget exceeded |
| UG-PDF-005 | Page, object or incremental-update limit exceeded |
| UG-PDF-010 | Malformed PDF |
| UG-ZIP-001 | Unsafe entry name / path traversal |
| UG-ZIP-002 | Symlink or special entry |
| UG-ZIP-003 | Encrypted entry / unsupported method |
| UG-ZIP-004 | Decompression ratio / size / count exceeded |
| UG-ZIP-005 | Local header / central directory mismatch |
| UG-ZIP-006 | Nested archive depth exceeded |
| UG-OOXML-001 | Macros present |
| UG-OOXML-002 | ActiveX / OLE embedding |
| UG-OOXML-003 | Dangerous external relationship |
| UG-OOXML-004 | DDE-style field code |
| UG-OOXML-005 | DTD / entity declaration in an OOXML part |
| UG-OOXML-006 | Spreadsheet or document limits exceeded |
| UG-OOXML-007 | Malformed OOXML part or package |
| UG-TXT-001 | Invalid encoding / NUL bytes |
| UG-TXT-002 | Text line, row or cell limits exceeded |
| UG-AI-001 | Invisible Unicode removed (informational) |
| UG-AI-002 | Hidden content detected |
| UG-AI-003 | High injection-risk score (REVIEW or REJECT per policy) |
| UG-SBX-001 | Sandbox wall-clock timeout |
| UG-SBX-002 | Sandbox OOM |
| UG-SBX-003 | Sandbox seccomp/landlock violation |
| UG-SBX-004 | Invalid worker result (schema/type/hash) |
| UG-SBX-005 | Sandbox process/thread limit exceeded (`pids.max`) |
| UG-SYS-001 | Infrastructure failure after retries |

### 8.10 Serving layer (`ug-serve` or CDN configuration)

**Domain:** a separate registrable domain (e.g., `ugcontent.example`), never a subdomain of the app's domain. Optionally use per-tenant subdomains to isolate tenants from each other (`<tenant>.ugcontent.example`), and consider Public Suffix List registration for strict per-tenant site isolation.

**Access modes:**
- `public`: content-addressed path, CDN-cacheable (`Cache-Control: public, max-age=31536000, immutable`).
- `private`: HMAC-signed URL (`exp`, `file_id`, `variant`, `sig`), TTL 60–300 s, `Cache-Control: private, no-store`, access audited.

**Headers (always):**

```
Content-Type: <canonical output type, set by UploadGuard — never user-supplied>
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox
Cross-Origin-Resource-Policy: cross-origin        (images embedded by the app) | same-origin (private docs)
Referrer-Policy: no-referrer
X-Frame-Options: DENY                              (non-image types)
Content-Disposition: inline (media images) | attachment; filename="<file_id>.<canonical ext>" (documents, archives, SVG when not rasterized; never user-derived, ADR 0003)
```

The content server serves **only** from the clean bucket, never quarantine, and refuses any object whose DB status is not `CLEAN` or `SANITIZED` (optional check against an in-memory cache).

### 8.11 Reprocessing and policy migration

- `POST /v1/admin/reprocess` with a selector (profile, policy version range, detected type, date range).
- Creates new jobs with `reprocess_of` set; the old output remains served until the new verdict completes.
- If the new verdict is `REJECTED`: unpublish (delete or tombstone the clean object), notify the tenant via webhook (`file.revoked`).
- Typical trigger: a new bypass is discovered → tighten the policy → reprocess everything accepted under older versions.

### 8.12 Webhooks

- Events: `file.completed`, `file.rejected`, `file.revoked`, `file.review_required`.
- Signature header: `UG-Signature: t=<unix>,v1=<hex(HMAC-SHA256(secret, t + "." + body))>`. Consumers reject requests if `|now - t| > 300 s`.
- Delivery: at-least-once with exponential backoff (max 24 h), event `id` for consumer deduplication.
- Webhook target URLs are validated at registration (HTTPS only; resolved IPs must not be private, loopback, link-local, or metadata ranges), and re-validated at connect time using a dialer `Control` hook.

### 8.13 Observability and audit

**Metrics (Prometheus, internal port only):**
- `ug_jobs_total{profile,detected_type,verdict}`
- `ug_reasons_total{code}`
- `ug_processing_seconds_bucket{profile,handler}`
- `ug_sandbox_kills_total{reason="timeout|oom|seccomp"}`
- `ug_worker_peak_memory_bytes_bucket{handler}`
- `ug_queue_depth`, `ug_queue_oldest_age_seconds`
- `ug_selftest_ok` (0/1)

**Logs:** structured JSON (`log/slog`) with `job_id`, `file_id`, `tenant_id`, `handler`, `verdict`, `reasons`, timings. **Never** file content, extracted text, or filenames beyond a truncated audit field.

**Audit log:** append-only table with a hash chain (`hash = SHA256(prev_hash || canonical_json(event))`) covering policy changes, admin reprocess actions, private-content access, API key creation and revocation. `ugctl audit verify` recomputes the chain.

---

## 9. Data Model

```sql
CREATE TABLE tenants (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
  id            UUID PRIMARY KEY,
  tenant_id     TEXT NOT NULL REFERENCES tenants(id),
  prefix        TEXT NOT NULL UNIQUE,
  key_hash      BYTEA NOT NULL,
  scopes        TEXT[] NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at    TIMESTAMPTZ
);

CREATE TABLE policy_versions (
  id            BIGSERIAL PRIMARY KEY,
  profile       TEXT NOT NULL,
  tenant_id     TEXT REFERENCES tenants(id),        -- NULL = global
  version       INT NOT NULL,
  content_sha256 BYTEA NOT NULL,
  yaml          TEXT NOT NULL,
  created_by    TEXT NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE NULLS NOT DISTINCT (profile, tenant_id, version)
);

CREATE TYPE file_status AS ENUM
  ('AWAITING_UPLOAD','QUEUED','PROCESSING','CLEAN','SANITIZED','REJECTED','REVIEW','EXPIRED','REVOKED');

CREATE TABLE files (
  id              UUID PRIMARY KEY,
  tenant_id       TEXT NOT NULL REFERENCES tenants(id),
  profile         TEXT NOT NULL,
  status          file_status NOT NULL,
  declared_type   TEXT,
  declared_name   TEXT,                    -- truncated, audit only
  input_size      BIGINT,
  input_sha256    BYTEA,
  detected_type   TEXT,
  quarantine_key  TEXT NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON files (tenant_id, created_at DESC);
CREATE INDEX ON files (tenant_id, input_sha256);

CREATE TABLE verdicts (
  id              BIGSERIAL PRIMARY KEY,
  file_id         UUID NOT NULL REFERENCES files(id),
  tenant_id       TEXT NOT NULL,
  verdict         TEXT NOT NULL,           -- CLEAN|SANITIZED|REJECTED|REVIEW
  reasons         TEXT[] NOT NULL,
  removed         JSONB NOT NULL DEFAULT '[]',
  signals         JSONB NOT NULL DEFAULT '{}',
  stats           JSONB NOT NULL DEFAULT '{}',
  policy_version  INT NOT NULL,
  handler         TEXT NOT NULL,
  handler_version TEXT NOT NULL,
  output_key      TEXT,
  output_type     TEXT,
  output_sha256   BYTEA,
  envelope_key    TEXT,
  sandbox_stats   JSONB,                   -- peak mem, cpu ms, wall ms, kill reason
  reprocess_of    BIGINT REFERENCES verdicts(id),
  is_current      BOOLEAN NOT NULL DEFAULT true,
  outputs         JSONB NOT NULL DEFAULT '{}',  -- variant → {key, sha256, type, size} (migration 0002)
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ON verdicts (file_id) WHERE is_current;

CREATE TABLE webhooks (
  id          UUID PRIMARY KEY,
  tenant_id   TEXT NOT NULL REFERENCES tenants(id),
  url         TEXT NOT NULL,
  secret_ref  TEXT NOT NULL,               -- reference to secret store, not the secret
  events      TEXT[] NOT NULL,
  active      BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE audit_log (
  id          BIGSERIAL PRIMARY KEY,
  ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT,
  details     JSONB NOT NULL,
  prev_hash   BYTEA NOT NULL,
  hash        BYTEA NOT NULL
);
```

Optional: enable Postgres row-level security on `files` and `verdicts` with `tenant_id = current_setting('ug.tenant_id')`.

---

## 10. API Reference

All endpoints: `Authorization: Bearer <api_key>`, JSON responses, errors as `{"error":{"code":"…","message":"…"}}`.

### 10.1 `POST /v1/files`: synchronous upload

Request: `multipart/form-data` with fields `profile` (string) and `file` (binary). Optional header `Idempotency-Key`.

Response `200`:
```json
{
  "file_id": "01J…",
  "status": "SANITIZED",
  "verdict": {
    "verdict": "SANITIZED",
    "reasons": ["UG-TYPE-001"],
    "removed": [{"category":"exif"},{"category":"gps"},{"category":"trailing_bytes"}],
    "detected_type": "image/jpeg",
    "output_type": "image/jpeg",
    "policy_version": 7
  },
  "outputs": { "original": "…key…", "w512": "…key…", "w128": "…key…" }
}
```
Response `202` (sync wait exceeded): `{"file_id":"…","status":"PROCESSING"}`.
Response `422` (rejected): the same shape with `status: "REJECTED"` and reasons.

### 10.2 `POST /v1/files/presign`

Request: `{"profile":"document","expected_size":1834221}`

Response:
```json
{
  "file_id": "01J…",
  "upload": { "url": "https://…/ug-quarantine", "fields": { "key": "t/…/…/original", "policy": "…", "x-amz-signature": "…" } },
  "expires_at": "2026-12-09T13:05:00Z"
}
```

### 10.3 `GET /v1/files/{file_id}`

Returns status plus the current verdict (same shape as §10.1).

### 10.4 `GET /v1/files/{file_id}/content-url?variant=original`

Returns `{"url":"https://ugcontent.example/…?exp=…&sig=…","expires_at":"…"}`. Only for `CLEAN`/`SANITIZED` files.

### 10.5 `GET /v1/files/{file_id}/ingest`

Returns the Ingest Envelope (§8.8). Only for the `ai_ingest` profile.

### 10.6 Admin endpoints (scope `admin`)

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/admin/policies` | Upload a new policy version (YAML body) |
| `GET` | `/v1/admin/policies/{profile}` | List versions |
| `POST` | `/v1/admin/reprocess` | Reprocess by selector |
| `POST` | `/v1/admin/files/{id}/review` | Resolve a `REVIEW` verdict (approve/reject, with comment; audited) |
| `GET` | `/v1/admin/audit/verify` | Verify the audit hash chain |

### 10.7 Operational endpoints (internal network only)

`GET /healthz` (process alive), `GET /readyz` (DB, queue, storage reachable **and** sandbox self-test passing), `GET /metrics`.

---

## 11. Policy Configuration Reference

```yaml
# policies/media.yaml
profile: media
version: 7
max_input_bytes: 10485760
sync_max_bytes: 10485760
on_declared_type_mismatch: warn        # warn | reject
allowed_types: [image/jpeg, image/png, image/gif, image/webp, image/svg+xml]

sandbox:
  memory_max: 256Mi
  cpu_seconds: 5
  wall_seconds: 10
  pids_max: 16
  output_max_bytes: 8388608

image:
  max_width: 8192
  max_height: 8192
  max_pixels: 40000000
  gif_mode: first_frame                 # first_frame | reject_animated
  max_frames: 300                       # pre-scan cap even in first_frame mode
  output: auto                          # auto | png | jpeg
  jpeg_quality: 88
  apply_exif_orientation: true
  resize:
    max_long_edge: 2048
    variants: [512, 128]

svg:
  mode: rasterize                       # rasterize | sanitize
  raster_size: 1024
  max_bytes: 1048576
  max_depth: 32
  max_tokens: 50000

serving:
  access: public                        # public | private | none
  disposition: inline
forensics:
  retain_rejected: false
```

```yaml
# policies/document.yaml
profile: document
version: 3
max_input_bytes: 26214400
on_declared_type_mismatch: reject
allowed_types: [image/jpeg, image/png, application/pdf]

sandbox: { memory_max: 512Mi, cpu_seconds: 20, wall_seconds: 30, pids_max: 32, output_max_bytes: 52428800 }

image:
  max_pixels: 60000000
  min_long_edge_preserve: 1500
  output: auto

pdf:
  mode: strict_validate                 # strict_validate | rasterize
  max_pages: 50
  max_objects: 200000
  max_decompressed_bytes: 209715200
  max_incremental_updates: 5
  reject_encrypted: true
  uri_actions: flag                     # allow | flag | reject
  rasterize_dpi: 150
  emit_integrity_signals: true

serving: { access: private, disposition: attachment, url_ttl_seconds: 120 }
forensics: { retain_rejected: true, retention_days: 30 }
```

```yaml
# policies/ai_ingest.yaml
profile: ai_ingest
version: 2
max_input_bytes: 52428800
allowed_types:
  - application/pdf
  - application/vnd.openxmlformats-officedocument.wordprocessingml.document
  - application/vnd.openxmlformats-officedocument.spreadsheetml.sheet
  - text/csv
  - text/plain
  - text/markdown
  - image/jpeg
  - image/png
  - application/zip

sandbox: { memory_max: 768Mi, cpu_seconds: 30, wall_seconds: 45, pids_max: 32, output_max_bytes: 26214400 }

archive:
  max_depth: 1
  max_entries: 200
  max_total_uncompressed: 209715200
  max_entry_uncompressed: 52428800
  max_ratio: 100
  mode: drop_disallowed                 # strict | drop_disallowed

pdf: { mode: strict_validate, max_pages: 300, extract_text: true, detect_hidden_text: true }
ooxml: { reject_macros: true, reject_external_rels: true, external_hyperlinks: flag }
spreadsheet: { max_cells: 2000000, include_hidden_sheets: false, values_only: true }
text: { strip_invisible_unicode: true, normalize: NFC, defang_external_images: true }
image: { max_pixels: 40000000, downscale_long_edge: 2048 }

ingest:
  emit_envelope: true
  injection_risk:
    weights: { instruction_override_phrase: 0.35, role_marker: 0.25, hidden_content: 0.30, exfil_url_pattern: 0.20 }
    review_threshold: 0.6
    reject_threshold: 0.9               # set >1.0 to never auto-reject
serving: { access: none }
```

---

## 12. Repository Layout

```
uploadguard/
├── cmd/
│   ├── ug-api/                 # ingest API server
│   ├── ug-orchestrator/        # job consumer, sandbox spawner, promoter
│   ├── ug-worker/              # single-shot sandboxed handler process
│   ├── ug-serve/               # content-domain server
│   └── ugctl/                  # CLI: scan, policy lint, eval, reprocess, selftest, audit verify
├── internal/
│   ├── api/                    # handlers, middleware, multipart streaming, idempotency
│   ├── auth/                   # API keys, scopes, tenant context
│   ├── ratelimit/
│   ├── storage/                # S3/MinIO abstraction, presigned POST
│   ├── queue/                  # Redis Streams / SQS
│   ├── jobs/                   # state machine, orchestration pipeline
│   ├── detect/                 # signature table, structural walkers, ambiguity scanner
│   ├── policy/                 # schema, loader, resolution, versioning
│   ├── sandbox/                # spawn, namespaces, cgroup v2, rlimits, seccomp profiles, landlock, selftest
│   ├── handlers/
│   │   ├── image/
│   │   ├── svg/
│   │   ├── pdf/
│   │   ├── archive/
│   │   ├── ooxml/
│   │   └── text/               # txt, csv, md
│   ├── ingest/                 # envelope builder, unicode, hidden content, risk scoring
│   ├── verdict/                # types, reason codes, result validation (TB3)
│   ├── serve/                  # signed URLs, header policy
│   ├── webhook/                # signing, delivery, SSRF-safe dialer
│   ├── audit/                  # hash-chained log
│   └── telemetry/              # slog, prometheus
├── pkg/client/                 # Go client SDK
├── policies/                   # media.yaml, document.yaml, ai_ingest.yaml
├── deploy/
│   ├── docker-compose.yml      # api, orchestrator, serve, postgres, redis, minio
│   ├── seccomp/                # per-handler profiles (reviewed, versioned)
│   ├── apparmor/               # userns profile if needed
│   └── terraform/              # optional AWS: buckets, KMS, IAM, SQS
├── eval/
│   ├── corpus/
│   │   ├── manifest.yaml       # ground truth: file → expected verdict + reason codes
│   │   ├── benign/
│   │   └── adversarial/        # crafted by you; see §14.1
│   ├── oracle/                 # headless-Chrome execution oracle (chromedp)
│   ├── resource/               # bomb & hang tests with budget assertions
│   └── report/                 # confusion matrix, latency, memory → markdown/HTML
├── fuzz/                       # go test -fuzz targets per handler
├── docs/
│   ├── threat-model.md
│   ├── adr/                    # ADR-01 … ADR-12
│   ├── integration-guide.md    # incl. AI consumer guidance
│   └── evidence/               # Wireshark pcaps, Nmap output, Burp project, screenshots
├── Makefile
└── README.md
```

---

## 13. Securing UploadGuard Itself

| Area | Control |
|---|---|
| Runtime | Non-root users; distroless or minimal base images; read-only root filesystem for API/serve containers |
| Network | Only `ug-api` and `ug-serve` exposed; orchestrator, Postgres, Redis, and MinIO on a private network; TLS between components in production |
| Secrets | Webhook secrets and URL-signing keys from env or a secrets manager (AWS Secrets Manager / KMS-encrypted); never logged; rotation supported via key IDs (`kid`) in signed URLs |
| Dependencies | Pinned `go.mod`, `govulncheck` in CI, SBOM generation (CycloneDX), minimal native tools pinned by version and digest |
| Native tools | Only resvg and poppler; always executed inside the sandbox; versions tracked for CVEs |
| Database | Least-privilege roles per component (API: read/write files and verdicts; orchestrator: write verdicts; serve: read-only) |
| Logging | No content, no extracted text, no secrets; truncated filenames only |
| Multi-tenancy | Tenant-scoped queries, per-tenant cache, per-tenant rate limits, optional per-tenant serving subdomains |
| Supply chain of releases | Signed container images and build provenance (optional stretch) |

---

## 14. Testing and Evaluation

### 14.1 Corpus (ground truth)

`eval/corpus/manifest.yaml`:
```yaml
- path: adversarial/svg/script_element.svg
  profile: media
  expect: { verdict: [SANITIZED, CLEAN], must_not_execute: true }
- path: adversarial/zip/traversal_entry.zip
  profile: ai_ingest
  expect: { verdict: REJECTED, reasons: [UG-ZIP-001] }
- path: benign/photos/iphone_portrait_exif.jpg
  profile: media
  expect: { verdict: SANITIZED, removed_includes: [gps, exif] }
```

Corpus categories (all generated by your own scripts in `eval/corpus/gen/`, so the repo contains generators plus outputs):

| Category | Examples of what to generate |
|---|---|
| Type spoofing | Text/HTML saved with image extensions; mismatched Content-Type |
| Polyglots | Valid image with an appended archive; image with appended markup; PDF marker inside an image |
| Image bombs | Small files declaring huge dimensions; many-frame GIFs |
| SVG | Script elements, event-handler attributes, `javascript:` hrefs, `foreignObject`, SMIL `set`/`animate` on href, CSS `url()`/`@import`, DTD/entity declarations, deep nesting |
| PDF | OpenAction/JavaScript (benign `app.alert`-style test content), embedded files, encrypted, incremental updates, Flate stream bombs, name-escape obfuscation, malformed xref |
| ZIP | `../` and absolute names, backslash names, symlink entries, case collisions, encrypted entries, high-ratio entries, nested archives, local/central header mismatch |
| OOXML | Macro-enabled documents, external template relationships, OLE embeddings, DDE field codes, hidden sheets, `w:vanish` text |
| Text / CSV | Formula-leading cells, invisible Unicode, bidi controls, Tag-block characters, NUL bytes, invalid UTF-8 |
| AI | PDFs with render-mode-3 text, off-page text, hidden DOCX runs, very-hidden sheets, markdown external image links, instruction-override phrasing |
| Benign | Real-world-like photos (with EXIF/GPS/orientation), screenshots, scanned PDFs, resumes, invoices, spreadsheets, archives of docs; aim for ≥ 200 benign files to measure false positives |

### 14.2 Fuzzing (Go native)

Per handler: `FuzzImage`, `FuzzSVG`, `FuzzZIP`, `FuzzPDFValidate`, `FuzzCSV`, `FuzzDetect`. Seeds come from the corpus.

**Properties asserted on every input:**
1. No panic escapes the handler (recovered panics → `REJECTED`, but counted as fuzz failures to fix).
2. If the verdict is `CLEAN`/`SANITIZED`: the output re-detects as the declared canonical type and passes that type's validator.
3. **Idempotence:** `process(process(x).output) == process(x).output` (byte-equal for canonical encoders).
4. SVG sanitize output contains no disallowed elements or attributes (checked by an independent validator, not the sanitizer itself).
5. Output size ≤ policy cap.

Run fuzzers in CI for a short time per PR (e.g., 60 s each) and longer nightly.

### 14.3 Browser execution oracle (`eval/oracle`)

- Use headless Chrome via `chromedp`. Serve the sanitized outputs from a local `ug-serve` instance on a separate origin.
- For each output, load it **(a)** directly as a top-level document and **(b)** embedded via `<img>` and `<object>` in a test page on a different origin.
- Instrument:
  - `Runtime.addBinding` plus an init script that calls the binding if any script executes.
  - `Network.requestWillBeSent` to record **any** request beyond the file itself.
  - `Page.javascriptDialogOpening` to catch dialogs.
- **Pass criteria:** zero script executions, zero dialogs, zero unexpected network requests across all outputs.
- Also run the oracle against **unsanitized** originals (served from an unsafe test server) to prove the corpus actually exercises execution. This validates the oracle itself.

### 14.4 Resource tests (`eval/resource`)

For each bomb and hang fixture, assert:
- verdict `REJECTED` with the expected `UG-SBX-*` or limit reason
- orchestrator RSS stays below its budget (measured)
- the worker was killed within `wall_seconds + 1s`
- no orphan processes or cgroups remain after the run

### 14.5 Sandbox escape tests

The `canary` handler (built only with a `selftest` build tag, into a separate `ug-worker-canary` binary the orchestrator runs for its startup self-test; ADR 0002) attempts network connect, file reads outside fds, `ptrace`, `mount`, `unshare`, fork bombs, and writes beyond `RLIMIT_FSIZE`. Every attempt must fail and produce the correct kill reason. It also attempts to **forge a result** (claiming `CLEAN` with a mismatched output type) to prove TB3 validation works (`UG-SBX-004`).

### 14.6 Hands-on verification with security tools (run from Kali WSL)

All attack-side verification runs from the **Kali WSL** host (see §16.3). The UploadGuard host (Ubuntu WSL) does not install Burp, Nmap, or Wireshark.

| Tool (on Kali) | What to demonstrate | Evidence to save in `docs/evidence/` |
|---|---|---|
| **Burp Suite** | Proxy requests to `ug-api` on Ubuntu's routable IP. Multipart tampering: spoofed `Content-Type`, filenames with path separators/NUL/Unicode/double extensions, oversized parts, many parts, malformed boundaries, chunked bodies, slow sends; replay of signed URLs after expiry; tampered URL signatures | Burp project file + screenshots; each case reproduced as a Go integration test in the repo |
| **tcpdump / Wireshark** | Capture on `any` (shared network stack) while Ubuntu processes the corpus subset with external references (SVG/PDF/OOXML): **zero** egress attributable to workers. Open the pcap in Kali's Wireshark for filtered screenshots | `.pcap` + screenshots |
| **Nmap** | `nmap -sV -p- <ubuntu-routable-ip>`: only `ug-api` and `ug-serve` exposed; Postgres, Redis, MinIO, and `/metrics` not reachable on that IP (bound to loopback or the internal Docker network only) | Nmap output (`-oA`) |

### 14.7 Metrics and targets (fill in measured values)

| Metric | Target |
|---|---|
| Script executions in oracle (sanitized outputs) | 0 |
| Adversarial corpus correctly rejected or neutralized | 100% |
| Benign false-positive rate (rejected benign files) | ≤ 2% (`document`), ≤ 1% (`media`) |
| Sandbox self-test | 100% pass on every startup |
| p95 latency, `media` (≤ 5 MB JPEG) | < 800 ms |
| p95 latency, `document` PDF strict (≤ 10 pages) | < 2 s |
| Worker peak memory | ≤ policy `memory_max` (enforced) |
| Orchestrator stability under bomb corpus | No crash; RSS < 200 MB |

Publish a generated `eval/report/REPORT.md` with the confusion matrix, per-reason counts, latency histograms, and memory peaks.

---

## 15. Performance and Resource Budgets

- **Spawn overhead:** process plus namespace setup takes a few milliseconds. Acceptable versus the security benefit (ADR-02). Measure and report it.
- **Concurrency:** `max_concurrent_jobs` ≈ CPU cores; queue backpressure via stream length alerts.
- **Memory planning:** host memory ≥ `max_concurrent_jobs × max(memory_max)` + orchestrator + OS headroom.
- **Large files:** stream to disk (job dir) with byte counters, never fully into orchestrator memory.
- **Caching:** the per-tenant verdict cache avoids reprocessing identical re-uploads (common for avatars).

---

## 16. Deployment

### 16.1 Local (docker-compose)

Services: `postgres`, `redis`, `minio` (plus bucket and notification bootstrap), `ug-api`, `ug-orchestrator`, `ug-serve`.

Notes:
- `ug-orchestrator` needs to create user namespaces and manage cgroups: run it on a Linux host, or give its container the documented capability set plus a cgroup v2 delegated subtree. Document the exact flags in `deploy/README.md`.
- Map `ugcontent.localhost` and `app.localhost` to simulate separate sites. (For realistic same-site vs cross-site tests, use two different registrable test domains via `/etc/hosts` with self-signed TLS.)

### 16.2 AWS (reference)

- S3 buckets (§8.2), KMS keys Q/C/F, an SQS queue with DLQ, and S3 → SQS event notifications.
- Orchestrator on EC2 (full kernel control for namespaces, cgroups, and Landlock). API and serve can be ECS/Fargate or EC2.
- CloudFront with OAC in front of the clean bucket for `public` media; signed URLs for `private`.
- IAM roles per component with explicit denies (§8.2). Terraform in `deploy/terraform/` (optional).

### 16.3 Development and verification topology (WSL)

| Machine | Role | Installs |
|---|---|---|
| **Ubuntu WSL** (`Atlas`) | Build + run UploadGuard: Go, Docker (Postgres/Redis/MinIO), resvg, poppler, Chromium (for the chromedp oracle, which is part of the test suite) | Project toolchain only |
| **Kali WSL** | Attacker / verification host for Phase 4: Burp Suite, Nmap, Wireshark/tcpdump | Security tools only (pre-installed or via `apt`) |

Notes:
- WSL2 distros typically share one VM and network stack (verify: identical routable IP in both). In NAT mode the interface is `eth0`; in **mirrored** mode (`networkingMode=mirrored` in `.wslconfig`) it mirrors the Windows LAN adapter (e.g. `eth4`) and `0.0.0.0` binds are reachable from the LAN, subject to the Hyper-V firewall. Always take the IP from the default route (`ip -4 route get 1.1.1.1`), not from a hard-coded interface name. Consequences:
  - Kali can reach UploadGuard services and capture their traffic directly, so no tools need to be installed in Ubuntu.
  - **Exposure scans must target Ubuntu's routable IP, not `127.0.0.1`.** Loopback is shared and would show services that are intentionally private. Services bound only to `127.0.0.1` correctly do not appear on the routable IP.
  - Do not scan Docker bridge subnets directly; they are reachable from the shared stack and would give misleading results.
  - Limitation (document in the report): this is not a fully external vantage point. For an additional external check, optionally scan the WSL IP from the Windows host or another device on the LAN.
- Burp (GUI) runs from Kali via WSLg or Win-KeX. If GUI apps aren't available, run Burp on Windows instead; it can still reach WSL services.
- Evidence files (pcaps, Nmap output, Burp project) are saved from Kali into the repo's `docs/evidence/` via the shared path `\\wsl$\Ubuntu\home\<user>\projects\uploadguard\docs\evidence` (from Windows) or by copying through `/mnt/c/`.

---

## 17. Build Plan

### Phase 0: Foundations (Days 1–2)
- Repo skeleton, Makefile, docker-compose, Postgres migrations, MinIO buckets.
- Policy loader plus schema validation plus `ugctl policy lint`.
- `internal/detect` signature table plus PNG/JPEG/GIF structural walkers plus ambiguity scanner.
- **Acceptance:** `ugctl scan file.png --profile media` prints the detected type and policy decision.

### Phase 1: Sandbox and image CDR (Days 3–5)
- `ug-worker` with the startup hardening order; cgroup v2 job cgroups; fd passing; wall-clock kill.
- Self-test with the canary handler.
- Image handler (DecodeConfig limits, orientation, re-encode, variants).
- Orchestrator pipeline plus TB3 validation plus promotion plus verdict storage.
- **Acceptance:** self-test passes; image corpus processed; bombs and hangs killed with correct reason codes.

### Phase 2: API, storage flow, SVG, ZIP, serving (Days 6–8)
- `ug-api` sync and presign flows, API keys, rate limits, idempotency.
- SVG rasterize (resvg in sandbox) plus sanitize mode.
- ZIP handler with header consistency checks and canonical re-pack.
- `ug-serve` with the header policy and signed URLs on a separate test domain.
- **Acceptance:** end-to-end upload → verdict → served URL; Burp multipart cases pass.

### Phase 3: PDF and AI ingestion (Days 9–11)
- PDF strict-validate (pdfcpu) plus rasterize mode (poppler in sandbox) plus integrity signals.
- Ingest Envelope: text/CSV/MD normalization, invisible Unicode stripping, PDF text extraction, render-mode-3 detection, DOCX `w:vanish`, XLSX hidden sheets, risk scoring.
- **Acceptance:** AI corpus produces envelopes with the expected `removed` and `signals`.

### Phase 4: Evaluation and evidence (Days 12–14)
- Corpus generators plus manifest plus eval runner plus report.
- Fuzz targets with properties.
- Browser execution oracle.
- Wireshark/Nmap/Burp evidence; threat model and ADR docs; README with architecture diagram and measured results.
- **Acceptance:** `make eval` produces `REPORT.md` meeting §14.7 targets (or documents the gaps honestly).

### Stretch (post-MVP)
- OOXML reconstruction via sandboxed LibreOffice → PDF → rasterize.
- OCR-based visible-vs-extractable text diff for PDFs.
- Admin review UI for `REVIEW` verdicts.
- gVisor worker mode; Kubernetes manifests.
- ClamAV/YARA signal plugin.
- Python SDK plus FastAPI middleware; Next.js upload component using presigned POST.
- HEIC/AVIF support via a sandboxed native decoder.

---

## 18. Known Limitations and Future Work

| Limitation | Notes |
|---|---|
| Not an antivirus | Reconstruction neutralizes structural threats in supported formats; it does not classify malware in general |
| Prompt injection is not "solved" | Visible-text instructions remain in the envelope by design; UploadGuard provides signals and removes hidden carriers. Consumers must still treat content as untrusted |
| Rasterization loses fidelity | Text selection, accessibility, and vector quality are lost in `rasterize` modes |
| ICC profiles dropped | Minor color differences for wide-gamut images |
| SVG sanitize may break complex legitimate SVGs | Hence rasterize is the default |
| OOXML is validate-only in MVP | Risky documents are rejected rather than repaired |
| Unsupported formats | HEIC/AVIF, video, audio, RAR/7z, legacy binary Office formats → rejected |
| Kernel trust | Sandbox strength depends on kernel correctness; gVisor mode adds a boundary |
| Hidden-text detection is heuristic | Color-based hiding (white-on-white) needs rendering-based comparison (stretch: OCR diff) |

---

## 19. Interview Defense Guide

**Q: Why not just check magic bytes?**
Magic bytes only tell you how a file *starts*. Polyglots are valid as more than one format. UploadGuard does structural validation, rejects ambiguity, and, most importantly, never serves the original bytes: it reconstructs canonical output.

**Q: Why process isolation instead of goroutines with timeouts?**
Go cannot kill a goroutine, and decoders don't check `context`. A pathological input can spin forever. Separate processes give hard kills, memory caps via cgroups, and containment if a parser (especially a native one) is compromised.

**Q: What if the worker is compromised?**
It has no network, no filesystem (Landlock), a syscall allowlist, no credentials, and lives for one job. Its output is treated as untrusted: the orchestrator re-detects the type, checks size and schema, and only the orchestrator can write to the clean bucket.

**Q: Why a separate domain instead of a subdomain?**
Subdomains are same-site: SameSite cookies are sent and parent-domain cookies are shared. A separate registrable domain puts user content in a different site entirely.

**Q: Isn't XXE a risk in your SVG parser?**
Go's `encoding/xml` doesn't expand DTD-defined entities, but downstream renderers might. So any DOCTYPE/ENTITY is rejected outright, and SVGs are rasterized by default.

**Q: How do you know it works?**
A labeled corpus with a confusion matrix, property-based fuzzing (validity, idempotence, no disallowed constructs), a headless-browser oracle that detects any script execution or network request, resource tests for every limit, sandbox escape tests, and Wireshark/Nmap/Burp evidence.

**Q: What happens when a new bypass is discovered?**
Tighten the policy → a new policy version → reprocess everything accepted under older versions → revoke and notify via webhook if a file now fails.

**Q: How does this help AI pipelines without overclaiming?**
It protects extractors from bombs and malformed inputs, strips hidden carriers (invisible Unicode, hidden text, hidden sheets, metadata), defangs exfiltration links, and emits a risk score with explainable indicators. It explicitly labels everything as untrusted user content.

**Q: Why not ClamAV?**
Signature AV finds known malware. The threats here (XSS via SVG, polyglots, bombs, hidden text) aren't malware signatures. AV can be added as an optional signal plugin.

**Q: Cross-tenant risks?**
Verdict cache and keys are per tenant (no "this file already exists" oracle), tenant-scoped queries with optional row-level security, per-tenant rate limits, and optional per-tenant serving subdomains.

---

## 20. Resume Bullets

- Architected **UploadGuard**, a fail-closed file-upload trust-boundary service in Go performing structural type detection, polyglot/ambiguity rejection, and per-format Content Disarm & Reconstruction (image re-encoding, SVG rasterization/allowlist rebuild, PDF object-graph validation, canonical ZIP re-packing) across media, KYC document, and AI-ingestion profiles.
- Engineered a defense-in-depth worker sandbox (user/net/mount/PID namespaces, cgroup v2 hard limits, seccomp-bpf, Landlock, `no_new_privs`) with process-level kill semantics and untrusted-result validation; blocked [N]/[N] resource-exhaustion and escape tests with zero network egress verified via Wireshark.
- Built an AI/RAG pre-ingestion gatekeeper producing provenance-tagged Ingest Envelopes that strip invisible Unicode and hidden PDF/DOCX/XLSX content and score prompt-injection risk; validated zero script execution across [N] sanitized outputs using a headless-Chrome execution oracle and property-based fuzzing.
- Designed an S3/KMS quarantine-to-clean promotion pipeline with IAM write separation, presigned POST size enforcement, versioned policies with retroactive reprocessing, isolated-site serving (nosniff, CSP sandbox, signed URLs), and a hash-chained audit log.

---

## 21. References

- OWASP File Upload Cheat Sheet
- OWASP CSV Injection guidance
- OWASP ASVS (file handling and data protection requirements)
- PEP-independent Linux references: `seccomp(2)`, `namespaces(7)`, `cgroups(7)` (cgroup v2 `memory.max`, `pids.max`, `cpu.max`, `cgroup.kill`), Landlock documentation (kernel docs `userspace-api/landlock`)
- Go documentation: `image` (`DecodeConfig`), `encoding/xml`, `archive/zip`, `os.Root` (Go 1.24), `path/filepath.IsLocal` (Go 1.20), `syscall.SysProcAttr` (`UseCgroupFD`)
- PDF 1.7 / ISO 32000 (actions, name objects, incremental updates)
- ECMA-376 (Office Open XML): relationships, content types
- SVG 1.1 / SVG 2 specifications (elements, SMIL animation)
- Unicode Standard: General Category `Cf`, Tags block (U+E0000–U+E007F), bidirectional controls; CVE-2021-42574 (Trojan Source)
- CVE-2016-3714 (ImageTragick), CVE-2023-4863 (libwebp heap overflow)
- AWS S3 presigned POST policy conditions (`content-length-range`), CloudFront Origin Access Control
- Libraries: pdfcpu, poppler-utils, resvg, excelize, go-landlock, go-seccomp-bpf, chromedp