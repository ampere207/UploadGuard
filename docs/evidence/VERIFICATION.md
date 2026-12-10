# Verification runbook (run from Kali WSL)

Hands-on verification for spec §14.6. All attacks run **from Kali**. The Ubuntu host only
runs UploadGuard. Every Burp case below is also an automated Go test (§3), so a Burp result
that differs from the Go test is a finding.

Artifacts go under `docs/evidence/` (create the subfolders as you go). From Kali the repo is
easiest to reach through Windows: on Ubuntu `cp -r docs/evidence /mnt/c/ug-evidence`, work in
`/mnt/c/ug-evidence` on Kali, and copy back afterwards.

---

## 0. Prepare (on Ubuntu)

```bash
make compose-up migrate workers corpus
eval/stack.sh start                      # orchestrator + ug-api (:8080) + ug-serve (:8081)
eval/stack.sh key                        # prints an API key (files:write, files:read, ingest:read)
ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}'   # routable IP
cp -r eval/corpus/adversarial/gen /mnt/c/ug-corpus   # corpus files for the uploads below
```

This host runs WSL in **mirrored** networking mode: there is no `eth0`, the IP above mirrors
the Windows LAN adapter, and Kali shares it. Always scan that IP, never `127.0.0.1`: loopback
is shared, so services that are correctly private would appear open there.

Two listeners on this machine are **not** UploadGuard: `nginx` on port 80 and the
`changeflow-db` container on 5433. Stop them for a clean scan
(`sudo systemctl stop nginx; docker stop changeflow-db`), or keep them and label them
out of scope in the evidence.

On Kali:

```bash
export UG_IP=<routable IP from above>
export UG_KEY=<key from eval/stack.sh key>
export CORPUS=/mnt/c/ug-corpus
mkdir -p /mnt/c/ug-evidence/{nmap,pcap,burp,screenshots}
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://$UG_IP:8080/v1/files    # expect 401
```

---

## 1. Exposure scan (Nmap)

```bash
sudo nmap -sS -sV -p- -T4 --reason -oA /mnt/c/ug-evidence/nmap/tcp-full "$UG_IP"
sudo nmap -sS -p 5432,5433,6379,8080,8081,8090,55432,56379,59000,59001 --reason \
     -oA /mnt/c/ug-evidence/nmap/ug-ports "$UG_IP"
sudo nmap -sU --top-ports 50 -oA /mnt/c/ug-evidence/nmap/udp-top50 "$UG_IP"
```

**Expected (`ug-ports`):**

| Port | Service | Expected |
|---|---|---|
| 8080 | ug-api | **open** |
| 8081 | ug-serve | **open** |
| 8090 | ug-api `/healthz` `/readyz` (ops) | closed (bound to 127.0.0.1) |
| 55432 / 56379 | Postgres / Redis (compose) | closed (127.0.0.1) |
| 59000 / 59001 | MinIO API / console | closed (127.0.0.1) |
| 5432 / 6379 | host Postgres/Redis (not UploadGuard) | closed |
| — | ug-orchestrator, workers | no listener at all |

`tcp-full` must list only 8080 and 8081 (plus 80/5433 if you didn't stop them).
`/metrics` is not served. Save the `.nmap/.gnmap/.xml` outputs as written.

Optional external vantage: from Windows or another LAN device,
`nmap -Pn -p 8080,8081,8090,55432,56379,59000 <windows LAN IP>`. In mirrored mode, inbound
access is also governed by the Hyper-V firewall, so "filtered" for 8080/8081 is acceptable.
8090 and the data ports must never be open. Save it as `nmap/external.*`.

---

## 2. Worker egress capture (tcpdump → Wireshark)

Workers run in an empty network namespace, so documents that reference
`https://example.invalid/…` must produce **no** DNS lookup and **no** connection.

Start the capture in one Kali terminal:

```bash
sudo tcpdump -i any -nn -s 0 -w /mnt/c/ug-evidence/pcap/worker-egress.pcap \
     'not (tcp port 8080 or tcp port 8081)'
```

Upload the external-reference corpus from a second Kali terminal (declared types match the
manifest, so nothing is rejected for a type mismatch):

```bash
up() { curl -s -H "Authorization: Bearer $UG_KEY" -F "profile=$1" -F "file=@$CORPUS/$2;type=$3" \
       "http://$UG_IP:8080/v1/files" | tee -a /mnt/c/ug-evidence/pcap/uploads.jsonl; echo; }
up media     svg/external_image.svg           image/svg+xml
up media     svg/css_url_import.svg           image/svg+xml
up media     svg/foreign_object.svg           image/svg+xml
up icons     svg/external_image_sanitize.svg  image/svg+xml
up icons     svg/css_url_import_sanitize.svg  image/svg+xml
up document  pdf/uri_link.pdf                 application/pdf
up ai_ingest ooxml/external_template.docx     application/vnd.openxmlformats-officedocument.wordprocessingml.document
up ai_ingest ooxml/very_hidden_sheet.xlsx     application/vnd.openxmlformats-officedocument.spreadsheetml.sheet
up ai_ingest text/formula_cells.csv           text/csv
up ai_ingest ai/markdown_exfil_image.md       text/markdown
up ai_ingest ai/render_mode3_text.pdf         application/pdf
```

Stop tcpdump (Ctrl-C) about 10 s after the last upload. Open the pcap in Wireshark and apply each
display filter. **Every filter must show 0 packets.** Screenshot each one into `screenshots/`:

| Filter | Proves |
|---|---|
| `dns.qry.name contains "example.invalid"` | no name resolution of referenced hosts |
| `http.host contains "example.invalid" or tls.handshake.extensions_server_name contains "example.invalid"` | no HTTP/TLS fetch |
| `tcp.flags.syn == 1 and tcp.flags.ack == 0 and not tcp.port in {55432 56379 59000 5432 6379}` | no outbound connection attempts besides the stack's own Postgres/Redis/MinIO |

Expected verdicts in `uploads.jsonl`: SVGs `SANITIZED`, `uri_link.pdf` `SANITIZED`,
`external_template.docx` `REJECTED [UG-OOXML-003]`, the xlsx/csv/md/pdf `SANITIZED`.

---

## 3. Burp Suite cases (mapped to Go integration tests)

Proxy `http://$UG_IP:8080` through Burp. Send a valid upload once
(`up media` with any benign PNG from `benign/gen/screenshots/`) to capture a base request, then
tamper with it in **Repeater**. The "Go test" column is the automated reproduction
(`make test-integration` / `make test-sandbox`).

| # | Tamper | Expected response | Go test |
|---|---|---|---|
| B1 | Remove `Authorization` | 401 `unauthorized` | `TestMultipartTampering/no_api_key` |
| B2 | `Authorization: Bearer ug_live_xx` | 401 | `…/malformed_api_key` |
| B3 | Valid-looking unknown key | 401 (same timing as a wrong key) | `…/unknown_api_key` |
| B4 | Key with only `files:read` | 403 `forbidden` | `…/read-only_key_cannot_upload` |
| B5 | `Content-Type: application/json` | 400 `bad_multipart` | `…/not_multipart` |
| B6 | Drop `boundary=` | 400 `bad_multipart` | `…/missing_boundary` |
| B7 | Header boundary ≠ body boundary | 400 `bad_multipart` | `…/boundary_mismatch` |
| B8 | Truncate the body mid-part | 400 | `…/truncated_body` |
| B9 | `profile=../../etc` | 400 `unknown_profile` | `…/unknown_profile` |
| B10 | Put the file part before `profile` | 400 `profile_first` | `…/profile_after_file` |
| B11 | Two file parts | 400 `duplicate_file` | `…/duplicate_file_parts` |
| B12 | 5+ parts | 400 `too_many_parts` | `…/too_many_parts` |
| B13 | Extra field `tenant_id=t_other` | 400 `unexpected_part` | `…/unexpected_field` |
| B14 | 9 KB part header (`X-Pad`) | 400 `part_header_too_large` | `…/oversized_part_header` |
| B15 | File > 10 MiB on `media` | 413 `UG-SIZE-001` | `…/oversized_file_part` |
| B16 | Empty file / no file part | 400 `empty_file` / `missing_file` | `…/empty_file`, `…/missing_file` |
| B17 | Spoofed `Content-Type: image/png` on HTML | accepted; verdict `REJECTED [UG-TYPE-003]`; `declared_type` recorded only | `TestHostileMetadataIsRecordedNotTrusted/spoofed_content_type_on_html` |
| B18 | Filenames `../../../../etc/passwd`, `C:\Windows\…`, `avatar.php.jpg`, RTL-override, 1000 chars, NUL | accepted; storage key is always `t/<tenant>/<file_id>/original`; name stored truncated/sanitized for audit only | `TestHostileMetadataIsRecordedNotTrusted/*` |
| B19 | `Transfer-Encoding: chunked` | accepted (202/200) | `TestChunkedAndSlowBodies/chunked_transfer_encoding` |
| B20 | Slow send (Burp Intruder throttle / Turbo Intruder, body trickled over > 60 s) | connection closed by the server's read timeout, no verdict | `TestChunkedAndSlowBodies/slow_send_is_cut_off_by_the_read_timeout` |
| B21 | Same `Idempotency-Key` + same body twice | identical response, `Idempotent-Replay: true` | `TestIdempotency` |
| B22 | Same `Idempotency-Key`, different body | 422 `idempotency_mismatch` | `TestIdempotency` |
| B23 | Burst > the per-key rate (Intruder, 200 req) | 429 with `Retry-After` | `TestRateLimit` |
| B24 | `GET /v1/files/<other tenant's file_id>` | 404 | `TestTenantIsolationAndPresign` |
| B25 | Private URL replay after expiry: upload a PDF to `document`, `GET /v1/files/<id>/content-url`, wait 125 s, request the URL from ug-serve | 403 | `TestEndToEnd/svg_sanitize_→_private_attachment,_signed_URL` |
| B26 | Change one hex digit of `sig`, or `exp`, or `kid` | 403 | same test |
| B27 | Drop the query string from a private URL | 403 | same test |
| B28 | Change the sha256 path segment of a public URL | 404 | `TestEndToEnd/png_→_public_inline_image` |
| B29 | `POST`/`PUT` to ug-serve | 405 | same test |
| B30 | Inspect any ug-serve response | `X-Content-Type-Options: nosniff`, `Content-Security-Policy: … sandbox`, `Referrer-Policy: no-referrer`, CORP, `X-Frame-Options: DENY` on non-images, `attachment; filename="<file_id>.<ext>"` for documents/SVG | `TestHeaders`, `TestEndToEnd` |

Save the Burp project as `burp/uploadguard.burp`, plus one screenshot per row (`screenshots/B<n>.png`).

---

## 4. Browser execution oracle (on Ubuntu, needs Chromium)

```bash
sudo snap install chromium
make eval            # corpus → results.json + REPORT.md
make oracle          # loads every served output; sanitized must show 0, control > 0
```

`eval/report/REPORT.md` then fills the "Script executions in oracle" row.

---

## 5. Wrap up

```bash
eval/stack.sh stop                      # on Ubuntu
cp -r /mnt/c/ug-evidence/* docs/evidence/
```

| Artifact | Path |
|---|---|
| Nmap TCP/UDP/port check (+ optional external) | `docs/evidence/nmap/*.{nmap,gnmap,xml}` |
| Egress capture + upload log | `docs/evidence/pcap/worker-egress.pcap`, `uploads.jsonl` |
| Wireshark filter screenshots | `docs/evidence/screenshots/wireshark-*.png` |
| Burp project + per-case screenshots | `docs/evidence/burp/uploadguard.burp`, `docs/evidence/screenshots/B*.png` |
| Evaluation + oracle report | `eval/report/REPORT.md` |
