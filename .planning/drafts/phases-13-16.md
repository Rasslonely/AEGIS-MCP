### Phase 13 — Multi-Runtime Bootstrap and Real Remote MCP Auth

**Masuk:** Phase 12 selesai; kernel keamanan inti, adapter protokol dua era, dan laboratorium Crucible telah terverifikasi. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Memperluas bootstrap lokal di luar `node`-only menjadi multi-runtime (`python`/venv, OCI/Docker digest-pinned, native ELF/PE), menghadirkan klien remote Streamable HTTP nyata dengan custom CA/SPKI/mTLS pinning, serta OAuth 2.1 PKCE + local encrypted token vault berbiaya `$0`.

#### Execution Unit 13-01 — Multi-runtime launch grammars and OCI digest pinning

- **Target Implementation Files:** `packages/host/src/runtimes.ts`, `packages/host/src/oci-pin.ts`
- **Target Test File (Write First):** `tests/unit/13-01.test.ts`
- **Dependencies:** 12-03

**Tugas TDD:**
- **RED:** Tulis unit test yang gagal jika runtime `python` mengizinkan inline flag `-c`, `-m pip`, `PYTHONPATH` injeksi, `uvx`, atau lockfile (`requirements.txt`/`uv.lock`) tanpa kecocokan SHA-256; jika `oci` mengizinkan tag mutable (`:latest` tanpa `@sha256:`), flag `--privileged`/`--pid=host`/socket mount, atau menghilangkan `--read-only` dan `--cap-drop=ALL`; atau jika `native` mengeksekusi binary di luar operator-owned realpath dan SHA-256 terverifikasi. Pastikan kontrak `ValidatedLaunch` dan penolakan `.cmd`/`.bat` pada Windows tetap tegak.
- **GREEN:** Implementasikan validator grammar terpisah per `RuntimeKind` (`python`, `oci`, `native`) di `runtimes.ts` dan builder argumen container immutable berbasis `OciLaunchSpec` di `oci-pin.ts` yang menegakkan `@sha256:` digest, `--read-only`, `--cap-drop=ALL`, dan mode jaringan eksplisit (`none` atau `egress_reviewed`). Semua pemeriksaan memverifikasi SHA-256 realpath dan dependency lock sebelum menghasilkan nilai launch tervalidasi untuk `bootstrap.ts` tanpa menjalankan shell atau instalasi jaringan saat launch.

**Invarian:** Zero shell invocation (`shell:false`); setiap runtime memiliki grammar dan dependency-closure pinning eksplisit; tag mutable `:latest` dan runtime downloader (`uvx`/`npx`/`pip`) ditolak; validasi gagal tertutup sebelum spawn.

**Kasus adversarial:** Injeksi `-c` tercluster pada Python, symlink escape dari venv, OCI tag dengan `@sha256:` palsu berpanjang salah, docker `-v /var/run/docker.sock:/var/run/docker.sock`, flag `--cap-add=SYS_ADMIN`, serta binary native dengan hash berubah pasca-review.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/13-01.test.ts
npm run typecheck
npx biome check packages/host/src/runtimes.ts packages/host/src/oci-pin.ts tests/unit/13-01.test.ts
```

#### Execution Unit 13-02 — Real remote Streamable HTTP client and TLS pinning

- **Target Implementation Files:** `packages/host/src/upstream-http.ts`, `packages/host/src/tls-pin.ts`
- **Target Test File (Write First):** `tests/unit/13-02.test.ts`
- **Dependencies:** 13-01

**Tugas TDD:**
- **RED:** Dengan server `node:https` loopback ephemeral bersertifikat TLS self-signed nyata di dalam test, buat assertion yang gagal jika klien mempercayai sertifikat tanpa kecocokan `TlsPinConfig` (custom CA bundle dan SPKI SHA-256 pin), gagal mengirim client cert mTLS ketika dikonfigurasi, mengikuti HTTP `301`/`302` redirect atau menyimpan cookie, mewarisi ambient `HTTP_PROXY`/`HTTPS_PROXY`, menerima response SSE/JSON melewati batas 1 MiB, atau meneruskan bearer token downstream klien ke server upstream.
- **GREEN:** Implementasikan verifier SPKI sertifikat TLS dan builder `tls.SecureContext` (custom CA + optional mTLS cert/key) di `tls-pin.ts`, serta transport klien Streamable HTTP/SSE nyata menggunakan `node:https` di `upstream-http.ts`. Terapkan penolakan redirect/cookie, bypass ambient proxy env, batas byte kumulatif 1 MiB, header era `2026-07-28`/`2025-11-25` sesuai profil, integrasi timeout + circuit breaker tanpa retry otomatis pada side-effect, dan pelucutan authorization klien sebelum menyuntikkan kredensial upstream per server.

**Invarian:** Sertifikat dan SPKI harus cocok dengan `TlsPinConfig` profil; redirect, cookie, dan ambient proxy selalu ditolak; bearer downstream klien tidak pernah bocor ke upstream; side-effect timeout menghasilkan `OUTCOME_UNKNOWN`.

**Kasus adversarial:** Sertifikat CA valid tetapi SPKI pin meleset, redirect 307 ke host internal `169.254.169.254`, chunk SSE berlebih melewati 1 MiB, `Set-Cookie` dari server upstream, server mTLS menolak koneksi tanpa client cert, dan error koneksi berturut-turut memicu open circuit.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/13-02.test.ts
npm run typecheck
npx biome check packages/host/src/upstream-http.ts packages/host/src/tls-pin.ts tests/unit/13-02.test.ts
```

#### Execution Unit 13-03 — OAuth 2.1 PKCE issuer validation and token vault

- **Target Implementation Files:** `packages/host/src/oauth-client.ts`, `packages/host/src/token-vault.ts`
- **Target Test File (Write First):** `tests/unit/13-03.test.ts`
- **Dependencies:** 13-02

**Tugas TDD:**
- **RED:** Dengan server OAuth 2.1 loopback lokal + SQLite terinjeksi, tulis test yang gagal jika aliran otorisasi tidak memakai PKCE `S256` (`code_verifier` minimal 43 karakter) dan `state` acak, jika `iss` pada callback RFC 9207 tidak cocok dengan `OAuthClientProfile.issuerUri`, jika token dipakai lintas `serverId` atau `audience` berbeda, atau jika access/refresh token disimpan sebagai plaintext di `oauth_tokens` maupun bocor di error/log. Uji juga concurrency single-flight saat auto-refresh agar tidak memicu refresh ganda paralel.
- **GREEN:** Implementasikan OAuth 2.1 + PKCE `S256` loopback flow (`127.0.0.1`), validasi `iss` RFC 9207, pertukaran code + single-flight refresh terikat `serverId` dan `audience` di `oauth-client.ts`, serta `token-vault.ts` yang mengenkripsi payload token menggunakan AES-256-GCM (AAD mengikat `token_key|server_id|audience`) melalui kunci sealing lokal/keychain dan menyimpannya ke tabel `oauth_tokens` pada SQLite via prepared statements.

**Invarian:** PKCE `S256` dan validasi `iss` RFC 9207 wajib; token tidak pernah disimpan plaintext dan tidak pernah dipinjam lintas audience/server; refresh paralel digabung dalam satu in-flight lock; `$0` lokal tanpa SaaS secret manager.

**Kasus adversarial:** Authorization callback dengan `state` palsu atau `iss` mismatch, ciphertext `sealed_payload_json` dimodifikasi 1 bit (GCM tag invalid), swap row token antar `server_id`, token expired tanpa refresh token, serta callback loopback mengirim parameter ganda.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/13-03.test.ts
npm run typecheck
npx biome check packages/host/src/oauth-client.ts packages/host/src/token-vault.ts tests/unit/13-03.test.ts
```

**Keluar fase:** Perintah di bawah lulus; runtime `python`/`oci`/`native`, remote Streamable HTTP TLS pinning, dan OAuth 2.1 PKCE vault teruji nyata dengan `$0` eksternal dependency.

```sh
npm test -- tests/unit/13-01.test.ts
npm test -- tests/unit/13-02.test.ts
npm test -- tests/unit/13-03.test.ts
npm run typecheck
npx biome check packages/host/src/runtimes.ts packages/host/src/oci-pin.ts packages/host/src/upstream-http.ts packages/host/src/tls-pin.ts packages/host/src/oauth-client.ts packages/host/src/token-vault.ts tests/unit/13-01.test.ts tests/unit/13-02.test.ts tests/unit/13-03.test.ts
```

---

### Phase 14 — OS Containment, Keychain, and Storage Lifecycle

**Masuk:** Phase 13 selesai; multi-runtime launch dan token vault tersedia. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Memberikan isolasi proses tingkat OS secara jujur, enkripsi/penyegelan kunci via OS Keychain native + rotasi kunci tanpa memutus riwayat audit, serta rotasi arsip otomatis + backup panas `VACUUM INTO` agar gateway tidak pernah mati membeku di batas 128 MiB.

#### Execution Unit 14-01 — OS process containment and descendant cleanup

- **Target Implementation Files:** `packages/host/src/os-sandbox.ts`, `packages/host/src/process-tree.ts`
- **Target Test File (Write First):** `tests/unit/14-01.test.ts`
- **Dependencies:** 13-03

**Tugas TDD:**
- **RED:** Buat test lintas platform yang gagal jika `AEGIS_OS_SANDBOX_MODE=REQUIRED` tetap mengizinkan spawn ketika mekanisme containment platform (Linux `bwrap`/`prlimit` atau Windows Job Object bridge) tidak tersedia; jika mode `AUTO` mengaku `OS_CONTAINED` padahal menjalankan proses tanpa containment (`HOST_UNCONTAINED`); atau jika spawn anak yang melahirkan cucu proses (*grandchild sleeper*) meninggalkan proses yatim hidup setelah parent timeout/shutdown.
- **GREEN:** Implementasikan deteksi kapabilitas containment OS native di `os-sandbox.ts` (wrapper `bwrap --ro-bind`/`--unshare-net` + `prlimit` di Linux, serta launcher Windows Job Object `KILL_ON_JOB_CLOSE` / limit proses tanpa ketergantungan native addon berbayar) yang mengembalikan `SandboxStatus` jujur (`OS_CONTAINED` vs `HOST_UNCONTAINED`) dan gagal tertutup pada mode `REQUIRED`. Implementasikan `process-tree.ts` untuk melacak dan mengakhiri seluruh tree turunan secara deterministik (Windows `taskkill /T /F` fallback terverifikasi + POSIX negative PID process group `-pgid` `SIGTERM` -> grace -> `SIGKILL`).

**Invarian:** Pelaporan `OS_CONTAINED` vs `HOST_UNCONTAINED` 100% jujur sesuai observasi runtime; `REQUIRED` menolak eksekusi bila sandbox absen; zero orphan child/grandchild process tersisa sesudah terminasi.

**Kasus adversarial:** Anak proses memicu fork/spawn cucu lalu mengabaikan `SIGTERM`, binary `bwrap` palsu di `PATH` di luar lokasi terpercaya, kegagalan terminasi pohon proses sebelum batas waktu grace, serta klaim sandbox palsu pada konfigurasi tanpa containment.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/14-01.test.ts
npm run typecheck
npx biome check packages/host/src/os-sandbox.ts packages/host/src/process-tree.ts tests/unit/14-01.test.ts
```

#### Execution Unit 14-02 — OS keychain sealing and zero-downtime key rotation

- **Target Implementation Files:** `packages/host/src/keychain.ts`, `packages/host/src/key-rotation.ts`
- **Target Test File (Write First):** `tests/unit/14-02.test.ts`
- **Dependencies:** 14-01

**Tugas TDD:**
- **RED:** Dengan provider OS keychain terinjeksi (serta probe DPAPI/Keychain/Secret-Service nyata sesuai OS) dan trust registry sementara, tulis test yang gagal jika `AEGIS_KEYCHAIN_BACKEND=OS_KEYCHAIN` diam-diam turun ke file plaintext ACL (`FILE_ACL`) saat keychain error; jika unseal dengan `serverId`/AAD berbeda berhasil; atau jika rotasi kunci (`rotateKey`) menghapus kunci lama dari riwayat atau memutus verifikasi receipt checkpoint historis sebelum rotasi.
- **GREEN:** Implementasikan `keychain.ts` untuk menyegel dan membuka bungkus master key via backend OS native (Windows DPAPI PowerShell/Win32 bridge terisolasi tanpa shell injection, macOS `security`, Linux `secret-tool`) dengan kebijakan fail-closed untuk mode `OS_KEYCHAIN` dan fallback eksplisit hanya pada `AUTO`/`FILE_ACL`. Implementasikan `key-rotation.ts` untuk menerbitkan keypair Ed25519/HMAC baru, mencatat `KeyRotationRecord` (`rollover_digest = SHA256(prevKeyId || nextKeyId || headDigest)`) di tabel `key_rotations` dan trust store, menandai kunci lama `RETIRED_VERIFY_ONLY` / `REVOKED` sesuai kebijakan, serta menandatangani ulang lockfile/policy aktif secara atomik.

**Invarian:** Mode `OS_KEYCHAIN` tidak pernah turun diam-diam ke disk plaintext; kunci lama tidak dapat menandatangani artefak baru setelah rotasi, tetapi verifikasi receipt historis yang valid sebelum waktu rotasi tetap terjaga bila bukan `REVOKED` karena kompromi.

**Kasus adversarial:** Tamper ciphertext segel keychain, rollback ke `previous_key_id` setelah rotasi untuk menandatangani approval baru, kegagalan tulis di tengah re-signing lockfile, serta rotasi `role` yang tidak cocok antara key lama dan baru.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/14-02.test.ts
npm run typecheck
npx biome check packages/host/src/keychain.ts packages/host/src/key-rotation.ts tests/unit/14-02.test.ts
```

#### Execution Unit 14-03 — Automated storage rotation archival and backup

- **Target Implementation Files:** `packages/host/src/storage-lifecycle.ts`, `packages/host/src/backup.ts`
- **Target Test File (Write First):** `tests/unit/14-03.test.ts`
- **Dependencies:** 14-02

**Tugas TDD:**
- **RED:** Dengan database SQLite nyata berisi ribuan event audit dan mirror JSONL, tulis test yang gagal jika rotasi melebihi `AEGIS_ARCHIVE_THRESHOLD_MB` menimpa atau menghapus baris tanpa lebih dulu menulis file `.jsonl.gz`, memverifikasi SHA-256 arsip, menandatangani checkpoint segmen, dan mencatatnya ke `archive_segments`; jika urutan `seq` pasca-rotasi terputus; atau jika `restoreBackup` menerima file SQLite backup dengan rantai digest/checksum rusak atau `PRAGMA integrity_check` gagal.
- **GREEN:** Implementasikan `storage-lifecycle.ts` dengan `node:zlib` gzip untuk mengekspor prefix event di atas threshold ke `AEGIS_HOME/archives/<logId>-<firstSeq>-<lastSeq>.jsonl.gz`, menandatangani checkpoint segmen Ed25519, memverifikasi round-trip dekompresi dan SHA-256 arsip sebelum mencatat `ArchiveSegmentRecord` ke tabel `archive_segments` dan memangkas JSONL/event terarsip secara aman dalam transaksi ber-fence. Implementasikan `backup.ts` memakai SQLite `VACUUM INTO` menuju file temp, menjalankan `PRAGMA integrity_check`, memverifikasi kontinuitas audit head + hash manifest JSON, dan memindahkan atomik ke `AEGIS_HOME/backups/`, lengkap dengan prosedur `restore` fail-closed.

**Invarian:** Tidak pernah ada *silent deletion* sebelum arsip terkompresi, terverifikasi SHA-256, dan terikat checkpoint Ed25519; `VACUUM INTO` hot backup konsisten tanpa mematikan pembaca; restore menolak DB/manifest korup.

**Kasus adversarial:** Disk penuh / gagal tulis di tengah gzip arsip, file `.jsonl.gz` terpotong 1 byte sebelum verifikasi restore, gap `last_seq` vs `first_seq` segmen berikutnya, restore DB dari versi schema salah, dan race antara backup dengan writer fence takeover.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/14-03.test.ts
npm run typecheck
npx biome check packages/host/src/storage-lifecycle.ts packages/host/src/backup.ts tests/unit/14-03.test.ts
```

**Keluar fase:** Perintah di bawah lulus; OS containment jujur, keychain native, rotasi kunci deterministik, dan rotasi/backup storage otomatis berfungsi tanpa biaya eksternal.

```sh
npm test -- tests/unit/14-01.test.ts
npm test -- tests/unit/14-02.test.ts
npm test -- tests/unit/14-03.test.ts
npm run typecheck
npx biome check packages/host/src/os-sandbox.ts packages/host/src/process-tree.ts packages/host/src/keychain.ts packages/host/src/key-rotation.ts packages/host/src/storage-lifecycle.ts packages/host/src/backup.ts tests/unit/14-01.test.ts tests/unit/14-02.test.ts tests/unit/14-03.test.ts
```

---

### Phase 15 — Local Operational Control Plane and Observability

**Masuk:** Phase 14 selesai; containment, keychain, dan arsip storage berjalan stabil. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Menghadirkan Control Plane terautentikasi loopback (`127.0.0.1`), antrean persetujuan operator persisten, Operational Console real-data (`apps/console`) yang terpisah total dari Crucible statis, serta emitter observabilitas OTLP/Prometheus/SIEM berbiaya `$0`.

#### Execution Unit 15-01 — Authenticated loopback control API and approval queue

- **Target Implementation Files:** `packages/host/src/control-api.ts`, `packages/host/src/approval-queue.ts`
- **Target Test File (Write First):** `tests/unit/15-01.test.ts`
- **Dependencies:** 14-03

**Tugas TDD:**
- **RED:** Buat test terhadap SQLite nyata + HTTP loopback server yang gagal jika `control-api.ts` mengikat selain `127.0.0.1`, mengizinkan `GET`/`POST` tanpa bearer token 256-bit constant-time atau mutasi `POST /api/approvals/:id/decide` tanpa token anti-CSRF/origin loopback yang tepat; jika item `approval_queue` dapat diputuskan dua kali (double approve/deny race); atau jika keputusan `APPROVED` menerbitkan `ScopedApprovalToken` untuk argumen/digest yang berbeda dari `arguments_sha256` yang tercatat saat antrean dibuat.
- **GREEN:** Implementasikan manajemen antrean `approval_queue` di `approval-queue.ts` (enqueue `PendingApprovalItem`, TTL kedaluwarsa otomatis, transisi CAS `PENDING -> APPROVED|DENIED|EXPIRED`, penerbitan token persetujuan terikat `arguments_sha256` + operator key). Implementasikan HTTP Control API loopback-only di `control-api.ts` pada port `AEGIS_CONSOLE_PORT` (default `4318`) yang menyajikan aset statis console, SSE stream `/api/events`, daftar `/api/approvals`, `/api/catalogs`, `/api/healthz`, serta endpoint keputusan `/api/approvals/:id/decide` ber-CSRF & bearer protection.

**Invarian:** Bind eksklusif `127.0.0.1`; tidak ada bypass autentikasi atau CORS wildcard; satu `request_id` hanya bisa diputuskan sekali secara atomik; preview argumen di-escape tanpa mutasi canonical digest.

**Kasus adversarial:** Dua permintaan HTTP bersamaan menyetujui `request_id` sama, request `Origin: https://evil.example` dengan bearer valid, token kedaluwarsa tepat pada batas `expires_at_utc`, CSRF header hilang pada `POST`, dan payload JSON oversized ke endpoint keputusan.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/15-01.test.ts
npm run typecheck
npx biome check packages/host/src/control-api.ts packages/host/src/approval-queue.ts tests/unit/15-01.test.ts
```

#### Execution Unit 15-02 — Real-data operational console UI

- **Target Implementation Files:** `apps/console/index.html`, `apps/console/src/main.ts`, `apps/console/src/styles.css`
- **Target Test File (Write First):** `tests/unit/15-02.test.ts`
- **Dependencies:** 15-01

**Tugas TDD:**
- **RED:** Gunakan Playwright library API via Vitest dengan lifecycle browser terbatas terhadap mock/local server Control API nyata. Test harus gagal jika metadata adversarial (`<script>`, `<img onerror=...>`, HTML tag pada nama tool/argumen) dirender memakai `innerHTML`; jika UI memuat atau menyuntikkan fixture sintetis demo; jika status HTTP `>= 400` dari API diam-diam ditelan; jika tombol Approve/Deny tidak mengirimkan `argumentsSha256` dan CSRF/bearer header; atau jika kontrol keyboard, `aria-live`, badge non-warna, responsive `<=768px`, dan `prefers-reduced-motion` tidak terpenuhi.
- **GREEN:** Bangun `apps/console` (TypeScript vanilla + CSS modern high-contrast tanpa library eksternal berbayar dan tanpa impor `node:*`/host source) yang terhubung ke Control API `127.0.0.1` untuk menampilkan Live Approval Inbox (preview argumen ter-escape, tombol Approve/Deny nyata), Real Catalog Diff & Lockfile Review, Live Audit Ledger & Archive Segments stream (via SSE + fetch terautentikasi), serta status kesehatan OS sandbox, keychain, dan active contexts. Terapkan `textContent` secara ketat untuk seluruh data eksternal dan label aksesibel penuh.

**Invarian:** Nol `innerHTML` untuk data tak tepercaya; nol `node:*` import; nol fixture demo sintetis di `apps/console`; header loopback CSP tidak pernah menggunakan `unsafe-eval` atau `unsafe-inline`.

**Kasus adversarial:** Payload XSS pada `toolName`/`escapedPreview`, SSE putus & reconnect mempertahankan status error jujur, HTTP 401/403 dari API, viewport mobile `375px`, navigasi Tab murni tanpa mouse, dan `prefers-reduced-motion: reduce`.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/15-02.test.ts
npm run typecheck
npx biome check apps/console/src/main.ts apps/console/src/styles.css tests/unit/15-02.test.ts
```

#### Execution Unit 15-03 — OpenTelemetry OTLP metrics and SIEM sink

- **Target Implementation Files:** `packages/host/src/telemetry.ts`, `packages/host/src/siem-sink.ts`
- **Target Test File (Write First):** `tests/unit/15-03.test.ts`
- **Dependencies:** 15-02

**Tugas TDD:**
- **RED:** Tulis test unit yang gagal jika formatter Prometheus `/metrics` menyertakan label ber-kardinalitas tak terbatas atau nama tool/argumen sensitif; jika payload OTLP HTTP JSON menjatuhkan atau memalsukan `_meta.traceparent`; jika SIEM sink (`JSONL`, `SYSLOG`, `WEBHOOK`) membocorkan raw arguments, bearer token, atau secret ke target output; atau jika endpoint kolektor yang lambat/mati memblokir pipeline dispatch utama melewati timeout terikat.
- **GREEN:** Implementasikan `telemetry.ts` untuk menghasilkan metrik Prometheus text format (`aegis_decisions_total`, `aegis_dispatch_duration_ms` histogram, `aegis_active_children`, `aegis_archive_segments_total`) serta OTLP/HTTP JSON span exporter (`AEGIS_OTLP_ENDPOINT`) dengan bounded buffer non-blocking dan propagasi `traceparent` SEP-414 tervalidasi. Implementasikan `siem-sink.ts` untuk `JSONL` file appender teredaksi, RFC 5424 `SYSLOG` formatter, dan `WEBHOOK` poster ber-TLS pin dengan antrean bounded drop-oldest + counter drop eksplisit.

**Invarian:** Kegagalan kolektor OTLP/SIEM tidak pernah menyebabkan deadlock pada jalur dispatch proxy dan tidak pernah diam-diam melonggarkan keputusan policy; nol raw secret/argumen keluar ke metrik atau SIEM.

**Kasus adversarial:** Kolektor HTTP hang/timeout 30s (buffer bounded dan terputus bersih), `traceparent` tidak valid atau all-zero, event dengan token sintetis di field error, flooding >1000 event/detik pada antrean SIEM, serta konfigurasi `AEGIS_SIEM_SINK_MODE=DISABLED` nol I/O.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/15-03.test.ts
npm run typecheck
npx biome check packages/host/src/telemetry.ts packages/host/src/siem-sink.ts tests/unit/15-03.test.ts
```

**Keluar fase:** Perintah di bawah lulus; Loopback Control API, Console UI real-data, dan local OTLP/Prometheus/SIEM terverifikasi penuh.

```sh
npm test -- tests/unit/15-01.test.ts
npm test -- tests/unit/15-02.test.ts
npm test -- tests/unit/15-03.test.ts
npm run typecheck
npx biome check packages/host/src/control-api.ts packages/host/src/approval-queue.ts apps/console/src/main.ts apps/console/src/styles.css packages/host/src/telemetry.ts packages/host/src/siem-sink.ts tests/unit/15-01.test.ts tests/unit/15-02.test.ts tests/unit/15-03.test.ts
```

---

### Phase 16 — Real-World MCP Interop, OS Service, and Signed Release

**Masuk:** Phase 15 selesai; seluruh subsistem host, kontrol real-time, dan observabilitas siap. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Menguji AEGIS secara langsung di depan MCP server nyata lintas protokol/runtime (bukan hanya stub), menyediakan template OS service daemon + ops CLI produksi, dan mengunci rantai rilis bertanda tangan Ed25519 + CycloneDX SBOM + soak test E2E real-data.

#### Execution Unit 16-01 — Real-world MCP server interop and conformance harness

- **Target Implementation Files:** `packages/interop/src/real-mcp-harness.ts`, `packages/interop/src/conformance.ts`
- **Target Test File (Write First):** `tests/unit/16-01.test.ts`
- **Dependencies:** 15-03

**Tugas TDD:**
- **RED:** Tulis integration test yang gagal jika proxy gagal memediasi proses child MCP Node STDIO nyata (handshake/discover, `tools/list` canonical pinning, `tools/call` + validasi output, mutasi katalog rug-pull terblokir di tengah sesi), server Streamable HTTP `https`+SSE+OAuth2 loopback nyata (termasuk alur MRTR multi-round + header mismatch `-32020`), atau jika adaptor generator konfigurasi host (`kiro`, `claude-desktop`, `cursor`) menghasilkan perintah tidak valid atau melewatkan profile pin. Bila probe Python lokal menguji server Python MCP nyata, ketiadaan Python wajib dilaporkan jujur sebagai `BLOCKED_ENVIRONMENT` pada hasil probe terpisah, bukan skip tersembunyi pada suite inti.
- **GREEN:** Bangun `real-mcp-harness.ts` yang menyalakan proses MCP server nyata berbasis protokol (Node STDIO multi-tool server, HTTPS+SSE+OAuth2 loopback server nyata, dan optional Python STDIO probe) di belakang gateway AEGIS dengan SQLite/trust-store sementara nyata, memverifikasi throughput, taint lintas server pada satu multiplexer, dan blocking serangan nyata. Bangun `conformance.ts` untuk memverifikasi kepatuhan vektor MCP `2026-07-28`/`2025-11-25` serta menghasilkan konfigurasi MCP client (`kiro`, `claude-desktop`, `cursor`) tervalidasi menuju binary `aegis-mcp-proxy`.

**Invarian:** Pengujian mengeksekusi lalu lintas JSON-RPC/SSE nyata melewati pipeline gateway lengkap (`bootstrap -> adapter -> attest -> schema -> policy -> audit`); tidak memalsukan PASS ketika runtime eksternal opsional tidak tersedia.

**Kasus adversarial:** Mutasi deskripsi tool server nyata setelah call ke-2 (rug pull), server mengirim respons melebihi `maxMessageBytes` di tengah SSE stream, client config generator dengan `serverId` berkarakter berbahaya, dan chaining 2 server berbeda di mana read server-1 menodai call sink server-2.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/16-01.test.ts
npm run typecheck
npx biome check packages/interop/src/real-mcp-harness.ts packages/interop/src/conformance.ts tests/unit/16-01.test.ts
```

#### Execution Unit 16-02 — OS service daemonization and ops CLI subcommands

- **Target Implementation Files:** `packages/host/src/service-manager.ts`, `packages/host/src/ops-cli.ts`
- **Target Test File (Write First):** `tests/unit/16-02.test.ts`
- **Dependencies:** 16-01

**Tugas TDD:**
- **RED:** Tulis test yang gagal jika generator template daemon OS menghasilkan path relatif/tidak ter-escape pada Linux `systemd` (`--user` unit), Windows Scheduled Task XML / service wrapper, atau macOS `launchd` plist; jika `ops-cli.ts` memicu dispatch tool atau membocorkan secret key/token pada subcommand `console`, `rotate-key`, `archive`, `backup`, `restore`, `oauth-login`, `service`, dan `doctor`; atau jika `doctor` melaporkan status sehat ketika permission `AEGIS_HOME/trust` tidak aman atau mirror audit tertinggal.
- **GREEN:** Implementasikan `service-manager.ts` untuk menghasilkan, memvalidasi, dan memasang/mencopot definisi service workstation tanpa biaya eksternal (Windows Task XML, Linux `systemd` user unit, macOS `launchd` plist) dengan binary `node` + entrypoint absolut dan variabel env non-secret. Implementasikan `ops-cli.ts` sebagai dispatcher subcommand produksi (`console`, `rotate-key`, `archive`, `backup`, `restore`, `oauth-login`, `service`, `doctor`) dengan parser argumen ketat dan laporan diagnostik teredaksi (`exit 0` sehat, non-zero bila trust/sandbox/mirror gagal).

**Invarian:** Definisi service selalu menggunakan path absolut tervalidasi dan tidak pernah menyertakan nilai secret/bearer di unit/plist/XML; `doctor` gagal tertutup jika trust ACL, schema DB, atau audit mirror bermasalah.

**Kasus adversarial:** Path `AEGIS_HOME` mengandung spasi/tanda kutip pada Windows/POSIX, subcommand `restore` menuju path di luar directory backup atau traversal `..`, parameter CLI berlebih/flag tidak dikenal, serta file kunci dengan mode permissive `0644`.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/16-02.test.ts
npm run typecheck
npx biome check packages/host/src/service-manager.ts packages/host/src/ops-cli.ts tests/unit/16-02.test.ts
```

#### Execution Unit 16-03 — Signed release pipeline SBOM and real-data soak E2E

- **Target Implementation Files:** `scripts/build-release.js`, `scripts/generate-sbom.js`, `.github/workflows/release.yml`
- **Target Test File (Write First):** `tests/e2e/16-03.test.ts`
- **Dependencies:** 16-02

**Tugas TDD:**
- **RED:** Buat Playwright + full-stack soak E2E test (`tests/e2e/16-03.test.ts`) yang gagal jika `build:all` gagal atau bundle `apps/console` mengandung `node:*`/secret/host source; jika `generate-sbom.js` gagal memproduksi CycloneDX 1.5 JSON valid dari `package-lock.json` dengan seluruh dependency terpin; jika `build-release.js` gagal memverifikasi `SHA256SUMS` dan tanda tangan Ed25519 atas `ReleaseManifest`; jika workflow `.github/workflows/release.yml` melewati gate lint/typecheck/unit/e2e; atau jika soak E2E menjalankan console + proxy + SQLite + archive rotation + live approval klik melalui browser nyata (Playwright) dan gagal memverifikasi receipt publik pasca-rotasi.
- **GREEN:** Implementasikan `scripts/generate-sbom.js` (deterministik CycloneDX 1.5 JSON bebas jaringan dari `package-lock.json` dan `package.json`), `scripts/build-release.js` (`npm pack`, `SHA256SUMS`, pembuatan dan verifikasi tanda tangan Ed25519 atas `ReleaseManifest`), serta `.github/workflows/release.yml` (Node 24.16.0, `npm ci`, `lint`, `typecheck`, `test`, `build:all`, `test:e2e`, `test:e2e:prod`, generasi SBOM + release checksums). Lengkapi `tests/e2e/16-03.test.ts` dengan lifecycle server terbatas yang mem-boot gateway + console API nyata (`127.0.0.1`), mengalirkan real MCP traffic, memicu dan menyetujui `PendingApprovalItem` di Playwright browser (`apps/console`), menjalankan archive rotation, dan memverifikasi receipt + SBOM + release manifest secara end-to-end.

**Invarian:** Seluruh pipeline rilis dan soak E2E berjalan lokal/CI dengan biaya `$0`; zero `node:*` di `dist/console` maupun `dist/crucible`; release manifest wajib bertanda tangan Ed25519 yang diverifikasi dengan `ReleaseManifest` validator tertutup; tidak ada gate yang dilewati.

**Kasus adversarial:** Tamper 1 byte pada tarball `.tgz` atau file SBOM pasca-signing, Playwright mengakses console tanpa token bearer/CSRF, approval race di UI browser console, CSP violation pada `apps/console`, serta verifikasi receipt historis setelah rotasi arsip.

**Perintah verifikasi eksak:**

```sh
npm run test:e2e:prod
npm run typecheck
npx biome check scripts/build-release.js scripts/generate-sbom.js .github/workflows/release.yml tests/e2e/16-03.test.ts
```

**Keluar fase:** Perintah di bawah lulus penuh; Target 1 (`$0`-Cost Production Local Workstation) terverifikasi end-to-end dengan real MCP traffic, real browser console E2E, SBOM, dan release signing.

```sh
npm test -- tests/unit/16-01.test.ts
npm test -- tests/unit/16-02.test.ts
npm run test:e2e:prod
npm run typecheck
npm run lint
npm run build:all
```
