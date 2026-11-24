### Phase 09 — Dual-Tier Forensic Evidence

**Masuk:** 08-03 selesai; state audit persisten siap diverifikasi. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Mencatat event yang sudah disunting melalui dua rantai terpisah, menandatangani hanya checkpoint prefix penuh, serta memercayai SPKI yang dipatok secara independen. Receipt lama yang valid tidak membuktikan freshness.

#### Execution Unit 09-01 — Redacted forensic events

- **Target Implementation Files:** `packages/core/src/events.ts`
- **Target Test File (Write First):** `tests/unit/09-01.test.ts`
- **Dependencies:** 08-03

**Tugas TDD:**
- **RED:** Tulis test terlebih dahulu dan buktikan kegagalannya bila event membocorkan arguments mentah, isi resource, credentials, approval token, requestState, baggage, atau teks error bebas; bila traceparent yang tidak valid dipertahankan sebagai otoritas; atau bila fixture menerima `is_real_interception: true`.
- **GREEN:** Implementasikan validator tertutup dan redaction `SecurityEvent` sebelum canonicalization, batas field/nilai, validasi traceparent W3C version-00 dengan trace/span ID bukan nol, serta paksakan `is_real_interception: false` untuk mode sintetis.

**Invarian:** Event tidak memuat rahasia maupun data mentah; traceparent bukan sumber otorisasi; fixture sintetis selalu memiliki `is_real_interception: false`.

**Kasus adversarial:** Rahasia dalam teks error, traceparent malformed/semua nol, field tak dikenal yang mencoba memberi otoritas, fixture yang mengaku sebagai live interception.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/09-01.test.ts
npm run typecheck
npx biome check packages/core/src/events.ts tests/unit/09-01.test.ts
```

#### Execution Unit 09-02 — Private HMAC and public digest chains

- **Target Implementation Files:** `packages/host/src/audit.ts`
- **Target Test File (Write First):** `tests/unit/09-02.test.ts`
- **Dependencies:** 09-01

**Tugas TDD:**
- **RED:** Buat test untuk genesis 32 zero bytes bagi kedua rantai, sequence mulai 1, serta vectors SHA-256/HMAC-SHA256 yang benar. Test harus gagal bila public export memuat HMAC key/head/private HMAC, private JSONL mirror membocorkan HMAC key, sequence event melompat, append lolos ketika head tidak cocok, atau audit append tidak terikat pada compare-and-swap (CAS) head sebelumnya.
- **GREEN:** Implementasikan perhitungan independen `d_i = SHA256(raw(d_(i-1)) || JCS(event_i))` dan `h_i = HMAC(K_log, raw(h_(i-1)) || JCS(event_i))`, sequence berurutan, serta `PreparedAuditAppend` yang memuat event dan expected previous sequence/public digest/private HMAC beserta nilai digest/HMAC berikutnya. Persiapkan append dari head terverifikasi sebelum transaksi; jika head berubah, laporkan conflict agar pemanggil menghitung ulang, jangan menimpa. HMAC key hanya berasal dari host trust storage, tidak pernah dari fixture atau browser.

**Invarian:** HMAC dan key-nya tetap private di host; public digest chain tidak menggantikan pemeriksaan integritas privat; event disunting sebelum canonicalization; mirror JSONL privat boleh menyimpan `privateHmac`, tetapi tidak pernah key-nya.

**Kasus adversarial:** Event diubah, diurutkan ulang, dihapus, diduplikasi atau dilewati; head dipalsukan; public export membocorkan HMAC; JSONL membocorkan key; CAS memakai head basi.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/09-02.test.ts
npm run typecheck
npx biome check packages/host/src/audit.ts tests/unit/09-02.test.ts
```

#### Execution Unit 09-03 — Checkpoint signing and independent verification

- **Target Implementation Files:** `packages/host/src/receipt.ts`, `packages/core/src/verifier.ts`
- **Target Test File (Write First):** `tests/unit/09-03.test.ts`
- **Dependencies:** 09-02

**Tugas TDD:**
- **RED:** Buat golden test yang gagal untuk event tampered/reordered/truncated, ketidakcocokan count/genesis/head, receipt keyId berbeda dari signature keyId, key tertanam tetapi tidak dipatok, key revoked/tidak dikenal, atau receipt log parsial. Test freshness harus menolak klaim bahwa signature lama yang valid membuktikan receipt masih baru.
- **GREEN:** Implementasikan signing prefix redacted lengkap. Checkpoint mengikat `firstSeq=1`, `lastSeq`, `eventCount`, genesis/head, dan receipt keyId. Verifier memeriksa signature Ed25519 serta rantai dengan SPKI tepercaya yang dipatok secara independen; hasil `SIGNATURE_AND_CHAIN_VALID` hanya untuk key tepercaya dan freshness selalu `NOT_EXTERNALLY_ANCHORED` tanpa anchor eksternal.

**Invarian:** Verifier browser/core tidak mengimpor HMAC key dan tidak memercayai key dari receipt; trust ditetapkan secara terpisah; validitas signature/rantai bukan bukti freshness atau bahwa host yang disusupi tak dapat memalsukan event.

**Kasus adversarial:** SPKI dalam receipt diganti, keyId signature/checkpoint berbeda, receipt lama yang tetap valid, prefix kosong/parsial, dan kriptografi tidak didukung.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/09-03.test.ts
npm run typecheck
npx biome check packages/host/src/receipt.ts packages/core/src/verifier.ts tests/unit/09-03.test.ts
```

**Keluar fase:** Semua perintah di bawah lulus; export tidak memuat HMAC; klaim freshness tetap terbatas.

**Perintah keluar:**

```sh
npm test -- tests/unit/09-01.test.ts
npm test -- tests/unit/09-02.test.ts
npm test -- tests/unit/09-03.test.ts
npm run typecheck
```

### Phase 10 — Host Gateway and CLI Delivery

**Masuk:** Phase 09 selesai; receipt verifier memeriksa pinned key secara independen.

**Tujuan:** Menjamin intent audit durable sebelum dispatch, membatasi HTTP ke loopback dengan autentikasi, dan menyediakan CLI termasuk kontrak gate Kiro tanpa menyerahkan context state kepada pemanggil.

#### Execution Unit 10-01 — Audited dispatch orchestration

- **Target Implementation Files:** `packages/host/src/gateway.ts`
- **Target Test File (Write First):** `tests/unit/10-01.test.ts`
- **Dependencies:** 09-03

**Tugas TDD:**
- **RED:** Tulis test yang gagal bila dispatch mendahului durable intent dan fsync mirror; taint belum ditetapkan sebelum data eksternal dibuka; context/version/fence berubah sebelum dispatch tanpa revalidation; timeout mengulang side effect; atau status hasil yang tidak diketahui dianggap sukses. Test kontrak harus membuktikan gateway hanya memanggil `store.commitIntent` dan `store.completeOperation` yang sudah dimiliki 02-02, bukan merangkai transaksi store secara terpisah. Uji CAS conflict antara `PreparedAuditAppend` dan head store.
- **GREEN:** Implementasikan orchestration §5.1: muat context dari host repository, validasi invocation immutable, serialisasi per context, lalu berikan intent kepada `store.commitIntent` sebagai satu transaksi atomik yang memeriksa lease/fence, expected context version, claims approval terhadap nonce/invocation tersimpan, dan CAS audit head; perubahan context, konsumsi nonce bila diperlukan, operasi INTENT, dan event/head commit atau rollback bersama. Setelah commit, fsync mirror sebelum dispatch snapshot yang dibekukan. Tetapkan taint sebelum membuka data eksternal. Catat hasil melalui `store.completeOperation` yang mengikat status akhir dan event/head atomik untuk operasi INTENT. Bila context/head berubah, gagalkan atau siapkan ulang audit terhadap head terverifikasi; jangan pakai ulang nonce. Timeout setelah pengiriman menghasilkan `OUTCOME_UNKNOWN`, tanpa retry.

**Invarian:** `commitIntent`/`completeOperation` dari unit 02-02 adalah satu-satunya batas transaksi untuk gateway; durable intent dan mirror mendahului side effect; caller tidak menentukan context state; gateway tidak melakukan transaksi independen; lease diperiksa pada setiap mutasi.

**Kasus adversarial:** Context update bersamaan, stale fence/lease, CAS audit gagal, fsync gagal, timeout setelah upstream menerima request, nonce replay, completion untuk operasi bukan INTENT, invocation mencoba memilih context.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/10-01.test.ts
npm run typecheck
npx biome check packages/host/src/gateway.ts tests/unit/10-01.test.ts
```

#### Execution Unit 10-02 — Loopback authenticated HTTP entrypoint

- **Target Implementation Files:** `packages/host/src/http.ts`
- **Target Test File (Write First):** `tests/unit/10-02.test.ts`
- **Dependencies:** 10-01

**Tugas TDD:**
- **RED:** Buat test yang gagal untuk bind di luar `127.0.0.1`, bearer authentication hilang/tidak valid termasuk ketika Origin tidak ada, Origin tidak diizinkan, body/message melebihi batas, bentuk RPC version salah, atau response error membocorkan rahasia. Pastikan 405 memuat `Allow`.
- **GREEN:** Implementasikan listener loopback-only, pemeriksaan bearer binding constant-time, allowlist Origin yang tidak menggantikan autentikasi, batas body, dan parsing JSON-RPC terbatas. Routing hanya memanggil `gateway.dispatch`; era protokol berasal dari reviewed profile, bukan downgrade berdasarkan header request.

**Invarian:** HTTP tidak mendengarkan antarmuka eksternal; Origin bukan autentikasi; error tidak membocorkan payload/credentials; `405` menyertakan `Allow` yang benar.

**Kasus adversarial:** Origin kosong/palsu, bearer mismatch, body chunked terlalu besar, downgrade header-only, serta error JSON-RPC parse/params/method.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/10-02.test.ts
npm run typecheck
npx biome check packages/host/src/http.ts tests/unit/10-02.test.ts
```

#### Execution Unit 10-03 — Proxy review approval and verify CLI

- **Target Implementation Files:** `packages/host/src/cli.ts`
- **Target Test File (Write First):** `tests/unit/10-03.test.ts`
- **Dependencies:** 10-02

**Tugas TDD:**
- **RED:** Tulis test untuk parsing command/operand yang tepat, EOF/cancel berarti deny, material approval tidak muncul di stdout/log, exit `verify` offline 0/2/3/1 sesuai hasil, subcommand malformed/tidak dikenal, dan argv sembarang tidak memicu dispatch. Golden tests gate harus gagal bila command atau kontrak stdin/output/exit berbeda dari `aegis-mcp-proxy hook-gate --profile <reviewed-file>`.
- **GREEN:** Implementasikan antarmuka `init`, `proxy --profile`, `serve --profile`, `review`, `approve`, `export`, `verify`, dan `hook-gate --profile <reviewed-file>`. Gate membaca tepat satu bounded JSON object dari stdin dengan union field `{hook_event_name:"PreToolUse",cwd:string,session_id:string,tool_name:string,tool_input:JsonValue}`, maksimum 1 MiB, parser yang menolak duplicate keys, dan deadline proses 5 detik; hook diberi timeout 10 detik. Identitas run berasal dari profile autentik OS setempat; `cwd`/`session_id` tidak tepercaya dan tidak dapat membuat run bersih. Mapping tool `mcp_<server>_<tool>` harus eksplisit di profile, tidak ditebak dengan memecah underscore. Gate memverifikasi policy dan mapping, tidak melakukan dispatch, spawn server, atau mengonsumsi nonce approval. Hanya traversal untuk proxy MCP yang sepenuhnya dimediasi yang dapat diizinkan; native side-effect tool ditolak. stdout selalu kosong; exit 0 berarti allow, exit 2 berarti deny/malformed/error operasional dengan alasan redacted di stderr <=256 karakter. Validasi exit 2 benar-benar memblokir pada versi Kiro yang diuji. Pertahankan kode exit `verify`: 0 valid dan tepercaya; 2 malformed/tampered/untrusted; 3 unsupported crypto; 1 error operasional.

**Invarian:** `approve` memerlukan TTY dan konfirmasi tindakan persis yang sudah di-escape; token melalui host state terlindungi, bukan stdout; `verify` offline; tidak menjalankan `npx` untuk demo lokal; gate tidak dispatch atau consume approval nonce; unit 11-03 tidak mengubah `cli.ts`.

**Kasus adversarial:** Shell metacharacters/operand berlebih, stdin terlalu besar atau duplicate key, event type/field tambahan, mapping tidak eksplisit, native side effect, profile invalid, EOF/non-TTY, diagnostic berisi rahasia, dan gate melewati deadline.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/10-03.test.ts
npm run typecheck
npx biome check packages/host/src/cli.ts tests/unit/10-03.test.ts
```

**Keluar fase:** Perintah di bawah lulus; hook-facing CLI contract memiliki golden test dan mencakup command, bounded stdin, stdout kosong, exit code, dan deadline.

**Perintah keluar:**

```sh
npm test -- tests/unit/10-01.test.ts
npm test -- tests/unit/10-02.test.ts
npm test -- tests/unit/10-03.test.ts
npm run typecheck
```

### Phase 11 — Adversarial Demonstration and Kiro

**Masuk:** Phase 10 selesai; CLI hook-facing interface dan golden contract 10-03 tersedia.

**Tujuan:** Demonstrasi tetap sintetis dan terisolasi, metrik berasal dari pengukuran pasangan aktual, dan integrasi Kiro tidak dinyatakan berhasil tanpa bukti native yang diamati.

#### Execution Unit 11-01 — Canary-only adversarial fixture server

- **Target Implementation Files:** `packages/malicious-mcp-fixture/src/server.ts`, `packages/malicious-mcp-fixture/scenarios.json`
- **Target Test File (Write First):** `tests/unit/11-01.test.ts`
- **Dependencies:** 10-03

**Tugas TDD:**
- **RED:** Tulis test yang gagal jika skenario bukan `SYNTHETIC_REPRODUCTION` dengan `is_real_interception: false`, jalur canary keluar dari `os.tmpdir()/aegis-canary/<runId>/`, fixture menjalankan shell/command bebas, membuka sink jaringan eksternal, atau skenario tidak memiliki ID/request sequence/expected decision yang deterministik.
- **GREEN:** Buat hanya fixture server lokal dan skenario serializable untuk rug pull, penolakan inline-code launch, Unicode confusion, schema depth/ref DoS, tainted read-to-sink, approval replay/mutation, MRTR spoofing, dan receipt tamper. Canary hanya berada di `os.tmpdir()/aegis-canary/<runId>/fake_id_ed25519`; temp capture terpisah menerima marker sintetis yang tidak berbahaya. Tegakkan containment path, `shell:false`, endpoint localhost-only, serta runId/port deterministik.

**Invarian:** Tidak ada eksfiltrasi eksternal, arbitrary shell, atau eksekusi attacker binary; seluruh data rekaan; `is_real_interception` selalu false.

**Kasus adversarial:** Path traversal, symlink/reparse escape, runId buatan, URL eksternal, shell metacharacters, fixture/skenario tak dikenal, dan capture kosong.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/11-01.test.ts
npm run typecheck
npx biome check packages/malicious-mcp-fixture/src/server.ts packages/malicious-mcp-fixture/scenarios.json tests/unit/11-01.test.ts
```

#### Execution Unit 11-02 — Reproducible paired benchmark harness

- **Target Implementation Files:** `packages/bench/src/run.ts`
- **Target Test File (Write First):** `tests/unit/11-02.test.ts`
- **Dependencies:** 11-01

**Tugas TDD:**
- **RED:** Tulis test yang gagal bila baseline/protected membandingkan client sequence berbeda, denominator menghitung definisi skenario alih-alih eksekusi aktual, pasangan gagal/hilang disembunyikan, latency direka, atau denominator benign nol dibagi. Verifikasi seed deterministik, quantile nearest-rank, serta schema report.
- **GREEN:** Implementasikan runner berpasangan dengan temp tree/port terisolasi, request rekaman identik untuk baseline fixture tanpa guard dan fixture guarded, sample `performance.now` aktual, serta metadata environment. Hitung attempted/prevented hanya dari pasangan yang sungguh dijalankan; catat pasangan yang dikecualikan/gagal beserta alasannya. Setiap run benchmark memuat sedikitnya 100 warmup dan 1000 iterasi terukur per stage; simpan seluruh count/raw sample; denominator nol menghasilkan `null`.

**Invarian:** Tidak ada latency statis atau analytics eksternal; pasangan identik secara semantik; count pengukuran dan pengecualian terlihat; hasil sintetis tidak disebut live interception.

**Kasus adversarial:** Jumlah pasangan ganjil, child gagal, seed/sequence berubah, suite benign kosong, latency NaN/negatif, dan report tidak lengkap.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/11-02.test.ts
npm run typecheck
npx biome check packages/bench/src/run.ts tests/unit/11-02.test.ts
```

#### Execution Unit 11-03 — Kiro EARS policy and hook integration

- **Target Implementation Files:** `.kiro/specs/requirements.md`, `.kiro/steering/security-invariants.md`, `.kiro/hooks/aegis.json`
- **Target Test File (Write First):** `tests/unit/11-03.test.ts`
- **Dependencies:** 11-02

**Tugas TDD:**
- **RED:** Buat portable test yang gagal bila mapping REQ-BOOT-01 sampai REQ-AUD-06 hilang/duplikat, invariant tidak sesuai signed compiled policy, hook JSON schema/trigger/timeout salah, command berbeda dari kontrak 10-03, atau golden config tidak ada. Test evidence melarang status native Kiro verified tanpa versi docs/CLI yang dapat diperiksa dan observasi perilaku hook sungguhan.
- **GREEN:** Dokumentasikan EARS requirements beserta traceability ke unit test khusus; tulis security invariants sebagai syarat signed compiled policy, bukan otorisasi yang dieksekusi dari Markdown. Buat konfigurasi v1 `hooks` array, command action, trigger PascalCase dan timeout terbatas; wiring command harus persis `aegis-mcp-proxy hook-gate --profile <reviewed-file>`, dengan stdin union dan semantics allow/deny yang golden-tested di 10-03. Pastikan konfigurasi dan perilaku blocking sesuai bukti dokumentasi/versi Kiro yang tersedia. Jangan ubah `packages/host/src/cli.ts`. Jika Kiro tidak tersedia, catat integrasi sebagai unverified/`BLOCKED_ENVIRONMENT`, tanpa fake pass atau conditional skip.

**Invarian:** Portable Vitest/fast-check berjalan tanpa Kiro; dukungan native hook memerlukan evidence; ketiadaan IDE bukan PASS; `.kiro/specs` tetap terlacak di repository.

**Kasus adversarial:** Versi Kiro tidak cocok, trigger PascalCase tak dikenal, JSON malformed, Markdown bebas dianggap policy, argv CLI diganti, PostFileSave loop tanpa batas, atau perubahan terhadap `cli.ts`.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/11-03.test.ts
npm run typecheck
npx biome check .kiro/hooks/aegis.json tests/unit/11-03.test.ts
```

**Keluar fase:** Perintah di bawah lulus; runner hanya melaporkan hasil pasangan yang diamati; status native Kiro memiliki evidence atau jelas `BLOCKED_ENVIRONMENT`/unverified, bukan PASS.

**Perintah keluar:**

```sh
npm test -- tests/unit/11-01.test.ts
npm test -- tests/unit/11-02.test.ts
npm test -- tests/unit/11-03.test.ts
npm run typecheck
```

### Phase 12 — Browser Crucible and Release Gates

**Masuk:** Phase 11 selesai; fixture/benchmark memiliki provenance yang dapat dibuktikan dan interface Kiro telah ditetapkan.

**Tujuan:** Permukaan browser tidak memperoleh otoritas host, hanya menampilkan teks aman, memverifikasi receipt secara independen, dan memakai release configuration/CI yang sesuai inventaris runtime.

#### Execution Unit 12-01 — Browser-only worker and RPC bridge

- **Target Implementation Files:** `apps/crucible/src/worker.ts`, `apps/crucible/src/bridge.ts`
- **Target Test File (Write First):** `tests/unit/12-01.test.ts`
- **Dependencies:** 11-03

**Tugas TDD:**
- **RED:** Tulis test eksplisit untuk duplicate keys pada `manifestText` dan `receiptText`; test harus gagal jika `parseBounded` tidak menolak keduanya sebelum validasi artifact/JCS. Test lain gagal jika static transitive import graph mengandung `node:*`, host module, key/secret; worker menerima field tak dikenal/teks terlalu besar; response terlambat lolos setelah timeout/reset; embedded trust key diterima alih-alih pinned SPKI terpisah; atau fixture sintetis mengaku real interception. Karena `main.ts` belum dibuat dan bukan target unit ini, periksa hanya static graph dan worker doubles; jangan mengklaim telah menguji bundle/worker hasil build. Pemeriksaan worker hasil build yang sebenarnya menjadi E2E 12-03.
- **GREEN:** Gunakan shared `parseBounded` dari `packages/core/src/canonical.ts` untuk seluruh raw `manifestText`/`receiptText` sebelum validasi artifact atau JCS; gunakan hasilnya untuk menolak duplicate JSON keys. Implementasikan request union ketat `INSPECT`, `RUN_FIXTURE`, `VERIFY`, `RESET`, batas schema/byte, korelasi requestId, cancellation dengan terminasi worker, dan pembuangan stale ID. Satu modul `worker.ts` mengekspor controller dan schema-validation worker sebagai branch bertipe yang dipilih hanya oleh build-owned branch selection. Build yang sudah dikonfigurasi pada unit 01-01 menghasilkan URL stabil `/assets/aegis-worker.js` dan `/assets/schema-worker.js`; bridge meluncurkan controller dan controller meluncurkan schema worker dari URL tersebut, bukan blob/data URL. Jangan mengubah `package.json` atau file di luar unit ini. Bridge hanya meneruskan raw string/payload terbatas; verifier memakai pinned SPKI terpisah. Tidak ada HMAC secret, filesystem, host auth, atau persistent browser trust.

**Invarian:** Worker/browser bebas Node; tidak ada secret/host key; trust key masuk lewat kanal terpisah; worker yang diterminasi berarti fail-closed; reset hanya menghapus state sintetis volatile; blob/data worker tidak dipakai.

**Kasus adversarial:** Duplicate keys berulang dalam manifest/receipt, pesan oversized, nested field tak dikenal, stale ID, timeout race, reset saat respons, SPKI tak tepercaya/revoked, dan Node import transitive.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/12-01.test.ts
npm run typecheck
npx biome check apps/crucible/src/worker.ts apps/crucible/src/bridge.ts tests/unit/12-01.test.ts
```

#### Execution Unit 12-02 — Accessible Crucible editor and verifier

- **Target Implementation Files:** `apps/crucible/index.html`, `apps/crucible/src/main.ts`, `apps/crucible/src/styles.css`
- **Target Test File (Write First):** `tests/unit/12-02.test.ts`
- **Dependencies:** 12-01

**Tugas TDD:**
- **RED:** Tulis test DOM/accessibility dengan Playwright library API melalui Vitest, gagal jika hostile metadata dirender melalui `innerHTML`, label/keyboard focus/aria-live hilang, keputusan hanya dibedakan dengan warna, reduced-motion diabaikan, trust receipt berasal dari embedded key, atau UI mengklaim freshness/global untampered. Gunakan lifecycle browser terbatas dengan peluncuran/penutupan browser yang eksplisit; jangan mengandalkan jsdom karena bukan dependency yang dideklarasikan.
- **GREEN:** Implementasikan editor TypeScript vanilla, fixture picker, diff yang di-escape, timeline trust/context, approval simulator untuk canonical arguments/digest yang tepat, serta receipt upload dan trusted-key input terpisah dengan verification report yang jelas. Gunakan `textContent`, label/focus/aria-live yang dapat diakses, badge nonwarna, layout responsif <=768px dan reduced-motion. Jelaskan bahwa tidak ada external freshness anchor dan beri label reset sebagai demo-only. Jalankan test di Vitest menggunakan Playwright library API dan finite browser lifecycle; jangan menambah dependency atau mengubah `package.json`.

**Invarian:** Tidak ada HTML injection; status verifikasi hanya menyatakan signature/chain validity dan trust status; freshness memerlukan external anchor; UI menjelaskan bahwa ini synthetic lab, bukan OS isolation.

**Kasus adversarial:** HTML/script pada nama tool/error, receipt malformed, embedded-key substitution, navigasi keyboard saja, viewport sempit, dan preferensi reduced-motion.

**Perintah verifikasi eksak:**

```sh
npm test -- tests/unit/12-02.test.ts
npm run typecheck
npx biome check apps/crucible/src/main.ts apps/crucible/src/styles.css tests/unit/12-02.test.ts
```

#### Execution Unit 12-03 — Static deployment environment and CI

- **Target Implementation Files:** `.env.example`, `vercel.json`, `.github/workflows/quality.yml`
- **Target Test File (Write First):** `tests/e2e/12-03.test.ts`
- **Dependencies:** 12-02

**Tugas TDD:**
- **RED:** Buat finite E2E yang gagal jika nama/nilai environment AEGIS tidak cocok dengan inventaris §7.3, ada bearer/key bytes/`VITE_` secret/env upload, Vercel static route/build output tidak cocok, dependency/runtime lock atau CI quality gate hilang, browser build mengimpor `node:*`/host source, atau CSP aktual per response tidak sama dengan policy yang diwajibkan. Jalankan test sungguhan, bukan skip karena Kiro tidak tersedia. E2E local static server harus memakai header policy yang sama dengan `vercel.json` dan lifecycle finite.
- **GREEN:** Selaraskan `.env.example` dengan seluruh inventaris §7.3 dan hanya cantumkan lokasi config/path, bukan nilai secret. Konfigurasikan deployment Vercel statis tanpa host service dan tiga CSP response yang berbeda: main page dengan `default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; connect-src 'none'; img-src 'self' data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'`; controller `/assets/aegis-worker.js` dengan `default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'none'`; dan hanya schema worker `/assets/schema-worker.js` dengan `default-src 'none'; script-src 'self' 'unsafe-eval'; worker-src 'none'; connect-src 'none'`. Tetapkan CSP sebagai response headers pada route tepat, bukan hanya meta tag. E2E memulai/menutup local static server terbatas dengan policy sama, memeriksa header ketiga URL, membuktikan eval di main ditolak tetapi validasi Ajv bersarang berfungsi di schema worker dan controller tetap berjalan; tidak boleh memakai blob worker. Kunci CI pada versi Node/npm dan dependency yang telah ditetapkan, jalankan `npm ci`, lint/typecheck/unit/build, serta Chromium E2E di Linux. Verifikasi browser bundle/import graph. Jangan mengubah `package.json`, package-lock, atau konfigurasi build milik unit 01-01; tidak ada ownership baru. Kiro live run tetap evidence terpisah, bukan fake skipped PASS.

**Invarian:** Lockfile dan versi dependency tidak berubah; `.env.example` lengkap; tak ada secret di browser; CSP main tidak mengizinkan eval, izin `unsafe-eval` hanya untuk schema-worker response; CI tidak menonaktifkan gate. Gunakan `npm run test:e2e` tanpa `--project` karena konfigurasi project belum ditetapkan arsitektur.

**Kasus adversarial:** Nama `AEGIS_` tambahan, key material di env, Vite secret exposure, Node import di browser, rewrite deployment tak dikenal, CSP salah route/terlalu luas, eval di main lolos, schema worker gagal menjalankan Ajv, atau CI memberi hasil hijau tanpa E2E aktual.

**Perintah verifikasi eksak:**

```sh
npm run test:e2e
npm run typecheck
npx biome check vercel.json tests/e2e/12-03.test.ts
```

**Keluar fase:** Perintah di bawah lulus; E2E menjalankan finite Playwright lifecycle dengan header deployment aktual, `.env.example`/CI sesuai arsitektur, dan Kiro live evidence dilaporkan terpisah.

**Perintah keluar:**

```sh
npm test -- tests/unit/12-01.test.ts
npm test -- tests/unit/12-02.test.ts
npm run test:e2e
npm run typecheck
```
