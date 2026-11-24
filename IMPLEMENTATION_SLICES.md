# AEGIS-MCP — GSD Implementation Slices & Execution Units

**Complexity Tier:** Tier 4
**Domain Archetype:** `DATA_AI_PIPELINE`
**Authority:** `SYSTEM_ARCHITECTURE.md`
**Execution Engine:** Antigravity 2.0 (`/codebuddy-auto-phase`) / Zed / OpenCode

> This document is the master specification compiled from validated
> sharded drafts under `.planning/drafts/`. Execute slices sequentially.

---


<!-- Shard Source: phases-01-04.md -->

Dokumen eksekusi shard 01 — kontrak bersumber dari `SYSTEM_ARCHITECTURE.md` v1.2 §§2.1–2.3, 3–7 dan topologi manifest shard `01`. Tiap unit mengubah hanya file implementasi yang tercantum beserta satu test dedicated; test ditulis sebelum implementasi unit (kecuali bootstrap runner yang wajib mendahului RED pada unit pertama). Jangan menambahkan schema, dependensi, atau klaim kompatibilitas di luar kontrak arsitektur.

### Phase 01 — Contracts and Configuration

Fase ini mengunci toolchain Node/TypeScript, quality gates, dan SSOT contracts sebelum host persistence maupun runtime dibuat. Unit 01-01 memasang Vitest sebelum assertion RED; pengujian unit tetap bisa dijalankan tanpa entrypoint aplikasi. Jangan menjalankan build aplikasi sebagai gate fase ini karena entrypoint belum ada.

**Phase exit verification:**
```sh
npm test -- tests/unit/01-01.test.ts
npm test -- tests/unit/01-02.test.ts
npm test -- tests/unit/01-03.test.ts
npm run typecheck
npx biome check package.json tsconfig.json biome.json vitest.config.ts packages/core/src/contracts.ts packages/core/src/artifacts.ts
```

#### Execution Unit 01-01 — Toolchain and reproducible install

- **Target Implementation Files:** `package.json`, `package-lock.json`, `tsconfig.json`
- **Target Test File (Write First):** `tests/unit/01-01.test.ts`
- **Dependencies:** none

**TDD Task:**
- **RED:** Bootstrap project metadata secukupnya agar runner dapat dipasang, lalu install Vitest 5.1.0 secara eksak sebelum menjalankan assertion pertama. Tulis test yang membaca konfigurasi dan gagal jika `packageManager` bukan `npm@11.13.0`, salah satu direct dependency tidak dipin tanpa `^`/`~` atau versinya meleset dari daftar arsitektur, lockfile bukan lockfileVersion 3, atau opsi TypeScript strict yang diwajibkan tidak aktif. Assertion juga memastikan `rootDir` adalah `.`, module/resolution `NodeNext`, target ES2023, `noEmit` dan `noUncheckedIndexedAccess` aktif, `exactOptionalPropertyTypes` aktif, `useUnknownInCatchVariables` aktif, dan deklarasi tidak dinyalakan tanpa kebutuhan. Assertion package scripts memeriksa jalur build-owned untuk stable worker entries `/assets/aegis-worker.js` dan `/assets/schema-worker.js`, `build:console`, `build:all`, `test:e2e=playwright test tests/e2e/12-03.test.ts`, `test:e2e:prod=playwright test tests/e2e/16-03.test.ts`, copy asset yang didefinisikan arsitektur, serta tidak adanya dependency `jsdom`; test hanya memeriksa kontrak config, bukan menjalankan build sebelum entrypoints tersedia.
- **GREEN:** Tetapkan Node 24.16.0 dan npm 11.13.0 sebagai runtime toolchain yang didukung; gunakan direct resolution eksak: TypeScript 5.9.3, Vitest 5.1.0, Vite 8.3.5, Ajv 8.20.0, fast-check 4.10.2, json-canonicalize 3.0.1, `@types/node` 24.19.2, `@biomejs/biome` 2.6.4, dan `@playwright/test` 1.64.1. Buat `package-lock.json` hanya dengan npm nyata, tanpa menulis atau mengarang integrity hash. Definisikan scripts `test=vitest run`, `typecheck=tsc --noEmit`, `lint=biome check .`, `build:host`, `build:web`, `build:console`, `build` (menjalankan host lalu web agar gate Phase 12 tetap independen), `build:all` (menjalankan `build:host`, `build:web`, `build:console`), `test:e2e=playwright test tests/e2e/12-03.test.ts`, `test:e2e:prod=playwright test tests/e2e/16-03.test.ts`, dan `bench` sesuai §7.2. `build:host` memakai `tsc --outDir dist --noEmit false`, lalu finite copy dari `packages/host/src/schema.sql` dan `packages/core/data/confusables.txt`; `build:web` menjalankan Vite dengan root `apps/crucible` dan outDir `../../dist/crucible`, serta Vite JavaScript API inputs dari `apps/crucible/src/worker.ts` memakai build-owned branching untuk menghasilkan URL stabil `/assets/aegis-worker.js` dan `/assets/schema-worker.js`; `build:console` menjalankan Vite dengan root `apps/console` dan outDir `../../dist/console`. Skrip/konfigurasi build tetap di `package.json` (boleh inline trusted build script), tanpa source/config file tambahan; wiring worker pada unit 12-01 tidak mengubah package.json. `@playwright/test` menyediakan Playwright library API untuk test 12-02 melalui Vitest dengan finite browser lifecycle; jangan menambahkan `jsdom`. `npm ci` harus dapat menginstal lockfile tanpa mengubahnya. Semua direct dependency dan perubahan lockfile tetap dimiliki unit ini.

**Hard invariants:** Single npm package dengan direktori berorientasi modul, bukan npm workspaces; jangan menambah package manifest atau source build file. Jangan memasukkan SDK MCP yang tidak ditetapkan. Root TS config strict dan NodeNext; browser tidak boleh mengimpor `node:*` atau source host. Package scripts adalah pemilik awal worker entries dan seluruh copy assets: host copy terbatas hanya `schema.sql` dan `confusables.txt`; web menghasilkan stable worker URLs `/assets/aegis-worker.js` dan `/assets/schema-worker.js` dari input `worker.ts` yang sama memakai build-owned branching. Browser worker/main memakai Web APIs, Playwright test12-02 menggunakan library API melalui Vitest, bukan `jsdom`.

**Adversarial cases:** Test memeriksa nilai aktual dan gagal untuk caret/tilde, versi salah, lockfileVersion selain 3, setting strict yang diturunkan, `rootDir` yang salah, package manager salah, lockfile yang tak sinkron dengan package manifest, worker output name yang berubah, branching yang bukan build-owned, asset copy yang hilang, atau `jsdom` dependency yang ditambahkan. Jalankan runner bootstrap lebih dulu agar RED tidak gagal sekadar karena Vitest belum terpasang; jangan menambahkan skip atau mengendurkan assertion ketika RED terjadi.

**Exact CLI verification:**
```sh
npm ci
npm test -- tests/unit/01-01.test.ts
npm run typecheck
npx biome check package.json tsconfig.json
```

#### Execution Unit 01-02 — Quality gates and repository hygiene

- **Target Implementation Files:** `biome.json`, `vitest.config.ts`, `.gitignore`
- **Target Test File (Write First):** `tests/unit/01-02.test.ts`
- **Dependencies:** 01-01

**TDD Task:**
- **RED:** Tambahkan test konfigurasi yang gagal jika Vitest mengoleksi file e2e sebagai unit test, jika include tidak membatasi ke `tests/unit/**/*.test.ts`, atau jika setup mengaktifkan skip global. Test membaca `.gitignore` dan memastikan pola `.env*` memiliki pengecualian `.env.example`, `.kiro/specs/requirements.md` tidak terabaikan, dan output/dependency lokal seperti `node_modules` serta `dist` tidak masuk version control. Test membaca `biome.json` untuk memastikan konfigurasi dapat diparse, formatter/linter/checker tidak dinonaktifkan secara menyeluruh, dan tidak ada aturan ignore yang menyamarkan seluruh target TS.
- **GREEN:** Konfigurasikan Vitest hanya untuk unit tests `tests/unit/**/*.test.ts`, tanpa mengumpulkan E2E. Tambahkan konfigurasi Biome 2.6.4 sesuai format repository, tanpa suppression luas atau pengurangan gate. Atur ignore bagi `.env*` kecuali `.env.example`, dependency/build output, database/WAL/SHM, log, dan secret lokal; jangan mengabaikan `.kiro/specs` ataupun tests. Gunakan seed/clock injection pada unit tests nondeterministik; jangan buat test bergantung pada Kiro live.

**Hard invariants:** Tidak ada hidden skip, test deletion, atau pengecualian global untuk membuat gate hijau. E2E tetap terpisah dari Vitest dan belum menjadi syarat unit test fase awal. File `.env.example` wajib terlacak; `.kiro/specs` tidak boleh di-ignore.

**Adversarial cases:** Pastikan `tests/e2e/12-03.test.ts` tidak muncul dalam daftar Vitest; `.env.example` tetap tracked sementara `.env` terabaikan; aturan lint tidak mematikan pemeriksaan seluruh file; konfigurasi dengan syntax rusak ditolak. Test tidak boleh memerlukan unit 01-03 atau entrypoint aplikasi.

**Exact CLI verification:**
```sh
npm test -- tests/unit/01-02.test.ts
npm run typecheck
npx biome check biome.json vitest.config.ts
```

#### Execution Unit 01-03 — Shared runtime and artifact contracts

- **Target Implementation Files:** `packages/core/src/contracts.ts`, `packages/core/src/artifacts.ts`
- **Target Test File (Write First):** `tests/unit/01-03.test.ts`
- **Dependencies:** 01-02

**TDD Task:**
- **RED:** Buat test compile-time/runtime yang gagal untuk bentuk contract yang hilang atau berubah. Assert union `Revision`, trust/risk/decision/evidence enums; field dan nullability `AgentExecutionContext`, `Invocation`, `PolicyResult`, `Continuation`, `ScanFinding`, `ScanResult`, `RuntimeConfig`, dan `StateRepository` sama dengan §3.1. Verifikasi juga kontrak aditif Target 1 di §3.1 (`RuntimeKind`, `SandboxStatus`, `KeychainBackend`, `OciLaunchSpec`, `TlsPinConfig`, `OAuthClientProfile`, `KeyRotationRecord`, `ArchiveSegmentRecord`, `PendingApprovalItem`, `TelemetryConfig`, `ReleaseManifest`). Tambahkan compile-time positive/negative fixtures yang memeriksa seluruh field dan nullability persis bagi `PreparedAuditAppend`, `IntentCommit`, dan `OperationCompletion` di §3.1, termasuk field audit prepared-head CAS dan lease owner/fence pada intent; jangan izinkan contract lokal alternatif. Uji validator runtime terhadap fixture valid dan variasi invalid untuk setiap artifact §6.1: `Signature`, `PublisherClaim`, `LockEntry`/`LockFile`, `CatalogSnapshot`, `PolicyProfile`, `ApprovalClaims`/`ScopedApprovalToken`, `SecurityEvent`, `Checkpoint`/`PublicReceipt`/`VerificationReport`, `WorkerRequest`/`WorkerResponse`, `Fixture`, `BenchmarkReport`, serta validator tertutup untuk artifak Target 1 (`PendingApprovalItem`, `ArchiveSegmentRecord`, `KeyRotationRecord`, `ReleaseManifest`, `OciLaunchSpec`, `TlsPinConfig`, `OAuthClientProfile`, `TelemetryConfig`). Assertion negatif mencakup extra authority-bearing property, enum salah, nullability/field hilang, SHA bukan 64 karakter lowercase hex, timestamp nonkanonik, base64url berpadding, dan batas ukuran/count dari kontrak. Gunakan fixtures immutable (deep-frozen) dan pastikan pemeriksaan tidak mengubah input.
- **GREEN:** Implementasikan type declarations persis mengikuti §3.1 dan §6.1 tanpa mengubah field/nullability kontrak inti dan menyertakan kontrak aditif Target 1 secara lengkap. `contracts.ts` menjadi runtime-neutral SSOT; `artifacts.ts` memiliki tipe artifact dan strict runtime validators dengan schemaVersion 1, Draft 2020-12, `additionalProperties:false` pada object terstruktur, serta batas yang dirujuk §2. Tidak ada weak cast, permissive unknown-field stripping, atau mutasi/normalisasi payload yang divalidasi. Tambahkan deklarasi atomic persistence persis berikut ke `contracts.ts`:
```typescript
export interface PreparedAuditAppend {
  event: import("./artifacts.js").SecurityEvent;
  expectedPreviousSeq: number;
  expectedPublicDigest: string;
  expectedPrivateHmac: string;
  publicDigest: string;
  privateHmac: string;
}
export interface IntentCommit {
  operationId: string;
  invocation: Invocation;
  expectedContextVersion: number;
  nextContext: AgentExecutionContext;
  approvalClaims: import("./artifacts.js").ApprovalClaims | null;
  audit: PreparedAuditAppend;
  leaseOwnerId: string;
  leaseFence: number;
  nowUtc: string;
}
export interface OperationCompletion {
  operationId: string;
  status: "COMPLETED" | "FAILED" | "OUTCOME_UNKNOWN";
  audit: PreparedAuditAppend;
  completedAtUtc: string;
}
```
`StateRepository` memuat method `commitIntent(input: IntentCommit): Promise<void>` dan `completeOperation(input: OperationCompletion): Promise<void>` persis sebagaimana §3.1 selain method repository yang telah ada. Buat entrypoint JSON Schema minimal secara mekanis dari closed contracts/validators di `artifacts.ts`, bukan schema tulisan tangan kedua. Pertahankan casing field persis termasuk `event_id`, `source_reference`, `execution_mode`, `is_real_interception`, dan `latency_ms`.

**Hard invariants:** Tipe dan validator harus sinkron secara dua arah dengan positive/negative golden vectors, termasuk integer/enum/nullability/max count/cross-field constraints. `PublicReceipt` mempercayai public key hanya dari sumber pinned terpisah, bukan key yang tertanam. `Fixture.is_real_interception` selalu `false`; report freshness `NOT_EXTERNALLY_ANCHORED`; tidak ada pernyataan bahwa chain membuktikan freshness atau mencegah host kompromi. Jangan menambahkan contract buatan untuk modul fase selanjutnya.

**Adversarial cases:** Pastikan object bersarang dengan field authority tambahan ditolak, sementara ordinary JSON data keys tetap aman tanpa prototype merge. Verifikasi worker union membedakan keempat request dan response success/failure sesuai kontrak. Mutasi karakter payload harus tetap berbeda; validator tidak men-normalize Unicode atau mengubah fixture input. Uji signature/checkpoint cross-field binding, bukan hanya bentuk JSON.

**Exact CLI verification:**
```sh
npm test -- tests/unit/01-03.test.ts
npm run typecheck
npx biome check packages/core/src/contracts.ts packages/core/src/artifacts.ts
```

### Phase 02 — Local Persistence and Recovery

Fase ini membangun schema SQLite native, repository transaksional, dan pemulihan mirror sebelum dispatch. Gunakan Node 24 `node:sqlite` DatabaseSync; jangan mengganti database atau mengasumsikan side effect exactly-once. Gerbang build penuh tetap menunggu entrypoints aplikasi.

**Phase exit verification:**
```sh
npm test -- tests/unit/02-01.test.ts
npm test -- tests/unit/02-02.test.ts
npm test -- tests/unit/02-03.test.ts
npm run typecheck
npx biome check packages/host/src/migrate.ts packages/host/src/store.ts packages/host/src/recovery.ts
```

#### Execution Unit 02-01 — SQLite schema and migration

- **Target Implementation Files:** `packages/host/src/schema.sql`, `packages/host/src/migrate.ts`
- **Target Test File (Write First):** `tests/unit/02-01.test.ts`
- **Dependencies:** 01-03

**TDD Task:**
- **RED:** Dengan DatabaseSync in-memory nyata, tulis test yang menjalankan migrasi dan gagal saat tabel/kolom/check/foreign key/index penting hilang. Assert `PRAGMA foreign_keys=ON`, WAL, `synchronous=FULL`, `busy_timeout=2000`; seluruh 14 tabel yang ditentukan (`schema_version`, `contexts`, `approvals`, `operations`, `continuations`, `catalogs`, `audit_heads`, `security_events`, `checkpoints`, `writer_lease`, `oauth_tokens`, `approval_queue`, `archive_segments`, `key_rotations`) memakai STRICT dan constraint persis §4.1, termasuk status, boolean, hash length, unique, FK, dan index (`approvals_context_expiry`, `operations_context`, `approval_queue_status_expiry`). Assert migrasi pertama menulis tepat version 1, pengulangan tidak merusak data, schema version unsupported ditolak dan tidak didowngrade. Assertion menggunakan pragma/schema SQLite dan transaksi nyata, bukan mock SQL.
- **GREEN:** Salin DDL §4.1 secara tepat ke `schema.sql`; jangan mengubah nama kolom, status, cek, index, FK, atau menambahkan tabel/kolom. Implementasikan migrasi v1 transaksional di `migrate.ts` menggunakan API bawaan `node:sqlite` DatabaseSync, menolak versi tak didukung, tanpa downgrade otomatis. JSON columns tetap dicek `json_valid` di SQL dan kemudian divalidasi dengan SSOT runtime validators pada saat dibaca. Tidak ada SQL dinamis yang berasal dari model.

**Hard invariants:** SQLite adalah persistence utama; gunakan native `node:sqlite`, bukan driver eksternal. Aktifkan foreign keys, WAL, FULL sync dan busy timeout; directory dan DB harus owner-only. Migration transaction version 1 saja; unsupported version abort, tidak ada auto-downgrade.

**Adversarial cases:** Buktikan penolakan JSON rusak, status di luar enum, hash berpanjang salah, FK orphan, duplicate nonce/operation/event, lease singleton selain 1, seq/count tidak valid, dan schema version unsupported. Pastikan kegagalan migration me-rollback seluruh perubahan dan versi lama tidak ditimpa.

**Exact CLI verification:**
```sh
npm test -- tests/unit/02-01.test.ts
npm run typecheck
npx biome check packages/host/src/migrate.ts
```

#### Execution Unit 02-02 — Transactional state repository

- **Target Implementation Files:** `packages/host/src/store.ts`
- **Target Test File (Write First):** `tests/unit/02-02.test.ts`
- **Dependencies:** 02-01

**TDD Task:**
- **RED:** Tulis test integrasi repository pada SQLite sementara yang telah dimigrasi. Assert `loadContext` mengembalikan state yang lolos SSOT validator; `saveContext` menerima expected version yang cocok, menaikkan versi hanya sesuai kontrak context mutation, dan menolak stale expected version tanpa overwrite. Uji dua koneksi untuk version CAS. Uji `commitIntent(IntentCommit)` mencocokkan current lease owner/fence/unexpired lease, context-version CAS, invocation, seluruh approval claims dengan persisted nonce, dan previous audit head dari `PreparedAuditAppend`; satu BEGIN IMMEDIATE harus mencakup context update, conditional nonce consume, insert operation `INTENT`, event insert, serta head advance. Injeksi kegagalan pada tiap write boundary setelah transaksi dimulai dan assert seluruh row/head/context/nonce/operation kembali persis ke keadaan awal. Jalankan dua koneksi yang berlomba memakai nonce/operation yang sama: tepat satu commit berhasil dan request kalah meninggalkan nol perubahan parsial. Uji `completeOperation(OperationCompletion)` hanya untuk operasi yang masih `INTENT`, dengan status/timestamp dan event/head dalam transaksi tunggal ber-fence check; kegagalan di tengah harus rollback operation maupun event/head. Sertakan mismatch expected seq/public digest/private HMAC, stale fence, expired lease, nonce invalid/replay, dan stale context sebagai rejection tanpa partial writes. Suntikkan clock, lease provider, dan prepared audit data, tanpa crypto module.
- **GREEN:** Implementasikan `StateRepository` dalam `store.ts`, termasuk `commitIntent(input: IntentCommit)` dan `completeOperation(input: OperationCompletion)` sebagai API owned unit ini bersama method existing. Constructor menerima injected current lease/fence provider dan clock; tiap mutation method memeriksa current owner, fence, dan expiry termasuk saat completion. Audit append masuk sebagai `PreparedAuditAppend` berisi event/digest/HMAC yang sudah dihitung di luar store; store melakukan CAS atas `expectedPreviousSeq`, `expectedPublicDigest`, dan `expectedPrivateHmac`, lalu menulis prepared `publicDigest`/`privateHmac` tanpa menjalankan atau mengimpor crypto/audit module masa depan. `commitIntent` memakai satu `BEGIN IMMEDIATE`/`COMMIT` untuk fence check, context `UPDATE ... WHERE context_version=expected`, pencocokan seluruh approval claims terhadap invocation/persisted nonce dan conditional nonce consume, insert operation status `INTENT`, event insert, serta audit head advance. Apa pun kegagalannya rollback seluruh transaksi. `completeOperation` juga satu transaksi untuk fence check, conditional operation update hanya dari `INTENT` ke status final yang diizinkan, event insert dan head advance; tidak ada transaksi terpisah untuk potongan state ini. Prepared statements saja; JSON pada read divalidasi SSOT setelah `json_valid`. `loadContext`, `saveContext`, `consumeApproval`, dan `appendEvent` tetap menerapkan prepared statements, transaction/fence checks yang sesuai; jangan menduplikasi tipe core atau menahan transaction melintasi network/user confirmation. Store tidak mengimpor modul masa depan dan tidak melakukan crypto.

**Hard invariants:** `commitIntent` adalah satu atomic transaction untuk context, nonce, event, head, operation INTENT, dan fence/lease checks; `completeOperation` atomik untuk final operation state, event, head, dan fence/lease checks. Kedua operasi memvalidasi prepared previous audit head secara CAS; konflik head/context/fence me-rollback semua perubahan. Unique operation/nonce tetap enforced. Store constructor menerima fence provider; crypto-prepared audit append disuntikkan sebagai data kontrak, bukan crypto dependency. Jangan menahan SQLite transaction melewati network/user confirmation dan tidak ada dynamic SQL dari input model.

**Adversarial cases:** Dua koneksi yang memakai nonce dan operation ID sama harus menghasilkan tepat satu intent commit sukses; koneksi kalah tidak boleh mengubah context, nonce, operation, event, atau head. Suntikkan kegagalan setelah setiap langkah SQL (context CAS, nonce consume, operation insert/update, event insert, head CAS) dan assert rollback menyeluruh. Uji expected context version/head digest/head seq/private HMAC yang basi, lease expired, owner/fence salah, operation bukan `INTENT`, approval expired/replay/digest mismatch, row JSON valid secara sintaks namun invalid secara SSOT, dan constraint violation. Test tidak memakai modul recovery atau crypto masa depan.

**Exact CLI verification:**
```sh
npm test -- tests/unit/02-02.test.ts
npm run typecheck
npx biome check packages/host/src/store.ts
```

#### Execution Unit 02-03 — Recovery and single-writer fencing

- **Target Implementation Files:** `packages/host/src/recovery.ts`
- **Target Test File (Write First):** `tests/unit/02-03.test.ts`
- **Dependencies:** 02-02

**TDD Task:**
- **RED:** Gunakan temp DB/mirror dan injected clock, filesystem operations, serta dua koneksi SQLite. Assertion RED harus memeriksa hasil konkret: valid mirror diterima; lease takeover setelah expiry menaikkan fence; owner/fence lama tidak dapat commit state change; lease belum expired tidak dapat dicuri. Untuk recovery, assert contiguous DB sequence + HMAC/public digest valid; truncated final JSONL line diperbaiki dari row committed; suffix yang hilang ditambahkan deterministik; existing divergent line, log ahead of DB, HMAC invalid, atau mirror unverified menyebabkan context `BLOCKED_RECOVERY` dan bukti tetap tersimpan. Assert recovery menolak export/dispatch readiness ketika mirror belum diverifikasi dan tidak mengulang operasi INTENT.
- **GREEN:** Implementasikan startup recovery dan audit-mirror verification dalam `recovery.ts`, memakai store/schema serta injected clock/IO yang ada; fencing acquisition/CAS/validation tetap dimiliki `store.ts` unit 02-02 dan unit ini tidak mengedit atau menduplikasi logika store. Recovery berinteraksi dengan fencing boundary yang sudah tersedia, menguji lease 10 s/heartbeat 2 s dan owner/fence expiry rules, lalu memvalidasi SQLite authoritative ledger terhadap mirror: contiguous sequence, HMAC, public digest, head, dan equality. Repair hanya truncated final line atau missing suffix deterministik. Divergensi, ahead-of-DB, dan HMAC invalid memblokir recovery serta mempertahankan evidence. Tidak ada auto retry side effect.

**Hard invariants:** Fencing primitive dan seluruh mutation checks sudah diimplementasikan/owned `store.ts` oleh 02-02; recovery hanya memvalidasi dan menggunakannya, tidak mengubah store ownership. OS exclusive gateway lock adalah guard pertama; SQLite fence mencegah stale writer setelah takeover. Children dihentikan sebelum release normal lease. SQLite tetap authoritative. Mirror harus terverifikasi sebelum export/dispatch. Intent yang hasil eksternalnya tidak diketahui tetap `OUTCOME_UNKNOWN`, bukan diputar ulang.

**Adversarial cases:** Validasi lease expiry tepat pada boundary dengan injected clock, stale fence sesudah takeover, dan dua claimant melalui fencing boundary store yang sudah ada; jangan membuat atau mengubah implementasi lease di recovery. Uji crash di tengah mirror append, partial final line saja yang dapat diperbaiki, perubahan baris yang sudah ada tidak boleh ditimpa, dan mirror yang lebih maju dari DB wajib diblokir. Jangan mengubah format log/key untuk kompatibilitas `sel.py` yang tidak ditetapkan.

**Exact CLI verification:**
```sh
npm test -- tests/unit/02-03.test.ts
npm run typecheck
npx biome check packages/host/src/recovery.ts
```

### Phase 03 — Canonicalization and Cryptography

Fase ini menyediakan parsing/canonical bytes dan primitives crypto, lalu trust store yang independen. Receipt dan signer demo tidak boleh menanamkan key sebagai trust; seluruh test memakai vector tetap dan dependency/clock/IO yang diinjeksi bila diperlukan.

**Phase exit verification:**
```sh
npm test -- tests/unit/03-01.test.ts
npm test -- tests/unit/03-02.test.ts
npm test -- tests/unit/03-03.test.ts
npm run typecheck
npx biome check packages/core/src/canonical.ts packages/core/src/crypto.ts packages/host/src/keys.ts
```

#### Execution Unit 03-01 — Bounded canonical JSON parser

- **Target Implementation Files:** `packages/core/src/canonical.ts`
- **Target Test File (Write First):** `tests/unit/03-01.test.ts`
- **Dependencies:** 02-03

**TDD Task:**
- **RED:** Assert `parseBounded(text,maxBytes)` menerima JSON valid, menolak duplicate object keys, lone UTF-16 surrogate, overflow/non-finite hasil parse, unsafe integer, depth di atas 64, payload yang melebihi byte cap, dan top-level prototype-pollution merge pattern; pastikan penolakan bukan hasil exception tak tertangani. Uji whitespace dan urutan key berbeda menghasilkan `canonicalBytes` identik serta digest sama; perubahan nilai string/semantik menghasilkan byte/digest berbeda. Assert property order mengikuti JCS UTF-16 ordering, arrays tidak diurutkan, dan Unicode string tidak di-NFC/NFKC.
- **GREEN:** Implementasikan parser bounded yang memenuhi `parseBounded(text:string,maxBytes:number):JsonValue`, `canonicalBytes(value:JsonValue):Uint8Array`, dan `sha256(bytes:Uint8Array):Promise<string>` di module ini, menggunakan JCS RFC 8785 dan dependency `json-canonicalize` yang telah dipin. Tolak input invalid sebelum materialisasi/kanonisasi bila dibutuhkan untuk mendeteksi duplicate keys. Jaga byte/depth bounds; jangan normalize string, reorder array, hapus Unicode tersembunyi, atau buang field schema. Hash memakai raw bytes dan menghasilkan 64 lowercase hex.

**Hard invariants:** Parse envelope depth maksimum 64 sebagaimana §2.2; semantic digest mengabaikan whitespace/key-order yang tak signifikan tetapi sensitif pada perubahan karakter. Raw incoming bytes yang dikarantina tidak boleh masuk public receipt. Jangan memodifikasi objek fixture yang diberikan.

**Adversarial cases:** `{"x":1,"x":2}`, `1e400`, integer di luar safe range, string berisi surrogate tunggal, kedalaman 65, batas byte tepat di cap dan satu byte lebih, serta `__proto__` pada input merge berbahaya. Jangan menganggap string literal `$ref` sebagai instruksi parser; jangan menambahkan schema resolver.

**Exact CLI verification:**
```sh
npm test -- tests/unit/03-01.test.ts
npm run typecheck
npx biome check packages/core/src/canonical.ts
```

#### Execution Unit 03-02 — WebCrypto domain-separated primitives

- **Target Implementation Files:** `packages/core/src/crypto.ts`
- **Target Test File (Write First):** `tests/unit/03-02.test.ts`
- **Dependencies:** 03-01

**TDD Task:**
- **RED:** Tulis vector tests konkrit untuk SHA-256, HMAC-SHA256, Ed25519 verify/sign melalui WebCrypto, strict SPKI DER/PKCS8 import/export path yang didukung, unpadded base64url, dan fingerprint keyId dari SHA-256 SPKI bytes. Assert domain message tepat `UTF8(domain + "\n") || JCS(payload)` untuk seluruh domain yang ditetapkan (`AEGIS-PUBLISHER-v1`, `AEGIS-LOCK-v1`, `AEGIS-APPROVAL-v1`, `AEGIS-RECEIPT-v1`, `AEGIS-LAUNCH-v1`, `AEGIS-POLICY-v1`); signature untuk domain/payload berbeda gagal diverifikasi. Invalid padding/encoding, byte length tidak valid, signature rusak, atau algoritma bukan Ed25519 ditolak. Gunakan key fixture tetap atau deterministic test vectors, tidak membuat key dari env.
- **GREEN:** Implementasikan hanya WebCrypto SHA-256, HMAC-SHA256, Ed25519, strict base64url, serta domain-separated signing/verifying dalam `crypto.ts`. Gunakan SPKI DER public, PKCS8 private dan unpadded base64url. Hitung `keyId` dari bytes SPKI. Jangan fallback ke algoritma insecure saat WebCrypto/Ed25519 tidak tersedia; expose kondisi unsupported agar pemanggil menolak operasi.

**Hard invariants:** Operator, receipt, approval signing keys dan log/cache HMAC keys terpisah; primitive tidak memilih atau menyatukan key roles. Public verification key harus datang dari registry operator-pinned di luar object yang diverifikasi. Browser crypto failure menghasilkan `UNSUPPORTED_CRYPTO`, bukan fallback.

**Adversarial cases:** Signature receipt tidak boleh diterima di domain approval/publisher; manipulasi payload/domain/keyId ditolak; padding base64url, karakter asing, SPKI fingerprint salah, revoked/unknown role path tidak boleh dianggap valid. Tidak mengekspor HMAC key atau menyertakan HMAC dalam receipt.

**Exact CLI verification:**
```sh
npm test -- tests/unit/03-02.test.ts
npm run typecheck
npx biome check packages/core/src/crypto.ts
```

#### Execution Unit 03-03 — Independent public key trust store

- **Target Implementation Files:** `packages/host/src/keys.ts`
- **Target Test File (Write First):** `tests/unit/03-03.test.ts`
- **Dependencies:** 03-02

**TDD Task:**
- **RED:** Dengan filesystem/permission provider diinjeksi atau directory temp nyata, assert record registry diterima hanya dengan field `{keyId,role,spkiBase64url,status,approvedAtUtc}` dan role/status/timestamp/fingerprint benar. Test memastikan registry unknown key, fingerprint mismatch, `REVOKED` key, role mismatch, field tambahan, dan key invalid ditolak. Assert registry/file key berada di AEGIS_HOME di luar repo, pemuatan key-bearing operation gagal jika owner-only mode/DACL tidak dapat dipastikan, dan trusted operator key tidak dibaca dari lockfile. Uji file rusak/partial tidak diubah menjadi trust.
- **GREEN:** Implementasikan key trust store host di `keys.ts` dengan record persis §4.2, memvalidasi `keyId=sha256(SPKI bytes)` dan role/status. Baca/tulis hanya pada `AEGIS_HOME/trust`, memakai mode owner-only POSIX 0700/0600 atau verifikasi Windows owner-only DACL; jika tidak bisa ditegakkan, refuse key-bearing operations. Pembaruan registry atomik sesuai write-temp/fsync/rename dan ketentuan durability platform; jangan mengambil trusted operator key dari `.kiro/settings/mcp-lock.json`, `.env`, data receipt, maupun fixture.

**Hard invariants:** Key registry independen dan operator-pinned; status `TRUSTED`/`REVOKED`, role `publisher`/`operator`/`receipt`/`approval`. Keys dibuat lokal melalui explicit init dan tidak pernah diambil dari fixture atau `.env`. Jangan mengarang schema data selain record yang ditetapkan.

**Adversarial cases:** Simulasikan permission failure, rename/replacement failure, registry corrupt, duplicate keyId dengan data bertentangan, revoked key dan key dengan role yang benar tetapi bukan trust anchor yang diminta. Setiap kasus gagal tertutup tanpa menghapus bukti atau otomatis mempercayai key baru.

**Exact CLI verification:**
```sh
npm test -- tests/unit/03-03.test.ts
npm run typecheck
npx biome check packages/host/src/keys.ts
```

### Phase 04 — Secure Process Bootstrap

Fase ini memvalidasi reviewed launch profile, membatasi environment, dan mengelola child lifecycle/STDIO. Tidak ada server child sungguhan atau arbitrary attacker binary dalam unit tests; gunakan process, clock, filesystem, dan environment doubles yang dikendalikan. Build penuh baru menjadi gate setelah entrypoints host/web tersedia.

**Phase exit verification:**
```sh
npm test -- tests/unit/04-01.test.ts
npm test -- tests/unit/04-02.test.ts
npm test -- tests/unit/04-03.test.ts
npm run typecheck
npx biome check packages/host/src/bootstrap.ts packages/host/src/launch-profile.ts packages/host/src/environment.ts packages/host/src/process.ts
```

#### Execution Unit 04-01 — Pinned executable and argv validation

- **Target Implementation Files:** `packages/host/src/bootstrap.ts`, `packages/host/src/launch-profile.ts`
- **Target Test File (Write First):** `tests/unit/04-01.test.ts`
- **Dependencies:** 03-03

**TDD Task:**
- **RED:** Bangun `LaunchProfile` fixture berisi tepat field §3.2: `serverId`, `executableRealPath`, `executableSha256`, `entrypointRealPath`, `entrypointSha256`, `argv`, `cwdRealPath`, `dependencyLockSha256`, `environmentNames`, `approvedProfileSha256`. Bungkus sebagai envelope `{profile:LaunchProfile,keyId:string,signature:Signature}`; assertion menerima signature operator yang memverifikasi domain `AEGIS-LAUNCH-v1` atas JCS `{profile,keyId}` dan menolak perubahan profile/keyId/signature. Assert `approvedProfileSha256` dihitung dari unsigned profile dengan field `approvedProfileSha256` dikeluarkan, tanpa digest/signature self-reference. Tolak digest executable/entrypoint/lock salah, realpath keluar install root, symlink/reparse escape, executable/package tree writable oleh untrusted, signature invalid, dan field/argv tambahan. Uji khusus `-e`, `--eval=`, clustered short flags, loader/import/inspector options, package manager commands, `node -`, shell wrappers, `.cmd`/`.bat`, serta argumen yang berbeda dari exact reviewed profile. Pastikan spawn mock tidak dipanggil jika validasi gagal.
- **GREEN:** Definisikan `LaunchProfile` dengan field tepat sesuai §3.2 dan envelope signed `{profile:LaunchProfile,keyId:string,signature:Signature}`. Verifikasi domain `AEGIS-LAUNCH-v1` atas JCS `{profile,keyId}`; digest `approvedProfileSha256` adalah digest unsigned profile dengan field digest itu sendiri dikecualikan, sehingga tidak ada self-reference. `validateLaunch(profile):Promise<ValidatedLaunch>` mengeluarkan branded immutable value hanya sesudah verifikasi signature operator, realpath/cwd containment, no symlink/reparse escape, ownership/writability policy, executable/entrypoint/dependency lock digest, dan approved profile digest. Jalur V1 hanya pinned `node` plus approved script; hanya exact argv yang telah direview. `bootstrap.ts` memvalidasi sebelum spawn dan membawa validated value ke process layer, bukan menerima JSON hasil cast sebagai otoritas.

**Hard invariants:** Tidak ada shell/argv join. Spawn contract kelak `spawn(executable,argv,{shell:false,cwd,env,windowsHide:true})`; unit ini tidak boleh spawn sebelum semua validasi selesai. Node flags alternatif, loader, package manager, arbitrary script/arg, Python/deno/docker/uvx/npx ditolak sampai grammar/pinning terpisah tersedia. Tidak ada klaim OS sandbox.

**Adversarial cases:** Tamper tiap digest/profile field satu per satu; buat path prefix palsu yang tampak berada dalam root, symlink/reparse escape, path berubah antara realpath dan hash, writable dependency tree, eval/loader alias, dan executable Windows batch. Karena hash-to-exec race tidak terselesaikan oleh hash saja, dokumentasikan asumsi install immutable; jangan mengklaim race tersebut tertutup.

**Exact CLI verification:**
```sh
npm test -- tests/unit/04-01.test.ts
npm run typecheck
npx biome check packages/host/src/bootstrap.ts packages/host/src/launch-profile.ts
```

#### Execution Unit 04-02 — Child environment minimization

- **Target Implementation Files:** `packages/host/src/environment.ts`
- **Target Test File (Write First):** `tests/unit/04-02.test.ts`
- **Dependencies:** 04-01

**TDD Task:**
- **RED:** Dengan parent environment palsu, reviewed `environmentNames`, dan platform diinjeksi, assert child environment hanya memuat nama yang diizinkan dan nilai dari binding yang disetujui; nilai credential ambient, AEGIS secret, variabel tak terdaftar, loader/startup/preload, proxy, cloud, SSH, dan npm config tidak ikut. Uji `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, seluruh `DYLD*`, credential cloud/SSH, dan variasi casing Windows. Windows hanya mempertahankan `SystemRoot` yang diperlukan serta menghapus duplikasi casing; POSIX hanya memakai PATH minimal bila benar-benar dibutuhkan. Pastikan pemanggilan tidak memutasi parent env.
- **GREEN:** Implementasikan builder environment child yang memakai hanya nama environment yang disebut profile tervalidasi dan binding per-server yang direview. Terapkan denylist eksplisit §3.2 untuk Node/Python loader, dynamic linker, cloud/SSH credential, ambient npm config, serta proxy credential. Di Windows pertahankan `SystemRoot` yang diperlukan dan deduplikasi nama tanpa memperlakukan casing sebagai identitas berbeda; di POSIX sertakan PATH minimal hanya jika diperlukan executable yang disetujui. Kembalikan env baru, bukan referensi/mutasi `process.env`.

**Hard invariants:** Tidak ada `MCP_STDIO_ALLOWED_COMMANDS` atau free-text environment override; kontrol berasal dari signed launch profile. `AEGIS_HOME`/konfigurasi host bukan secret child inheritance. Parent process credentials tidak diwariskan secara default.

**Adversarial cases:** Kasus casing campuran pada Windows, variabel berawalan `DYLD`, `NODE_OPTIONS=--require`, Python startup hooks, PATH yang menunjuk executable palsu, credential dalam nama yang tampak umum, serta input profile dengan nama env duplikat. Pastikan tidak ada fallback menyalin seluruh parent environment.

**Exact CLI verification:**
```sh
npm test -- tests/unit/04-02.test.ts
npm run typecheck
npx biome check packages/host/src/environment.ts
```

#### Execution Unit 04-03 — Child lifecycle and STDIO framing

- **Target Implementation Files:** `packages/host/src/process.ts`
- **Target Test File (Write First):** `tests/unit/04-03.test.ts`
- **Dependencies:** 04-02

**TDD Task:**
- **RED:** Gunakan injected spawn/clock dan child-stream doubles. Assert spawn menerima executable dan argv terpisah serta opsi `shell:false`, `windowsHide:true`, validated cwd dan reduced env. Uji UTF-8 newline JSON-RPC split lintas chunk, batas 1 MiB tepat dan satu byte lebih, partial final line, invalid UTF-8/JSON, stdout protocol-only dan stderr diagnostic terpisah/redacted. Assertion lifecycle: launch error tidak restart, shutdown menunggu maksimal grace 2 s lalu force-terminate, exit/error/timeout membersihkan child dan tidak mengirim ulang request, stdout/stderr close/error ditangani tanpa unhandled rejection. Test dapat membuktikan bounded framing dengan ukuran/chunk terukur, bukan hanya memeriksa helper ada.
- **GREEN:** Implementasikan child lifecycle di `process.ts` menggunakan validated executable/argv, env yang telah diminimalkan, dan `spawn(...,{shell:false,cwd,env,windowsHide:true})`. Framing STDIO menerima UTF-8 newline JSON-RPC dengan cap 1 MiB per message; stdout hanya protocol bytes, diagnostics teredaksi ke stderr. Baca stream incremental dengan bounds sebelum akumulasi, tolak malformed/oversized payload fail-closed, dan pisahkan proses shutdown: grace 2 s lalu force termination. Launch failure tidak auto-restart; tidak ada retry side effect. Gunakan stream/process doubles dalam unit tests, bukan proses arbitrary.

**Hard invariants:** Jangan gabungkan argv menjadi command string, jangan gunakan shell, jangan tulis log/diagnostic ke stdout. Tidak mengiklankan process-group/Windows descendant containment kecuali benar-benar diuji pada platformnya. Timeout setelah side effect dispatch tidak boleh memicu retry otomatis.

**Adversarial cases:** Chunk berisi delimiter yang terpecah, banyak message dalam satu chunk, multibyte UTF-8 di batas chunk, newline akhir hilang, oversized line, stream berhenti setelah partial frame, child exit serentak dengan timeout, stderr berisi token sintetis yang harus direduksi, dan shutdown berulang. Pastikan hanya satu force termination dan tidak ada auto-restart.

**Exact CLI verification:**
```sh
npm test -- tests/unit/04-03.test.ts
npm run typecheck
npx biome check packages/host/src/process.ts
```


<!-- Shard Source: phases-05-08.md -->

### Phase 05 — Dual-Era Protocol Adapters

**Tujuan fase:** Sediakan parsing wire, adapter modern/MRTR, dan lifecycle legacy yang dibatasi profile, diuji hanya dengan transport fixtures terinjeksi.

**Exit commands:**
```sh
npm test -- tests/unit/05-01.test.ts tests/unit/05-02.test.ts tests/unit/05-03.test.ts
npm run typecheck
npx biome check packages/core/src/wire.ts packages/host/src/sse.ts packages/core/src/modern.ts packages/core/src/mrtr.ts packages/core/src/legacy.ts
```

#### Execution Unit 05-01 — JSON-RPC and SSE wire decoding
- **Target Implementation Files:** `packages/core/src/wire.ts`, `packages/host/src/sse.ts`
- **Target Test File (Write First):** `tests/unit/05-01.test.ts`
- **Dependencies:** 04-03

**TDD Task:**
- **RED:** Dengan request/response/notification JSON-RPC yang diinjeksi sebagai string fixture, buktikan parser menerima satu objek `jsonrpc: "2.0"`, ID string atau number, dan params object; menolak batch, duplicate object keys, duplicate active ID, response ID mismatch, unsolicited server request/response, malformed UTF-8/JSON, serta notification yang tidak menghasilkan response. Untuk SSE, bagi fixture pada setiap posisi byte batas CRLF, field `data:` multiline, komentar keep-alive, dan event akhir tanpa newline; assertion harus mengharuskan event terurai identik, batas kumulatif 1 MiB/timeout diberlakukan, serta chunk tak lengkap tidak dilepas sebagai event.
- **GREEN:** Implementasikan `parseRpcMessage`/validasi discriminated JSON-RPC dalam `wire.ts` dengan batas input dan validasi ID aktif yang diberikan caller; parse satu pesan saja dan bedakan request, response, notification tanpa menciptakan ID/reply untuk notification. Implementasikan parser SSE inkremental dalam `sse.ts` dengan buffer UTF-8 streaming, normalisasi CRLF, penggabungan baris `data`, komentar keep-alive, finalisasi EOF, dan batas byte serta deadline yang diinjeksi. Hindari dependency pada gateway atau jaringan; semua input stream dan callback response diberikan lewat interface/fixture.

**Invariants:** Satu envelope per pesan; response hanya cocok dengan request ID aktif; batas ukuran/deadline berlaku pada total buffer, bukan tiap chunk; notification tidak mendapat jawaban; error parser tidak membocorkan konten payload.

**Adversarial cases:** Chunk pecah di tengah multibyte UTF-8, `\r` dan `\n` terpisah, field SSE berulang, event melebihi batas lewat banyak chunk kecil, duplicate key terselubung, serta response terlambat setelah cancellation.

**Verification:**
```sh
npm test -- tests/unit/05-01.test.ts
npm run typecheck
npx biome check packages/core/src/wire.ts packages/host/src/sse.ts tests/unit/05-01.test.ts
```

#### Execution Unit 05-02 — Modern metadata headers and MRTR
- **Target Implementation Files:** `packages/core/src/modern.ts`, `packages/core/src/mrtr.ts`
- **Target Test File (Write First):** `tests/unit/05-02.test.ts`
- **Dependencies:** 05-01

**TDD Task:**
- **RED:** Gunakan request/response fixture dan transport stub terinjeksi. Assert modern POST mengirim `Accept: application/json, text/event-stream`, protokol pada `params._meta["io.modelcontextprotocol/protocolVersion"]`, serta `Mcp-Name` hanya saat method membawa `name` atau `uri` yang berlaku; method tanpa keduanya tidak mengirim header itu. Header compare case-insensitive, nilainya case-sensitive, dan header/body version atau applicable name/uri yang berbeda ditolak. Uji MCP base64 sentinel dengan decode ketat, literal sentinel yang di-escape secara round-trip, base64 malformed ditolak, `x-mcp-header` hanya memirror primitive pada static `properties` path yang valid, annotation invalid menolak tool itu tanpa menghapus tool valid lain, serta header hop-by-hop dan downstream authorization tidak diteruskan. Untuk MRTR, `input_required` pada tools/call, prompts/get, resources/read menghasilkan retry ID baru, mempertahankan requestState opaque byte-for-byte, invocation hash/input IDs/context/server, menaikkan round, memvalidasi respons tepat untuk input IDs, dan menolak missing/extra/unknown IDs, expiry, round/backoff cap, serta retry side-effect loop. `server/discover` tidak mengirim initialize; subscription notification membatalkan katalog terkait; modern GET/DELETE endpoint menghasilkan 405; tak ada fallback legacy atas mismatch/auth/unsupported-version yang dikenali.
- **GREEN:** Buat adapter modern dan transisi MRTR sebagai fungsi atas request/response/transport dependency yang diinjeksi, bukan gateway yang belum ada. Implementasikan pemilihan `Mcp-Name` kondisional untuk name/uri relevan, semantik header yang tepat, sentinel strict decode/encode, proyeksi `x-mcp-header` terbatas, pemfilteran hop-by-hop/authorization, negosiasi `server/discover`, dan invalidasi subscription dengan cancellation. MRTR menyimpan original request ID untuk korelasi, tetapi tiap retry memakai ID fresh; requestState ditransfer tanpa parse/normalisasi, retry hanya setelah trusted input, dan maksimum 4 rounds dengan maksimum 8 inputs/round, state 64 KiB, TTL 120 s serta backoff dibatasi. Terapkan 405 dan no-downgrade sebagai hasil adapter eksplisit.

**Invariants:** Versi ada di `params._meta`; header version/method/name/uri yang relevan konsisten; header names case-insensitive dan values case-sensitive; MRTR state terisolasi per continuation; original ID tidak pernah dipakai ulang untuk retry; legacy 2025-11-25 tetap Streamable HTTP, bukan transport lama terpisah.

**Adversarial cases:** Header dengan variasi kapitalisasi, sentinel bertumpuk atau base64 noncanonical, JSON schema dengan nested/non-static path untuk header annotation, subscription server mengirim notifikasi untuk server lain, concurrency pada continuation yang sama, `requestState` berubah satu byte, response retry dengan ID lama, dan error yang mencoba memicu downgrade.

**Verification:**
```sh
npm test -- tests/unit/05-02.test.ts
npm run typecheck
npx biome check packages/core/src/modern.ts packages/core/src/mrtr.ts tests/unit/05-02.test.ts
```

#### Execution Unit 05-03 — Legacy lifecycle and callback isolation
- **Target Implementation Files:** `packages/core/src/legacy.ts`
- **Target Test File (Write First):** `tests/unit/05-03.test.ts`
- **Dependencies:** 05-02

**TDD Task:**
- **RED:** Beri fixture sequence initialize, initialized notification, POST JSON/SSE, GET stream, dan DELETE; assert lifecycle/session binding ke serverId serta principal, session tidak mengubah identity taint, respons pakai ID request yang sesuai, notification tidak dibalas, dan method/stream di luar negotiated capability ditolak. Pastikan initialize/initialized dan legacy 2025 tetap memakai Streamable HTTP. Callback `sampling/createMessage`, modern deprecated sampling/roots yang lewat MRTR, dan roots di luar URI allowlist harus ditolak secara default; saat sampling diaktifkan melalui profil/capability eksplisit, hanya callback dari active reviewed parent invocation diterima, role diisolasi, dan system prompt yang diberikan server tidak mendapat trust. Uji downgrade hanya saat profil mengizinkan eksplisit, serta mismatch/auth tidak pernah memicu fallback.
- **GREEN:** Implementasikan state machine legacy berbasis profil dan sesi yang diinjeksikan, dengan tahapan initialize lalu initialized notification, metode POST serta GET/DELETE opsional sesuai negotiation 2025-11-25, session terikat server/principal, dan pemeriksaan URI roots terhadap exact allowlist. Callback berbahaya tetap disabled jika tidak ada konfigurasi eksplisit; ketika enabled, periksa active parent invocation dan declared capability sebelum dispatch ke callback handler terisolasi. Pakai hasil wire/modern adapter dari injected interface, tanpa dependensi ke host gateway.

**Invariants:** Revision/era berasal dari reviewed per-server profile; session ID bukan identitas trust; callback deprecated/nonessential default disabled; roots tidak dapat memperluas allowlist; transport legacy adalah Streamable HTTP 2025.

**Adversarial cases:** Replay session ID di principal/server berbeda, callback sampling dari request tidak aktif, spoof system prompt, URI traversal/encoding beda, dan server yang mengembalikan auth error sebelum mencoba upgrade/downgrade.

**Verification:**
```sh
npm test -- tests/unit/05-03.test.ts
npm run typecheck
npx biome check packages/core/src/legacy.ts tests/unit/05-03.test.ts
```

### Phase 06 — Catalog Integrity and Trust Bootstrap

**Tujuan fase:** Bentuk digest katalog semantik non-destruktif, cache terpartisi otorisasi, dan lock attestation yang memercayai key secara independen.

**Exit commands:**
```sh
npm test -- tests/unit/06-01.test.ts tests/unit/06-02.test.ts tests/unit/06-03.test.ts
npm run typecheck
npx biome check packages/core/src/manifest.ts packages/core/src/cache.ts packages/host/src/lockfile.ts
```

#### Execution Unit 06-01 — Canonical catalog and non-destructive projection
- **Target Implementation Files:** `packages/core/src/manifest.ts`
- **Target Test File (Write First):** `tests/unit/06-01.test.ts`
- **Dependencies:** 05-03

**TDD Task:**
- **RED:** Berikan snapshot fixture berisi raw pages dengan envelope/request ID/trace metadata, tool schemas, annotation, opaque extension fields, page cursor, dan TTL. Assert `manifestDigest` dihasilkan atas JCS semantic raw-page projection yang mendokumentasikan pengecualian hanya envelope/request ID/transport trace; whitespace atau urutan key objek JSON yang tidak semantik tidak mengubah digest, sedangkan perubahan nama/description/schema/opaque field atau Unicode code point mengubah digest. Array order tetap signifikan. `effectiveSchemaDigest` harus memakai deterministic projection tool yang lolos inspeksi tanpa mengedit atau menghapus field dari raw schema. Reject duplicate names, repeated cursor, lebih dari 64 pages/1000 entries, gap, auth/cache scope berubah, snapshot refetch berubah, serta page catalog malformed.
- **GREEN:** Implementasikan parser/aggregator snapshot bounded dengan cursor dan scope invariants, mempertahankan raw pages tanpa mutasi. Gunakan RFC 8785 JCS bytes untuk semantic hash; jangan hash formatting bytes, jangan normalisasi NFC/NFKC, jangan reorder array, dan jangan menghapus schema properties. Hitung manifest digest dari projection raw page yang hanya menghilangkan elemen transport yang ditetapkan, dan effective schema digest dari deterministic projection accepted tools. Simpan cache hints sebagai observasi tidak tepercaya terpisah; TTL tidak dapat menandatangani atau meng-approve konten.

**Invariants:** Raw dan effective digest berbeda tujuan; JSON semantik dikanonicalisasi, bukan formatting; unknown security-bearing fields dipertahankan; inspect tidak melakukan destruktif edit; `catalogVersion` lokal monotonik, bukan klaim nomor server.

**Adversarial cases:** Cursor berulang/berubah, duplicate tool name beda halaman, opaque extension berisi field otorisasi, key order/whitespace variation, Unicode lookalike, response refetch rug-pull, dan TTL baru yang mencoba menyegarkan signature lama.

**Verification:**
```sh
npm test -- tests/unit/06-01.test.ts
npm run typecheck
npx biome check packages/core/src/manifest.ts tests/unit/06-01.test.ts
```

#### Execution Unit 06-02 — Authorization-partitioned catalog cache
- **Target Implementation Files:** `packages/core/src/cache.ts`
- **Target Test File (Write First):** `tests/unit/06-02.test.ts`
- **Dependencies:** 06-01

**TDD Task:**
- **RED:** Dengan clock, HMAC fingerprint provider, dan in-memory cache stub terinjeksi, assert key memuat serverId, revision, method, JCS semantic params/cursor, serta authorization fingerprint HMAC; bearer mentah tidak pernah masuk key/log. Public cache pun dipartisi principal pada v1; private cache tidak pernah dibagi ke credential binding berbeda. TTL fresh adalah `receivedAt + min(ttlMs, 300000)`; negative/expired stale, legacy TTL absent jadi 0, modern TTL absent/invalid diberi finding, invalidation/refetch wajib sebelum authorization dispatch dan stale-if-error ditolak. Assert batas LRU 128 entries/16 MiB, invalidasi subscription per server, dan MRTR intermediate/retry tidak pernah di-cache.
- **GREEN:** Implementasikan cache deterministik dengan canonical JCS untuk semantik params/cursor dan HMAC atas credential binding memakai injected key provider. Modelkan `cacheScope` sebagai `public` atau `private`, tetapi selalu partisi public menurut principal pada v1 dan private menurut fingerprint credential. Enforce freshness, invalidasi, no stale-if-error, exclusion MRTR, dan eviksi LRU berdasarkan ukuran serialized snapshot; terima repository/clock/key sebagai dependency injection agar unit test mandiri dari gateway.

**Invariants:** Authorization fingerprint adalah HMAC, bukan bearer; public/private scope tetap dipartisi; stale catalog tak pernah mengotorisasi dispatch; cache tidak menyimpan konten resource.

**Adversarial cases:** Dua principal berbagi server public, dua token pada server private, perubahan scope saat pagination, clock mundur, entry oversized, TTL infinity/negatif, dan replay cache sesudah subscription invalidation.

**Verification:**
```sh
npm test -- tests/unit/06-02.test.ts
npm run typecheck
npx biome check packages/core/src/cache.ts tests/unit/06-02.test.ts
```

#### Execution Unit 06-03 — STRICT REVIEW TOFU lock attestation
- **Target Implementation Files:** `packages/host/src/lockfile.ts`
- **Target Test File (Write First):** `tests/unit/06-03.test.ts`
- **Dependencies:** 06-02

**TDD Task:**
- **RED:** Pakai keypair WebCrypto Ed25519, registry key tepercaya palsu, dan file repository sementara terinjeksi. Assert schema LockEntry lengkap dan reject properti ekstra, digest tidak 64 lowercase hex, signature/base64url salah, keyId yang tidak cocok SPKI, publisher claim yang serverId/revision/raw manifest digest/launch-profile digest/artifactVersion/keyId-nya tidak cocok, serta revoked/unpinned key. REVIEW boleh membuat entry publisher `UNVERIFIED` setelah approval operator yang valid; STRICT menolak tanpa independently pinned publisher key dan operator signature; TOFU tidak aktif tanpa console opt-in dan tidak mendapat capability private-data/shell/network. Uji signature domain `AEGIS-LOCK-v1` atas JCS payload tanpa operatorSignature, publisher signature terpisah atas claim, dan atomic write-temp/fsync/rename tanpa mempercayai key yang terkandung pada lockfile.
- **GREEN:** Implementasikan validator runtime tertutup untuk LockFile/LockEntry dan signing/verification berbasis injected crypto, trusted-key registry, clock, dan storage interface. Bind operator signature pada seluruh entry termasuk status/claim publisher; ikat publisher signature pada claim; hitung keyId dari SHA256 SPKI DER. Terapkan keputusan STRICT/REVIEW/TOFU sesuai aturan, menyimpan atomik dan menolak file malformed atau downgrade schema tanpa menambah capability dari metadata server.

**Invariants:** Lock signature memakai domain separation; trust key harus independen dari object yang diverifikasi; STRICT tidak menerima publisher UNVERIFIED; TOFU memerlukan pilihan operator eksplisit dan pembatasan capability.

**Adversarial cases:** Lockfile dipotong/diubah di tengah write, keyId spoof, signature dipindah domain, revoked key, claim replay untuk server lain, key registry disuplai dari lockfile, serta perubahan status REVIEW menjadi STRICT tanpa tanda tangan baru.

**Verification:**
```sh
npm test -- tests/unit/06-03.test.ts
npm run typecheck
npx biome check packages/host/src/lockfile.ts tests/unit/06-03.test.ts
```

### Phase 07 — Schema and Unicode Inspection

**Tujuan fase:** Terapkan inspection bounded, validasi schema di worker yang dapat dihentikan, dan deteksi Unicode/diff tanpa memutasi konten.

**Exit commands:**
```sh
npm test -- tests/unit/07-01.test.ts tests/unit/07-02.test.ts tests/unit/07-03.test.ts
npm run typecheck
npx biome check packages/core/src/scan.ts packages/core/src/schema.ts packages/host/src/schema-worker.ts packages/core/src/unicode.ts
```

#### Execution Unit 07-01 — Bounded AST and credential scanning
- **Target Implementation Files:** `packages/core/src/scan.ts`
- **Target Test File (Write First):** `tests/unit/07-01.test.ts`
- **Dependencies:** 06-03

**TDD Task:**
- **RED:** Buat manifest fixture hanya di memori dengan JSON nested hingga depth budget 64, credential-shaped strings, high-entropy benign string, external references, invisible/bidi code points, dan data string `$ref`. Assert output ScanResult berisi pointer/category/severity/codePoints/message tanpa menyalin nilai credential; secret-pattern hit pada data outbound DENY, high entropy saja WARN/QUARANTINE dan bukan oracle; string `$ref` di instance tidak diperlakukan sebagai schema reference; external schema ref dideteksi pada schema-valued location; limit finding deterministik. Tegaskan scanner tidak menulis filesystem, memanggil gateway, atau mutasi input.
- **GREEN:** Implementasikan traversal bounded atas JsonValue dan schema-valued locations yang diberikan caller, menghasilkan ScanFinding terbatas dan escaped tanpa raw match. Bedakan credential-pattern dari entropy heuristic, batasi depth/node/byte/work, tandai invisible/bidi terpisah, dan laporkan external `$ref` hanya pada posisi schema. Kembalikan keputusan/finding eksplisit ketika budget tercapai; tidak ada reliance pada belum tersedianya dispatcher/gateway.

**Invariants:** Scan murni dan bounded; data asli tidak dinormalisasi/diedit; raw credential tidak keluar pada finding/log; entropy bukan bukti credential.

**Adversarial cases:** Deep nested array, lone surrogate, regex-like catastrophic string, secret yang terbagi pada struktur, string `$ref` di user data, serta credential match yang mencoba muncul di `message`.

**Verification:**
```sh
npm test -- tests/unit/07-01.test.ts
npm run typecheck
npx biome check packages/core/src/scan.ts tests/unit/07-01.test.ts
```

#### Execution Unit 07-02 — Killable JSON Schema validation
- **Target Implementation Files:** `packages/core/src/schema.ts`, `packages/host/src/schema-worker.ts`
- **Target Test File (Write First):** `tests/unit/07-02.test.ts`
- **Dependencies:** 07-01

**TDD Task:**
- **RED:** Pakai worker runner fake dan supervisor/timer terinjeksi, tanpa host gateway. Assert Draft 2020-12 memvalidasi `$defs`, allOf/anyOf/oneOf, conditionals, unevaluatedProperties, local fragment/anchor, arguments serta structuredContent JSON value; coercion/default/removeAdditional off dan schema/input tidak berubah. Reject remote `$ref`/`$dynamicRef` dalam nested composition, unresolved anchor, external `$id` base, unknown critical vocabulary/dialect, siklus/expansion melebihi budget, depth >16, nodes >10.000, byte cap, serta compiler/regex yang hang. Paksa runner melewati deadline dan assert supervisor terminate worker aktual lalu mengembalikan DENY; `Promise.race` tanpa termination gagal assertion. Assert `packages/core/src/schema.ts` hanya menggunakan injected worker-runner contract dan tidak mengimpor `apps/crucible` controller/bridge atau Node worker module; host adapter diuji memakai fake worker factory dan tidak memerlukan gateway. Test shared engine contract agar browser stable schema-worker branch dapat diimplementasikan oleh `apps/crucible/src/worker.ts` unit 12-01.
- **GREEN:** Implementasikan Ajv2020 engine di `schema.ts` dengan compile/validate melalui injected runner contract, tanpa `compileAsync`/`loadSchema`, coercion/defaults/removal, atau import ke app/controller. Sediakan Node `worker_threads` runner dan supervisor di `packages/host/src/schema-worker.ts`, dengan termination pada deadline 100 ms setelah ready, startup maksimal 5 s, byte/node/depth budget, correlation request ID, dan hasil timeout/exit/malformed response sebagai DENY dengan alasan bounded. Browser branch memakai engine/contract yang sama; wiring stable `/assets/schema-worker.js` dan controller supervisor dimiliki unit 12-01, bukan forward import dari core. Validasi arguments dan structuredContent sebelum release; worker tidak memiliki private keys atau filesystem.

**Invariants:** Compile dan validate sama-sama benar-benar killable; core bergantung pada injected runner, bukan host/app; external refs tidak di-fetch; worker failure fail-closed; schema asli tak dimutasi; browser secret-free.

**Adversarial cases:** Catastrophic regex, local ref cycle, `$dynamicRef` tersembunyi dalam allOf, response ID salah/terlambat, timeout bersamaan hasil valid, runner yang mengabaikan terminate, input instance string `$ref`, serta transitive import yang mencoba membawa controller atau secret ke core/browser.

**Verification:**
```sh
npm test -- tests/unit/07-02.test.ts
npm run typecheck
npx biome check packages/core/src/schema.ts packages/host/src/schema-worker.ts tests/unit/07-02.test.ts
```

#### Execution Unit 07-03 — Pinned Unicode confusables and diff
- **Target Implementation Files:** `packages/core/src/unicode.ts`, `packages/core/data/confusables.txt`
- **Target Test File (Write First):** `tests/unit/07-03.test.ts`
- **Dependencies:** 07-02

**TDD Task:**
- **RED:** Gunakan fixture confusables pin Unicode security 17.0.0 dengan header/lisensi dan digest yang diharapkan. Assert inventory/loader menolak versi atau SHA256 berubah, memetakan skeleton collision/mixed script secara terpisah dari invisible/bidi, melaporkan escaped code points dan JSON pointer, serta diff tool raw/effective menampilkan addition/removal/change tanpa mengubah signed content. Uji bahwa lookalike tidak dinormalisasi atau disamakan pada nilai payload, dan mapping tidak diklaim sebagai implementasi penuh restriction levels UTR #39.
- **GREEN:** Tambahkan data confusables 17.0.0 yang diverifikasi terhadap pin dan lisensinya dengan SHA256 konstan pada metadata loader/test. Implementasikan helper skeleton/collision terbatas dalam `unicode.ts`, tetap mempertahankan string sumber; hasil hanya finding review/quarantine, bukan rewriting. Bentuk deterministic JSON-pointer diff dengan escaping karakter invisible untuk tampilan teks, sambil mempertahankan representasi raw/effective dan digest asal.

**Invariants:** Tidak ada NFC/NFKC atau normalisasi signed content; unicode data harus pinned dan reviewed; finding tidak berisi raw secret; diff bersifat non-destruktif.

**Adversarial cases:** Confusable lintas script, format control/Bidi, data table digest mismatch/truncation, escaped JSON pointer token, dan nama yang berbeda hanya pada code point combining.

**Verification:**
```sh
npm test -- tests/unit/07-03.test.ts
npm run typecheck
npx biome check packages/core/src/unicode.ts tests/unit/07-03.test.ts
```

### Phase 08 — Execution Context and Runtime Governance

**Tujuan fase:** Buat konteks eksekusi monotonik, evaluasi policy deny-first, serta approval ber-scope dengan konsumsi nonce atomik.

**Exit commands:**
```sh
npm test -- tests/unit/08-01.test.ts tests/unit/08-02.test.ts tests/unit/08-03.test.ts
npm run typecheck
npx biome check packages/core/src/context.ts packages/core/src/policy.ts packages/core/src/classify.ts packages/host/src/approvals.ts
```

#### Execution Unit 08-01 — Monotonic execution contexts
- **Target Implementation Files:** `packages/core/src/context.ts`
- **Target Test File (Write First):** `tests/unit/08-01.test.ts`
- **Dependencies:** 07-03

**TDD Task:**
- **RED:** Dengan `Clock`, UUIDv7 generator/secure randomness, dan `StateRepository` fake terinjeksi, assert host mint UUIDv7 context/run ID, context schema memuat principalId, agentRunId, protocolRevision, trustState/tainted/privateDataSeen, activeHandles, provenanceChain, grantedCapabilities, policyVersion, contextVersion/status. Unknown provenance mulai tainted; exposure external menaikkan taint sebelum callback menerima bytes; taint tak pernah turun setelah approval; provenance inline dibatasi 128 sambil mempertahankan referensi audit; handles maksimal 128 dan expiry 30 menit; context ditutup pada TTL satu jam tanpa auto-create CLEAN. Setiap authorization mutation menaikkan version; compare-and-save expectedVersion conflict menolak update; clock rollback mengunci state yang terdampak untuk review.
- **GREEN:** Implementasikan context transition functions murni yang menerima clock, ID generator, repository dan event sink terinjeksi. Validasi field serta bounds sebelum persist, tandai taint synchronously sebelum mengeluarkan response/source bytes, roll provenance lama ke audit references tanpa menghapus taint, expiry handles/context secara eksplisit, dan gunakan optimistic version update. Return BLOCKED_RECOVERY atau conflict, jangan membaca process.env atau mengandalkan gateway.

**Invariants:** Taint monotonik; IDs dibuat host; approval tidak membersihkan trust state; sumber eksternal ditandai sebelum data diekspos; contextVersion berubah pada perubahan otorisasi.

**Adversarial cases:** Dua exposure bersamaan dengan sink, repository save conflict, clock rollback, provenance melampaui 128, handle expired/replay lintas server, dan upaya memulai ulang expired context dalam state CLEAN.

**Verification:**
```sh
npm test -- tests/unit/08-01.test.ts
npm run typecheck
npx biome check packages/core/src/context.ts tests/unit/08-01.test.ts
```

#### Execution Unit 08-02 — Capability ceiling and deny-first policy
- **Target Implementation Files:** `packages/core/src/policy.ts`, `packages/core/src/classify.ts`
- **Target Test File (Write First):** `tests/unit/08-02.test.ts`
- **Dependencies:** 08-01

**TDD Task:**
- **RED:** Dengan PolicyProfile/context/invocation fixture dan trusted-key registry operator terinjeksi, assert `verifyPolicyProfile(profile, trustedKeys)` memverifikasi tanda tangan operator-role atas `UTF8("AEGIS-POLICY-v1\n") || JCS(profile tanpa field signature)` sebelum evaluator menerima policy. Assert seluruh field termasuk `keyId`, `profileId`, `policyVersion`, `trustMode`, `profileCapabilities`, `allowedOrigins`, dan semua server/tool mappings tercakup; `profile.signature.keyId` harus sama dengan `profile.keyId` dan fingerprint key registry. Unsigned, signature invalid, profile diubah setelah ditandatangani, key revoked, key wrong-role/unpinned, dan keyId mismatch harus menghasilkan DENY dengan reason eksplisit, bukan fallback ke mapping. Setelah validasi, assert `classify(serverId,method,name,verifiedPolicy)` memakai mapping tertanda tangan; target tak dikenal DENY; resources/read, prompts/get, metadata, embedded resources dan error tak tepercaya diklasifikasi sebagai source. Hitung `C_effective = C_profile ∩ C_server` dari ceiling lokal, bukan deklarasi server. Hard-deny path/config/trust-key/.mcp.json/.kiro/settings writes dan host execution tidak dapat dioverride approval. Uji taint/privateDataSeen REQUIRE_APPROVAL, semantic JCS hash, serta PolicyResult lengkap.
- **GREEN:** Implementasikan `verifyPolicyProfile` di `policy.ts`: validasi closed schema, resolve key hanya dari independently trusted operator-role registry, tolak revoked/unknown/wrong-role, cocokkan signature/profile/key IDs, lalu verifikasi Ed25519 domain `AEGIS-POLICY-v1` atas JCS seluruh profile kecuali `signature`. Evaluator hanya menerima profile terverifikasi; invalid/unsigned profile menghasilkan `DENY` dan bounded explicit reason. `classify.ts` gunakan hanya signed server/tool mappings. Lanjutkan evaluasi deny-first: bekukan invocation snapshot, hash RFC 8785 semantic arguments, hitung capability intersection, hard deny sebelum approval, lalu taint/private-data requirement. Tidak ada jalur menerima raw/unverified PolicyProfile sebagai otoritas.

**Invariants:** Trust anchor operator-role independen; exact domain/JCS dan seluruh field selain signature signed; signature.keyId/profile.keyId/trusted fingerprint konsisten; invalid/revoked/wrong-role/unsigned policy DENY; hard deny/ceiling sebelum approval; approval tidak menaikkan capability atau membersihkan taint.

**Adversarial cases:** Signature valid dari key receipt/publisher, key registry disuplai oleh profile, keyId hanya beda kapitalisasi, perubahan satu field capability/mapping/origin/version, signature field diganti, malformed JCS field, protected path dengan separator/case variation, JSON formatting-only change versus semantic edit, serta tainted source-to-sink race.

**Verification:**
```sh
npm test -- tests/unit/08-02.test.ts
npm run typecheck
npx biome check packages/core/src/policy.ts packages/core/src/classify.ts tests/unit/08-02.test.ts
```

#### Execution Unit 08-03 — Scoped approval and atomic nonce use
- **Target Implementation Files:** `packages/host/src/approvals.ts`
- **Target Test File (Write First):** `tests/unit/08-03.test.ts`
- **Dependencies:** 08-02

**TDD Task:**
- **RED:** Dengan StateRepository fake yang mencatat `commitIntent`, fake transaction/CAS audit head, operator identity/confirmation fixture, Ed25519 signer, clock UTC+monotonic, dan frozen invocation, assert token claims lengkap: schemaVersion, principalId, contextId, agentRunId, serverId, approvedAction, targetToolName, canonicalArgumentsSha256, catalogDigest, policyVersion, contextVersion, nonce 32 random bytes, issuedAtUtc, expiresAtUtc, keyId. Tolak signature/domain salah, expired/TTL >60 s, clock rollback, binding/context/catalog/policy/version/hash mismatch, reused nonce, hard-deny atau capability di luar ceiling. Assert token valid hanya divalidasi dan claims disiapkan sebelum commit; jalur dispatch memanggil tepat satu `commitIntent(IntentCommit)` yang mengikat operationId, invocation, expectedContextVersion, nextContext, approvalClaims, PreparedAuditAppend, leaseOwnerId/fence, dan nowUtc. Simulasikan dua transaksi berlomba pada nonce sama dan prepared audit head yang sama: hanya satu commit berhasil. Head seq/publicDigest/privateHmac atau context version yang berubah menghasilkan conflict dan rollback atomik tanpa context/op/event/head/nonce mutation; nonce tidak “dipulihkan” setelah commit sukses lalu dispatch gagal. Pastikan helper standalone `consumeApproval` hanya diuji sebagai helper test-only/non-dispatch dan tidak dipanggil pada dispatch path.
- **GREEN:** Implementasikan token issue/verification di `approvals.ts` untuk trusted console, explicit operator confirmation, escaped exact args, bounded claims dan domain `AEGIS-APPROVAL-v1`; jangan JWT negotiation. Validasi bindings terhadap current context/catalog/policy dan hard-deny/ceiling, freeze invocation canonical snapshot, lalu siapkan `IntentCommit` beserta claims dan `PreparedAuditAppend` trusted-host yang dipasok dependency. Jalur dispatch hanya memanggil `StateRepository.commitIntent`; jangan memanggil `consumeApproval`, save context, append event, atau insert operation secara terpisah. `commitIntent` milik `store.ts` unit 02-02 memverifikasi lease/fence, expected context version, nonce unused dan seluruh claims/invocation, serta CAS audit head, kemudian secara tunggal BEGIN IMMEDIATE/COMMIT mengubah context, nonce, operation INTENT, event/head. Konflik harus rollback semua perubahan dan minta caller menyiapkan ulang head/intent; tidak ada dispatch jika commit gagal. Setelah commit sukses, nonce tidak pernah direstore termasuk saat dispatch timeout/failure. Standalone `consumeApproval` boleh dipakai hanya untuk unit test/non-dispatch helper. Clock rollback memblokir approval.

**Invariants:** `commitIntent` adalah satu-satunya jalur dispatch consume; nonce/context/op/event/head/fence CAS satu transaksi; conflict me-rollback semuanya tanpa konsumsi; setelah commit sukses nonce tidak dikembalikan; helper `consumeApproval` bukan dispatch API; approval tidak melewati hard deny/capability ceiling.

**Adversarial cases:** Dua koneksi memakai nonce yang sama, prepared audit CAS stale seq/public digest/private HMAC, lease fence takeover, context CAS mismatch, klaim token benar tetapi invocation diubah, hard-denied action dengan signature valid, commit sukses diikuti timeout, commit conflict diikuti retry, dan percobaan memanggil helper standalone dari jalur dispatch.

**Verification:**
```sh
npm test -- tests/unit/08-03.test.ts
npm run typecheck
npx biome check packages/host/src/approvals.ts tests/unit/08-03.test.ts
```


<!-- Shard Source: phases-09-12.md -->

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


<!-- Shard Source: phases-13-16.md -->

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


---

# Appendix E — Normative Environment Inventory

Normative environment variable inventory extracted directly from `SYSTEM_ARCHITECTURE.md` §7.3.

```dotenv
# string/path; default ~/.aegis-mcp resolved via OS homedir; LOCAL_PRIVATE
AEGIS_HOME=~/.aegis-mcp
# enum STRICT|REVIEW|TOFU; default REVIEW; PUBLIC_CONFIG; TOFU requires explicit console opt-in
AEGIS_TRUST_MODE=REVIEW
# literal IPv4 loopback only; default 127.0.0.1; PUBLIC_CONFIG
AEGIS_HTTP_HOST=127.0.0.1
# integer 1024..65535; default 4317; PUBLIC_CONFIG
AEGIS_HTTP_PORT=4317
# JSON array of exact allowed browser origins; default []; PUBLIC_CONFIG; absent Origin still needs auth
AEGIS_ALLOWED_ORIGINS=[]
# path relative AEGIS_HOME; default trust/http-token.key; SECRET_LOCATION, not token content
AEGIS_HTTP_TOKEN_FILE=trust/http-token.key
# integer 1024..1048576; default 1048576; PUBLIC_CONFIG, may only lower hard cap
AEGIS_MAX_MESSAGE_BYTES=1048576
# integer 10..100; default 100; PUBLIC_CONFIG, parent-enforced schema deadline
AEGIS_SCHEMA_TIMEOUT_MS=100
# integer 1000..30000; default 30000; PUBLIC_CONFIG, no automatic side-effect retry
AEGIS_UPSTREAM_TIMEOUT_MS=30000
# integer 1024..65535; default 4318; PUBLIC_CONFIG; loopback 127.0.0.1 console only
AEGIS_CONSOLE_PORT=4318
# integer 1..32; default 16; PUBLIC_CONFIG; operator cap for live MCP child processes
AEGIS_MAX_CHILD_PROCESSES=16
# integer 1..128; default 32; PUBLIC_CONFIG; operator cap for concurrent in-flight requests
AEGIS_MAX_INFLIGHT_REQUESTS=32
# integer 16..1024; default 96; PUBLIC_CONFIG; MiB threshold triggering verified archive rotation
AEGIS_ARCHIVE_THRESHOLD_MB=96
# enum AUTO|REQUIRED|DISABLED; default AUTO; PUBLIC_CONFIG; REQUIRED fails closed without OS sandbox
AEGIS_OS_SANDBOX_MODE=AUTO
# enum AUTO|OS_KEYCHAIN|FILE_ACL; default AUTO; PUBLIC_CONFIG; OS keychain sealing preference
AEGIS_KEYCHAIN_BACKEND=AUTO
# optional local/pinned OTLP HTTP JSON endpoint; default empty (disabled); PUBLIC_CONFIG
AEGIS_OTLP_ENDPOINT=
# enum DISABLED|JSONL|SYSLOG|WEBHOOK; default DISABLED; PUBLIC_CONFIG; redacted SIEM sink mode
AEGIS_SIEM_SINK_MODE=DISABLED
```
