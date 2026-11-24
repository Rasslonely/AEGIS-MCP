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
