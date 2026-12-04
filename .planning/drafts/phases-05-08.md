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
