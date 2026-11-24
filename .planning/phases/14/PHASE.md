# Phase 14 — OS Containment, Keychain, and Storage Lifecycle

- **Milestone:** M14
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (6):** `packages/host/src/os-sandbox.ts`, `packages/host/src/process-tree.ts`, `packages/host/src/keychain.ts`, `packages/host/src/key-rotation.ts`, `packages/host/src/storage-lifecycle.ts`, `packages/host/src/backup.ts`
- **Aggregate Test Files (3):** `tests/unit/14-01.test.ts`, `tests/unit/14-02.test.ts`, `tests/unit/14-03.test.ts`

**Masuk:** Phase 13 selesai; multi-runtime launch dan token vault tersedia. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Memberikan isolasi proses tingkat OS secara jujur, enkripsi/penyegelan kunci via OS Keychain native + rotasi kunci tanpa memutus riwayat audit, serta rotasi arsip otomatis + backup panas `VACUUM INTO` agar gateway tidak pernah mati membeku di batas 128 MiB.
