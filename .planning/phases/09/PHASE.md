# Phase 09 — Dual-Tier Forensic Evidence

- **Milestone:** M09
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (4):** `packages/core/src/events.ts`, `packages/host/src/audit.ts`, `packages/host/src/receipt.ts`, `packages/core/src/verifier.ts`
- **Aggregate Test Files (3):** `tests/unit/09-01.test.ts`, `tests/unit/09-02.test.ts`, `tests/unit/09-03.test.ts`

**Masuk:** 08-03 selesai; state audit persisten siap diverifikasi. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Mencatat event yang sudah disunting melalui dua rantai terpisah, menandatangani hanya checkpoint prefix penuh, serta memercayai SPKI yang dipatok secara independen. Receipt lama yang valid tidak membuktikan freshness.
