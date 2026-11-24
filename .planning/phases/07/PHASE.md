# Phase 07 — Schema and Unicode Inspection

- **Milestone:** M07
- **Execution Unit Count:** 3
- **Status:** completed
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (5):** `packages/core/src/scan.ts`, `packages/core/src/schema.ts`, `packages/host/src/schema-worker.ts`, `packages/core/src/unicode.ts`, `packages/core/data/confusables.txt`
- **Aggregate Test Files (3):** `tests/unit/07-01.test.ts`, `tests/unit/07-02.test.ts`, `tests/unit/07-03.test.ts`

**Tujuan fase:** Terapkan inspection bounded, validasi schema di worker yang dapat dihentikan, dan deteksi Unicode/diff tanpa memutasi konten.

**Exit commands:**
```sh
npm test -- tests/unit/07-01.test.ts tests/unit/07-02.test.ts tests/unit/07-03.test.ts
npm run typecheck
npx biome check packages/core/src/scan.ts packages/core/src/schema.ts packages/host/src/schema-worker.ts packages/core/src/unicode.ts
```
