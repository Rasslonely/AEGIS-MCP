# Phase 02 — Local Persistence and Recovery

- **Milestone:** M02
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (4):** `packages/host/src/schema.sql`, `packages/host/src/migrate.ts`, `packages/host/src/store.ts`, `packages/host/src/recovery.ts`
- **Aggregate Test Files (3):** `tests/unit/02-01.test.ts`, `tests/unit/02-02.test.ts`, `tests/unit/02-03.test.ts`

Fase ini membangun schema SQLite native, repository transaksional, dan pemulihan mirror sebelum dispatch. Gunakan Node 24 `node:sqlite` DatabaseSync; jangan mengganti database atau mengasumsikan side effect exactly-once. Gerbang build penuh tetap menunggu entrypoints aplikasi.

**Phase exit verification:**
```sh
npm test -- tests/unit/02-01.test.ts
npm test -- tests/unit/02-02.test.ts
npm test -- tests/unit/02-03.test.ts
npm run typecheck
npx biome check packages/host/src/migrate.ts packages/host/src/store.ts packages/host/src/recovery.ts
```
