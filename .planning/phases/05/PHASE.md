# Phase 05 — Dual-Era Protocol Adapters

- **Milestone:** M05
- **Execution Unit Count:** 3
- **Status:** completed
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (5):** `packages/core/src/wire.ts`, `packages/host/src/sse.ts`, `packages/core/src/modern.ts`, `packages/core/src/mrtr.ts`, `packages/core/src/legacy.ts`
- **Aggregate Test Files (3):** `tests/unit/05-01.test.ts`, `tests/unit/05-02.test.ts`, `tests/unit/05-03.test.ts`

**Tujuan fase:** Sediakan parsing wire, adapter modern/MRTR, dan lifecycle legacy yang dibatasi profile, diuji hanya dengan transport fixtures terinjeksi.

**Exit commands:**
```sh
npm test -- tests/unit/05-01.test.ts tests/unit/05-02.test.ts tests/unit/05-03.test.ts
npm run typecheck
npx biome check packages/core/src/wire.ts packages/host/src/sse.ts packages/core/src/modern.ts packages/core/src/mrtr.ts packages/core/src/legacy.ts
```
