# Phase 08 — Execution Context and Runtime Governance

- **Milestone:** M08
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (4):** `packages/core/src/context.ts`, `packages/core/src/policy.ts`, `packages/core/src/classify.ts`, `packages/host/src/approvals.ts`
- **Aggregate Test Files (3):** `tests/unit/08-01.test.ts`, `tests/unit/08-02.test.ts`, `tests/unit/08-03.test.ts`

**Tujuan fase:** Buat konteks eksekusi monotonik, evaluasi policy deny-first, serta approval ber-scope dengan konsumsi nonce atomik.

**Exit commands:**
```sh
npm test -- tests/unit/08-01.test.ts tests/unit/08-02.test.ts tests/unit/08-03.test.ts
npm run typecheck
npx biome check packages/core/src/context.ts packages/core/src/policy.ts packages/core/src/classify.ts packages/host/src/approvals.ts
```
