# Phase 03 — Canonicalization and Cryptography

- **Milestone:** M03
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (3):** `packages/core/src/canonical.ts`, `packages/core/src/crypto.ts`, `packages/host/src/keys.ts`
- **Aggregate Test Files (3):** `tests/unit/03-01.test.ts`, `tests/unit/03-02.test.ts`, `tests/unit/03-03.test.ts`

Fase ini menyediakan parsing/canonical bytes dan primitives crypto, lalu trust store yang independen. Receipt dan signer demo tidak boleh menanamkan key sebagai trust; seluruh test memakai vector tetap dan dependency/clock/IO yang diinjeksi bila diperlukan.

**Phase exit verification:**
```sh
npm test -- tests/unit/03-01.test.ts
npm test -- tests/unit/03-02.test.ts
npm test -- tests/unit/03-03.test.ts
npm run typecheck
npx biome check packages/core/src/canonical.ts packages/core/src/crypto.ts packages/host/src/keys.ts
```
