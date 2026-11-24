# Phase 01 — Contracts and Configuration

- **Milestone:** M01
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (8):** `package.json`, `package-lock.json`, `tsconfig.json`, `biome.json`, `vitest.config.ts`, `.gitignore`, `packages/core/src/contracts.ts`, `packages/core/src/artifacts.ts`
- **Aggregate Test Files (3):** `tests/unit/01-01.test.ts`, `tests/unit/01-02.test.ts`, `tests/unit/01-03.test.ts`

Fase ini mengunci toolchain Node/TypeScript, quality gates, dan SSOT contracts sebelum host persistence maupun runtime dibuat. Unit 01-01 memasang Vitest sebelum assertion RED; pengujian unit tetap bisa dijalankan tanpa entrypoint aplikasi. Jangan menjalankan build aplikasi sebagai gate fase ini karena entrypoint belum ada.

**Phase exit verification:**
```sh
npm test -- tests/unit/01-01.test.ts
npm test -- tests/unit/01-02.test.ts
npm test -- tests/unit/01-03.test.ts
npm run typecheck
npx biome check package.json tsconfig.json biome.json vitest.config.ts packages/core/src/contracts.ts packages/core/src/artifacts.ts
```
