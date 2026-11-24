# Phase 12 — Browser Crucible and Release Gates

- **Milestone:** M12
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (8):** `apps/crucible/src/worker.ts`, `apps/crucible/src/bridge.ts`, `apps/crucible/index.html`, `apps/crucible/src/main.ts`, `apps/crucible/src/styles.css`, `.env.example`, `vercel.json`, `.github/workflows/quality.yml`
- **Aggregate Test Files (3):** `tests/unit/12-01.test.ts`, `tests/unit/12-02.test.ts`, `tests/e2e/12-03.test.ts`

**Masuk:** Phase 11 selesai; fixture/benchmark memiliki provenance yang dapat dibuktikan dan interface Kiro telah ditetapkan.

**Tujuan:** Permukaan browser tidak memperoleh otoritas host, hanya menampilkan teks aman, memverifikasi receipt secara independen, dan memakai release configuration/CI yang sesuai inventaris runtime.
