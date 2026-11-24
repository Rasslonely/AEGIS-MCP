# Phase 16 — Real-World MCP Interop, OS Service, and Signed Release

- **Milestone:** M16
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (7):** `packages/interop/src/real-mcp-harness.ts`, `packages/interop/src/conformance.ts`, `packages/host/src/service-manager.ts`, `packages/host/src/ops-cli.ts`, `scripts/build-release.js`, `scripts/generate-sbom.js`, `.github/workflows/release.yml`
- **Aggregate Test Files (3):** `tests/unit/16-01.test.ts`, `tests/unit/16-02.test.ts`, `tests/e2e/16-03.test.ts`

**Masuk:** Phase 15 selesai; seluruh subsistem host, kontrol real-time, dan observabilitas siap. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Menguji AEGIS secara langsung di depan MCP server nyata lintas protokol/runtime (bukan hanya stub), menyediakan template OS service daemon + ops CLI produksi, dan mengunci rantai rilis bertanda tangan Ed25519 + CycloneDX SBOM + soak test E2E real-data.
