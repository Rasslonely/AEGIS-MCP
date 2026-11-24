# Phase 13 — Multi-Runtime Bootstrap and Real Remote MCP Auth

- **Milestone:** M13
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (6):** `packages/host/src/runtimes.ts`, `packages/host/src/oci-pin.ts`, `packages/host/src/upstream-http.ts`, `packages/host/src/tls-pin.ts`, `packages/host/src/oauth-client.ts`, `packages/host/src/token-vault.ts`
- **Aggregate Test Files (3):** `tests/unit/13-01.test.ts`, `tests/unit/13-02.test.ts`, `tests/unit/13-03.test.ts`

**Masuk:** Phase 12 selesai; kernel keamanan inti, adapter protokol dua era, dan laboratorium Crucible telah terverifikasi. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Memperluas bootstrap lokal di luar `node`-only menjadi multi-runtime (`python`/venv, OCI/Docker digest-pinned, native ELF/PE), menghadirkan klien remote Streamable HTTP nyata dengan custom CA/SPKI/mTLS pinning, serta OAuth 2.1 PKCE + local encrypted token vault berbiaya `$0`.
