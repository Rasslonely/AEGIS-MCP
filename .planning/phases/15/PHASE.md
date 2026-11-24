# Phase 15 — Local Operational Control Plane and Observability

- **Milestone:** M15
- **Execution Unit Count:** 3
- **Status:** planned
- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`
- **Authority:** `SYSTEM_ARCHITECTURE.md`
- **Aggregate Implementation Files (7):** `packages/host/src/control-api.ts`, `packages/host/src/approval-queue.ts`, `apps/console/index.html`, `apps/console/src/main.ts`, `apps/console/src/styles.css`, `packages/host/src/telemetry.ts`, `packages/host/src/siem-sink.ts`
- **Aggregate Test Files (3):** `tests/unit/15-01.test.ts`, `tests/unit/15-02.test.ts`, `tests/unit/15-03.test.ts`

**Masuk:** Phase 14 selesai; containment, keychain, dan arsip storage berjalan stabil. Setiap unit dimulai dengan test khusus dan membuktikan kegagalan RED sebelum implementasi.

**Tujuan:** Menghadirkan Control Plane terautentikasi loopback (`127.0.0.1`), antrean persetujuan operator persisten, Operational Console real-data (`apps/console`) yang terpisah total dari Crucible statis, serta emitter observabilitas OTLP/Prometheus/SIEM berbiaya `$0`.
