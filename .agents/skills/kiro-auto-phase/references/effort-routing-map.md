# AEGIS-MCP Hybrid Effort Routing & 4,000-Credit Budget Map

**Locked Model:** `claude-sonnet-5.5` (`1.3x` credit multiplier, `1M` context window)  
**Override Precedence:** Explicit user override (e.g., `"use effort high"` or `"use effort medium"`) ALWAYS overrides the table below.  
**Remediation Escalation:** If any `medium` slice fails Gate G2/G3 on attempt 1, automatically escalate the remediation run to `--effort high`.

---

## 1. Credit Pool Economics (`$0` Infra / `4,000` Staged Kiro Credits)

| Parameter                                | Value                        | Enforcement                                                                                          |
| :--------------------------------------- | :--------------------------- | :--------------------------------------------------------------------------------------------------- |
| Operational & Infra Cost (Target 1)      | **`$0.00`**                  | Pure local workstation runtime (`node:sqlite`, OS keychain/sandbox, loopback UI, local SBOM/signing) |
| Total Hackathon Credit Pool              | `4000`                       | Hackathon Kiro CLI allowance                                                                         |
| Stage A Spend (Phases 01–12 / 36 Slices) | `<= 2800`                    | Keeps `30%` (`1200` credits) reserve for Phase 12 polish & `11-03` live Kiro hook tests              |
| Stage B Spend (Phases 13–16 / 12 Slices) | Staged reserve / next window | Production hardening run after Stage A gate or operator-approved credit pool                         |
| Per-Slice Anomaly Cap                    | `65.0` credits               | `run_kiro_slice.ps1` exits `13` (`CIRCUIT_BREAKER_CREDIT_CAP`) -> pause + `ask_question`             |
| Cumulative Hard Pause Cap                | `3400.0` credits             | `run_kiro_slice.ps1` exits `13` (`CIRCUIT_BREAKER_CREDIT_CAP`) -> pause + `ask_question`             |
| Telemetry Source                         | `stderr` (`▸ Credits: X.XX`) | Recorded per invocation in `.kiro-runner/credits.jsonl`                                              |

---

## 2. Per-Slice Effort Assignment (`37 high` / `11 medium` = `48 slices`)

### Phase 01: Contracts and Configuration

| Slice   | Title                                                                                     |  Effort  | Rationale                                                                              |
| :------ | :---------------------------------------------------------------------------------------- | :------: | :------------------------------------------------------------------------------------- |
| `01-01` | Toolchain and reproducible install (`package.json`, `package-lock.json`, `tsconfig.json`) | `medium` | Toolchain/package configuration                                                        |
| `01-02` | Quality gates and repository hygiene (`biome.json`, `vitest.config.ts`, `.gitignore`)     | `medium` | Lint, Vitest config, and `.gitignore` setup                                            |
| `01-03` | Shared runtime and artifact contracts (`contracts.ts`, `artifacts.ts`)                    | `medium` | Direct type/schema translation from §3.1/§6.1 (auto-escalate to `high` on remediation) |

### Phase 02: Local Persistence and Recovery

| Slice   | Title                                                    |  Effort  | Rationale                                                |
| :------ | :------------------------------------------------------- | :------: | :------------------------------------------------------- |
| `02-01` | SQLite schema and migration (`schema.sql`, `migrate.ts`) | `medium` | Direct DDL §4.1 translation + transactional v1 migration |
| `02-02` | Transactional state repository (`store.ts`)              |  `high`  | Atomic CAS audit append + intent commit invariants       |
| `02-03` | Recovery and single-writer fencing (`recovery.ts`)       |  `high`  | Crash recovery & writer lease fencing invariants         |

### Phase 03: Canonicalization and Cryptography

| Slice   | Title                                               | Effort | Rationale                                                                 |
| :------ | :-------------------------------------------------- | :----: | :------------------------------------------------------------------------ |
| `03-01` | Bounded canonical JSON parser (`canonical.ts`)      | `high` | RFC 8785 JCS, duplicate-key rejection, UTF-16 surrogates, depth/byte caps |
| `03-02` | WebCrypto domain-separated primitives (`crypto.ts`) | `high` | Ed25519/HMAC domain separation & constant-time checks                     |
| `03-03` | Independent public key trust store (`keys.ts`)      | `high` | Pinned SPKI trust store, key rotation & revocation safety                 |

### Phase 04: Secure Process Bootstrap

| Slice   | Title                                                                       | Effort | Rationale                                                      |
| :------ | :-------------------------------------------------------------------------- | :----: | :------------------------------------------------------------- |
| `04-01` | Pinned executable and argv validation (`bootstrap.ts`, `launch-profile.ts`) | `high` | Digest pinning, absolute path & strict argv grammar            |
| `04-02` | Child environment minimization (`environment.ts`)                           | `high` | Env allowlist & credential isolation boundaries                |
| `04-03` | Child lifecycle and STDIO framing (`process.ts`)                            | `high` | NDJSON framing, shutdown grace, force-kill & orphan prevention |

### Phase 05: Dual-Era Protocol Adapters

| Slice   | Title                                                     | Effort | Rationale                                                                 |
| :------ | :-------------------------------------------------------- | :----: | :------------------------------------------------------------------------ |
| `05-01` | JSON-RPC and SSE wire decoding (`wire.ts`, `sse.ts`)      | `high` | Streaming parser bounds & JSON-RPC error semantics                        |
| `05-02` | Modern metadata headers and MRTR (`modern.ts`, `mrtr.ts`) | `high` | `2026-07-28` header matching, `-32020`, opaque `requestState` & MRTR loop |
| `05-03` | Legacy lifecycle and callback isolation (`legacy.ts`)     | `high` | `2025-11-25` optional session lifecycle & callback isolation              |

### Phase 06: Catalog Integrity and Trust Bootstrap

| Slice   | Title                                                            | Effort | Rationale                                                  |
| :------ | :--------------------------------------------------------------- | :----: | :--------------------------------------------------------- |
| `06-01` | Canonical catalog and non-destructive projection (`manifest.ts`) | `high` | Multi-page aggregation bounds & lossless projection        |
| `06-02` | Authorization-partitioned catalog cache (`cache.ts`)             | `high` | Principal HMAC cache partitioning & MRTR non-cacheability  |
| `06-03` | STRICT REVIEW TOFU lock attestation (`lockfile.ts`)              | `high` | Trust-mode state transitions & digest mismatch fail-closed |

### Phase 07: Schema and Unicode Inspection

| Slice   | Title                                                                 | Effort | Rationale                                                    |
| :------ | :-------------------------------------------------------------------- | :----: | :----------------------------------------------------------- |
| `07-01` | Bounded AST and credential scanning (`scan.ts`)                       | `high` | Untrusted metadata/prompt injection & secret pattern scanner |
| `07-02` | Killable JSON Schema validation (`schema.ts`, `schema-worker.ts`)     | `high` | Worker thread isolation & hard timeout termination           |
| `07-03` | Pinned Unicode confusables and diff (`unicode.ts`, `confusables.txt`) | `high` | TR39 confusable detection without destructive normalization  |

### Phase 08: Execution Context and Runtime Governance

| Slice   | Title                                                                 | Effort | Rationale                                                   |
| :------ | :-------------------------------------------------------------------- | :----: | :---------------------------------------------------------- |
| `08-01` | Monotonic execution contexts (`context.ts`)                           | `high` | Monotonic taint propagation (never auto-cleared)            |
| `08-02` | Capability ceiling and deny-first policy (`policy.ts`, `classify.ts`) | `high` | Deny-first capability evaluation & risk classification      |
| `08-03` | Scoped approval and atomic nonce use (`approvals.ts`)                 | `high` | Single-use nonce consumption & canonical-arg digest binding |

### Phase 09: Dual-Tier Forensic Evidence

| Slice   | Title                                                                         | Effort | Rationale                                                 |
| :------ | :---------------------------------------------------------------------------- | :----: | :-------------------------------------------------------- |
| `09-01` | Redacted forensic events (`events.ts`)                                        | `high` | Secret redaction before persistence/receipt emission      |
| `09-02` | Private HMAC and public digest chains (`audit.ts`)                            | `high` | Dual-chain raw-byte hashing & fail-closed size caps       |
| `09-03` | Checkpoint signing and independent verification (`receipt.ts`, `verifier.ts`) | `high` | Ed25519 checkpoint signing & offline receipt verification |

### Phase 10: Host Gateway and CLI Delivery

| Slice   | Title                                              |  Effort  | Rationale                                                                             |
| :------ | :------------------------------------------------- | :------: | :------------------------------------------------------------------------------------ |
| `10-01` | Audited dispatch orchestration (`gateway.ts`)      |  `high`  | End-to-end single multiplexing proxy governance                                       |
| `10-02` | Loopback authenticated HTTP entrypoint (`http.ts`) |  `high`  | Host/Origin allowlist, 256-bit bearer auth, rate limit & circuit breaker              |
| `10-03` | Proxy review approval and verify CLI (`cli.ts`)    | `medium` | CLI command dispatch & `hook-gate` framing (escalate to `high` if remediation needed) |

### Phase 11: Adversarial Demonstration and Kiro

| Slice   | Title                                                                                                                                    |  Effort  | Rationale                                                  |
| :------ | :--------------------------------------------------------------------------------------------------------------------------------------- | :------: | :--------------------------------------------------------- |
| `11-01` | Canary-only adversarial fixture server (`server.ts`, `scenarios.json`)                                                                   | `medium` | Synthetic fixture & deterministic scenario definitions     |
| `11-02` | Reproducible paired benchmark harness (`run.ts`)                                                                                         | `medium` | Paired warmup/iteration runner & quantile metrics          |
| `11-03` | Kiro EARS policy and hook integration (`.kiro/specs/requirements.md`, `.kiro/steering/security-invariants.md`, `.kiro/hooks/aegis.json`) |  `high`  | Live Kiro CLI hook verification & Kiroween compliance core |

### Phase 12: Browser Crucible and Release Gates

| Slice   | Title                                                                               |  Effort  | Rationale                                                                                                    |
| :------ | :---------------------------------------------------------------------------------- | :------: | :----------------------------------------------------------------------------------------------------------- |
| `12-01` | Browser-only worker and RPC bridge (`worker.ts`, `bridge.ts`)                       |  `high`  | Browser-only CSP worker isolation, `parseBounded` & stale-ID guard (via `kiro-cli`)                          |
| `12-02` | Accessible Crucible editor and verifier (`index.html`, `main.ts`, `styles.css`)     |  `high`  | Accessible UI, XSS-safe rendering, responsive layout & reduced motion (via `kiro-cli` + `ui-craft-floor.md`) |
| `12-03` | Static deployment environment and CI (`.env.example`, `vercel.json`, `quality.yml`) | `medium` | Static CSP headers, env inventory & GitHub Actions CI (via `kiro-cli`)                                       |

### Phase 13: Multi-Runtime Bootstrap and Real Remote MCP Auth

| Slice   | Title                                                                                  | Effort | Rationale                                                                              |
| :------ | :------------------------------------------------------------------------------------- | :----: | :------------------------------------------------------------------------------------- |
| `13-01` | Multi-runtime launch grammars and OCI digest pinning (`runtimes.ts`, `oci-pin.ts`)     | `high` | Python venv/lockfile, immutable `@sha256:` OCI pinning & native binary launch grammars |
| `13-02` | Real remote Streamable HTTP client and TLS pinning (`upstream-http.ts`, `tls-pin.ts`)  | `high` | Custom CA/SPKI pinning, optional mTLS, anti-redirect/cookie & bounded SSE              |
| `13-03` | OAuth 2.1 PKCE issuer validation and token vault (`oauth-client.ts`, `token-vault.ts`) | `high` | PKCE `S256`, RFC 9207 `iss` validation, single-flight refresh & AES-256-GCM vault      |

### Phase 14: OS Containment, Keychain, and Storage Lifecycle

| Slice   | Title                                                                                 | Effort | Rationale                                                                                 |
| :------ | :------------------------------------------------------------------------------------ | :----: | :---------------------------------------------------------------------------------------- |
| `14-01` | OS process containment and descendant cleanup (`os-sandbox.ts`, `process-tree.ts`)    | `high` | Windows Job Object / Linux `bwrap` honest capability reporting & process-tree termination |
| `14-02` | OS keychain sealing and zero-downtime key rotation (`keychain.ts`, `key-rotation.ts`) | `high` | Native OS Keychain sealing, fail-closed backend & atomic rollover checkpointing           |
| `14-03` | Automated storage rotation archival and backup (`storage-lifecycle.ts`, `backup.ts`)  | `high` | Verified gzip+Ed25519 archival rotation & `VACUUM INTO` hot backup/restore                |

### Phase 15: Local Operational Control Plane and Observability

| Slice   | Title                                                                                         |  Effort  | Rationale                                                                                                          |
| :------ | :-------------------------------------------------------------------------------------------- | :------: | :----------------------------------------------------------------------------------------------------------------- |
| `15-01` | Authenticated loopback control API and approval queue (`control-api.ts`, `approval-queue.ts`) |  `high`  | Loopback `127.0.0.1` bearer+CSRF API, SSE stream & atomic CAS approval queue                                       |
| `15-02` | Real-data operational console UI (`index.html`, `main.ts`, `styles.css`)                      |  `high`  | Live XSS-safe console (`apps/console`), real catalog diffs & approval inbox (via `kiro-cli` + `ui-craft-floor.md`) |
| `15-03` | OpenTelemetry OTLP metrics and SIEM sink (`telemetry.ts`, `siem-sink.ts`)                     | `medium` | Prometheus `/metrics`, OTLP JSON spans & non-blocking redacted SIEM adapters                                       |

### Phase 16: Real-World MCP Interop, OS Service, and Signed Release

| Slice   | Title                                                                                                       |  Effort  | Rationale                                                                            |
| :------ | :---------------------------------------------------------------------------------------------------------- | :------: | :----------------------------------------------------------------------------------- |
| `16-01` | Real-world MCP server interop and conformance harness (`real-mcp-harness.ts`, `conformance.ts`)             |  `high`  | Live local Node/HTTPS+OAuth2 MCP proxy integration & real client config verification |
| `16-02` | OS service daemonization and ops CLI subcommands (`service-manager.ts`, `ops-cli.ts`)                       | `medium` | `systemd`/Windows Task/`launchd` templates & production `ops-cli` commands           |
| `16-03` | Signed release pipeline SBOM and real-data soak E2E (`build-release.js`, `generate-sbom.js`, `release.yml`) | `medium` | CycloneDX SBOM, Ed25519 release signing, CI workflow & Playwright soak E2E           |
