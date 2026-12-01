# GSD Execution Roadmap

> Master milestone and phase checklist for autonomous execution.

- [x] **Phase 01: Contracts and Configuration**
  - [x] `01-01`: Toolchain and reproducible install (`tests/unit/01-01.test.ts`)
  - [x] `01-02`: Quality gates and repository hygiene (`tests/unit/01-02.test.ts`)
  - [x] `01-03`: Shared runtime and artifact contracts (`tests/unit/01-03.test.ts`)

- [x] **Phase 02: Local Persistence and Recovery**
  - [x] `02-01`: SQLite schema and migration (`tests/unit/02-01.test.ts`)
  - [x] `02-02`: Transactional state repository (`tests/unit/02-02.test.ts`)
  - [x] `02-03`: Recovery and single-writer fencing (`tests/unit/02-03.test.ts`)

- [x] **Phase 03: Canonicalization and Cryptography**
  - [x] `03-01`: Bounded canonical JSON parser (`tests/unit/03-01.test.ts`)
  - [x] `03-02`: WebCrypto domain-separated primitives (`tests/unit/03-02.test.ts`)
  - [x] `03-03`: Independent public key trust store (`tests/unit/03-03.test.ts`)

- [x] **Phase 04: Secure Process Bootstrap**
  - [x] `04-01`: Pinned executable and argv validation (`tests/unit/04-01.test.ts`)
  - [x] `04-02`: Child environment minimization (`tests/unit/04-02.test.ts`)
  - [x] `04-03`: Child lifecycle and STDIO framing (`tests/unit/04-03.test.ts`)

- [x] **Phase 05: Dual-Era Protocol Adapters**
  - [x] `05-01`: JSON-RPC and SSE wire decoding (`tests/unit/05-01.test.ts`)
  - [x] `05-02`: Modern metadata headers and MRTR (`tests/unit/05-02.test.ts`)
  - [x] `05-03`: Legacy lifecycle and callback isolation (`tests/unit/05-03.test.ts`)

- [x] **Phase 06: Catalog Integrity and Trust Bootstrap**
  - [x] `06-01`: Canonical catalog and non-destructive projection (`tests/unit/06-01.test.ts`)
  - [x] `06-02`: Authorization-partitioned catalog cache (`tests/unit/06-02.test.ts`)
  - [x] `06-03`: STRICT REVIEW TOFU lock attestation (`tests/unit/06-03.test.ts`)

- [x] **Phase 07: Schema and Unicode Inspection**
  - [x] `07-01`: Bounded AST and credential scanning (`tests/unit/07-01.test.ts`)
  - [x] `07-02`: Killable JSON Schema validation (`tests/unit/07-02.test.ts`)
  - [x] `07-03`: Pinned Unicode confusables and diff (`tests/unit/07-03.test.ts`)

- [x] **Phase 08: Execution Context and Runtime Governance**
  - [x] `08-01`: Monotonic execution contexts (`tests/unit/08-01.test.ts`)
  - [x] `08-02`: Capability ceiling and deny-first policy (`tests/unit/08-02.test.ts`)
  - [x] `08-03`: Scoped approval and atomic nonce use (`tests/unit/08-03.test.ts`)

- [x] **Phase 09: Dual-Tier Forensic Evidence**
  - [x] `09-01`: Redacted forensic events (`tests/unit/09-01.test.ts`)
  - [x] `09-02`: Private HMAC and public digest chains (`tests/unit/09-02.test.ts`)
  - [x] `09-03`: Checkpoint signing and independent verification (`tests/unit/09-03.test.ts`)

- [x] **Phase 10: Host Gateway and CLI Delivery**
  - [x] `10-01`: Audited dispatch orchestration (`tests/unit/10-01.test.ts`)
  - [x] `10-02`: Loopback authenticated HTTP entrypoint (`tests/unit/10-02.test.ts`)
  - [x] `10-03`: Proxy review approval and verify CLI (`tests/unit/10-03.test.ts`)

- [x] **Phase 11: Adversarial Demonstration and Kiro**
  - [x] `11-01`: Canary-only adversarial fixture server (`tests/unit/11-01.test.ts`)
  - [x] `11-02`: Reproducible paired benchmark harness (`tests/unit/11-02.test.ts`)
  - [x] `11-03`: Kiro EARS policy and hook integration (`tests/unit/11-03.test.ts`)

- [x] **Phase 12: Browser Crucible and Release Gates**
  - [x] `12-01`: Browser-only worker and RPC bridge (`tests/unit/12-01.test.ts`)
  - [x] `12-02`: Accessible Crucible editor and verifier (`tests/unit/12-02.test.ts`)
  - [x] `12-03`: Static deployment environment and CI (`tests/e2e/12-03.test.ts`)

- [x] **Phase 13: Multi-Runtime Bootstrap and Real Remote MCP Auth**
  - [x] `13-01`: Multi-runtime launch grammars and OCI digest pinning (`tests/unit/13-01.test.ts`)
  - [x] `13-02`: Real remote Streamable HTTP client and TLS pinning (`tests/unit/13-02.test.ts`)
  - [x] `13-03`: OAuth 2.1 PKCE issuer validation and token vault (`tests/unit/13-03.test.ts`)

- [x] **Phase 14: OS Containment, Keychain, and Storage Lifecycle**
  - [x] `14-01`: OS process containment and descendant cleanup (`tests/unit/14-01.test.ts`)
  - [x] `14-02`: OS keychain sealing and zero-downtime key rotation (`tests/unit/14-02.test.ts`)
  - [x] `14-03`: Automated storage rotation archival and backup (`tests/unit/14-03.test.ts`)

- [x] **Phase 15: Local Operational Control Plane and Observability**
  - [x] `15-01`: Authenticated loopback control API and approval queue (`tests/unit/15-01.test.ts`)
  - [x] `15-02`: Real-data operational console UI (`tests/unit/15-02.test.ts`)
  - [x] `15-03`: OpenTelemetry OTLP metrics and SIEM sink (`tests/unit/15-03.test.ts`)

- [x] **Phase 16: Real-World MCP Interop, OS Service, and Signed Release**
  - [x] `16-01`: Real-world MCP server interop and conformance harness (`tests/unit/16-01.test.ts`)
  - [x] `16-02`: OS service daemonization and ops CLI subcommands (`tests/unit/16-02.test.ts`)
  - [x] `16-03`: Signed release pipeline SBOM and real-data soak E2E (`tests/e2e/16-03.test.ts`)

- [x] **Phase 17: Repo Hygiene Fixes & Kiroween Motion Graphics Demo Pipeline**
  - [x] `17-01`: Deterministic `06-03.test.ts` base64url test & Biome lint/a11y hygiene (`tests/unit/06-03.test.ts`, `apps/crucible/index.html`)
  - [x] `17-02`: Kiroween demo `BEAT_SHEET.md`, isolated Remotion scaffold, `theme.ts` & deterministic WAV SFX kit (`videos/aegis-kiroween/`)
  - [x] `17-03`: Reusable `MotionKit.tsx` primitives & Scenes 01–03 (`videos/aegis-kiroween/src/`)
  - [x] `17-04`: Scenes 04–06, `Root.tsx` composition & 6-frame `remotion still` visual QA (`videos/aegis-kiroween/src/`)
