<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aegis-mcp-lockup-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/aegis-mcp-lockup-light.svg" />
  <img alt="AEGIS-MCP Protocol Lattice Lockup" src="docs/assets/aegis-mcp-lockup-light.svg" width="460" />
</picture>

**Zero-Trust Dual-Era MCP Governance Proxy, Monotonic Taint Engine & Offline Cryptographic Verifier**

[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=flat-square)](LICENSE)
[![Unit Tests](https://img.shields.io/badge/Vitest-2%2C948%20passed%20(47%20files)-10B981?style=flat-square)](#verification--benchmarks)
[![Kiroween 2026](https://img.shields.io/badge/Kiroween%202026-Frankenstein-7C3AED?style=flat-square)](#kiroween-2026--how-kiro-was-used)
[![MCP Revisions](https://img.shields.io/badge/MCP-2026--07--28%20%26%202025--11--25-0284C7?style=flat-square)](#architecture-overview)
[![Boundary](https://img.shields.io/badge/Boundary-Zero%20Cloud%20Exfil-0F172A?style=flat-square)](#architecture-overview)
[![Node.js](https://img.shields.io/badge/Node.js-24%2B-339933?style=flat-square)](package.json)

[Architecture](#architecture-overview) · [Lethal Trifecta Sequence](#lethal-trifecta-defense--1-shot-nonce-flow) · [Forensic Dataflow](#dual-tier-forensic-audit--offline-verification) · [Quick Start](#quick-start) · [CLI & Config](#cli--environment-reference) · [How Kiro Was Used](#kiroween-2026--how-kiro-was-used)

</div>

---

## Why AEGIS-MCP?

Model Context Protocol (`MCP`) servers turn agent tool descriptions, arguments, and responses into an active execution plane. When an AI coding assistant combines three primitives — **private workspace/SSH data access**, **untrusted external content ingestion**, and an **outbound network/communication sink** (_the Lethal Trifecta_) — prompt injection or catalog tampering can silently exfiltrate secrets.

Common supply-chain failure modes happen below the prompt layer:
- **Shell & environment injection** at MCP STDIO spawn time.
- **Unicode rug-pulls** using Cyrillic homoglyphs (such as `U+0430` `'а'` disguised as Latin `U+0061` `'a'`) and invisible zero-width characters (`ZWSP`).
- **Silent catalog drift** when an upstream server mutates `tools/list` schemas after operator review.
- **Tainted-context replay** where unverified human approvals get reused across mutated arguments.

**AEGIS-MCP** interposes a deterministic, zero-trust local proxy (`127.0.0.1`) between MCP hosts (including Kiro via `.kiro/hooks/aegis.json`) and local/remote MCP servers—keeping credentials and forensic logs strictly local with zero cloud exfiltration. Tool annotations are treated strictly as hints; authorization comes **only** from an Ed25519-signed `PolicyProfile` enforced by Five Glass-Box Gates.

---

## Architecture Overview

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/aegis-system-architecture-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/diagrams/aegis-system-architecture-light.png" />
  <img alt="AEGIS-MCP System Architecture Diagram (Archify)" src="docs/diagrams/aegis-system-architecture-light.png" width="100%" />
</picture>
</div>

**Five Glass-Box Gates on a Single Loopback Proxy:**
1. **Safe Bootstrap & OS Containment (`packages/host/src/bootstrap.ts`, `os-sandbox.ts`, `oci-pin.ts`):** Spawns pinned STDIO binaries directly with `shell: false`, strips host secrets via minimal child environments, verifies OCI digests, and terminates descendant process trees cleanly.
2. **Dual-Era Protocol Parity (`packages/core/src/modern.ts`, `legacy.ts`, `mrtr.ts`, `packages/host/src/http.ts`):** Enforces `2026-07-28` Streamable HTTP header binding (`Mcp-Method` / `Mcp-Name` matching JSON-RPC payload and closed `Origin` allowlists) alongside `2025-11-25` legacy session isolation.
3. **Catalog Attestation & Killable Schema/Unicode Worker (`packages/core/src/manifest.ts`, `unicode.ts`, `packages/host/src/schema-worker.ts`):** Canonicalizes tool catalogs with RFC 8785 (`JCS`) + SHA-256 against `mcp-lock.json`, blocks external `$ref` fetches and >16 nesting depth in a killable worker, and surfaces UTR #39 homoglyph/ZWSP diffs.
4. **Monotonic Taint Lattice & 1-Shot Nonce Policy (`packages/core/src/context.ts`, `policy.ts`, `packages/host/src/approvals.ts`):** Any untrusted read permanently transitions context state to `TAINTED_EXTERNAL`; sink calls fail closed (`JSON-RPC -32003`) unless authorized by an argument-SHA-256-bound, single-use SQLite approval nonce.
5. **Dual-Tier Forensic Ledger & Keychain (`packages/host/src/audit.ts`, `store.ts`, `keychain.ts`, `receipt.ts`):** Separates internal host HMAC-SHA256 integrity chains from portable public digest chains signed with Ed25519 (`aegis-receipt.json`) inside SQLite WAL + crash-mirror storage.

---

## Lethal Trifecta Defense & 1-Shot Nonce Flow

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/aegis-taint-approval-sequence-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/diagrams/aegis-taint-approval-sequence-light.png" />
  <img alt="AEGIS-MCP Lethal Trifecta and 1-Shot Nonce Sequence Diagram (Archify)" src="docs/diagrams/aegis-taint-approval-sequence-light.png" width="100%" />
</picture>
</div>

Reading any tool classified as `UNTRUSTED_CONTENT_SOURCE` locks the active `AgentExecutionContext` into `TAINTED_EXTERNAL` (monotonic version increment — never cleared in-run). Any subsequent attempt to invoke an `EXTERNAL_COMMUNICATION_SINK` or `PRIVATE_DATA_ACCESS` tool is rejected with `-32003` until an operator reviews the escaped arguments and issues a `ScopedApprovalToken` bound to `agentRunId`, action, canonical `SHA-256(arguments)`, nonce, and expiry. SQLite consumes `used_at_utc` atomically on dispatch so replaying the token fails immediately with `NONCE_CONSUMED`.

---

## Dual-Tier Forensic Audit & Offline Verification

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/aegis-forensic-dataflow-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/diagrams/aegis-forensic-dataflow-light.png" />
  <img alt="AEGIS-MCP Dual-Tier Forensic Audit Dataflow Diagram (Archify)" src="docs/diagrams/aegis-forensic-dataflow-light.png" width="100%" />
</picture>
</div>

Security decisions flow through secret redaction and RFC 8785 canonicalization (`packages/core/src/events.ts`, `canonical.ts`) into two intentionally separated cryptographic tiers (`REQ-AUD-06`):
- **Private Host Integrity Tier:** HMAC-SHA256 chain sealed in local SQLite (`state.sqlite` WAL) + mirror JSONL + optional local OTLP/SIEM sinks (`packages/host/src/telemetry.ts`, `siem-sink.ts`). Secret keys stay on the host.
- **Public Receipt Attestation Tier:** Canonical public chain `d_i = SHA256(d_(i-1) || JCS(e_i))` signed by Ed25519 into `aegis-receipt.json`. External reviewers validate receipts completely offline using either `aegis-mcp-proxy verify` or the **Offline Browser Crucible** (`apps/crucible`, strict `Content-Security-Policy` with `connect-src 'none'`).

---

## Quick Start

### Prerequisites

- **Node.js `24+`** and **`npm 11.13.0`** (uses built-in `node:sqlite`, `node:crypto`, WebCrypto Ed25519)
- **Self-contained local security boundary:** zero external SaaS collectors, zero third-party telemetry, and zero cloud database dependencies

### Install, Build & Run All Tests

```bash
# 1. Install exact lockfile dependencies
npm ci

# 2. Build the host proxy CLI, Offline Browser Crucible, and Ops Console
npm run build:all

# 3. Verify lint, strict TypeScript, and the full 2,948-test Vitest suite
npm run typecheck
npm test

# 4. Run the paired synthetic exfiltration benchmark
npm run bench
```

### Operator Workflow (Local Workstation Proxy)

```bash
# 1. Initialize operator, receipt, and approval Ed25519 keys + SQLite WAL under ~/.aegis-mcp
#    (Optional: set AEGIS_KEYCHAIN_BACKEND=OS_KEYCHAIN to seal operator/approval keys with DPAPI / Keychain / secret-tool)
node dist/packages/host/src/cli.js init

# 2. Register & Ed25519-sign each pinned STDIO upstream server (computes Node, script, & lockfile SHA-256)
#    On Windows, place upstream servers inside an owner-only folder (directories writable by BUILTIN\Users fail closed with UNTRUSTED_WRITABLE):
#      icacls "C:\Users\%USERNAME%\aegis-upstreams" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"
node dist/packages/host/src/register-upstream.js --server-id fs --entrypoint C:/Users/<you>/aegis-upstreams/server.js --cwd C:/Users/<you>/aegis-upstreams

# 3. Inspect a captured catalog for schema depth limits, UTR #39 homoglyphs & ZWSP against a signed PolicyProfile
node dist/packages/host/src/cli.js review --catalog catalog-snapshot.json --profile reviewed-profile.json

# 4. Run the local STDIO multiplexing proxy or loopback Streamable HTTP gateway (127.0.0.1:4317)
node dist/packages/host/src/cli.js proxy --profile reviewed-profile.json
# or HTTP mode (supports initialize, ping, tools/list, server/discover, tools/call, resources/read, prompts/get):
node dist/packages/host/src/cli.js serve --profile reviewed-profile.json

# 5. When a tainted sink call is blocked (-32003), AEGIS writes a ready-to-review request in ~/.aegis-mcp/approvals/pending-*.request.json.
#    Approve interactively (retrying the exact blocked MCP call consumes the 1-shot nonce automatically), or open the Ops Console:
node dist/packages/host/src/cli.js approve --request ~/.aegis-mcp/approvals/pending-<hash>.request.json
node dist/packages/host/src/cli.js console

# 6. Export signed public evidence & verify offline against the pinned RECEIPT public key
#    (accepts either raw unpadded base64url SPKI from ~/.aegis-mcp/trust/public-keys.json or a PEM -----BEGIN PUBLIC KEY----- file)
node dist/packages/host/src/cli.js export --log 00000000-0000-7000-8000-000000000001 --out aegis-receipt.json
node dist/packages/host/src/cli.js verify --receipt aegis-receipt.json --key receipt.spki
```

> **Note:** You can open the built Offline Browser Crucible (`dist/crucible/index.html`) in any modern browser or serve `dist/crucible/` statically (`vercel.json` is preconfigured with `default-src 'none'; connect-src 'none'`). Drop `aegis-receipt.json` + pinned public key to recompute every SHA-256 link and verify the Ed25519 checkpoint in a sandboxed Web Worker.

### Security Model & Privilege Boundaries

- **Single-OS-Account Threat Coverage:** Stops prompt injection exfiltration (`TAINTED_EXTERNAL` -> sink block), malicious catalog drift, shell/environment injection at STDIO spawn time, and cross-argument approval replay. Private keys and SQLite WAL state are guarded by OS owner-only ACLs (`0700`/`0600` POSIX, single-owner DACL via `icacls` on Windows) or opt-in OS keychain encryption (`AEGIS_KEYCHAIN_BACKEND=OS_KEYCHAIN`).
- **Same-Account Key Isolation Limit:** On a shared single-user workstation where an untrusted agent executes as the _same_ OS user who ran `init`, OS ACLs cannot block sibling same-UID reads of local files (`trust/operator.pkcs8`). For hardware- or OS-principal-isolated key custody against a same-UID compromise, run operator signing (`init`, `register-upstream`, `approve`) under a dedicated administrative OS account or seal role keys with OS keychain custody (`AEGIS_KEYCHAIN_BACKEND=OS_KEYCHAIN`).

---

## CLI & Environment Reference

### Core Proxy Subcommands (`packages/host/src/cli.ts`)

| Subcommand  | Required Flags                      | Purpose                                                                                                 |
| :---------- | :---------------------------------- | :------------------------------------------------------------------------------------------------------ |
| `init`      | —                                   | Creates `~/.aegis-mcp` (`AEGIS_HOME`), SQLite schema, OS-permissioned keys, and trust registry.         |
| `review`    | `--catalog <file> --profile <file>` | Inspects tool catalog (`2020-12` schema, homoglyphs, ZWSP), compiles and Ed25519-signs `PolicyProfile`. |
| `proxy`     | `--profile <file>`                  | Runs local STDIO multiplexing proxy under verified `PolicyProfile`.                                     |
| `serve`     | `--profile <file>`                  | Starts authenticated loopback Streamable HTTP gateway (`127.0.0.1:4317`) with `Origin` allowlists.      |
| `approve`   | `--request <file>`                  | Interactive TTY approval issuing a SHA-256-argument-bound 1-shot SQLite nonce (never echoes token).     |
| `export`    | `--log <uuid> --out <file>`         | Exports redacted canonical chain + Ed25519 checkpoint to `aegis-receipt.json`.                          |
| `verify`    | `--receipt <file> --key <file>`     | Offline 2-file verification of SHA-256 digest chain + Ed25519 signature against pinned SPKI key.        |
| `hook-gate` | `--profile <file>`                  | Evaluates Kiro `PreToolUse` `@mcp` JSON on stdin (empty stdout; exit `0` allow, exit `2` deny).         |

### Production Operations Subcommands (`packages/host/src/ops-cli.ts`)

| Subcommand    | Flags / Action                                                         | Purpose                                                                                             |
| :------------ | :--------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------- |
| `console`     | —                                                                      | Serves Loopback Control API + Operational Console UI (`127.0.0.1:4318`) with bearer token file.     |
| `rotate-key`  | `--role <role> --previous-key-id <hex> --log <uuid> [--policy <file>]` | Rotates operator/receipt keys while preserving dual-tier audit continuity.                          |
| `archive`     | `--log <uuid> [--force]`                                               | Rotates and compacts audit storage when exceeding `AEGIS_ARCHIVE_THRESHOLD_MB`.                     |
| `backup`      | `[--id <backup-id>]`                                                   | Creates consistent hot backup inside `AEGIS_HOME/backups`.                                          |
| `restore`     | `--backup-id <backup-id>`                                              | Restores verified SQLite + trust backup strictly from `AEGIS_HOME/backups`.                         |
| `oauth-login` | `--profile <file>`                                                     | Runs local OAuth 2.1 PKCE login flow and seals tokens into OS keychain / ACL vault.                 |
| `service`     | `install \| uninstall \| print --profile <file> [--activate]`          | Generates or installs native OS daemon definitions (systemd / launchd / Windows service).           |
| `doctor`      | `[--log <uuid>]`                                                       | Fail-closed health check across trust ACLs, SQLite integrity, OS sandbox probe & mirror continuity. |

### Documented Environment Variables (`.env.example`)

Only filesystem locations, loopback bindings, and bounded limits are permitted in `AEGIS_*` env vars — secrets, keys, and tokens never use environment variables (`packages/host/src/cli.ts` rejects any undocumented `AEGIS_*` name).

| Variable                                                    | Default                | Description                                                                              |
| :---------------------------------------------------------- | :--------------------- | :--------------------------------------------------------------------------------------- |
| `AEGIS_HOME`                                                | `~/.aegis-mcp`         | Root directory for SQLite WAL store, trust store, backups, and crash mirror.             |
| `AEGIS_TRUST_MODE`                                          | `REVIEW`               | Catalog trust enforcement mode: `STRICT`, `REVIEW`, or `TOFU`.                           |
| `AEGIS_HTTP_HOST` / `AEGIS_HTTP_PORT`                       | `127.0.0.1` / `4317`   | Loopback bind address and port for Streamable HTTP gateway.                              |
| `AEGIS_ALLOWED_ORIGINS`                                     | `[]`                   | JSON array of exact allowed browser origins.                                             |
| `AEGIS_HTTP_TOKEN_FILE`                                     | `trust/http-token.key` | Relative path inside `AEGIS_HOME` holding HTTP bearer token.                             |
| `AEGIS_CONSOLE_PORT`                                        | `4318`                 | Loopback port for the Operational Console & Control API.                                 |
| `AEGIS_MAX_MESSAGE_BYTES`                                   | `1048576`              | Upper bound (bytes) per JSON-RPC frame.                                                  |
| `AEGIS_SCHEMA_TIMEOUT_MS`                                   | `100`                  | Deadline (ms) before killing the isolated JSON Schema / Unicode worker.                  |
| `AEGIS_UPSTREAM_TIMEOUT_MS`                                 | `30000`                | Upstream dispatch timeout (ms).                                                          |
| `AEGIS_MAX_CHILD_PROCESSES` / `AEGIS_MAX_INFLIGHT_REQUESTS` | `16` / `32`            | Bounded local process and concurrency limits.                                            |
| `AEGIS_ARCHIVE_THRESHOLD_MB`                                | `96`                   | Automatic WAL ledger archival threshold (MiB).                                           |
| `AEGIS_OS_SANDBOX_MODE`                                     | `AUTO`                 | OS process containment mode: `AUTO`, `REQUIRED`, or `DISABLED`.                          |
| `AEGIS_KEYCHAIN_BACKEND`                                    | `AUTO`                 | Secret sealing backend: `AUTO`, `OS_KEYCHAIN`, or `FILE_ACL`.                            |
| `AEGIS_OTLP_ENDPOINT` / `AEGIS_SIEM_SINK_MODE`              | _(empty)_ / `DISABLED` | Local telemetry OTLP collector and SIEM sink (`DISABLED`, `JSONL`, `SYSLOG`, `WEBHOOK`). |

---

## Repository Map

```text
AEGIS-MCP/
├── .kiro/                              # Required Kiroween root directory (unignored & tracked)
│   ├── hooks/aegis.json                # PreToolUse (@mcp hook-gate, exit 2) & PostFileSave (lint)
│   ├── specs/requirements.md           # EARS requirements traced to components & tests (REQ-BOOT-01..AUD-06)
│   └── steering/security-invariants.md # INV-01..INV-08 signed PolicyProfile invariants
├── packages/
│   ├── core/                           # Pure domain logic: RFC 8785 JCS, Ed25519, UTR #39, Taint Lattice, Policy
│   ├── host/                           # SQLite WAL, OS sandbox, HTTP/STDIO runtime, Ops CLI, Control API
│   ├── interop/                        # Real-world MCP conformance & interop harness
│   ├── bench/                          # Paired synthetic benchmark (ungaurded vs guarded fixture)
│   └── malicious-mcp-fixture/          # Canary-only mock attacker server for paired exfil tests
├── apps/
│   ├── console/                        # Authenticated loopback Operational Console UI (127.0.0.1:4318)
│   └── crucible/                       # Zero-network Offline Browser Receipt Verifier (connect-src 'none')
├── tests/
│   ├── unit/                           # 47 Vitest files (2,948 passing unit + fast-check PBT tests)
│   └── e2e/                            # Playwright end-to-end suites (Crucible UI + Production soak)
├── docs/
│   ├── assets/                         # Dual-theme Protocol Lattice lockups
│   └── diagrams/                       # 6 Archify-generated diagrams (dark & light PNGs for GitHub)
├── videos/aegis-kiroween/              # Remotion 1080p60 demo video pipeline + CC0 credits.txt
├── LICENSE                             # MIT License (GitHub-detectable)
└── vercel.json                         # Strict CSP deployment manifest for Offline Browser Crucible
```

---

## Kiroween 2026 — How Kiro Was Used

AEGIS-MCP was architected and executed in **52 verified slices across 17 phases** using Kiro CLI V3 (`kiro-cli --v3` on `claude-sonnet-5.5`) guided directly by the root `.kiro/` artifacts:

- **EARS Specs (`.kiro/specs/requirements.md`):** Six formal EARS invariants (`REQ-BOOT-01` through `REQ-AUD-06`) bind every security invariant to exact TypeScript modules and test suites. Portable traceability is continuously enforced by [`tests/unit/11-03.test.ts`](tests/unit/11-03.test.ts).
- **Steering Without Illusion (`.kiro/steering/security-invariants.md`):** Steering documents (`INV-01..INV-08`) enforce a strict design rule: _Markdown steering guides the AI coding agent cleanly, while runtime authorization belongs exclusively to an Ed25519-signed `PolicyProfile` JSON file (`AEGIS-POLICY-v1`)_.
- **Agent Hooks (`.kiro/hooks/aegis.json`):** Declares a `PreToolUse` hook matching `@mcp` (`aegis-mcp-proxy hook-gate --profile <reviewed-file>`, 10s config timeout / 5s internal deadline, exit `2` to block unmapped or denied calls pre-dispatch) and a non-mutating `PostFileSave` `npm run lint` hook. _(Transparency note per `.kiro/specs/requirements.md`: the hook contract is golden-tested offline across stdin unions, exit codes, and 256-char ASCII redaction in `10-03.test.ts` and `11-03.test.ts`; live interactive Kiro IDE hook execution remains `BLOCKED_ENVIRONMENT` on the headless CI build host until run interactively against a built binary and signed profile.)_
- **Property-Based Testing (`fast-check`) & Conformance:** Cryptographic canonicalization (`JCS`), WebCrypto Ed25519 domain separation, monotonic context locks, SQLite nonce atomicity, CLI closed-grammar parsing, and EARS traceability all run seeded `fast-check` property suites inside `vitest`.

---

## Verification & Benchmarks

Verified on the current working tree:
- **Unit & Property Tests (`npm test`):** **`47` test files passed (`2,948` tests passing, `0` failed)**.
- **Strict TypeScript (`npm run typecheck`):** **`tsc --noEmit` exit `0`**.
- **Code Style & Hygiene (`biome check`):** Zero errors across `packages/`, `apps/`, `tests/`, `scripts/`, configs, and docs.
- **Playwright E2E (`tests/e2e/12-03.test.ts`, `tests/e2e/16-03.test.ts`):** Browser Crucible CSP isolation + zero-network verification and real-data production soak suites included in CI ([`.github/workflows/quality.yml`](.github/workflows/quality.yml) and [`.github/workflows/release.yml`](.github/workflows/release.yml)).

---

## Demo Video & Open Assets

- **Demo Video (< 3 min):** Rendered at `1920x1080`, `60fps` (`118.93s` / `7,136` frames) to `videos/aegis-kiroween/out/aegis-mcp-demo-v3.mp4` (built via `npm --prefix videos/aegis-kiroween run build`) with native US English neural narration (ChatterboxTTS + Whisper ASR verification), custom Protocol Lattice vector animation, synthesized `Earshot` SFX, and CC0 Openverse instrumental music (`-16.06 LUFS`, `-4.40 dBTP`).
- **Audio Attributions:** Full CC0 licensing & attributions recorded in [`videos/aegis-kiroween/public/sfx/credits.txt`](videos/aegis-kiroween/public/sfx/credits.txt).
- **Architecture Diagrams:** Generated with [`tt-a1i/archify`](https://github.com/tt-a1i/archify) (`Apache-2.0`) and visually audited on GitHub dark/light backgrounds.

---

## License

Released under the [MIT License](LICENSE).
