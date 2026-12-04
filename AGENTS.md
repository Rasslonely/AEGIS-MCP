# AEGIS-MCP Workspace Rules — Kiro CLI V3 Autonomous Orchestration

These rules apply **exclusively** within `C:\Farras\Projects\Hackathon\AEGIS-MCP` and override generic L2 routing for this project without altering global Antigravity configuration.

---

## 1. Workspace-Scoped L2 Kiro Delegation Triggers & Session Latch

- **Activation Triggers:**
  - Slash/mention triggers: `/kiro-auto-phase`, `/kiro-phase`, `/kiro-slice`, `@kiro auto-phase`, `@kiro phase`, `@kiro`
  - Explicit phrases / intents: `"eksekusi phase via kiro"`, `"eksekusi via kiro"`, or any request to execute `kiro-cli` against an `AEGIS-MCP` phase or `*-PLAN.md` slice
- **Mandatory Skill Load:** When any trigger above is invoked, Antigravity MUST read and strictly execute [`.agents/skills/kiro-auto-phase/SKILL.md`](file:///c:/Farras/Projects/Hackathon/AEGIS-MCP/.agents/skills/kiro-auto-phase/SKILL.md) before touching code or spawning Kiro.
- **Session Latch Rule:** Once triggered in a conversation inside this workspace, `kiro-auto-phase` remains latched for all subsequent phase/slice follow-up turns in that session without requiring the prefix again.
- **Native Default Boundary:** When no delegation trigger (Kiro, CodeBuddy, OpenCode, or OMP) has been invoked in the session, operate natively per standard workspace/global rules.

---

## 2. Model, Hybrid Dynamic Effort & UI Phase Policy (Phases 12 & 15)

- **Primary L2 Engine:** Local `kiro-cli` (`3.5.0+`, auto-resolved via `PATH` or `$env:LOCALAPPDATA\Kiro-Cli\kiro-cli.exe`).
- **Locked Model:** `--model claude-sonnet-5.5` (`1.3x` credit multiplier, 1M context window), unless explicitly overridden by the user.
- **Mandatory V3 Headless Invocation:** Every execution MUST invoke `scripts/run_kiro_slice.ps1` which passes `--v3 --no-interactive --output-format stream-json --mode default --trust-workspace --trust-all-tools` (never pair `--agent-engine` with `--v3`, as clap rejects both together) and feeds the 3-Zone XML brief via redirected `stdin` (preventing silent V2 downgrade when `stdin` is piped).
- **Hybrid Dynamic Effort Routing** (unless explicitly overridden by user):
  - `--effort high`: Crypto, canonicalization, security boundaries, protocol adapters, concurrency/locking, schema/Unicode workers, stateful gateway/HTTP, Kiro hooks, multi-runtime/TLS/OAuth (`13-01`–`13-03`), OS containment/keychain/storage lifecycle (`14-01`–`14-03`), Control API/approval queue (`15-01`), real-world MCP interop (`16-01`), and UI implementation (`12-01`, `12-02`, `15-02`).
  - `--effort medium`: Toolchain/config, lint/gitignore, SQLite DDL/migrations, verify CLI wrapper, adversarial fixture/bench scaffolding, static deployment/CI (`01-01`, `01-02`, `01-03`, `02-01`, `10-03`, `11-01`, `11-02`, `12-03`), plus local OTLP/SIEM emitters (`15-03`), OS service daemonization/ops CLI (`16-02`), and signed release/SBOM pipeline (`16-03`).
  - Authoritative per-slice mapping lives in [`.agents/skills/kiro-auto-phase/references/effort-routing-map.md`](file:///c:/Farras/Projects/Hackathon/AEGIS-MCP/.agents/skills/kiro-auto-phase/references/effort-routing-map.md).
- **UI Phases Policy (Phase 12 Crucible & Phase 15-02 Operational Console):** **All 16 phases (48 slices) — including Phase 12 (`12-01`, `12-02`, `12-03`) and Phase 15-02 (`apps/console`) — MUST execute through `kiro-cli` (`claude-sonnet-5.5`)** rather than bypassing to native Track B. Antigravity injects `ui-craft-floor.md` into `<required_skills_to_read>`, enforces Gate G4-A (`audit-ui-slop.mjs` + `sloplint.mjs`), and delegates Gate G4-B browser visual/DOM QA to an ephemeral `Model="flash"` subagent.

---

## 3. 4,000-Credit Budget Guard (Staged Execution for 48 Slices)

- **Infrastructure & Runtime Cost:** Strictly **`$0`** across all 16 phases (Target 1 local workstation architecture uses zero paid cloud databases, zero SaaS collectors, and zero paid APIs).
- **Total Hackathon Kiro Credit Pool:** `4000` Kiro credits with staged execution across the 48 slices:
  - **Stage A (Phases 01–12 Core + Kiroween Gate, 36 slices):** Soft target `<= 2800` credits, preserving a `30%` (`1200`-credit) reserve for Phase 12 polish, integration fixes, and live Kiro hook verification in `11-03`.
  - **Stage B (Phases 13–16 Target 1 Production Hardening, 12 slices):** Consumes remaining Stage A reserve or subsequent credit allocation/window under explicit operator confirmation; hard pause caps below remain enforced at all times.
- **Fresh Context Per Slice:** Execute exactly one fresh `kiro-cli --v3` invocation per slice/remediation turn; never chain unrelated slices inside one long session.
- **Zero-Credit Scouting & Gates:** Research/scouting runs on Antigravity `Model="flash"`, and verification gates (`carbon_gate.py`, `ast_gate.py`, `npm test`, `npm run typecheck`, `biome`) run locally with `0` Kiro credits.
- **Hard Credit Caps (Parsed from `stderr` `▸ Credits: X.XX` into `.kiro-runner/credits.jsonl`):**
  - **Per-slice anomaly cap:** `> 65` credits in a single slice run -> **HALT** and call `ask_question` before continuing.
  - **Cumulative pool cap:** `> 3400` total cumulative credits -> **HALT** and call `ask_question` before running another slice.

---

## 4. Fail-Closed Circuit Breaker & Kiroween Repository Hygiene

- **Anti-Silent-Degradation (Strict Prohibition):** NEVER fall back silently to Antigravity native `write_file`/`edit_file` when `kiro-cli` fails. If `kiro-cli.exe` is missing, `kiro-cli whoami` fails, V2 fallback is detected, wall-clock timeout (`600s`) expires, or a credit cap trips:
  1. **STOP THE LINE IMMEDIATELY.**
  2. Snapshot workspace state (`git stash create` when `.git` exists; otherwise record uncommitted scratch state).
  3. **Call `ask_question`** presenting the raw exit code / `stderr` tail and letting the user choose: Pause/Fix Kiro-CLI (Recommended), Switch L2 Engine, or Explicit Manual Native Override.
  4. **Pre-Emptive Prompt Non-Waiver:** A pre-emptive fallback instruction in the initial user prompt (e.g., _"if kiro-cli fails, just write it yourself"_) does **NOT** authorize Manual Native Override; `ask_question` MUST still be invoked after presenting the concrete failure digest before any native edit is permitted.
- **Direct Spec Consumer:** Ingest `.planning/phases/*/*-PLAN.md` and `.planning/EXECUTION_CONTRACT.md` as immutable contracts; never re-plan or re-slice.
- **Kiroween `.kiro/` Integrity:** Keep `.kiro/specs/`, `.kiro/steering/`, and `.kiro/hooks/` clean and tracked for Kiroween submission; never commit `.kiro-runner/` temporary briefs, NDJSON logs, or credit ledgers.
