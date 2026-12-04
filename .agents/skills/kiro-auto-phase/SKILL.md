---

name: kiro-auto-phase
description: Use when triggering /kiro-auto-phase, /kiro-phase, /kiro-slice, @kiro, "eksekusi via kiro", or running any AEGIS-MCP phase or *-PLAN.md slice via local Kiro CLI V3 under claude-sonnet-5.5 and the 4,000-credit budget.
---

# Kiro Auto-Phase Runner (AEGIS-MCP)

## Overview

Autonomous 4-Tier GSD Phase Orchestrator pairing **Antigravity** (Tier 0 Scout, Tier 1 Spec Compiler & Quality Gatekeeper) with **local `kiro-cli` V3 (`3.5.0+`)** as the **Tier 2 Atomic Mutator** locked to `--model claude-sonnet-5.5` (`1.3x` multiplier, `1M` context) under a **4,000-credit budget**.

**Core principle:** Kiro credits pay ONLY for isolated per-slice code/test synthesis inside `.kiro-runner/brief_${SLICE_ID}.xml`; all scouting, AST/zero-mock gates, typecheck, tests, and Phase 12 browser QA run outside Kiro at `0` Kiro credits.

---

## When to Use (and When NOT to)

- **Use when:** Executing any GSD phase (`01`–`12`, **including Phase 12 Browser Crucible UI**) or individual `*-PLAN.md` slice in `C:\Farras\Projects\Hackathon\AEGIS-MCP` via `/kiro-auto-phase`, `/kiro-phase`, `/kiro-slice`, `@kiro`, `"eksekusi phase via kiro"`, `"eksekusi via kiro"`, or any request targeting `kiro-cli`. Latches session-wide upon first trigger.
- **Do NOT use when:** Modifying global rules, working outside `AEGIS-MCP`, or executing another L2 engine explicitly requested by the user (`/cb-phase`, `/omp-phase`, `/vibe-phase`).

---

## 4-Tier Architecture & Kiroween Synergy

| Tier               | Actor                              | Model / Tool                                                                                   | Responsibility & Token/Credit Shield                                                                                                                                                                                         |
| :----------------- | :--------------------------------- | :--------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Tier 0 (Scout)** | Ephemeral `research` subagent      | Antigravity `Model="flash"`                                                                    | Reads large specs (`SYSTEM_ARCHITECTURE.md`, `.planning/EXECUTION_CONTRACT.md`) or external docs (`camofox-browser` MCP); emits `<research_digest>` (`<800` tokens) at **0 Kiro credits**.                                   |
| **Tier 1 (Brain)** | Antigravity Orchestrator           | `Gemini 4 Neon`                                                                                | Direct Spec Consumer of `*-PLAN.md` (zero re-planning), compiles 3-Zone XML brief, invokes `run_kiro_slice.ps1`, runs Gates G0–G4-A, updates `STATE.md`/`ROADMAP.md`/`XX-YY-SUMMARY.md`, resets transient context per slice. |
| **Tier 2 (Hand)**  | Fresh `kiro-cli --v3` session      | `claude-sonnet-5.5` (`high`/`medium`)                                                          | Runs ONLY via `.agents/skills/kiro-auto-phase/scripts/run_kiro_slice.ps1` with stdin-redirected XML brief, `--trust-workspace`, `--trust-all-tools`, and `--output-format stream-json`.                                      |
| **Tier 3 (Gates)** | Deterministic scripts + `flash` QA | `carbon_gate.py`, `ast_gate.py`, `vitest`, `tsc`, `biome`, `audit-ui-slop.mjs`, `sloplint.mjs` | Zero-Kiro-credit machine verification. Sensitive slices run `code-reviewer` (`Model="flash"`); Phase 12 UI runs `chrome-devtools-mcp` in an ephemeral `Model="flash"` subagent.                                              |

**Kiroween `.kiro/` Synergy:** Unlike OMP (`--no-skills`), `run_kiro_slice.ps1` passes `--trust-workspace` so Kiro naturally loads `.kiro/steering/` and `.kiro/hooks/` (essential for `11-03` and Kiroween judging). Keep `.kiro/` committed and keep `.kiro-runner/` scratch logs untracked/never committed.

---

## Execution Protocol

### Step 1: Phase Reconnaissance & Credit Inventory

1. Resolve `$targetDir = "C:\Farras\Projects\Hackathon\AEGIS-MCP"` and parse `${PHASE_ID}` (e.g., `01` from `/kiro-auto-phase 01`).
2. Read `.planning/STATE.md` and `.planning/ROADMAP.md`. Inventory all `*-PLAN.md` files in `.planning/phases/${PHASE_ID}/` in lexicographical order; a slice is incomplete if its `XX-YY-SUMMARY.md` is missing or empty.
3. Read cumulative credits spent from `.kiro-runner/credits.jsonl` (if present; `0.0` otherwise).
4. Print the phase header:

   ```markdown
   === [KIRO V3 AUTONOMOUS PHASE RUNNER: PHASE {PHASE_ID}] ===
   • Slices Pending     : {INCOMPLETE_COUNT} ({INCOMPLETE_LIST})
   • L2 Engine & Model  : kiro-cli 3.5.0 (--v3) | claude-sonnet-5.5 (1.3x)
   • Effort Policy      : Hybrid Dynamic (references/effort-routing-map.md) | Phase 12 stays on Kiro
   • Credit Pool Status : {CUMULATIVE_CREDITS} / 4000 used (Cap: 65/slice, 3400 pause)
   ```

### Step 2: Gate G-PRE — Fail-Closed Environment & Git Pre-Flight

Before touching code or spending Kiro credits:

1. **Git Repository Check (Required for Gates G0/G1 & Atomic Commits):**
   Check `git -C "$targetDir" rev-parse --is-inside-work-tree`.
   - If `.git` does **not** exist yet, **STOP** and call `ask_question` requesting user authorization to initialize git (`git init`, append `.kiro-runner/` to `.git/info/exclude` so slice `01-02` `.gitignore` stays clean and `.kiro-runner/` stays ignored across `01-01`+, and create an initial baseline commit). Never invent ad-hoc non-git diff tracking silently.
2. **Kiro Binary & Auth Dry-Run (`0` Kiro credits):**
   Run the runner script in `-DryRun` mode:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Farras\Projects\Hackathon\AEGIS-MCP\.agents\skills\kiro-auto-phase\scripts\run_kiro_slice.ps1" `
     -TargetDir "C:\Farras\Projects\Hackathon\AEGIS-MCP" `
     -SliceId "PRECHECK" `
     -BriefPath "C:\Farras\Projects\Hackathon\AEGIS-MCP\.planning\STATE.md" `
     -Effort medium `
     -DryRun
   ```

   Verify exit code `0` and `"status":"DRY_RUN_OK"`.
   - **If exit code is non-zero (`10` missing binary, `11` auth failure, `13` credit cap already exceeded):** **STOP THE LINE IMMEDIATELY.** Never fall back silently to native `write_file`/`edit_file`. Call `ask_question` with the raw JSON error (`Pause/Fix Kiro-CLI [Recommended]`, `Switch L2 Engine`, or `Explicit Manual Native Override`).

### Step 3: Per-Slice Autonomous Execution Loop

For each incomplete `*-PLAN.md` in sequential order (honoring `Dependencies` declared in the plan; halt and report if an unmet dependency slice is still incomplete):

1. **Direct Spec Ingestion & Effort Lookup:**
   - Extract `<target_files>` (max 3 implementation files + 1 test file), `TDD Task` / `Tugas TDD`, `Hard invariants` / `Invarian`, `Adversarial cases`, and `Exact CLI verification` verbatim from `XX-YY-PLAN.md`.
   - Look up `--effort` (`high` vs `medium`) in [references/effort-routing-map.md](references/effort-routing-map.md) unless explicitly overridden by the user.
   - If the slice references dense sections in `SYSTEM_ARCHITECTURE.md` or `.planning/EXECUTION_CONTRACT.md`, dispatch 1 read-only `research` subagent (`Model="flash"`) to extract exact signatures/constants into `<research_digest>` (`<= 800` tokens, `0` Kiro credits).

2. **Pre-Flight Checkpoint (Gate G0 Prep):**
   Ensure `.kiro-runner` exists, save pre-existing untracked files to `.kiro-runner/pre_untracked.txt`, and snapshot git state without touching user untracked files:

   ```powershell
   New-Item -ItemType Directory -Path "$targetDir\.kiro-runner" -Force | Out-Null
   git -C "$targetDir" ls-files --others --exclude-standard | Where-Object { $_ -notmatch '^\.kiro-runner/' } > "$targetDir\.kiro-runner\pre_untracked.txt"
   $snap = git -C "$targetDir" stash create "kiro-checkpoint-${SLICE_ID}"
   if (-not $snap) { $snap = (git -C "$targetDir" rev-parse HEAD) }
   [System.IO.File]::WriteAllText("$targetDir\.kiro-runner\snap_sha.txt", $snap.Trim(), [System.Text.UTF8Encoding]::new($false))
   ```

3. **Compile 3-Zone Orthogonal Brief (`.kiro-runner/brief_${SLICE_ID}.xml`):**
   Write UTF-8 (no BOM) XML matching the exact `<target_directory>` and `<target_files>` schema required by `carbon_gate.py --brief` and `ast_gate.py --brief`:

   ```xml
   <kiro_brief version="1.0">
     <!-- ZONE 1: BOUNDARIES & SEMI-PERMEABLE SCOPE -->
     <target_directory>C:\Farras\Projects\Hackathon\AEGIS-MCP</target_directory>
     <target_files>
       - path/to/impl.ts
       - tests/unit/XX-YY.test.ts
     </target_files>
     <read_freedom>UNRESTRICTED read/grep across SYSTEM_ARCHITECTURE.md, .planning/EXECUTION_CONTRACT.md, existing packages/, and &lt;required_skills_to_read&gt; BEFORE editing; write/create strictly inside &lt;target_files&gt;.</read_freedom>

     <!-- ZONE 2: CONTEXT ANCHORS & DISK SKILL HYDRATION -->
     <required_skills_to_read>
       - C:\Users\PC\.gemini\config\skills\argon-high-reasoning\SKILL.md
       <!-- Add domain skill matching slice: api-and-interface-design, security-and-hardening, test-driven-development, or (for 12-02 UI) orchestrator-craft-guard/references/ui-craft-floor.md -->
     </required_skills_to_read>
     <context_pointers>
       - .planning/phases/${PHASE_ID}/${SLICE_ID}-PLAN.md
       - .planning/EXECUTION_CONTRACT.md
       - SYSTEM_ARCHITECTURE.md
     </context_pointers>
     <research_digest><!-- Exact § signatures/constraints extracted by Tier 0 flash scout --></research_digest>

     <!-- ZONE 3: TDD CONTRACT, ZERO-SLOP & MUZZLE RETURN -->
     <objective_and_observable_tdd>
       - Observable Goal &amp; TDD (RED -> GREEN): [Verbatim from *-PLAN.md]
       - Hard Invariants &amp; Adversarial Cases: [Verbatim from *-PLAN.md]
       - Targeted Verification Commands: [Exact commands from *-PLAN.md]
       - Contract Drift Valve: If live repo state contradicts PLAN.md or EXECUTION_CONTRACT.md, stop editing and emit CONTRACT_DRIFT_ALERT with file/line evidence.
     </objective_and_observable_tdd>
     <constraints>
       - Mutate ONLY files listed in &lt;target_files&gt; (never edit package.json or unrelated files unless explicitly listed).
       - Strict TDD: author failing RED test first, verify failure, implement full GREEN production code, verify pass.
       - ZERO-MOCK &amp; ZERO-SLOP: Ban TODO/FIXME/implement later, stub bodies, vi.mock/jest.mock/sinon/fetch-mock, InMemory* production stores, @ts-ignore/@ts-expect-error/.skip/.only, or empty catch (e) {}.
       - TARGETED VERIFICATION ONLY: Run ONLY the exact commands in *-PLAN.md (never run whole-repo sweeps inside slice turn).
       - MUZZLE PROTOCOL: Emit a &lt;=35-line &lt;slice_return_digest&gt; summarizing Status [PASS|BLOCKED_ESCALATION|CONTRACT_DRIFT_ALERT], Files Modified, Commands Run + Exit Codes, and Seam Notes.
     </constraints>
   </kiro_brief>
   ```

   - **Phase 12 UI Hydration (`12-02`):** Always include `C:\Users\PC\.gemini\config\skills\orchestrator-craft-guard\references\ui-craft-floor.md` in `<required_skills_to_read>` so Kiro applies Hallmark CSS header stamps, tokenized colors (zero raw hex/rgba outside `:root`), `min-h-[100dvh]`, `overflow-x: clip` on `html, body`, `prefers-reduced-motion`, and zero `transition-all`.

4. **Execute Fresh Isolated Kiro CLI V3 Session:**
   Invoke via the bundled PowerShell runner (never call `kiro-cli` inline without `--v3`, watchdog, or ledger):

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Farras\Projects\Hackathon\AEGIS-MCP\.agents\skills\kiro-auto-phase\scripts\run_kiro_slice.ps1" `
     -TargetDir "C:\Farras\Projects\Hackathon\AEGIS-MCP" `
     -SliceId "${SLICE_ID}" `
     -BriefPath "C:\Farras\Projects\Hackathon\AEGIS-MCP\.kiro-runner\brief_${SLICE_ID}.xml" `
     -Effort "${EFFORT}" `
     -Model "claude-sonnet-5.5" `
     -TimeoutSec 600
   ```

   Inspect the JSON line emitted to stdout and the process exit code:
   - **Exit `10..16` (Unavailable / Auth / Timeout / Credit Cap / Missing Brief / V2 Downgrade / Kiro Crash):**
     **STOP THE LINE IMMEDIATELY.** Snapshot/inspect workspace, never silently take over in native Antigravity, and call `ask_question` with the exact JSON digest + tail of `.kiro-runner/last_err.log`.

5. **Run Deterministic Tier 3 Verification Gates (Zero Kiro Credits):**
   Run sequentially; stop at first failure:
   - **Gate G0 (Untracked Integrity):** Confirm all paths in `.kiro-runner/pre_untracked.txt` still exist untouched.
   - **Gate G1 (Scope Lock — Tracked + Untracked):**

     ```powershell
     $pre = Get-Content "$targetDir\.kiro-runner\pre_untracked.txt" -ErrorAction SilentlyContinue
     $tracked = git -C "$targetDir" diff --name-only
     $newUntracked = (git -C "$targetDir" ls-files --others --exclude-standard) | Where-Object { $_ -notin $pre -and $_ -notmatch '^\.kiro-runner/' }
     $allMutated = @($tracked) + @($newUntracked) | Where-Object { $_ } | Select-Object -Unique
     ```

     Reject immediately if `$allMutated` contains any path outside `<target_files>`.
   - **Gate G2 (Zero-Mock & Anti-Slop AST Gate):**

     ```powershell
     python "C:\Users\PC\.gemini\config\skills\argon-high-reasoning\scripts\carbon_gate.py" --brief "$targetDir\.kiro-runner\brief_${SLICE_ID}.xml"
     python "C:\Users\PC\.gemini\config\skills\omp-delegator\scripts\ast_gate.py" --brief "$targetDir\.kiro-runner\brief_${SLICE_ID}.xml"
     ```

     Both MUST exit `0`.
   - **Gate G3 (Exact Plan Verification):**
     Run the exact verification commands listed in `XX-YY-PLAN.md` (`npm test -- ...`, `npm run typecheck`, `npx biome check ...`, `npm run test:e2e`).
     - _If `CONTRACT_DRIFT_ALERT` or external `Class B` blocker:_ Halt and handle/escalate via `ask_question`.
     - _If in-scope `Class A` failure (Attempt 1):_ Write exact stderr/failure delta (preserving `<target_directory>` and `<target_files>`) into `.kiro-runner/remediate_${SLICE_ID}.xml`, **escalate `--effort medium` -> `high`** (or keep `high`), and run 1 localized Kiro remediation turn via `run_kiro_slice.ps1` (still auditing Gate G2 against `brief_${SLICE_ID}.xml`).
     - _Two-Strike Rule:_ If Attempt 2 still fails Gate G2/G3, **STOP THE LINE** and call `ask_question` (never run blind loops burning Kiro credits).
   - **Gate G3.5 (Sensitive Slice Security Audit):**
     For slices touching crypto, trust store, process launch, approvals, HTTP auth, or hooks (`03-*`, `04-*`, `08-*`, `09-03`, `10-02`, `10-03`, `11-03`), dispatch 1 read-only `code-reviewer` (`Model="flash"`) subagent on the uncommitted diff.
   - **Gate G4 (Phase 12 UI & Browser QA — Antigravity Side):**
     When slice touches `apps/crucible/` (`12-01`, `12-02`):
     - **Gate G4-A:** Scan for zero synthetic `Hallmark · dismissed|waive` waivers and run:

       ```powershell
       node "C:\Users\PC\.gemini\config\skills\gemini-ui-director\scripts\audit-ui-slop.mjs" --target "$targetDir"
       node "C:\Users\PC\.gemini\config\skills\hallmark\scripts\sloplint.mjs" <ui_target_files>
       ```
     - **Gate G4-B (`12-02` / `12-03`):** Dispatch an ephemeral `Model="flash"` subagent using `chrome-devtools-mcp` against the local preview server (`375px` mobile + `1440px` desktop, `list_console_messages`, `list_network_requests` fail-closed on HTTP `>=400`, interactive user actions, mandatory `read_file` PNG inspection). Never load PNG screenshots directly into Tier 1 Brain.

6. **Atomic Commit & Stateless GSD Sync:**
   - Stage ONLY `<target_files>` (never `git add -A`, never stage `.kiro-runner/`):

     ```powershell
     git -C "$targetDir" add -- <target_files>
     git -C "$targetDir" commit -m "feat(phase-${PHASE_ID}): complete slice ${SLICE_ID} [kiro-v3 verified]"
     ```
   - Emit `.planning/phases/${PHASE_ID}/${SLICE_ID}-SUMMARY.md` recording modified files, verification output, and **Kiro credits spent + cumulative total**.
   - Update `.planning/STATE.md` and check `[x]` in `.planning/ROADMAP.md`.
   - Drop transient slice diffs from Tier 1 context before advancing to the next slice.

### Step 4: Phase Close-Out (`Gate G3-BUILD-BOOT`)

Once all slices in `${PHASE_ID}` are committed:
1. Run cumulative phase exit commands (`PHASE.md` / `*-PLAN.md` exit suite) + `npm run typecheck` + `npm run build` (when configured) at `0` Kiro credits.
2. Confirm clean git status (excluding untracked `.kiro-runner/`), verify `.kiro/` artifacts are intact when present, and report total phase credits + remaining `4,000`-credit headroom.

---

## Common Mistakes & Rationalizations (Rejected)

| Mistake / Rationalization                                     | Reality & Required Fix                                                                                                                                                                          |
| :------------------------------------------------------------ | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Running `kiro-cli chat --no-interactive "..."` without `--v3` | Silently downgrades to V2 engine when stdin is piped or non-interactive. Always use `run_kiro_slice.ps1`, which passes `--v3` (note `--agent-engine` conflicts with `--v3` in clap).            |
| Assuming `kiro-cli` is on Windows `PATH`                      | On this machine `kiro-cli` lives at `$env:LOCALAPPDATA\Kiro-Cli\kiro-cli.exe`. `run_kiro_slice.ps1` auto-resolves it.                                                                           |
| Passing long briefs as inline CLI strings with no timeout     | Triggers PowerShell quoting/length bugs and risks infinite hangs. Pipe `.kiro-runner/brief_${SLICE_ID}.xml` via `Start-Process -RedirectStandardInput` with the `600s` watchdog.                |
| Estimating credits from JSONL token counts                    | Kiro prints exact `▸ Credits: X.XX` to `stderr`; let `run_kiro_slice.ps1` parse `stderr` into `.kiro-runner/credits.jsonl` and enforce the `65`/`3400` caps.                                    |
| Skipping `carbon_gate.py`/`ast_gate.py` or Gate G4-A/G4-B     | Kiro does not run Antigravity AST/anti-slop/UI gates automatically. Tier 1 MUST run Gate G0–G4 after every Kiro turn.                                                                           |
| Falling back natively when Kiro fails under deadline pressure | Forbidden by Fail-Closed Circuit Breaker, even if the user pre-emptively asked to fall back in the initial prompt. Stop, preserve state, and call `ask_question` with the failure digest first. |
