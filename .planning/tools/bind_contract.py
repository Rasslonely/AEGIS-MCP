"""Bind normative architecture excerpts without manually duplicating contracts."""
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
architecture = (ROOT / "SYSTEM_ARCHITECTURE.md").read_text(encoding="utf-8")
digest = hashlib.sha256(architecture.encode("utf-8")).hexdigest()
sections = re.split(r"(?=^## [1-8]\. )", architecture, flags=re.M)
selected = [s.strip() for s in sections if re.match(r"## [123456]\. ", s)]
env = re.search(r"^### 7\.3 Complete.*?(?=^## 8\. )", architecture, re.S | re.M)
assert env is not None
header = f"""# AEGIS-MCP — Immutable Execution Contract

- **Authority:** `SYSTEM_ARCHITECTURE.md` v1.2
- **Architecture SHA-256 (UTF-8 normalized text):** `{digest}`
- **Status:** bound planning baseline; application not implemented
- **Precedence:** this is a verbatim binding snapshot, not an independently editable schema.
- **Regeneration:** `python .planning/tools/bind_contract.py` after a reviewed architecture change; regenerate/audit all plans before resuming execution.

## Execution Rules

1. Import shared runtime types from `packages/core/src/contracts.ts` and artifact types/validators from `packages/core/src/artifacts.ts`; do not redefine local competing contracts.
2. Each unit owns 1–3 declared non-test files and exactly one dedicated test. Lockfile, config, policy data and CI files count against this budget. Stop and replan if another file must change.
3. Record observed RED failure, GREEN targeted pass, typecheck and supported-file lint. No fabricated runs, removed assertions, skipped portable tests, broad suppressions or unimplemented branches.
4. Execute dependencies before a unit; write only its owned application files. Generated build output is not source ownership. Planning files are governance artifacts, not arbitrary runtime escape hatches.
5. `commitIntent` is the sole dispatch-path atomic transaction. Do not consume an approval in a separate transaction or expose source bytes before marking taint.
6. Runtime keys never enter browser, fixture, environment values or version control. Hooks and static deploy have distinct tested threat boundaries.
7. Prototype readiness is not production security assurance; competition eligibility and optional live Kiro evidence remain explicit external gates.

## Normative Bound Excerpts

The following sections are copied mechanically, preserving DDL, interfaces, budgets, signature domains and artifact validation requirements.

"""
body = header + "\n\n".join(selected) + "\n\n## Environment Binding\n\n" + env.group(0).strip() + "\n"
(ROOT / ".planning/EXECUTION_CONTRACT.md").write_text(body, encoding="utf-8")
print(f"Bound architecture {digest}; contract {len(body.encode('utf-8'))} bytes")
