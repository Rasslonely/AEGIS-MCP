"""Strict project-specific supplements to the bundled GSD text audit."""
import hashlib
import json
import math
import re
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
errors = []

def require(condition, message):
    if not condition:
        errors.append(message)


def metadata(text, name):
    match = re.search(r"^\- \*\*" + re.escape(name) + r":\*\*\s*(.+)$", text, re.M)
    return match.group(1) if match else ""


def tree_leaves(architecture):
    section = architecture.split("### 7.1 Target Repository Structure\n", 1)[1].split("### 7.2", 1)[0]
    block = re.search(r"```text\n(.*?)```", section, re.S).group(1)
    directories = []
    leaves = []
    for line in block.splitlines():
        match = re.match(r"^((?:\|   |    )*)(?:\|-- |`-- )(.*)$", line)
        if not match:
            continue
        depth = len(match.group(1)) // 4
        directories = directories[:depth]
        name = match.group(2)
        if name.endswith("/"):
            directories.append(name.rstrip("/"))
        else:
            leaves.append("/".join(directories + [name]))
    return leaves

architecture = (ROOT / "SYSTEM_ARCHITECTURE.md").read_text(encoding="utf-8")
manifest = json.loads((ROOT / ".planning/topology_manifest.json").read_text(encoding="utf-8"))
master = (ROOT / "IMPLEMENTATION_SLICES.md").read_text(encoding="utf-8")
contract = (ROOT / ".planning/EXECUTION_CONTRACT.md").read_text(encoding="utf-8")
phases = [phase for shard in manifest["shards"] for phase in shard["phase_topology"]]
units = [unit for phase in phases for unit in phase["units"]]
ids = [unit["unit_id"] for unit in units]
implementations = [path for unit in units for path in unit["target_files"]]
tests = [unit["target_test"] for unit in units]
require(len(phases) == manifest["total_phases"], "phase count mismatch")
require(len(units) == manifest["total_units"], "unit count mismatch")
require(len(ids) == len(set(ids)), "duplicate unit IDs")
require(len(implementations) == len(set(implementations)), "implementation has multiple owners")
require(len(tests) == len(set(tests)), "dedicated test reused")
require(manifest["non_test_file_count"] == len(implementations), "N_files mismatch")
require(manifest["estimated_units"] == math.ceil(len(implementations) / 2), "unit estimate mismatch")
leaves = tree_leaves(architecture)
require(len(leaves) == len(set(leaves)), "duplicate tree leaves")
require(set(leaves) == set(implementations + tests), f"exact tree/manifest mismatch: {sorted(set(leaves).symmetric_difference(implementations + tests))}")
require("Tier 4" == manifest["complexity_tier"] and 61 <= len(implementations) <= 100, "tier sizing mismatch")
require(len(re.findall(r"^## [1-8]\. ", architecture, re.M)) == 8, "not exactly eight architecture chapters")
expected_plan_paths = set()
for phase in phases:
    for unit in phase["units"]:
        uid = unit["unit_id"]
        path = ROOT / f".planning/phases/{phase['phase_id']}/{uid}-PLAN.md"
        expected_plan_paths.add(path)
        require(path.exists(), f"missing plan {uid}")
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        require(text.startswith(f"# Execution Unit {uid} — {unit['title']}\n"), f"title drift {uid}")
        require(1 <= len(unit["target_files"]) <= 3, f"file scope {uid}")
        require(re.findall(r"`([^`]+)`", metadata(text, "Target Implementation Files")) == unit["target_files"], f"file drift {uid}")
        require(re.findall(r"`([^`]+)`", metadata(text, "Target Test File (Write First)")) == [unit["target_test"]], f"test drift {uid}")
        deps = [part.strip().strip("`") for part in metadata(text, "Dependencies").split(",")]
        require(deps == (unit["deps"] or ["none"]), f"dependency drift {uid}: {deps}")
        for dep in unit["deps"]:
            require(dep in ids and ids.index(dep) < ids.index(uid), f"forward/unknown dependency {uid}:{dep}")
        for reference in unit["arch_refs"]:
            require(re.search(r"^### " + re.escape(reference[1:]) + r"\b", architecture, re.M) is not None, f"missing architecture reference {uid}:{reference}")
        for state in ("RED", "GREEN"):
            match = re.search(r"^\- \*\*" + state + r":\*\* (.+)$", text, re.M)
            require(match is not None and len(match.group(1)) >= 60, f"weak/missing {state} {uid}")
        command = ("npm run test:e2e:prod" if uid == "16-03" else "npm run test:e2e") if unit["target_test"].startswith("tests/e2e/") else "npm test -- " + unit["target_test"]
        require(command in text, f"missing targeted verification {uid}")
        require("npm run typecheck" in text, f"missing type gate {uid}")
        require("npx biome check " in text, f"missing lint gate {uid}")
        require(master.count(f"#### Execution Unit {uid} — ") == 1, f"master missing/duplicate heading {uid}")
        specification = text.partition("\n---\n")[2]
        require(not re.search(r"\b(?:TODO|FIXME|XXX)\b|implement later|rest of code|omitted for brevity|^\s*(?:pass|//\s*\.\.\.|#\s*\.\.\.)\s*$", specification, re.M | re.I), f"stub in {uid}")
require(set((ROOT / ".planning/phases").glob("*/*-PLAN.md")) == expected_plan_paths, "extra/missing emitted plans")
for shard in manifest["shards"]:
    text = (ROOT / shard["draft_path"]).read_text(encoding="utf-8")
    expected = [u["unit_id"] for p in shard["phase_topology"] for u in p["units"]]
    actual = re.findall(r"^#### Execution Unit (\d{2}-\d{2}) — ", text, re.M)
    require(actual == expected, f"shard heading coverage/order {shard['shard_id']}")
    require(not re.search(r"[\u0400-\u04ff]", text), f"unexpected prose language in shard {shard['shard_id']}")

architecture_hash = hashlib.sha256(architecture.encode("utf-8")).hexdigest()
require(architecture_hash in contract, "stale bound architecture fingerprint")
for heading in ("## 3. Core Engine", "## 4. Database", "## 6. Artifact"):
    require(heading in contract, f"missing contract chapter {heading}")
env_match = re.search(r"### 7\.3 Complete.*?```dotenv\n(.*?)```", architecture, re.S)
require(env_match is not None and env_match.group(1).strip() in master and env_match.group(1).strip() in contract, "environment appendix drift")
required_terms = ["commitIntent", "AEGIS-POLICY-v1", "hook-gate", "parseBounded", "schema-worker.js", "unsafe-eval"]
for term in required_terms:
    require(term in master and term in contract, f"review fix not propagated: {term}")

sql = re.search(r"```sql\n(.*?)```", architecture, re.S).group(1)
try:
    database = sqlite3.connect(":memory:")
    database.executescript(sql)
    tables = database.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    require(len(tables) == 14, f"unexpected DDL table count {len(tables)}")
    database.close()
except sqlite3.Error as exc:
    errors.append(f"normative SQLite DDL does not execute: {exc}")

summary = dict(status="FAIL" if errors else "PASS", architecture_version="1.2", architecture_sha256=architecture_hash, non_test_files=len(implementations), dedicated_tests=len(tests), phases=len(phases), units=len(units), shards=len(manifest["shards"]), exact_tree_coverage=not set(leaves).symmetric_difference(implementations + tests), sqlite_ddl="executed using Python sqlite3, not application runtime", application_tests="NOT_RUN_NOT_IMPLEMENTED", errors=errors)
(ROOT / ".planning/VALIDATION_REPORT.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2, ensure_ascii=False))
raise SystemExit(bool(errors))
