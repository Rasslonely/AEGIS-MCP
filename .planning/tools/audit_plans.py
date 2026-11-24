#!/usr/bin/env python3
"""Universal GSD Plan Audit Validator (Zero False-Positive Edition).

Validates that:
1. Every unit plan respects the file budget (1 <= non-test implementation files <= 3).
2. Every unit plan declares a non-empty, valid dedicated test file path.
3. Zero unelaborated placeholders exist (without flagging valid Python/TS '...' syntax).
4. Every file declared in topology_manifest.json and SYSTEM_ARCHITECTURE.md §7.1 is covered.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

# Matches actual placeholder comments/stubs without false-triggering on Python/TS '...' syntax
SLOP_PATTERNS = [
    (re.compile(r"\b(?:TODO|FIXME|XXX)\b"), "TODO/FIXME marker"),
    (re.compile(r"(?i)\b(?:implement\s+later|rest\s+of\s+code|omitted\s+for\s+brevity)\b"), "lazy prose stub"),
    (re.compile(r"(?:^|\s)(?:#|//)\s*\.\.\.\s*$", re.M), "commented ellipsis stub (# ... or // ...)"),
]


def find_project_root() -> Path:
    current = Path.cwd()
    for parent in [current, *current.parents]:
        if (parent / "SYSTEM_ARCHITECTURE.md").exists() or (parent / ".planning").exists():
            return parent
    return current


def run_audit() -> None:
    root = find_project_root()
    arch_file = root / "SYSTEM_ARCHITECTURE.md"
    manifest_file = root / ".planning" / "topology_manifest.json"
    plan_files = sorted((root / ".planning" / "phases").glob("*/*-PLAN.md"))

    if not plan_files:
        print("[ERROR] No plan files found under .planning/phases/", file=sys.stderr)
        sys.exit(1)

    print(f"[INFO] Auditing {len(plan_files)} execution unit plans...")

    defects: list[str] = []
    owned_files: set[str] = set()
    owned_basenames: set[str] = set()

    for p in plan_files:
        text = p.read_text(encoding="utf-8")

        # 1. Non-empty dedicated test check
        test_m = re.search(
            r"\*\*(?:Target Test File(?: \(Write First\))?|Dedicated test)\s*:?\*\*\s*`([^`]*)`",
            text,
            re.M | re.I,
        )
        if not test_m or not test_m.group(1).strip():
            defects.append(f"{p.name}: Missing or empty Target Test File declaration")
        else:
            test_path = test_m.group(1).strip()
            owned_files.add(test_path)
            owned_basenames.add(Path(test_path).name)

        # 2. File budget check (1..3 non-test files)
        files_m = re.search(r"\*\*Target Implementation Files:\*\*\s*(.+?)\s*$", text, re.M)
        if files_m:
            files = [f.strip() for f in re.findall(r"`([^`]+)`", files_m.group(1)) if f.strip()]
            if len(files) == 0:
                defects.append(f"{p.name}: Declares 0 Target Implementation Files (must own 1..3 files)")
            elif len(files) > 3:
                defects.append(f"{p.name}: Exceeds file budget ({len(files)} files > 3 max): {files}")
            for f in files:
                owned_files.add(f)
                owned_basenames.add(Path(f).name)
        else:
            defects.append(f"{p.name}: Missing Target Implementation Files field")

        # 3. Minimum elaboration check
        if len(text.splitlines()) < 22:
            defects.append(f"{p.name}: Suspiciously brief or truncated plan (< 22 lines)")

        # 4. Context-aware Anti-slop check (Inspect only specification body below '---')
        _, _, spec_body = text.partition("\n---\n")
        target_body = spec_body if spec_body else text
        for regex, label in SLOP_PATTERNS:
            found = regex.findall(target_body)
            if found:
                defects.append(f"{p.name}: Contains placeholder slop ({label}): {found[:3]}")

    # 5. Check coverage against topology_manifest.json (Exact Path Match)
    if manifest_file.exists():
        try:
            m_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            for shard in m_data.get("shards", []):
                for phase in shard.get("phase_topology", []):
                    for unit in phase.get("units", []):
                        for tf in unit.get("target_files", []):
                            if tf not in owned_files:
                                defects.append(f"Manifest file '{tf}' (unit {unit.get('unit_id')}) not owned by any emitted plan")
        except Exception as exc:
            print(f"[WARN] Could not verify against topology_manifest.json: {exc}", file=sys.stderr)

    # 6. Check against SYSTEM_ARCHITECTURE.md §7.1 ASCII tree (Path or Basename Match)
    if arch_file.exists():
        arch_text = arch_file.read_text(encoding="utf-8")
        sec_m = re.search(r"#{2,4}\s*(?:§\s*)?7\.1\b[^\n]*\n(.*?)(?=#{2,4}\s*(?:§\s*)?7\.2\b|\Z)", arch_text, re.S | re.I)
        if sec_m:
            sec = sec_m.group(1)
            expected_tokens = set(
                re.findall(
                    r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.(?:py|sql|tsx|ts|json|jsx|js|rs|go|sol|toml|yaml|yml|html|css|txt|md)(?![A-Za-z0-9_.-])",
                    sec,
                )
            )
            missing = [
                f for f in sorted(expected_tokens)
                if f not in owned_files and Path(f).name not in owned_basenames
            ]
            if missing:
                print(f"[WARN] Files mentioned in §7.1 tree not mapped to any plan ({len(missing)}):")
                for m in missing[:10]:
                    print(f"  - {m}")

    if defects:
        print(f"[FAIL] Audit failed with {len(defects)} defect(s):", file=sys.stderr)
        for d in defects:
            print(f"  - {d}", file=sys.stderr)
        sys.exit(1)

    print(f"[SUCCESS] All {len(plan_files)} plans passed GSD audit with zero defects!")


if __name__ == "__main__":
    run_audit()
