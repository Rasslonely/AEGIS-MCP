#!/usr/bin/env python3
"""Universal Master Blueprint Assembler & Deterministic Verifier.

Stitches sharded markdown drafts in .planning/drafts/ into a unified
IMPLEMENTATION_SLICES.md following the exact order in topology_manifest.json,
validates unit completeness and anti-stub invariants, and injects the
normative environment inventory from SYSTEM_ARCHITECTURE.md §7.3 without
consuming LLM tokens.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

FORBIDDEN_STUB_PATTERNS = [
    (re.compile(r"(?i)//\s*todo\b"), "// TODO comment"),
    (re.compile(r"(?i)#\s*todo\b"), "# TODO comment"),
    (re.compile(r"(?i)//\s*implement\s+later"), "// implement later stub"),
    (re.compile(r"(?i)#\s*implement\s+later"), "# implement later stub"),
]


def natural_sort_key(path: Path) -> list[int | str]:
    return [
        int(part) if part.isdigit() else part.lower()
        for part in re.split(r"(\d+)", path.name)
    ]


def find_project_root() -> Path:
    current = Path.cwd()
    for parent in [current, *current.parents]:
        if (parent / "SYSTEM_ARCHITECTURE.md").exists() or (parent / ".planning").exists():
            return parent
    return current


def extract_env_appendix(root: Path) -> str:
    arch_path = root / "SYSTEM_ARCHITECTURE.md"
    if not arch_path.exists():
        return ""
    content = arch_path.read_text(encoding="utf-8")
    # Resilient regex: matches ## 7.3, ### 7.3, or #### 7.3, skips optional introductory prose,
    # and captures the first fenced code block within subsection 7.3.
    pattern = re.compile(
        r"#{2,4}\s*(?:§\s*)?7\.3\b[^\n]*\n(?:(?!#{2,4}\s).)*?```(?:dotenv|env|text|bash|sh|ini)?\s*\n(.*?)```",
        re.DOTALL | re.IGNORECASE,
    )
    match = pattern.search(content)
    if not match:
        print("[WARN] Could not extract §7.3 .env.example block from SYSTEM_ARCHITECTURE.md", file=sys.stderr)
        return ""
    env_block = match.group(1).strip()
    return (
        "\n---\n\n# Appendix E — Normative Environment Inventory\n\n"
        "Normative environment variable inventory extracted directly from `SYSTEM_ARCHITECTURE.md` §7.3.\n\n"
        "```dotenv\n" + env_block + "\n```\n"
    )


def resolve_draft_files(root: Path, drafts_dir: Path, manifest_data: dict) -> list[Path]:
    """Resolves draft files strictly by topology_manifest.json order, falling back to natural sort."""
    shards = manifest_data.get("shards", [])
    ordered_paths: list[Path] = []
    for shard in shards:
        rel_path = shard.get("draft_path")
        if rel_path:
            candidate = root / rel_path
            if candidate.exists():
                ordered_paths.append(candidate)
            else:
                print(f"[ERROR] Manifest shard draft missing on disk: {candidate}", file=sys.stderr)
                sys.exit(1)

    if ordered_paths:
        return ordered_paths

    return sorted(drafts_dir.glob("*.md"), key=natural_sort_key)


def audit_assembled_content(content: str, manifest_data: dict) -> list[str]:
    warnings: list[str] = []
    for regex, label in FORBIDDEN_STUB_PATTERNS:
        matches = regex.findall(content)
        if matches:
            warnings.append(f"Detected {len(matches)} forbidden '{label}' stub(s) in assembled slices.")

    expected_units: list[str] = []
    for shard in manifest_data.get("shards", []):
        for phase in shard.get("phase_topology", []):
            for unit in phase.get("units", []):
                uid = unit.get("unit_id")
                if uid:
                    expected_units.append(str(uid))

    missing_units = [uid for uid in expected_units if uid not in content]
    if missing_units:
        warnings.append(f"Missing unit_id(s) from topology_manifest.json: {', '.join(missing_units)}")

    return warnings


def assemble() -> None:
    root = find_project_root()
    drafts_dir = root / ".planning" / "drafts"
    out_file = root / "IMPLEMENTATION_SLICES.md"

    if not drafts_dir.exists():
        print(f"[ERROR] Drafts directory not found: {drafts_dir}", file=sys.stderr)
        sys.exit(1)

    manifest_file = root / ".planning" / "topology_manifest.json"
    manifest_data: dict = {}
    project_name = "Project"
    complexity_tier = "Standard"
    domain_archetype = "General"

    if manifest_file.exists():
        try:
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            project_name = manifest_data.get("project_name", project_name)
            complexity_tier = manifest_data.get("complexity_tier", complexity_tier)
            domain_archetype = manifest_data.get("domain_archetype", domain_archetype)
        except Exception as exc:
            print(f"[WARN] Failed to parse topology_manifest.json: {exc}", file=sys.stderr)

    draft_files = resolve_draft_files(root, drafts_dir, manifest_data)
    if not draft_files:
        print(f"[ERROR] No draft files (*.md) found in {drafts_dir}", file=sys.stderr)
        sys.exit(1)

    header = [
        f"# {project_name} — GSD Implementation Slices & Execution Units",
        "",
        f"**Complexity Tier:** {complexity_tier}",
        f"**Domain Archetype:** `{domain_archetype}`",
        "**Authority:** `SYSTEM_ARCHITECTURE.md`",
        "**Execution Engine:** Antigravity 2.0 (`/codebuddy-auto-phase`) / Zed / OpenCode",
        "",
        "> This document is the master specification compiled from validated",
        "> sharded drafts under `.planning/drafts/`. Execute slices sequentially.",
        "",
        "---",
        "",
    ]

    assembled_text = "\n".join(header)

    for draft in draft_files:
        print(f"[INFO] Ingesting draft: {draft.name}")
        body = draft.read_text(encoding="utf-8")
        assembled_text += f"\n\n<!-- Shard Source: {draft.name} -->\n\n" + body.strip() + "\n"

    env_appendix = extract_env_appendix(root)
    if env_appendix:
        assembled_text += "\n" + env_appendix

    audit_warnings = audit_assembled_content(assembled_text, manifest_data)
    for warn in audit_warnings:
        print(f"[AUDIT WARN] {warn}", file=sys.stderr)

    out_file.write_text(assembled_text, encoding="utf-8")
    print(
        f"[SUCCESS] Master blueprint written to: {out_file} "
        f"({len(assembled_text):,} bytes across {len(draft_files)} shard(s))"
    )


if __name__ == "__main__":
    assemble()
