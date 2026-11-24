#!/usr/bin/env python3
"""Universal GSD Plan Builder (Resilient Multi-Format Edition).

Parses .planning/drafts/*.md or IMPLEMENTATION_SLICES.md, cross-references
.planning/topology_manifest.json as a fallback source of truth, strips duplicate
metadata lines from unit bodies, writes .planning/phases/XX/XX-YY-PLAN.md,
and auto-initializes UNITS_INDEX.md, STATE.md, and ROADMAP.md without consuming LLM tokens.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path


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


# Accepts ##, ###, or ####, "Phase" or "Slice", and any separator (—, –, -, :)
PHASE_SPLIT_RE = re.compile(
    r"^#{2,4}\s+(?:Phase|Slice)\s+(\d{1,2})\s*(?:[—–\-:]|\s)\s*(.+?)\s*$",
    re.M | re.I,
)

# Accepts ### or ####, "Execution Unit" or "Unit" or "Slice", "01-01", and any separator
UNIT_SPLIT_RE = re.compile(
    r"^#{3,5}\s+(?:Execution\s+Unit|Unit|Slice)\s+(\d{1,2})-(\d{1,2})\s*(?:[—–\-:]|\s)\s*(.+?)\s*$",
    re.M | re.I,
)

METADATA_LINE_STRIP_RE = re.compile(
    r"^\s*(?:[-*]\s*)?\*\*(?:Target Implementation Files|Files to Create/Modify|Target Test File(?: \(Write First\))?|Dedicated Test|Dependencies|Scope Lock|File Budget)\s*:?\*\*.*$",
    re.M | re.I,
)


@dataclass
class Unit:
    phase: str
    number: str
    title: str
    body: str
    target_files: list[str] = field(default_factory=list)
    target_test: str = ""
    dependencies: str = "none"


@dataclass
class Phase:
    number: str
    title: str
    body: str = ""
    units: list[Unit] = field(default_factory=list)


def load_manifest_lookup(root: Path) -> dict[str, dict]:
    """Loads unit metadata from .planning/topology_manifest.json as fallback SSOT."""
    manifest_path = root / ".planning" / "topology_manifest.json"
    lookup: dict[str, dict] = {}
    if not manifest_path.exists():
        return lookup
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        for shard in data.get("shards", []):
            for phase in shard.get("phase_topology", []):
                p_id = str(phase.get("phase_id", "")).zfill(2)
                for unit in phase.get("units", []):
                    raw_uid = str(unit.get("unit_id", ""))
                    if "-" in raw_uid:
                        parts = raw_uid.split("-", 1)
                        uid = f"{parts[0].zfill(2)}-{parts[1].zfill(2)}"
                    else:
                        uid = f"{p_id}-{raw_uid.zfill(2)}"
                    lookup[uid] = unit
    except Exception as exc:
        print(f"[WARN] Could not parse topology_manifest.json for fallback: {exc}", file=sys.stderr)
    return lookup


def extract_backtick_paths(line_value: str) -> list[str]:
    bt = re.findall(r"`([^`]+)`", line_value)
    if bt:
        return [p.strip() for p in bt if p.strip()]
    # Fallback if written as comma-separated plain text without backticks
    return [
        p.strip()
        for p in line_value.split(",")
        if p.strip() and ("/" in p or "." in p)
    ]


def parse_master_or_drafts(root: Path, manifest_lookup: dict[str, dict]) -> list[Phase]:
    drafts_dir = root / ".planning" / "drafts"
    master_file = root / "IMPLEMENTATION_SLICES.md"

    text_sources: list[str] = []
    if drafts_dir.exists() and list(drafts_dir.glob("*.md")):
        for draft in sorted(drafts_dir.glob("*.md"), key=natural_sort_key):
            text_sources.append(draft.read_text(encoding="utf-8"))
    elif master_file.exists():
        text_sources.append(master_file.read_text(encoding="utf-8"))
    else:
        print("[ERROR] Neither .planning/drafts/*.md nor IMPLEMENTATION_SLICES.md found.", file=sys.stderr)
        sys.exit(1)

    combined_text = "\n\n".join(text_sources)
    phases_by_num: dict[str, Phase] = {}

    phase_matches = list(PHASE_SPLIT_RE.finditer(combined_text))
    if not phase_matches:
        print(
            "[ERROR] No Phase headings matched in source markdown. "
            "Expected format: '### Phase 01 — Title' or '### Phase 01: Title'.",
            file=sys.stderr,
        )
        sys.exit(1)

    for idx, p_match in enumerate(phase_matches):
        phase_num = p_match.group(1).zfill(2)
        phase_title = p_match.group(2).strip()
        start_pos = p_match.end()
        end_pos = phase_matches[idx + 1].start() if idx + 1 < len(phase_matches) else len(combined_text)
        section_body = combined_text[start_pos:end_pos].strip()

        current_phase = phases_by_num.get(phase_num) or Phase(number=phase_num, title=phase_title)
        phases_by_num[phase_num] = current_phase

        unit_matches = list(UNIT_SPLIT_RE.finditer(section_body))
        if not unit_matches:
            current_phase.body = section_body
            continue

        intro_body = section_body[: unit_matches[0].start()].strip()
        if intro_body and not current_phase.body:
            current_phase.body = intro_body

        for u_idx, u_match in enumerate(unit_matches):
            u_pnum = u_match.group(1).zfill(2)
            u_num = u_match.group(2).zfill(2)
            u_title = u_match.group(3).strip()
            u_id = f"{u_pnum}-{u_num}"

            u_start = u_match.end()
            u_end = unit_matches[u_idx + 1].start() if u_idx + 1 < len(unit_matches) else len(section_body)
            raw_u_body = section_body[u_start:u_end].strip()

            files_m = re.search(
                r"\*\*(?:Target Implementation Files|Files to Create/Modify)\s*:?\*\*\s*:?\s*(.+?)\s*$",
                raw_u_body,
                re.M | re.I,
            )
            target_files = extract_backtick_paths(files_m.group(1)) if files_m else []

            test_m = re.search(
                r"\*\*(?:Target Test File(?: \(Write First\))?|Dedicated Test)\s*:?\*\*\s*:?\s*(.+?)\s*$",
                raw_u_body,
                re.M | re.I,
            )
            target_test = ""
            if test_m:
                t_paths = extract_backtick_paths(test_m.group(1))
                target_test = t_paths[0] if t_paths else test_m.group(1).strip()

            deps_m = re.search(r"\*\*Dependencies\s*:?\*\*\s*:?\s*(.+?)\s*$", raw_u_body, re.M | re.I)
            dependencies = deps_m.group(1).strip() if deps_m else ""

            # Fallback to topology_manifest.json if markdown omitted fields
            m_unit = manifest_lookup.get(u_id, {})
            if not target_files and m_unit.get("target_files"):
                target_files = [str(f) for f in m_unit["target_files"]]
            if not target_test and m_unit.get("target_test"):
                target_test = str(m_unit["target_test"])
            if not dependencies:
                m_deps = m_unit.get("deps", "none")
                if isinstance(m_deps, list):
                    dependencies = ", ".join(str(d) for d in m_deps) if m_deps else "none"
                else:
                    dependencies = str(m_deps) if m_deps else "none"

            # Strip duplicate metadata lines from unit body so they don't appear twice
            clean_u_body = METADATA_LINE_STRIP_RE.sub("", raw_u_body).strip()
            clean_u_body = re.sub(r"\n{3,}", "\n\n", clean_u_body)

            current_phase.units.append(
                Unit(
                    phase=u_pnum,
                    number=u_num,
                    title=u_title,
                    body=clean_u_body,
                    target_files=target_files,
                    target_test=target_test,
                    dependencies=dependencies,
                )
            )

    return [phases_by_num[k] for k in sorted(phases_by_num.keys())]


def build_plans() -> None:
    root = find_project_root()
    plan_root = root / ".planning" / "phases"
    manifest_lookup = load_manifest_lookup(root)
    phases = parse_master_or_drafts(root, manifest_lookup)

    plan_root.mkdir(parents=True, exist_ok=True)
    index_rows: list[str] = [
        "# Execution Unit Index\n",
        "Master index mapping every unit to its file budget and dedicated test.\n",
        "| Milestone | Phase | Unit | Title | Target Files | Dedicated Test | Dependencies |",
        "|---|---|---|---|---:|---|---|",
    ]

    total_units = 0

    for phase in phases:
        p_dir = plan_root / phase.number
        p_dir.mkdir(parents=True, exist_ok=True)
        milestone_id = f"M{phase.number}"

        phase_md = p_dir / "PHASE.md"
        phase_files = [f for u in phase.units for f in u.target_files]
        phase_tests = [u.target_test for u in phase.units if u.target_test]

        phase_content = [
            f"# Phase {phase.number} — {phase.title}",
            "",
            f"- **Milestone:** {milestone_id}",
            f"- **Execution Unit Count:** {len(phase.units)}",
            "- **Status:** planned",
            "- **Binding Contract:** `.planning/EXECUTION_CONTRACT.md`",
            "- **Authority:** `SYSTEM_ARCHITECTURE.md`",
            f"- **Aggregate Implementation Files ({len(phase_files)}):** {', '.join(f'`{f}`' for f in phase_files) or 'none'}",
            f"- **Aggregate Test Files ({len(phase_tests)}):** {', '.join(f'`{t}`' for t in phase_tests) or 'none'}",
            "",
            phase.body,
        ]
        phase_md.write_text("\n".join(phase_content).strip() + "\n", encoding="utf-8")

        for unit in phase.units:
            total_units += 1
            u_id = f"{unit.phase}-{unit.number}"
            u_file = p_dir / f"{u_id}-PLAN.md"

            u_content = [
                f"# Execution Unit {u_id} — {unit.title}",
                "",
                "- **Status:** planned",
                f"- **Parent phase:** Phase {phase.number} — {phase.title}",
                f"- **Milestone:** {milestone_id}",
                f"- **Parent phase specification:** `.planning/phases/{phase.number}/PHASE.md`",
                "- **Binding shared contract:** `.planning/EXECUTION_CONTRACT.md`",
                "- **Authority:** `SYSTEM_ARCHITECTURE.md` v1.2",
                f"- **Target Implementation Files:** {', '.join(f'`{f}`' for f in unit.target_files)}",
                f"- **Target Test File (Write First):** `{unit.target_test}`",
                f"- **Dependencies:** {unit.dependencies}",
                "- **File budget:** at most 3 non-test implementation files plus exactly 1 dedicated test.",
                "",
                "## GSD Review Gate",
                "",
                "- [ ] Zero placeholders, `TODO`s, skipped tests, or unimplemented stubs.",
                "- [ ] Dedicated test written first; intended RED failure and final GREEN pass recorded.",
                "- [ ] Linter, static type-check, and test runner pass cleanly.",
                "- [ ] At most 3 non-test implementation files touched, plus the dedicated test.",
                "- [ ] Shared types imported from contracts; no local duplicate type declarations.",
                "",
                "---",
                "",
                unit.body,
            ]
            u_file.write_text("\n".join(u_content).strip() + "\n", encoding="utf-8")

            index_rows.append(
                f"| {milestone_id} | {phase.number} | {u_id} | {unit.title} | {len(unit.target_files)} | `{unit.target_test}` | {unit.dependencies} |"
            )

    index_file = root / ".planning" / "UNITS_INDEX.md"
    index_file.write_text("\n".join(index_rows) + "\n", encoding="utf-8")
    print(f"[SUCCESS] Emitted {len(phases)} phases and {total_units} unit plans under {plan_root}")
    print(f"[SUCCESS] Master index written to {index_file}")

    # Auto-initialize GSD STATE.md
    state_file = root / ".planning" / "STATE.md"
    first_phase = phases[0].number if phases else "01"
    first_unit = f"{first_phase}-01"
    state_content = [
        "# GSD Project State",
        "",
        f"- **Active Phase:** {first_phase}",
        f"- **Total Phases:** {len(phases)}",
        f"- **Total Execution Units:** {total_units}",
        f"- **Completed Units:** 0 / {total_units}",
        f"- **Current Focus:** Execution Unit {first_unit}",
        "- **Status:** Ready for autonomous execution (16 Phases / 48 Execution Units — Target 1 $0 Production Local Workstation)",
        "",
        "## Execution History",
        "- (Initialized - awaiting first slice)",
    ]
    state_file.write_text("\n".join(state_content) + "\n", encoding="utf-8")
    print(f"[SUCCESS] Initialized GSD state: {state_file}")

    # Auto-initialize GSD ROADMAP.md
    roadmap_file = root / ".planning" / "ROADMAP.md"
    roadmap_content = [
        "# GSD Execution Roadmap",
        "",
        "> Master milestone and phase checklist for autonomous execution.",
        "",
    ]
    for phase in phases:
        roadmap_content.append(f"- [ ] **Phase {phase.number}: {phase.title}**")
        for unit in phase.units:
            u_id = f"{unit.phase}-{unit.number}"
            roadmap_content.append(f"  - [ ] `{u_id}`: {unit.title} (`{unit.target_test}`)")
        roadmap_content.append("")
    roadmap_file.write_text("\n".join(roadmap_content).strip() + "\n", encoding="utf-8")
    print(f"[SUCCESS] Initialized GSD roadmap: {roadmap_file}")


if __name__ == "__main__":
    build_plans()
