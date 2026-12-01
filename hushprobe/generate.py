"""``hushprobe generate``: a suite from the fault catalogue.

Select catalogue cells (``hushprobe list faults``) and arms (``hushprobe list drivers``) by glob pattern;
every matching (profile, arm) pair becomes one suite entry. Entries, including their expected outcome and the
reason behind it, are taken from the built-in suites, so a generated suite makes the same claims as the suites
it draws from. A pair no built-in suite contains is reported, not invented.
"""

from __future__ import annotations

import copy
import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path

from hushprobe import catalogue

SOURCES_SKIP = {"crosscheck", "crosscheck-all"}     # derived suites; their entries come from the others


@dataclass
class Generated:
    suite: dict
    cells: list[str] = field(default_factory=list)
    arms: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)   # selected (cell, arm) with no entry in any suite


def _match(value: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, p) for p in patterns)


def generate(cell_patterns: list[str], arm_patterns: list[str], suite_id: str, description: str = "") -> Generated:
    cat = catalogue.catalogue()
    cells = {c: p for c, p in cat.items() if _match(c.label(), cell_patterns)}
    pool: dict[tuple[str, str], dict] = {}
    arms_seen: set[str] = set()
    for s in catalogue.suites():
        if s["suite_id"] in SOURCES_SKIP:
            continue
        for e in s["entries"]:
            arm = catalogue.arm_of(e)
            arms_seen.add(arm)
            pool.setdefault((e["profile"], arm), e)
    arms = sorted(a for a in arms_seen if _match(a, arm_patterns))
    entries, missing = [], []
    for cell in sorted(cells):
        for arm in arms:
            e = pool.get((cells[cell], arm))
            if e is None:
                missing.append(f"{cell.label()} x {arm}")
            else:
                entries.append(copy.deepcopy(e))
    suite = {"suite_id": suite_id,
             "description": description or f"Generated: cells {', '.join(cell_patterns)}; arms {', '.join(arm_patterns)}.",
             "seed": 1, "n": 1, "entries": entries}
    return Generated(suite, [c.label() for c in sorted(cells)], arms, missing)


def write(g: Generated, path: Path) -> None:
    path.write_text(json.dumps(g.suite, indent=2) + "\n", encoding="utf-8", newline="\n")
