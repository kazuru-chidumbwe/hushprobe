#!/usr/bin/env python3
"""Every PACE failure kind on the independent chip at General Authenticate steps 2 to 4.

The harness chip fails PACE at two points (MSE:Set AT and the first General Authenticate) with 16 failure kinds:
the 13 status words of profiles/generate_profiles.py and its 3 channel faults. Steps 2 to 4 need real PACE, so only
the independent chip (vsmartcard and OpenPACE, tools/vsmartcard/emrtd_card.py) can fail them. profiles/independent/
holds the ICAO TR Part 4 cells (7 of them at steps 2 to 4); this adds the other 41 cells at steps 2 to 4: the 13
status words minus the ICAO ones at each step, and the 3 channel faults (emrtd_card.py pace_channel). Writes
profiles/independent-steps/*.json and suites/independent-pace-steps.json.

Expectation: every entry expects what the same library arm does on the independent cell at the same step with 6A80
(VSC-pace-<step>-6a80 in suites/independent.json), since no reader branches on which status word ends PACE: each
treats any answer other than 9000 as a PACE failure and goes on as after 6A80 (falls back to BAC, or stops). The
exceptions follow from how the chips deliver a fault (suites/generate_suites.py pace_fault_expect): 6C00, which
passauf resends, and the channel faults. gmrtd and dmrtd keep not_applicable as an allowed outcome
(INDEPENDENT_PACE_FLAKY: they fail PACE for real in a few per cent of sessions before the targeted step).
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("generate_suites", ROOT / "suites" / "generate_suites.py")
gs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gs)

STATUS_WORDS = ["6300", "6700", "6800", "6900", "6982", "6A00", "6A80", "6A88", "6B00", "6C00", "6E00", "6F00", "6FFF"]
CHANNEL_FAULTS = ["no_response", "timeout", "transport_abort"]
ICAO = {"ga2": {"6A80", "6F00"}, "ga3": {"6A80", "6F00"}, "ga4": {"6300", "6A80", "6F00"}}
STEP_NAME = {"ga2": "General Authenticate step 2", "ga3": "General Authenticate step 3", "ga4": "General Authenticate step 4"}


def adjust(entry: dict, channel: str, sw: str) -> dict:
    """The base entry's expectation, changed where the fault kind changes it (pace_fault_expect)."""
    arm = entry.get("arm", entry["variant"])
    base = entry["expect_outcome"]
    first = base[0] if isinstance(base, list) else base
    expect, reasons = gs.pace_fault_expect({arm: first}, channel, sw)
    if arm in reasons:
        entry["expect_outcome"] = [expect[arm], *[o for o in base[1:] if o != expect[arm]]] if isinstance(base, list) \
            else expect[arm]
        entry["expect_reason"] = reasons[arm]
    return entry


def main() -> None:
    out = ROOT / "profiles" / "independent-steps"
    out.mkdir(exist_ok=True)
    for old in out.glob("*.json"):
        old.unlink()
    independent = json.loads((ROOT / "suites/independent.json").read_text(encoding="utf-8"))["entries"]
    entries, n_prof = [], 0
    for step in ("ga2", "ga3", "ga4"):
        ref_case = f"VSC-pace-{step}-6a80"
        ref_prof = json.loads((ROOT / "profiles/independent" / f"{ref_case}.json").read_text(encoding="utf-8"))
        base = [e for e in independent if e["test_case"] == ref_case]
        assert base, ref_case
        kinds = [("sw", sw) for sw in STATUS_WORDS if sw not in ICAO[step]] + [(ch, "") for ch in CHANNEL_FAULTS]
        for channel, sw in kinds:
            kind = sw.lower() if channel == "sw" else channel.replace("_", "-")
            pid = f"VSC-pace-{step}-{kind}"
            what = f"SW {sw}" if channel == "sw" else channel
            vs = {"pace_step": step, "pace_sw": sw or "6FFF"}
            if channel != "sw":
                vs["pace_channel"] = channel
            p = {k: v for k, v in ref_prof.items() if k not in ("icao_p4",)}
            p.update({"id": pid, "name": f"Independent chip: PACE fails at {STEP_NAME[step]} ({what})", "vsmartcard": vs})
            (out / f"{pid}.json").write_text(json.dumps(p, indent=2) + "\n", encoding="utf-8", newline="\n")
            n_prof += 1
            for e in base:
                n = {k: v for k, v in e.items() if k not in ("icao_p4", "expect_reason")}
                n["scenario_id"] = e["scenario_id"].replace(ref_case, pid)
                n["test_case"] = pid
                n["profile"] = f"profiles/independent-steps/{pid}.json"
                entries.append(adjust(n, channel, sw))
    suite = {"suite_id": "independent-pace-steps", "seed": 1, "n": 1,
             "description": ("The 41 PACE failure kinds the independent chip fails at General Authenticate steps 2 to 4 "
                             "besides the ICAO cells (status words and channel faults); expectations from the 6A80 cell "
                             "at the same step (profiles/generate_independent_steps_profiles.py)."),
             "entries": entries}
    (ROOT / "suites/independent-pace-steps.json").write_text(json.dumps(suite, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {n_prof} profiles, {len(entries)} entries")


if __name__ == "__main__":
    main()
