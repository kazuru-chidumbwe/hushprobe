#!/usr/bin/env python3
"""passauf on both chips at every PACE failure kind of MSE:Set AT and the first General Authenticate.

hushprobe crosscheck pairs the harness chip's failed MSE:Set AT with the independent chip's, and the harness chip's
failed General Authenticate (PACE step 1) with the independent step 1 (hushprobe/crosscheck.py). The independent
chip had only the ICAO TR Part 4 cells at those steps (MSE:Set AT 6A80, 6A88, 6F00; step 1 6A80, 6F00), so most of
the harness chip's 16 failure kinds had no counterpart, among them 6C00, which passauf resends. This writes the
other 27 independent cells (profiles/crosscheck-passauf/*.json) and two suites that pair passauf at all 32
(step, kind) cells: suites/crosscheck-passauf.json (v0.2.0) and suites/crosscheck-passauf-v021.json (v0.2.1, run with
HUSHPROBE_PASSAUF_DRIVER=drivers/rust-v0.2.1). Compare a run of either with hushprobe crosscheck.

Expectation, the same on both chips: passauf answers every status word other than 6C00 by falling back to BAC with
the access control named in the document returned (status_only); 6C00 is resent and the fault fires once, so the
run is not_applicable, reported apart; a channel fault leaves no answer (surfaced). The independent entries take
the harness rule (suites/generate_suites.py INDEPENDENT_PACE_FAULT and pace_fault_expect), as the existing
independent cells do.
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
STEPS = {"mse": ("mse-set-at", "MSE:Set AT"), "ga1": ("general-authenticate", "General Authenticate step 1")}
VSC_MRZ = {"document_number": "T22000129", "date_of_birth": "640812", "date_of_expiry": "201031"}
OUT = "crosscheck-passauf"


def load(name: str) -> list[dict]:
    return json.loads((ROOT / "suites" / f"{name}.json").read_text(encoding="utf-8"))["entries"]


def passauf_only(entries: list[dict]) -> list[dict]:
    return [{k: v for k, v in e.items() if k != "icao_p4"} for e in entries if e["library"] == "passauf"]


def main() -> None:
    out = ROOT / "profiles" / OUT
    out.mkdir(exist_ok=True)
    for old in out.glob("*.json"):
        old.unlink()
    pace = {e["test_case"]: e for e in passauf_only(load("pace"))}
    independent = {e["test_case"]: e for e in passauf_only(load("independent"))}
    entries, n_prof = [], 0
    for step, (harness_step, step_name) in STEPS.items():
        for sw_or_channel in STATUS_WORDS + CHANNEL_FAULTS:
            channel = sw_or_channel if sw_or_channel in CHANNEL_FAULTS else "sw"
            sw = "" if channel != "sw" else sw_or_channel
            kind = sw.lower() if sw else channel.replace("_", "-")
            entries.append(pace[f"PACE-{harness_step}-{kind}"])
            pid = f"VSC-pace-{step}-{kind}"
            if pid in independent:
                entries.append(independent[pid])
                continue
            vs = {"pace_step": step, "pace_sw": sw or "6FFF"}
            if channel != "sw":
                vs["pace_channel"] = channel
            what = f"SW {sw}" if sw else channel
            p = {"id": pid, "name": f"Independent chip: PACE fails at {step_name} ({what})", "mechanism": "PACE",
                 "condition": "pace_fail_independent", "tier": "independent", "mrz": dict(VSC_MRZ),
                 "peer": "vsmartcard", "vsmartcard": vs}
            rel = f"profiles/{OUT}/{pid}.json"
            (ROOT / rel).write_text(json.dumps(p, indent=2) + "\n", encoding="utf-8", newline="\n")
            n_prof += 1
            expect, reasons = gs.pace_fault_expect(gs.INDEPENDENT_PACE_FAULT, channel, sw)
            entries += gs.with_reasons(passauf_only(gs.entries_for(rel, p, "VSC-PACE", expect)), reasons)
    for suite_id, suite_entries, what in (
            (OUT, entries, "passauf v0.2.0"),
            (f"{OUT}-v021", gs.passauf_v021({OUT: entries}),
             "passauf v0.2.1, built from drivers/rust-v0.2.1 (HUSHPROBE_PASSAUF_DRIVER=drivers/rust-v0.2.1)")):
        for e in suite_entries:
            e.pop("source_suite", None)
        suite = {"suite_id": suite_id, "seed": 1, "n": 1,
                 "description": (f"{what} on both chips at every PACE failure kind of MSE:Set AT and General "
                                 "Authenticate step 1, in pairs for hushprobe crosscheck "
                                 "(profiles/generate_crosscheck_passauf_profiles.py)."),
                 "entries": suite_entries}
        (ROOT / "suites" / f"{suite_id}.json").write_text(json.dumps(suite, indent=2) + "\n", encoding="utf-8",
                                                          newline="\n")
        print(f"wrote suites/{suite_id}.json ({len(suite_entries)} runs)")
    print(f"wrote {n_prof} profiles")


if __name__ == "__main__":
    main()
