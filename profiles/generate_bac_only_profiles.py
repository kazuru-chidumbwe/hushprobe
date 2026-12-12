#!/usr/bin/env python3
"""Access control on a chip without PACE (BAC only), with the right and a wrong MRZ, every library entry.

The independent chip serves no EF.CardAccess (card_access "none"), so every reader uses BAC. With a wrong MRZ
the chip refuses EXTERNAL AUTHENTICATE; observe_refusals records that refusal as the delivered fault under
"PACE", the key the drivers read for the access-control step. The chip serves LDS files in plain after a failed BAC
(access_control "serve", vsmartcard as shipped); profiles/generate_bac_only_access_profiles.py runs the same cells on a chip that
serves and on one that enforces. Writes profiles/bac-only/*.json and suites/bac-only.json.

Expectations for the wrong MRZ (the right MRZ is a positive control: not_applicable, read succeeds):
  gmrtd, every pin, default and opt-in fallback: performBac records the BAC error in Session.BacErr and
    returns nil ("NB errors are just recorded at this point"; reader.go at 8fea245, 64bd6ab, b861835, and
    unchanged in v1.4.0, v1.7.1 and v1.8.0); no PACE error exists to fail closed on, so ReadDocument returns
    no error and the failure is only in the session: status_only (the session's BacErr is the status signal).
  gmrtd + guard: the guard checks the access-control error (PaceErr, else BacErr): surfaced.
  JMRTD, both integrators: no EF.CardAccess, so the read routine calls doBAC, which throws; the integrator
    patterns catch only PACE, so the BAC exception leaves the read routine: surfaced.
  dmrtd: no PACEInfo, so the driver calls Passport.startSession (BAC), which throws on failure: surfaced.
  emrtd-dotnet and passauf: with no PACE on the chip both run BAC and return its error: surfaced.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MRZ = {"document_number": "T22000129", "date_of_birth": "640812", "date_of_expiry": "201031"}
WRONG = dict(MRZ, document_number="T22000120")


def expect_wrong(e: dict) -> str:
    if e["library"] == "gmrtd":
        return "surfaced" if e["variant"].endswith("guard") else "status_only"
    return "surfaced"


def main() -> None:
    out = ROOT / "profiles" / "bac-only"
    out.mkdir(exist_ok=True)
    cells = {
        "VSC-bac-only-success": ("Independent chip without PACE: BAC with the right MRZ", MRZ, "bac_only_success",
                                 {"card_access": "none", "access_control": "serve"}),
        "VSC-bac-only-wrong-mrz": ("Independent chip without PACE: BAC with an MRZ with one character changed",
                                   WRONG, "bac_only_wrong_key",
                                   {"card_access": "none", "observe_refusals": "PACE", "access_control": "serve"}),
    }
    for pid, (name, mrz, cond, vs) in cells.items():
        p = {"id": pid, "name": name, "mechanism": "PACE", "condition": cond, "tier": "independent",
             "mrz": mrz, "peer": "vsmartcard", "vsmartcard": vs}
        (out / f"{pid}.json").write_text(json.dumps(p, indent=2) + "\n", encoding="utf-8", newline="\n")
    base = [e for e in json.loads((ROOT / "suites/independent.json").read_text(encoding="utf-8"))["entries"]
            if e["test_case"] == "VSC-pace-success"]
    entries = []
    for pid in cells:
        for e in base:
            n = {k: v for k, v in e.items() if k not in ("expect_observation", "held_out")}
            n["scenario_id"] = e["scenario_id"].replace("VSC-pace-success", pid)
            n["test_case"] = pid
            n["cell"] = pid
            n["profile"] = f"profiles/bac-only/{pid}.json"
            n["expect_outcome"] = "not_applicable" if pid.endswith("success") else expect_wrong(e)
            entries.append(n)
    suite = {"suite_id": "bac-only",
             "description": ("A chip without PACE that serves LDS files after a failed BAC, read over BAC with the "
                             "right and a wrong MRZ, every library entry. Expectations from source "
                             "(profiles/generate_bac_only_profiles.py)."),
             "seed": 1, "n": 1, "entries": entries}
    (ROOT / "suites/bac-only.json").write_text(json.dumps(suite, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(entries)} entries")


if __name__ == "__main__":
    main()
