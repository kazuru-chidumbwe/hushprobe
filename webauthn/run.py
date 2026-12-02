#!/usr/bin/env python3
"""Run the WebAuthn fault cases against one or more relying-party library drivers and classify.

For every (library, case) the driver prints its raw record (see webauthn/drivers/*). This runner
derives the five observations of the caller-boundary oracle from that record and the peer's
delivery report, then classifies them with the oracle (classifier/observability.py):

  fired           the delivery report names an injected fault and the driver passed exactly the
                  bytes the peer reported (SHA-256 match)
  returned_error  the verification call raised or returned an error
  status_signal   a field of the returned result reports the check that the fault violates as
                  failed (STATUS_FIELDS below; listed per library in webauthn/STATUS-SIGNALS.md)
  failed          returned_error or status_signal: the library recorded the failure
  succeeded       a field of the returned result reports that same check as passed

Results go to <out>/results.jsonl, one row per run with the peer's delivery report (``delivery``), the driver's
raw record and the library version, and are compared with an expectations file when --expectations is given.
Rows follow schemas/webauthn-result-v1.json and RUN.json follows schemas/webauthn-run-v1.json;
``hushprobe validate`` checks both and derives the observations again from each row.

``--peer independent`` generates the cases with webauthn/independent/authenticator.py (python-fido2) instead of the
harness peer; ``hushprobe crosscheck webauthn`` runs both and compares them.

Usage: python3 webauthn/run.py --drivers webauthn/drivers.json --out logs/webauthn/<run-id> [--peer harness|independent]
       [--expectations FILE]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PEERS = {"harness": ROOT / "webauthn" / "authenticator.py",
         "independent": ROOT / "webauthn" / "independent" / "authenticator.py"}
sys.path.insert(0, str(ROOT))
from classifier.observability import Observation, classify  # noqa: E402
from classifier.provenance import _git_head  # noqa: E402

# Per library: result fields that count as a status signal, the value that means "failed", and the
# faults whose check the field reports on. A field counts only if its value alone states that the
# property the violated step enforces did not hold (webauthn/STATUS-SIGNALS.md). Raw values that a
# caller would have to compare with something else (a new signature count against the stored one, a
# BS flag against a BE flag) do not count.
ALL_R = {"R-TYPE", "R-CHAL", "R-ORIG", "R-RPID", "R-UP", "R-UV", "R-BS", "R-ASIG",
         "R-UPUV", "R-ORIGPORT", "R-XORIG", "R-NONESTMT", "R-ALG"}  # second line: further faults
ALL_A = {"A-TYPE", "A-CHAL", "A-ORIG", "A-RPID", "A-UP", "A-UV", "A-BS", "A-SIG", "A-CNT",
         "A-UPUV", "A-ORIGPORT", "A-XORIG", "A-UH", "A-CRED", "A-CNTEQ"}
CNT = {"A-CNT", "A-CNTEQ"}  # 7.2 step 22
UV = {"R-UV", "A-UV"}
STATUS_FIELDS: dict[str, list[tuple[str, object, set[str]]]] = {
    "py_webauthn": [("user_verified", False, UV)],
    "simplewebauthn": [("verified", False, ALL_R | ALL_A), ("userVerified", False, UV)],
    "go-webauthn": [("user_verified", False, UV), ("clone_warning", True, CNT)],
    "java-webauthn-server": [("success", False, ALL_A), ("signature_counter_valid", False, CNT),
                             ("user_verified", False, UV)],
    "webauthn4j-nonstrict": [("user_verified", False, UV)],
    "webauthn4j-strict": [("user_verified", False, UV)],
    "fido2-net-lib": [],
}


def run_driver(cmd: str, case_dir: Path) -> dict:
    p = subprocess.run(shlex.split(cmd) + [str(case_dir)], capture_output=True, text=True, timeout=300)
    lines = [line for line in p.stdout.splitlines() if line.startswith("{")]
    if p.returncode != 0 or not lines:
        return {"driver_failed": True, "rc": p.returncode, "stderr": p.stderr[-500:]}
    return json.loads(lines[-1])


def observe(lib: str, report: dict, rec: dict) -> dict:
    fault = report["fault"]
    fired = bool(report["injected"]) and rec.get("passed_sha256") == report["response_sha256"]
    status = succeeded = False
    if not rec["returned_error"]:
        for field, bad, faults in STATUS_FIELDS[lib.split("@")[0]]:  # "lib@release" arms share the rule
            if fault in faults and field in rec["fields"]:
                if rec["fields"][field] == bad:
                    status = True
                else:
                    succeeded = True
    return {"fired": fired, "failed": rec["returned_error"] or status, "succeeded": succeeded and not status,
            "returned_error": rec["returned_error"], "status_signal": status}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--drivers", default=str(ROOT / "webauthn" / "drivers.json"))
    ap.add_argument("--cases", default=None, help="existing case directory; default: generate into <out>/cases")
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default=None, help="comma-separated library names")
    ap.add_argument("--case", default=None, help="comma-separated case ids (default: every case)")
    ap.add_argument("--expectations", default=None, help="expectations JSON committed before the run")
    ap.add_argument("--peer", choices=sorted(PEERS), default="harness", help="the fault peer that writes the cases")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    cases = Path(a.cases) if a.cases else out / "cases"
    if not a.cases:
        subprocess.run([sys.executable, str(PEERS[a.peer]), "--out", str(cases)], check=True)
    vendor = os.environ.get("VENDOR_DIR", str(ROOT.parent / "_vendor"))
    drivers = {k: v.replace("{ROOT}", str(ROOT)).replace("{VENDOR}", vendor)
               for k, v in json.loads(Path(a.drivers).read_text(encoding="utf-8")).items()}
    only = set(a.only.split(",")) if a.only else None
    case_ids = set(a.case.split(",")) if a.case else None
    oracle_sha = hashlib.sha256((ROOT / "classifier" / "observability.py").read_bytes()).hexdigest()
    commit, dirty = _git_head(ROOT)  # HUSHPROBE_COMMIT in the image, which has no .git
    (out / "RUN.json").write_text(json.dumps({
        "harness_commit": commit, "harness_dirty": dirty,
        "oracle_sha256": oracle_sha, "drivers": drivers, "peer": a.peer,
        "peer_sha256": hashlib.sha256(PEERS[a.peer].read_bytes()).hexdigest()}, indent=2) + "\n", encoding="utf-8")
    rows = []
    for lib, cmd in drivers.items():
        if only and lib not in only:
            continue
        for case_dir in sorted(p for p in cases.iterdir() if p.is_dir()):
            report = json.loads((case_dir / "report.json").read_text(encoding="utf-8"))
            if case_ids and report["case"] not in case_ids:
                continue
            t0 = time.monotonic()
            rec = run_driver(cmd, case_dir)
            seconds = round(time.monotonic() - t0, 3)
            if rec.get("driver_failed"):
                row = {"library": lib, "case": report["case"], "outcome": "driver_failed", "record": rec}
            else:
                obs = observe(lib, report, rec)
                row = {"library": lib, "version": rec.get("version"), "case": report["case"], "fault": report["fault"],
                       "ceremony": report["ceremony"], "observations": obs,
                       "outcome": classify(Observation.from_dict(obs)).value,
                       "ceremony_accepted": not rec["returned_error"], "record": rec, "delivery": report,
                       "peer_sha256": report["peer_sha256"], "oracle_sha256": oracle_sha}
            row["seconds"] = seconds
            rows.append(row)
            print(f"{lib:16} {row['case']:12} {row['outcome']:15} {(row.get('record', {}).get('error_type') or '')}", flush=True)
    with (out / "results.jsonl").open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    if a.expectations:
        exp = json.loads(Path(a.expectations).read_text(encoding="utf-8"))
        bad = []
        for r in rows:
            e = exp.get(r["library"], {}).get(r["case"])
            if e is None or e["outcome"] != r["outcome"]:
                bad.append((r["library"], r["case"], e and e["outcome"], r["outcome"]))
            if r["case"].endswith("OK") or "-OK-" in r["case"]:
                if not r.get("ceremony_accepted"):
                    bad.append((r["library"], r["case"], "positive control accepted", "refused"))
        (out / "VERIFY.txt").write_text("\n".join(f"{lib} {c}: expected {e}, got {g}" for lib, c, e, g in bad) + "\n"
                                        if bad else "all outcomes as expected\n", encoding="utf-8")
        print(f"verify: {len(bad)} mismatches")
        if bad:
            sys.exit(1)


if __name__ == "__main__":
    main()
