"""``hushprobe replay``: rerun exactly one case from its saved record and compare.

For an eMRTD record the suite entry is found by (test case, library, arm) in the suite the record
names (the ``hushprobe-suite.json`` saved next to it, else ``suites/<suite_id>.json``). Before the rerun the
profile's SHA-256 and the harness commit are compared with the recorded ones, so a replay on changed
inputs is reported as such. WebAuthn and TLS rows are rerun through their runners for one library or
arm and one case.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from hushprobe import catalogue, runner
from hushprobe.paths import ROOT
from hushprobe.records import CaseRecord


@dataclass
class Replay:
    original: CaseRecord
    rerun: Optional[CaseRecord]
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def same(self) -> bool:
        return (self.rerun is not None and self.rerun.outcome == self.original.outcome
                and self.rerun.observation == self.original.observation)


def _sha256(p: Path) -> str:
    import hashlib
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _head() -> str:
    env = os.environ.get("HUSHPROBE_COMMIT")
    if env:
        return env
    p = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    return p.stdout.strip() or "unknown"


def find_entry(rec: CaseRecord, suite_hint: Optional[str] = None) -> tuple[dict, dict]:
    candidates = []
    if suite_hint:
        candidates.append(suite_hint)
    saved = Path(rec.source).parent / "hushprobe-suite.json"
    if saved.is_file():
        candidates.append(str(saved))
    if rec.provenance.get("suite_id"):
        candidates.append(rec.provenance["suite_id"])
    for c in candidates:
        try:
            suite = catalogue.load_suite(c)
        except FileNotFoundError:
            continue
        for e in suite["entries"]:
            if (e.get("test_case"), e.get("library"), e.get("variant")) == (rec.case, rec.library, rec.arm):
                return suite, e
    raise LookupError(f"no suite entry for {rec.case} / {rec.library} / {rec.arm} "
                      f"(looked in: {', '.join(candidates) or 'nothing'}); pass --suite")


def replay(rec: CaseRecord, log_dir: Optional[Path] = None, suite_hint: Optional[str] = None) -> Replay:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_dir = log_dir or ROOT / "logs" / f"replay-{rec.domain}-{rec.library}-{rec.case}-{ts}"
    out = Replay(rec, None)
    if rec.domain == "emrtd":
        suite, entry = find_entry(rec, suite_hint)
        prof = ROOT / entry["profile"]
        want = rec.provenance.get("profile_sha256")
        if want and prof.is_file() and _sha256(prof) != want:
            out.notes.append(f"profile {entry['profile']} changed since the record (SHA-256 differs)")
        rec_commit = rec.provenance.get("harness_commit", "")
        head = _head()
        if rec_commit and head and not head.startswith(rec_commit[:12]) and not rec_commit.startswith(head[:12]):
            out.notes.append(f"harness commit differs: recorded {rec_commit[:12]}, now {head[:12]}")
        res = runner.run_emrtd(suite, [entry], log_dir, n=1)
    else:
        res = runner.run_domain(rec.domain, log_dir, only=rec.arm, cases=rec.case)
    out.errors = res.errors
    matches = [r for r in res.records if r.case == rec.case]
    out.rerun = matches[0] if matches else None
    if out.rerun is None and not out.errors:
        out.errors.append("the rerun produced no record for this case")
    return out


def lines(r: Replay):
    o = r.original
    yield f"replay    {o.case}   {o.library} / {o.arm}   ({o.domain})"
    for n in r.notes:
        yield f"note      {n}"
    for e in r.errors:
        yield f"error     {e}"
    if r.rerun is None:
        return
    yield f"recorded  {o.outcome:15} {json.dumps(o.observation, sort_keys=True)}"
    yield f"now       {r.rerun.outcome:15} {json.dumps(r.rerun.observation, sort_keys=True)}"
    yield f"result    {'SAME' if r.same else 'DIFFERENT'}   new record {r.rerun.source}"
