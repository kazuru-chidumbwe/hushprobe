"""``hushprobe validate``: check run records and log directories without running anything.

For every record (an eMRTD run artifact, or a row of a WebAuthn or TLS ``results.jsonl``):
  - it parses and has an outcome and the five observations;
  - the stored outcome is the one the oracle gives for the stored observations;
  - eMRTD artifacts also pass the JSON Schema (``schemas/run-artifact-v1.json``) and name a harness commit.
For an eMRTD log directory, the artifact manifest is also checked with ``classifier/verify_manifest.py``: every
run file is listed with its SHA-256, findings and tables match their hashes, and outcomes match the suite saved in
the directory (``hushprobe-suite.json``) or the one given with ``--manifest``. ``--release`` adds the checks for
published artifacts (clean checkout, pipeline gates).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from hushprobe import paths   # also puts the repository root on sys.path, for classifier/
from hushprobe import records
from hushprobe.oracle import FIELDS, Observation, decide

NOT_SCORED = {"driver_failed", "run_error"}
RUN_SCHEMA = paths.ROOT / "schemas" / "run-artifact-v1.json"


@dataclass
class Validation:
    checked: int = 0
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.checked > 0 and not self.problems


def _record_problems(r: records.CaseRecord) -> Iterator[str]:
    where = r.source
    if r.outcome in NOT_SCORED:
        yield f"{where}: the run did not complete ({r.outcome})"
        return
    missing = [f for f in FIELDS if f not in r.observation]
    if missing:
        yield f"{where}: observation lacks {', '.join(missing)}"
        return
    want = decide(Observation.from_dict(r.observation))[0].value
    if want != r.outcome:
        yield f"{where}: stored outcome {r.outcome!r}, but the oracle gives {want!r} for its observations"


def _schema_problems(path: Path) -> Iterator[str]:
    from classifier.schema_validate import validate_run_artifact
    doc = json.loads(path.read_text(encoding="utf-8"))
    for msg in validate_run_artifact(doc):
        yield f"{path}: schema {msg}"
    if not (doc.get("provenance") or {}).get("harness_commit"):
        yield f"{path}: provenance names no harness commit"


def _emrtd_files(log_dir: Path) -> list[Path]:
    from classifier.verify_manifest import run_files
    return [log_dir / n for n in sorted(run_files(log_dir))]


def validate(path: Path, manifest: Optional[Path] = None, release: bool = False) -> Validation:
    from classifier.schema_validate import SchemaUnavailableError
    from classifier.verify_manifest import verify

    v = Validation()
    path = Path(path)
    if not path.exists():
        v.problems.append(f"{path}: no such file or directory")
        return v
    try:
        recs = list(records.load(path))
    except records.RecordError as exc:
        v.problems.append(str(exc))
        return v
    v.checked = len(recs)
    if not recs:
        v.problems.append(f"{path}: no run records")
        return v
    for r in recs:
        v.problems.extend(_record_problems(r))

    emrtd = all(r.domain == "emrtd" for r in recs)
    if not emrtd:
        v.notes.append("WebAuthn and TLS rows: parsed and checked against the oracle (they have no JSON Schema)")
        return v
    files = _emrtd_files(path) if path.is_dir() else [path]
    try:
        for f in files:
            v.problems.extend(_schema_problems(f))
        v.notes.append(f"{len(files)} run records checked against {RUN_SCHEMA.relative_to(paths.ROOT).as_posix()}")
    except SchemaUnavailableError as exc:
        v.problems.append(f"schema check unavailable: {exc}")
    if path.is_dir():
        suite = manifest or (path / "hushprobe-suite.json")
        if not (path / "artifact-manifest.json").is_file():
            v.problems.append(f"{path}: no artifact-manifest.json (hushprobe run writes one after every eMRTD suite)")
        else:
            for e in verify(path, suite if suite.is_file() else None, check_pipeline=release):
                v.problems.append(f"{path}: manifest {e}")
            v.notes.append("artifact manifest checked" + (" against " + str(suite) if suite.is_file() else ""))
    return v


def lines(v: Validation, path: Path) -> Iterator[str]:
    for p in v.problems:
        yield "FAIL  " + p
    for n in v.notes:
        yield "note  " + n
    yield f"validate {path}: {v.checked} records, {len(v.problems)} problems"
    yield "RESULT " + ("PASS" if v.ok else "FAIL")
