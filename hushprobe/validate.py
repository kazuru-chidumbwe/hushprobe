"""``hushprobe validate``: check run records and log directories without running anything.

For every record (an eMRTD run artifact, or a row of a WebAuthn or TLS ``results.jsonl``):
  - it parses and has an outcome and the five observations;
  - the stored outcome is the one the oracle gives for the stored observations;
  - eMRTD artifacts also pass the JSON Schema (``schemas/run-artifact-v1.json``) and name a harness commit, and
    a record whose trace shows the targeted command answered with the injected status word must have ``fired``
    true: the drivers read ``fired`` from the chip's delivery report and treat a missing or unreadable report as
    not delivered, so this catches a lost report from the record itself.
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

INCOMPLETE = {"driver_failed", "run_error"}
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
    if r.outcome in INCOMPLETE:
        yield f"{where}: the run did not complete ({r.outcome})"
        return
    missing = [f for f in FIELDS if f not in r.observation]
    if missing:
        yield f"{where}: observation lacks {', '.join(missing)}"
        return
    want = decide(Observation.from_dict(r.observation))[0].value
    if want != r.outcome:
        yield f"{where}: stored outcome {r.outcome!r}, but the oracle gives {want!r} for its observations"


# Targeted commands per injected status word: instruction byte and, where it matters, P1P2 (hex, upper case).
_TARGETS = {"pace_sw": (("22", "C1A4"), ("86", None)), "ca_sw": (("22", "41A4"), ("22", "41A6")), "aa_sw": (("88", None),)}


def _delivery_contradiction(path: Path) -> Iterator[str]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if (doc.get("observation") or {}).get("fired"):
        return
    prof = (doc.get("provenance") or {}).get("profile_path") or ""
    pf = Path(prof) if Path(prof).is_absolute() else paths.ROOT / prof
    if not prof or not pf.is_file():
        return
    profile = json.loads(pf.read_text(encoding="utf-8"))
    inj = profile.get("injection") or profile.get("vsmartcard") or {}
    for key, targets in _TARGETS.items():
        sw = str(inj.get(key) or "").upper()
        if not sw:
            continue
        for ex in doc.get("trace") or []:
            c, r = str(ex.get("capdu") or "").upper(), str(ex.get("rapdu") or "").upper()
            if len(c) >= 8 and r.endswith(sw) and any(c[2:4] == ins and (pp is None or c[4:8] == pp)
                                                        for ins, pp in targets):
                yield (f"{path}: the trace shows {c[:8]} answered with the injected {sw}, but fired is false "
                       "(the chip's delivery report was missing or not read)")
                return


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
            v.problems.extend(_delivery_contradiction(f))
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
