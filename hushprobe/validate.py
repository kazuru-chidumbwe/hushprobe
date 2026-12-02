"""``hushprobe validate``: check run records and log directories without running anything.

For every record (an eMRTD run artifact, or a row of a WebAuthn or TLS ``results.jsonl``):
  - it parses and has an outcome and the five observations;
  - the stored outcome is the one the oracle gives for the stored observations;
  - eMRTD artifacts also pass the JSON Schema (``schemas/run-artifact-v1.json``) and name a harness commit, and
    a record whose trace shows the targeted command answered with the injected status word must have ``fired``
    true: the drivers read ``fired`` from the chip's delivery report and treat a missing or unreadable report as
    not delivered, so this catches a lost report from the record itself;
  - WebAuthn and TLS rows also pass their JSON Schemas (``schemas/webauthn-result-v1.json``,
    ``schemas/tls-result-v1.json``), the run directory's ``RUN.json`` passes its schema and names a harness commit,
    and the five observations are derived again from the row's raw driver record and the peer's delivery report
    with the runner's own ``observe``. For WebAuthn this repeats the delivery rule: ``fired`` holds only when a
    fault was injected and the library was passed exactly the bytes the peer reported (SHA-256).
For an eMRTD log directory, the artifact manifest is also checked with ``classifier/verify_manifest.py``: every
run file is listed with its SHA-256, findings and tables match their hashes, and outcomes match the suite saved in
the directory (``hushprobe-suite.json``) or the one given with ``--manifest``. ``--release`` adds the checks for
published artifacts (clean checkout, pipeline gates).
"""

from __future__ import annotations

import importlib.util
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


def _runner(domain: str):
    """webauthn/run.py or tls/run.py as a module, for its ``observe``."""
    spec = importlib.util.spec_from_file_location(f"_hushprobe_{domain}_run", paths.ROOT / domain / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _row_problems(domain: str, row: dict, where: str, observe) -> Iterator[str]:
    from classifier.schema_validate import validate_result_row
    for msg in validate_result_row(domain, row):
        yield f"{where}: schema {msg}"
    if "outcome" not in row or row.get("outcome") == "driver_failed":
        return
    try:
        if domain == "tls":
            if row["peer"]["fault"] != row["case"]:
                yield f"{where}: the peer injected {row['peer']['fault']!r}, but the row is case {row['case']!r}"
            want, have = observe(row["driver"], row["peer"]), row["observation"]
        else:
            if row["delivery"]["case"] != row["case"]:
                yield f"{where}: the delivery report is for {row['delivery']['case']!r}, not {row['case']!r}"
            want, have = observe(row["library"], row["delivery"], row["record"]), row["observations"]
    except (KeyError, TypeError) as exc:
        yield f"{where}: observations cannot be derived from the raw record ({exc!r} missing)"
        return
    for f in FIELDS:
        if want.get(f) != have.get(f):
            yield (f"{where}: stored {f}={have.get(f)!r}, but the driver record and the peer's delivery report "
                   f"give {want.get(f)!r}")


def _rundir_problems(domain: str, jsonl: Path) -> Iterator[str]:
    from classifier.schema_validate import validate_run_meta
    meta = jsonl.parent / "RUN.json"
    if not meta.is_file():
        yield f"{jsonl.parent}: no RUN.json (the runner writes it with the harness commit)"
        return
    doc = json.loads(meta.read_text(encoding="utf-8"))
    for msg in validate_run_meta(domain, doc):
        yield f"{meta}: schema {msg}"


def _domain_rows(path: Path, domain: str) -> Iterator[str]:
    jsonl = path / "results.jsonl" if path.is_dir() else path
    yield from _rundir_problems(domain, jsonl)
    observe = _runner(domain).observe
    for i, line in enumerate(jsonl.read_text(encoding="utf-8").splitlines()):
        if line.strip():
            yield from _row_problems(domain, json.loads(line), f"{jsonl}:{i + 1}", observe)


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

    domains = {r.domain for r in recs}
    if domains != {"emrtd"}:
        domain = domains.pop() if len(domains) == 1 else ""
        if domain not in ("webauthn", "tls"):
            v.problems.append(f"{path}: records of more than one domain ({', '.join(sorted(domains))})")
            return v
        try:
            v.problems.extend(_domain_rows(path, domain))
            v.notes.append(f"{len(recs)} {domain} rows checked against schemas/{domain}-result-v1.json, RUN.json "
                           f"against schemas/{domain}-run-v1.json, observations derived again from each row")
        except SchemaUnavailableError as exc:
            v.problems.append(f"schema check unavailable: {exc}")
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
