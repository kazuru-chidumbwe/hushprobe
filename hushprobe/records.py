"""One normalised record per case, whatever the domain.

eMRTD drivers write one JSON artifact per run (``schemas/run-artifact-v1.json``); the WebAuthn and TLS
runners write one JSON line per (library or arm, case) to ``results.jsonl``. ``CaseRecord`` gives the
commands below one shape for all three.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

# Keys whose values are what the library returned to its caller, or what the caller chose.
_RAW_SUFFIXES = ("_err", "_error", "_success", "_ok")
_RAW_KEYS = ("caller_options", "fault_point", "normalized_failure", "access_control", "error", "error_type",
             "status", "fields", "returned_error", "status_signal", "handshake_done", "integrator", "peer_report")
_SKIP = {"observation", "observations", "provenance", "trace", "outcome", "observability_score",
         "observability_meaning", "run_id"}


class RecordError(ValueError):
    """A file that should hold a run record does not: not JSON, not an object, or no outcome and observation."""


@dataclass
class CaseRecord:
    domain: str                     # emrtd, webauthn or tls
    case: str                       # test case or fault case id
    library: str
    arm: str                        # library plus the caller's choices (variant, arm or library@release)
    fault: str                      # where the failure was injected, or the fault id
    observation: dict[str, bool]
    outcome: str
    source: str                     # file the record came from
    raw: dict[str, Any] = field(default_factory=dict)
    expected: Optional[list[str]] = None
    seconds: Optional[float] = None
    delivery: list[dict] = field(default_factory=list)   # last wire exchanges or the peer's delivery report
    provenance: dict[str, Any] = field(default_factory=dict)
    hang: bool = False              # the call was still running at the driver's limit (one of the five outcomes still)
    accepted: Optional[bool] = None             # the caller got a result without an error (None: not recorded)
    expected_accepted: Optional[bool] = None    # what a suite or baseline requires of accepted (None: no requirement)
    # The peer delivers the injected failure once per run. Commands of the faulted mechanism that follow it (a resend,
    # or the step started again) are counted here; the fault then does not count as delivered, so the run is not a
    # single-fault run and is reported apart. recovered_by_resend: a resend then completed the step.
    after_fault: int = 0
    recovered_by_resend: bool = False

    @property
    def key(self) -> str:
        return f"{self.domain}/{self.library}/{self.arm}/{self.case}"

    @property
    def shown(self) -> str:
        """The outcome as reports print it: a hang is marked, so it is not read as a quiet return."""
        if self.recovered_by_resend:
            return f"{self.outcome} (recovered by resend)"
        if self.after_fault:
            return f"{self.outcome} (retried after the fault)"
        return f"{self.outcome} (hang)" if self.hang else self.outcome

    @property
    def as_expected(self) -> Optional[bool]:
        if self.expected is None:
            return None
        if self.outcome not in self.expected:
            return False
        if self.expected_accepted is not None and self.accepted != self.expected_accepted:
            return False
        return True


def _raw_fields(d: dict) -> dict:
    out = {}
    for k, v in d.items():
        if k in _SKIP:
            continue
        if k in _RAW_KEYS or k.endswith(_RAW_SUFFIXES):
            out[k] = v
    return out


def _delivery(trace: list[dict]) -> list[dict]:
    """The exchanges that failed (where the peer's injected failure shows), then the last exchange."""
    failed = [t for t in trace if not t.get("success", True)]
    out = failed[:4]
    if trace and trace[-1] not in out:
        out.append(trace[-1])
    return out


def _parse(text: str, where: str) -> dict:
    try:
        d = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RecordError(f"{where}: not a run record (invalid JSON: {exc.msg} at line {exc.lineno})") from None
    if not isinstance(d, dict):
        raise RecordError(f"{where}: not a run record (a JSON {type(d).__name__}, not an object)")
    return d


def from_emrtd_artifact(path: Path) -> CaseRecord:
    d = _parse(path.read_text(encoding="utf-8"), str(path))
    if not d.get("outcome") or not isinstance(d.get("observation"), dict):
        raise RecordError(f"{path}: not a run record (no outcome or no observation)")
    trace = d.get("trace") or []
    prov = d.get("provenance") or {}
    # gmrtd records these itself; the other drivers copy the peer's report (peer_report)
    mech = d.get("mechanism", "")
    peer = d.get("peer_report") if isinstance(d.get("peer_report"), dict) else {}
    after = d.get("after_fault") or (peer.get("after_fault") or {}).get(mech) or 0
    recovered = d.get("recovered_by_resend") or (peer.get("recovered_by_resend") or {}).get(mech) or False
    return CaseRecord(
        domain="emrtd",
        case=d.get("test_case", ""),
        library=d.get("library", ""),
        arm=d.get("variant", "baseline"),
        fault=d.get("fault_point") or d.get("mechanism", ""),
        observation={k: bool(v) for k, v in (d.get("observation") or {}).items()},
        outcome=d.get("outcome", ""),
        source=str(path),
        raw=_raw_fields(d),
        delivery=_delivery(trace),
        provenance=prov,
        hang=d.get("hang") is True,
        accepted=not (d.get("observation") or {}).get("returned_error") and d.get("hang") is not True,
        after_fault=int(after),
        recovered_by_resend=bool(recovered),
    )


def from_result_row(row: dict, domain: str, source: str) -> CaseRecord:
    """A row of webauthn/run.py or tls/run.py results.jsonl."""
    if domain == "tls":
        drv = row.get("driver") or {}
        return CaseRecord(
            domain="tls", case=row.get("case", ""), library=row.get("arm", "").split("-")[0],
            arm=row.get("arm", ""), fault=row.get("case", ""),
            observation=row.get("observation") or {}, outcome=row.get("outcome") or "run_error",
            source=source, raw={**_raw_fields(drv), **({"run_error": row["run_error"]} if "run_error" in row else {})},
            seconds=row.get("elapsed_s"), delivery=[row["peer"]] if row.get("peer") else [],
            provenance={"pass": row.get("pass")},
            hang=row.get("driver_timeout") is True,
            accepted=row["accepted"] if isinstance(row.get("accepted"), bool) else None,
        )
    rec = row.get("record") or {}
    return CaseRecord(
        domain="webauthn", case=row.get("case", ""), library=row.get("library", "").split("@")[0],
        arm=row.get("library", ""), fault=row.get("fault", row.get("case", "")),
        observation=row.get("observations") or {}, outcome=row.get("outcome", ""), source=source,
        raw={**_raw_fields(rec), **({"fields": rec["fields"]} if "fields" in rec else {})},
        seconds=row.get("seconds"),
        delivery=[{"peer_sha256": row.get("peer_sha256"), "passed_sha256": rec.get("passed_sha256")}],
        provenance={"version": row.get("version"), "oracle_sha256": row.get("oracle_sha256")},
        accepted=row["ceremony_accepted"] if isinstance(row.get("ceremony_accepted"), bool) else None,
    )


def load(path: Path) -> Iterator[CaseRecord]:
    """A run artifact, a results.jsonl, or a log directory holding either."""
    path = Path(path)
    if path.is_dir():
        if (path / "results.jsonl").is_file():
            yield from load(path / "results.jsonl")
            return
        for p in sorted(path.glob("*.json")):
            if p.name in {"artifact-manifest.json", "environment.json", "RUN.json", "SCORE.json"} \
                    or p.name.startswith("summary") or p.name.startswith("hushprobe-"):
                continue
            yield from_emrtd_artifact(p)
        return
    if path.suffix == ".jsonl":
        meta = path.parent / "RUN.json"
        domain = "tls" if meta.is_file() and "arms" in json.loads(meta.read_text(encoding="utf-8")) else "webauthn"
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
            if line.strip():
                yield from_result_row(_parse(line, f"{path}:{i + 1}"), domain, f"{path}:{i + 1}")
        return
    yield from_emrtd_artifact(path)


def expected_outcomes(entry: dict, provenance: dict) -> Optional[list[str]]:
    """A suite entry's ``expect_outcome``: one outcome, a list, or {gmrtd commit prefix: outcome}."""
    want = entry.get("expect_outcome")
    if want is None:
        return None
    if isinstance(want, dict):
        pin = provenance.get("gmrtd_commit") or ""
        matches = [v for k, v in want.items() if pin.startswith(k)]
        if not matches:
            return None
        want = matches[0]
    return list(want) if isinstance(want, list) else [want]


def expected_accepted(entry: dict) -> Optional[bool]:
    """Whether a suite entry requires the caller to get a result without an error (``expect_accepted``, or the TLS
    suite's ``accepted``); None when the entry does not say."""
    for key in ("expect_accepted", "accepted"):
        if isinstance(entry.get(key), bool):
            return entry[key]
    return None
