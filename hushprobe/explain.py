"""``hushprobe explain``: why a run got its outcome.

Shows the five observations with what each means, the rule of the oracle that decided the outcome,
what the library actually returned to its caller, and the evidence that the peer delivered the
failure. The outcome is recomputed from the recorded observations; a record whose stored outcome
differs from the oracle's is flagged.
"""

from __future__ import annotations

import json
from typing import Iterable

from hushprobe.oracle import FIELDS, OBSERVATION_MEANING, RULES, Observation, decide
from hushprobe.records import CaseRecord


def _short(v, width: int = 100) -> str:
    s = v if isinstance(v, str) else json.dumps(v, sort_keys=True)
    s = s.replace("\n", " ")
    return s if len(s) <= width else s[: width - 3] + "..."


def explain(r: CaseRecord) -> Iterable[str]:
    yield f"case      {r.case}"
    yield f"library   {r.library}   arm {r.arm}   domain {r.domain}"
    yield f"fault     {r.fault or 'none injected'}"
    try:
        obs = Observation.from_dict(r.observation)
    except KeyError as exc:
        yield f"outcome   {r.outcome}   (record has no observation field {exc}; cannot explain)"
        return
    outcome, rule = decide(obs)
    exp = ""
    if r.expected is not None:
        exp = f"   expected {' or '.join(r.expected)}   {'as expected' if r.as_expected else 'DIFFERENT'}"
    yield f"outcome   {outcome.value}{exp}"
    if r.outcome and r.outcome != outcome.value:
        yield f"WARNING   the record says {r.outcome!r}, but the oracle gives {outcome.value!r} for these observations"
    n = RULES.index(rule) + 1
    yield ""
    yield f"decided by rule {n} of {len(RULES)}: {rule.because}"
    for i, earlier in enumerate(RULES[: n - 1], start=1):
        yield f"  (rule {i}, {earlier.outcome.value}, did not apply)"
    yield ""
    yield "observations"
    for f in FIELDS:
        yield f"  {f:15} {str(r.observation.get(f, False)).lower():6} {OBSERVATION_MEANING[f]}"
    yield ""
    yield "what the library returned to the caller"
    if r.raw:
        for k in sorted(r.raw):
            v = r.raw[k]
            if v in ("", None, {}, []):
                continue
            yield f"  {k:22} {_short(v)}"
    else:
        yield "  (no returned fields recorded)"
    yield ""
    yield "delivery evidence"
    if not r.delivery:
        yield "  (none recorded)"
    for d in r.delivery:
        if "capdu" in d or "rapdu" in d:
            yield f"  {d.get('label', ''):28} {d.get('capdu', '')[:24]:24} -> {d.get('rapdu', '')[-8:]:8} " \
                  f"{'ok' if d.get('success') else 'failed'}"
        else:
            yield "  " + _short(d, 110)
    if r.provenance:
        keep = {k: r.provenance[k] for k in ("harness_commit", "profile_path", "profile_sha256", "driver",
                                             "gmrtd_commit", "suite_id", "scenario_id", "version", "pass")
                if r.provenance.get(k) not in (None, "")}
        if keep:
            yield ""
            yield "recorded with"
            for k, v in keep.items():
                yield f"  {k:15} {v}"
    yield f"  {'record':15} {r.source}"
    if r.seconds is not None:
        yield f"  {'seconds':15} {r.seconds}"
