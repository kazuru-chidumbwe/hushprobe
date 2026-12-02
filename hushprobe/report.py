"""Machine-readable results for other people's CI: JUnit XML and SARIF 2.1.0.

JUnit: one test case per run; it fails when the outcome differs from the expected one, or the run is
invalid or the driver failed. A not_applicable run is reported as skipped, never as passed: the peer did not
deliver the failure, so the run says nothing about the library. Other cases without an expectation
pass and carry the outcome as a property.

SARIF: one result per run whose failure did not reach the caller as an error (``silent``, ``status_only``)
and per run that differed from its expectation, so code-scanning views list them.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from hushprobe import __version__
from hushprobe.oracle import Observation, decide
from hushprobe.records import CaseRecord

BAD_OUTCOMES = {"invalid", "driver_failed", "run_error"}

SARIF_RULES = {
    "HP001": ("silent", "error",
              "The injected failure was delivered, and nothing the application can reach reports it."),
    "HP002": ("status-only", "warning",
              "The injected failure was delivered; the call returned normally and only a returned field reports it."),
    "HP003": ("unexpected-outcome", "error",
              "The outcome differs from the expectation recorded for this case."),
}


def _why(r: CaseRecord) -> str:
    try:
        return decide(Observation.from_dict(r.observation))[1].because
    except (KeyError, TypeError):
        return ""


def junit(records: list[CaseRecord], suite_id: str, path: Path, errors: list[str] = ()) -> None:
    failures = [r for r in records if r.as_expected is False or r.outcome in BAD_OUTCOMES]
    skipped = [r for r in records if r.outcome == "not_applicable" and r not in failures]
    total_time = sum(r.seconds or 0.0 for r in records)
    ts = ET.Element("testsuite", name=f"hushprobe.{suite_id}", tests=str(len(records) + len(errors)),
                    failures=str(len(failures)), errors=str(len(errors)), skipped=str(len(skipped)),
                    time=f"{total_time:.3f}")
    for r in records:
        tc = ET.SubElement(ts, "testcase", classname=f"{r.domain}.{r.library}.{r.arm}", name=r.case,
                           time=f"{(r.seconds or 0.0):.3f}")
        props = ET.SubElement(tc, "properties")
        for k, v in (("outcome", r.outcome), ("expected", " or ".join(r.expected or []) or "none"),
                     ("fault", r.fault), ("record", r.source), ("hang", str(r.hang).lower())):
            ET.SubElement(props, "property", name=k, value=str(v))
        if r in failures:
            want = " or ".join(r.expected or []) or "surfaced, status_only or silent"
            f = ET.SubElement(tc, "failure", message=f"expected {want}, got {r.shown}", type=r.outcome)
            f.text = _why(r)
        elif r in skipped:
            ET.SubElement(tc, "skipped", message="not_applicable: the peer did not deliver the failure, so the run says nothing about the library")
        out = ET.SubElement(tc, "system-out")
        out.text = f"{r.shown}: {_why(r)}"
    for i, e in enumerate(errors):
        tc = ET.SubElement(ts, "testcase", classname="hushprobe.harness", name=f"harness-{i + 1}")
        ET.SubElement(tc, "error", message=e.splitlines()[0][:200]).text = e
    ET.indent(ts)
    path.write_text(ET.tostring(ts, encoding="unicode", xml_declaration=True) + "\n", encoding="utf-8", newline="\n")


def sarif(records: list[CaseRecord], suite_id: str, path: Path, suite_file: str = "suites") -> None:
    results = []
    for r in records:
        hits = []
        if r.outcome == "silent":
            hits.append("HP001")
        elif r.outcome == "status_only":
            hits.append("HP002")
        if r.as_expected is False:
            hits.append("HP003")
        for rule in hits:
            want = " or ".join(r.expected or [])
            text = f"{r.library} ({r.arm}), case {r.case}, fault {r.fault}: {r.shown}. {_why(r)}"
            if rule == "HP003":
                text = f"{r.library} ({r.arm}), case {r.case}: expected {want}, got {r.shown}."
            results.append({
                "ruleId": rule,
                "level": SARIF_RULES[rule][1],
                "message": {"text": text},
                "locations": [{
                    "physicalLocation": {"artifactLocation": {"uri": suite_file}, "region": {"startLine": 1}},
                    "logicalLocations": [{"name": r.case, "fullyQualifiedName": r.key, "kind": "test"}],
                }],
                "partialFingerprints": {"hushprobeCase": r.key},
                "properties": {"outcome": r.outcome, "hang": r.hang, "observation": r.observation, "record": r.source},
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "HushProbe", "version": __version__,
                "informationUri": "https://github.com/kazuru-chidumbwe/hushprobe",
                "rules": [{"id": rid, "name": name, "shortDescription": {"text": desc},
                           "defaultConfiguration": {"level": level}}
                          for rid, (name, level, desc) in SARIF_RULES.items()],
            }},
            "automationDetails": {"id": f"hushprobe/{suite_id}/"},
            "results": results,
        }],
    }
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
