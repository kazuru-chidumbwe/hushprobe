"""Tests of the hushprobe command layer. Needs only the Python dependencies in pyproject.toml (make venv);
no toolchains or peers.

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import io
import itertools
import json
import os
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hushprobe import catalogue, cli, crosscheck, explain, records, report, runner  # noqa: E402
from hushprobe.oracle import RULES, Observation, Outcome, classify, decide  # noqa: E402

VECTORS = json.loads((ROOT / "testdata/observability-vectors.json").read_text(encoding="utf-8"))


def obs(**kw) -> dict:
    base = {"fired": True, "failed": True, "succeeded": False, "returned_error": False, "status_signal": False}
    base.update(kw)
    return base


def artifact(tmp: Path, name: str, **kw) -> Path:
    d = {
        "run_id": name, "test_case": kw.pop("test_case", "PACE-mse-set-at-6a80"), "library": kw.pop("library", "gmrtd"),
        "mechanism": "PACE", "condition": "c", "tier": "wire", "variant": kw.pop("variant", "64bd6ab-default"),
        "provenance": kw.pop("provenance", {"profile_path": "profiles/pace/PACE-mse-set-at-6a80.json",
                                            "harness_commit": "abc", "suite_id": "pace", "gmrtd_commit": "64bd6ab8"}),
        "observation": kw.pop("observation", obs(returned_error=True)), "fault_point": "PACE/mse_set_at",
        "read_document_err": "pace failed: 6A80", "pace_err": "6A80", "bac_success": False,
        "trace": [{"label": "MSE:Set AT", "capdu": "0022C1A4", "rapdu": "6A80", "success": False}],
    }
    d.update(kw)
    d["outcome"] = classify(Observation.from_dict(d["observation"])).value
    p = tmp / f"{name}.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    return p


class OracleTests(unittest.TestCase):
    def test_decide_matches_classify_on_all_inputs(self):
        for bits in itertools.product([False, True], repeat=5):
            o = Observation(*bits)
            self.assertEqual(decide(o)[0], classify(o), bits)

    def test_shared_vectors(self):
        for v in VECTORS:
            self.assertEqual(decide(Observation.from_dict(v["input"]))[0].value, v["outcome"], v["id"])

    def test_rule_order_is_the_oracle_order(self):
        self.assertEqual([r.outcome for r in RULES], [Outcome.INVALID, Outcome.NOT_APPLICABLE, Outcome.SURFACED,
                                                      Outcome.STATUS_ONLY, Outcome.SILENT])


class CatalogueTests(unittest.TestCase):
    def test_every_profile_is_one_cell(self):
        profs = catalogue.profiles()
        cat = catalogue.catalogue(domain="emrtd")
        self.assertEqual(len(cat), len(profs), "two profiles map to the same cell")

    def test_every_suite_profile_is_catalogued(self):
        known = set(catalogue.catalogue().values())
        for s in catalogue.suites():
            for e in s["entries"]:
                if e["profile"].startswith("profiles/"):
                    self.assertIn(e["profile"], known, f"{s['suite_id']}: {e['profile']}")

    def test_pace_suite_covers_both_harness_pace_points(self):
        cov = catalogue.coverage(catalogue.load_suite("pace"))
        self.assertEqual(cov.by_group[("harness", "PACE", "mse_set_at")], (16, 16))
        self.assertEqual(cov.by_group[("harness", "PACE", "general_authenticate")], (16, 16))

    def test_cell_of_reads_each_injection_kind(self):
        self.assertEqual(catalogue.cell_of({"mechanism": "PACE", "id": "x", "injection":
                                            {"pace_fail_on": "mse_set_at", "pace_sw": "6fff", "pace_channel": "timeout"}}),
                         catalogue.Cell("harness", "PACE", "mse_set_at", "timeout"))
        self.assertEqual(catalogue.cell_of({"mechanism": "AA", "id": "x", "peer": "vsmartcard",
                                            "vsmartcard": {"aa_sw": "6a80"}}),
                         catalogue.Cell("independent", "AA", "internal_authenticate", "6A80"))
        self.assertEqual(catalogue.cell_of({"mechanism": "PACE", "id": "x", "peer": "vsmartcard", "vsmartcard":
                                            {"pace_step": "ga2", "pace_sw": "6FFF", "pace_channel": "timeout"}}),
                         catalogue.Cell("independent", "PACE", "ga2", "timeout"))
        self.assertEqual(catalogue.cell_of({"mechanism": "CA", "id": "x", "peer": "vsmartcard",
                                            "vsmartcard": {"dg14": True, "ca_sw": "6a80"}}),
                         catalogue.Cell("independent", "CA", "mse_set_at", "6A80"))
        self.assertEqual(catalogue.cell_of({"mechanism": "PACE", "id": "CTRL-bac-only"}),
                         catalogue.Cell("harness", "PACE", "control", "CTRL-bac-only"))


class RecordTests(unittest.TestCase):
    def test_emrtd_artifact(self):
        with tempfile.TemporaryDirectory() as t:
            r = records.from_emrtd_artifact(artifact(Path(t), "a"))
        self.assertEqual((r.domain, r.library, r.arm, r.outcome), ("emrtd", "gmrtd", "64bd6ab-default", "surfaced"))
        self.assertEqual(r.raw["pace_err"], "6A80")
        self.assertNotIn("trace", r.raw)
        self.assertEqual(r.delivery[-1]["rapdu"], "6A80")

    def test_expected_by_gmrtd_pin(self):
        e = {"expect_outcome": {"8fea245": "status_only", "64bd6ab": "surfaced"}}
        self.assertEqual(records.expected_outcomes(e, {"gmrtd_commit": "64bd6ab8fb"}), ["surfaced"])
        self.assertIsNone(records.expected_outcomes(e, {"gmrtd_commit": "ffff"}))
        self.assertEqual(records.expected_outcomes({"expect_outcome": ["a", "b"]}, {}), ["a", "b"])

    def test_result_rows(self):
        tls = records.from_result_row({"arm": "openssl-none", "case": "T-EXP", "observation": obs(), "outcome": "silent",
                                       "driver": {"error": "", "returned_error": False}, "elapsed_s": 0.2,
                                       "peer": {"fired": True}, "pass": 1}, "tls", "x")
        self.assertEqual((tls.library, tls.arm, tls.seconds), ("openssl", "openssl-none", 0.2))
        wa = records.from_result_row({"library": "py_webauthn", "case": "A-SIG", "fault": "A-SIG", "outcome": "surfaced",
                                      "observations": obs(returned_error=True), "seconds": 0.1,
                                      "record": {"error_type": "InvalidSignature", "fields": {}}}, "webauthn", "y")
        self.assertEqual((wa.library, wa.raw["error_type"]), ("py_webauthn", "InvalidSignature"))

    def test_malformed_records_are_refused_with_the_file_name(self):
        with tempfile.TemporaryDirectory() as t:
            bad = Path(t) / "bad.json"
            for text in ("{", "[1, 2]", json.dumps({"test_case": "x", "library": "gmrtd"})):
                bad.write_text(text, encoding="utf-8")
                with self.assertRaises(records.RecordError) as cm:
                    list(records.load(Path(t)))
                self.assertIn("bad.json", str(cm.exception))
            rows = Path(t) / "results.jsonl"
            rows.write_text('{"case": "c", "outcome": "surfaced"}\nnot json\n', encoding="utf-8")
            with self.assertRaises(records.RecordError) as cm:
                list(records.load(rows))
            self.assertIn("results.jsonl:2", str(cm.exception))

    def test_load_directory_skips_manifests(self):
        with tempfile.TemporaryDirectory() as t:
            artifact(Path(t), "a")
            (Path(t) / "artifact-manifest.json").write_text("{}", encoding="utf-8")
            (Path(t) / "hushprobe-suite.json").write_text("{}", encoding="utf-8")
            self.assertEqual(len(list(records.load(Path(t)))), 1)


class ExplainTests(unittest.TestCase):
    def test_names_the_deciding_rule(self):
        for o, n in ((obs(returned_error=True), 3), (obs(status_signal=True), 4), (obs(), 5), (obs(fired=False), 2),
                     (obs(succeeded=True), 1)):
            with tempfile.TemporaryDirectory() as t:
                r = records.from_emrtd_artifact(artifact(Path(t), "a", observation=o))
            text = "\n".join(explain.explain(r))
            self.assertIn(f"decided by rule {n} of 5", text)
            self.assertIn("what the library returned to the caller", text)

    def test_flags_a_stored_outcome_the_oracle_disagrees_with(self):
        with tempfile.TemporaryDirectory() as t:
            p = artifact(Path(t), "a")
            d = json.loads(p.read_text(encoding="utf-8"))
            d["outcome"] = "silent"
            p.write_text(json.dumps(d), encoding="utf-8")
            text = "\n".join(explain.explain(records.from_emrtd_artifact(p)))
        self.assertIn("WARNING", text)


class ReportTests(unittest.TestCase):
    def recs(self):
        with tempfile.TemporaryDirectory() as t:
            a = records.from_emrtd_artifact(artifact(Path(t), "a"))
            b = records.from_emrtd_artifact(artifact(Path(t), "b", observation=obs(), test_case="AA-x"))
        a.expected, b.expected, a.seconds = ["surfaced"], ["surfaced"], 0.5
        return [a, b]

    def test_junit(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "j.xml"
            report.junit(self.recs(), "smoke", p, ["harness error"])
            root = ET.parse(p).getroot()
        self.assertEqual(root.get("tests"), "3")
        self.assertEqual(root.get("failures"), "1")
        self.assertEqual(root.get("errors"), "1")
        self.assertEqual(len(root.findall("testcase/failure")), 1)

    def test_junit_reports_not_applicable_as_skipped_not_passed(self):
        with tempfile.TemporaryDirectory() as t:
            na = records.from_emrtd_artifact(artifact(Path(t), "na", observation=obs(fired=False)))
            self.assertEqual(na.outcome, "not_applicable")
            p = Path(t) / "j.xml"
            report.junit([na], "smoke", p)
            root = ET.parse(p).getroot()
        self.assertEqual((root.get("tests"), root.get("skipped"), root.get("failures")), ("1", "1", "0"))
        self.assertEqual(len(root.findall("testcase/skipped")), 1)

    def test_a_hang_is_marked_in_every_report(self):
        with tempfile.TemporaryDirectory() as t:
            h = records.from_emrtd_artifact(artifact(Path(t), "h", library="passauf", hang=True,
                                                     observation=obs(failed=False)))
            q = records.from_emrtd_artifact(artifact(Path(t), "q", observation=obs(failed=False)))
            h.expected = q.expected = ["surfaced"]
            self.assertEqual((h.outcome, h.hang, h.shown), ("silent", True, "silent (hang)"))
            self.assertEqual((q.outcome, q.hang, q.shown), ("silent", False, "silent"))
            self.assertIn(" silent (hang) ", cli._line(h))
            self.assertNotIn("(hang)", cli._line(q))
            j, s = Path(t) / "j.xml", Path(t) / "s.sarif"
            report.junit([h, q], "smoke", j)
            report.sarif([h, q], "smoke", s)
            msgs = [f.get("message") for f in ET.parse(j).getroot().findall("testcase/failure")]
            self.assertEqual(msgs, ["expected surfaced, got silent (hang)", "expected surfaced, got silent"])
            res = json.loads(s.read_text(encoding="utf-8"))["runs"][0]["results"]
            self.assertTrue(all("(hang)" in r["message"]["text"] for r in res if r["properties"]["hang"]))
            self.assertEqual(sum(1 for r in res if r["properties"]["hang"]), 2)   # HP001 and HP003
        tls = records.from_result_row({"arm": "openssl-strict", "case": "T-EXP", "driver_timeout": True,
                                       "observation": obs(failed=False), "outcome": "silent"}, "tls", "x")
        self.assertEqual(tls.shown, "silent (hang)")

    def test_sarif(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "s.sarif"
            report.sarif(self.recs(), "smoke", p)
            doc = json.loads(p.read_text(encoding="utf-8"))
        self.assertEqual(doc["version"], "2.1.0")
        ids = sorted(r["ruleId"] for r in doc["runs"][0]["results"])
        self.assertEqual(ids, ["HP001", "HP003"])   # the silent run, which was also unexpected
        for r in doc["runs"][0]["results"]:
            self.assertTrue(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])


class RunnerTests(unittest.TestCase):
    def test_select(self):
        es = catalogue.load_suite("smoke")["entries"]
        self.assertEqual({e["library"] for e in runner.select(es, library="dmrtd")}, {"dmrtd"})
        self.assertEqual(len(runner.select(es, arm="gmrtd/64bd6ab-default")), 1)
        self.assertEqual(runner.select(es, case="no-such-case"), [])

    def test_expectations_roundtrip(self):
        with tempfile.TemporaryDirectory() as t:
            recs = ReportTests().recs()
            res = runner.RunResult("smoke", Path(t), recs)
            f = Path(t) / "exp.json"
            runner.write_expectations(res, f)
            for r in recs:
                r.expected = None
            recs[1].outcome = "surfaced"
            runner.apply_expectations(res, f)
            self.assertEqual([r.as_expected for r in recs], [True, False])
            self.assertFalse(res.ok)

    def test_tls_baseline_follows_the_arm_across_releases(self):
        def rec(arm, case, outcome, accepted):
            return records.CaseRecord("tls", case, arm.split("-")[0], arm, case, {}, outcome, "", accepted=accepted)
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "exp.json"
            runner.write_expectations(runner.RunResult("tls", Path(t), [
                rec("mbedtls362-nohost", "T-HOST", "silent", True), rec("mbedtls362-nohost", "T-EXP", "surfaced", False),
                rec("mbedtls362-required", "T-HOST", "surfaced", False)]), f)
            new = [rec("mbedtls368-nohost", "T-HOST", "surfaced", False),
                   rec("mbedtls368-nohost", "T-EXP", "surfaced", False)]
            res = runner.RunResult("tls", Path(t), new)
            self.assertEqual(runner.apply_expectations(res, f, complete=False), [
                f"1 cases in {f} were not run: mbedtls362-required|T-HOST"])
            self.assertEqual([r.expected for r in new], [["silent"], ["surfaced"]])
            self.assertEqual([r.as_expected for r in new], [False, True])
            # two baseline arms one release apart from the run: no guess, the run has no expectation
            runner.write_expectations(runner.RunResult("tls", Path(t), [
                rec("mbedtls362-nohost", "T-EXP", "surfaced", False),
                rec("mbedtls365-nohost", "T-EXP", "surfaced", False)]), f)
            res = runner.RunResult("tls", Path(t), [rec("mbedtls368-nohost", "T-EXP", "surfaced", False)])
            runner.apply_expectations(res, f, complete=False)
            self.assertIsNone(res.records[0].expected)

    def test_quiet_still_prints_the_cases_that_differ(self):
        import argparse
        with tempfile.TemporaryDirectory() as t:
            recs = ReportTests().recs()
            res = runner.RunResult("smoke", Path(t), recs)
            f = Path(t) / "exp.json"
            runner.write_expectations(res, f)
            recs[1].outcome = "surfaced"
            a = argparse.Namespace(expect=str(f), record_expectations=None, junit=None, sarif=None, quiet=True,
                                   suite="smoke")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli._finish(res, a)
        self.assertEqual(code, 1)
        differs = [line for line in buf.getvalue().splitlines() if line.startswith("DIFFERS ")]
        self.assertEqual(len(differs), 1)
        self.assertIn(recs[1].case, differs[0])

    def test_baseline_refused_for_an_incomplete_run(self):
        import argparse
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "base.json"
            res = runner.RunResult("webauthn", Path(t), [])
            res.errors.append("runner failed")
            a = argparse.Namespace(expect=None, record_expectations=str(f), junit=None, sarif=None, quiet=True,
                                   suite="webauthn")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli._finish(res, a)
            self.assertEqual(code, 1)
            self.assertFalse(f.exists())

    def test_a_run_without_records_never_passes(self):
        self.assertFalse(runner.RunResult("smoke", Path("."), []).ok)

    def stand_in(self, code: str, timeout=None) -> runner.RunResult:
        with tempfile.TemporaryDirectory() as t:
            return runner.run_domain("tls", Path(t), command=[sys.executable, "-c", code], timeout=timeout)

    def test_missing_tool_is_a_harness_error(self):
        with tempfile.TemporaryDirectory() as t:
            res = runner.run_domain("tls", Path(t), command=[str(Path(t) / "no-such-tool")])
        self.assertFalse(res.ok)
        self.assertIn("could not start", res.errors[0])

    def test_non_zero_exit_is_a_harness_error(self):
        res = self.stand_in("import sys; sys.exit(3)")
        self.assertFalse(res.ok)
        self.assertIn("exit 3", res.errors[0])

    def test_timeout_stops_the_runner(self):
        res = self.stand_in("import time; time.sleep(60)", timeout=1)
        self.assertFalse(res.ok)
        self.assertIn("timeout", res.errors[0])
        self.assertLess(res.seconds, 30)

    def test_runner_that_writes_nothing_does_not_pass(self):
        res = self.stand_in("pass")
        self.assertFalse(res.ok)
        self.assertIn("no records", res.errors[0])

    def test_malformed_runner_output_is_a_harness_error(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "results.jsonl").write_text("not json\n", encoding="utf-8")
            res = runner.run_domain("tls", Path(t), command=[sys.executable, "-c", "pass"])
        self.assertFalse(res.ok)
        self.assertIn("not a run record", res.errors[0])

    @unittest.skipIf(os.name == "nt", "driver stand-in is a shell script")
    def test_driver_timeout_reaches_the_driver_call(self):
        from classifier import run_suite as rs
        import subprocess
        with tempfile.TemporaryDirectory() as t:
            exe = Path(t) / "driver"
            exe.write_text("#!/bin/sh\nsleep 60\n", encoding="utf-8")
            exe.chmod(0o755)
            saved = rs.TIMEOUT
            rs.TIMEOUT = 1
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    rs.run_go(exe, Path(t), [])
            finally:
                rs.TIMEOUT = saved

    def test_timing(self):
        res = runner.RunResult("s", Path("."), ReportTests().recs())
        self.assertEqual(runner.timing(res)["per_case_max"], 0.5)


class CrosscheckTests(unittest.TestCase):
    def test_gate_pairs_every_entry(self):
        suite = crosscheck.build_gate()
        by_profile = {p: c for c, p in catalogue.catalogue().items()}
        keys = {}
        for e in suite["entries"]:
            cell = by_profile[e["profile"]]
            keys.setdefault((catalogue.arm_of(e), *crosscheck.pair_key(cell)), set()).add(cell.peer)
        self.assertTrue(keys)
        for k, peers in keys.items():
            self.assertEqual(peers, {"harness", "independent"}, k)

    def test_all_pairs_contains_gate(self):
        gate = {json.dumps(e, sort_keys=True) for e in crosscheck.build_gate()["entries"]}
        every = {json.dumps(e, sort_keys=True) for e in crosscheck.build_gate(all_pairs=True)["entries"]}
        self.assertTrue(gate < every)

    def test_committed_gate_suite_is_current(self):
        committed = json.loads((ROOT / "suites/crosscheck.json").read_text(encoding="utf-8"))
        self.assertEqual(committed, crosscheck.build_gate(), "run: hushprobe crosscheck --write-suite")

    def test_compare(self):
        def rec(profile, outcome, arm="64bd6ab-default"):
            return records.CaseRecord("emrtd", "c", "gmrtd", arm, "f", {}, outcome, "x",
                                      provenance={"profile_path": profile})
        h, i = "profiles/pace/PACE-mse-set-at-6a80.json", "profiles/independent/VSC-pace-mse-6a80.json"
        self.assertTrue(crosscheck.compare([rec(h, "surfaced"), rec(i, "surfaced")]).ok)
        self.assertFalse(crosscheck.compare([rec(h, "surfaced"), rec(i, "silent")]).ok)
        # one-sided passes only beside a pair of the same step that reached the library on both chips
        c = crosscheck.compare([rec(h, "surfaced"), rec(i, "not_applicable"),
                                rec(h, "status_only", "8fea245-default"), rec(i, "status_only", "8fea245-default")])
        self.assertTrue(c.ok)
        self.assertEqual(len(c.one_sided_na), 1)
        self.assertFalse(crosscheck.compare([rec(h, "surfaced")]).ok)

    def test_a_step_with_no_pair_delivered_on_both_chips_fails(self):
        def rec(profile, outcome, arm="64bd6ab-default"):
            return records.CaseRecord("emrtd", "c", "gmrtd", arm, "f", {}, outcome, "x",
                                      provenance={"profile_path": profile})
        h, i = "profiles/pace/PACE-mse-set-at-6a80.json", "profiles/independent/VSC-pace-mse-6a80.json"
        for pairs in ([("surfaced", "not_applicable")], [("not_applicable", "not_applicable")],
                      [("surfaced", "not_applicable"), ("not_applicable", "status_only")]):
            recs = []
            for n, (x, y) in enumerate(pairs):
                recs += [rec(h, x, f"arm{n}"), rec(i, y, f"arm{n}")]
            c = crosscheck.compare(recs)
            self.assertEqual(len(c.steps_not_delivered), 1, pairs)
            self.assertFalse(c.ok, pairs)
            self.assertTrue(any(s.startswith("NOT DELIVERED  step PACE/") for s in crosscheck.lines(c)))

    def test_an_unavailable_peer_is_never_a_pass(self):
        h = "profiles/pace/PACE-mse-set-at-6a80.json"
        rec = records.CaseRecord("emrtd", "c", "gmrtd", "64bd6ab-default", "f", {}, "surfaced", "x",
                                 provenance={"profile_path": h})
        c = crosscheck.compare([rec])
        self.assertEqual(c.unavailable, ["independent"])
        out = list(crosscheck.lines(c))
        self.assertIn("unavailable independent peer: no run record from it", out)
        self.assertEqual(out[-1], "crosscheck FAILED")
        empty = crosscheck.compare([])
        self.assertFalse(empty.ok)
        self.assertEqual(empty.unavailable, ["harness", "independent"])

    def test_cli_does_not_run_without_the_independent_peer(self):
        missing = [(SimpleNamespace(name="independent"), [SimpleNamespace(ok=False)])]
        buf = io.StringIO()
        with mock.patch.object(cli.doctor, "diagnose", return_value=missing), redirect_stdout(buf),                 redirect_stderr(io.StringIO()):
            code = cli.main(["crosscheck", "--quiet"])
        self.assertEqual(code, 3)
        self.assertIn("NOT RUN", buf.getvalue())
        self.assertNotIn("PASSED", buf.getvalue())


SHA_A, SHA_B, SHA_P, SHA_O = "a" * 64, "b" * 64, "c" * 64, "d" * 64


def webauthn_row(case: str = "A-CHAL", **kw) -> dict:
    """A WebAuthn results.jsonl row as webauthn/run.py writes it: py_webauthn raised on a wrong challenge."""
    row = {"library": "py_webauthn", "version": "3.0.1", "case": case, "fault": case, "ceremony": "authentication",
           "observations": obs(returned_error=True), "outcome": "surfaced", "ceremony_accepted": False,
           "record": {"library": "py_webauthn", "version": "3.0.1", "passed_sha256": SHA_A, "returned_error": True,
                      "error_type": "InvalidAuthenticationResponse", "error": "challenge", "fields": {}},
           "delivery": {"case": case, "ceremony": "authentication", "fault": case, "injected": True,
                        "response_sha256": SHA_A, "peer_sha256": SHA_P},
           "peer_sha256": SHA_P, "oracle_sha256": SHA_O, "seconds": 0.17}
    row.update(kw)
    return row


def tls_row(case: str = "T-EXP", **kw) -> dict:
    """A TLS results.jsonl row as tls/run.py writes it: a client that ended the handshake with an error."""
    row = {"arm": "openssl-strict", "case": case, "ref_name": "service.example.test", "driver_rc": 0,
           "driver_timeout": False, "elapsed_s": 0.05, "driver_stderr": "",
           "driver": {"arm": "strict", "lib_version": "OpenSSL 3.5.9", "returned_error": True, "error": "expired",
                      "handshake_done": False, "status_signal": False, "status": {}, "app_ok": False},
           "peer": {"fault": case, "fired": True, "chain_sha256": [SHA_A, SHA_B], "app_ok": False,
                    "started_utc": "2026-12-02T00:00:00Z", "finished_utc": "2026-12-02T00:00:01Z"},
           "observation": obs(returned_error=True), "outcome": "surfaced", "accepted": False, "pass": 1}
    row.update(kw)
    return row


def run_dir(tmp: Path, domain: str, rows: list[dict], **meta) -> Path:
    if domain == "tls":
        m = {"harness_commit": "5979241", "harness_dirty": False, "started_utc": "s", "finished_utc": "f",
             "oracle_sha256": SHA_O, "arms": ["openssl-strict"], "cases": ["T-EXP"], "passes": 1,
             "pki_manifest_sha256": SHA_B, "binaries": {}, "expectations": "", "expectations_sha256": "",
             "peer": "go"}
    else:
        m = {"harness_commit": "5979241", "harness_dirty": False, "oracle_sha256": SHA_O,
             "drivers": {"py_webauthn": "python3 driver.py"},
             "peer": "harness", "peer_sha256": SHA_B}
    m.update(meta)
    (tmp / "RUN.json").write_text(json.dumps(m), encoding="utf-8")
    f = tmp / "results.jsonl"
    f.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return f


class ValidateTests(unittest.TestCase):
    def check(self, domain: str, rows: list[dict], **meta):
        from hushprobe import validate
        with tempfile.TemporaryDirectory() as t:
            run_dir(Path(t), domain, rows, **meta)
            return validate.validate(Path(t))

    def test_well_formed_rows_pass(self):
        for domain, row in (("webauthn", webauthn_row()), ("tls", tls_row())):
            with self.subTest(domain=domain):
                v = self.check(domain, [row])
                self.assertEqual(v.problems, [])
                self.assertTrue(v.ok)

    def test_rows_must_follow_the_oracle(self):
        v = self.check("webauthn", [webauthn_row("A-CHAL"), webauthn_row("A-ORIG", outcome="silent")])
        self.assertEqual(v.checked, 2)
        self.assertFalse(v.ok)
        self.assertEqual(len(v.problems), 1)
        self.assertIn("results.jsonl:2", v.problems[0])
        self.assertIn("oracle gives 'surfaced'", v.problems[0])

    def test_incomplete_and_partial_rows_are_problems(self):
        partial = webauthn_row("A-ORIG", observations={"fired": True})
        v = self.check("webauthn", [{"library": "py_webauthn", "case": "A-CHAL", "outcome": "driver_failed",
                                     "record": {"driver_failed": True, "rc": 1}, "seconds": 0.1}, partial])
        self.assertTrue(any("did not complete" in p for p in v.problems))
        self.assertTrue(any("observation lacks" in p for p in v.problems))
        self.assertTrue(any("results.jsonl:2: schema" in p for p in v.problems))

    def test_webauthn_fired_needs_the_bytes_the_peer_sent(self):
        row = webauthn_row()
        row["record"]["passed_sha256"] = SHA_B          # the library was given other bytes
        v = self.check("webauthn", [row])
        self.assertEqual(len(v.problems), 1)
        self.assertIn("stored fired=True", v.problems[0])

    def test_webauthn_row_needs_the_delivery_report(self):
        row = webauthn_row()
        del row["delivery"]
        v = self.check("webauthn", [row])
        self.assertFalse(v.ok)
        self.assertTrue(any("'delivery' is a required property" in p for p in v.problems))

    def test_tls_observations_are_derived_again(self):
        row = tls_row()
        row["peer"]["fired"] = False                     # the peer did not deliver the fault
        other = tls_row("T-SIG")
        other["peer"]["fault"] = "T-EXP"                 # the report belongs to another case
        v = self.check("tls", [row, other])
        self.assertTrue(any("results.jsonl:1" in p and "stored fired=True" in p for p in v.problems))
        self.assertTrue(any("results.jsonl:2" in p and "the peer injected 'T-EXP'" in p for p in v.problems))

    def test_run_directory_names_its_harness_commit(self):
        for domain, row in (("webauthn", webauthn_row()), ("tls", tls_row())):
            with self.subTest(domain=domain):
                v = self.check(domain, [row], harness_commit="")
                self.assertEqual(len(v.problems), 1)
                self.assertIn("RUN.json: schema $.harness_commit", v.problems[0])

    def test_rows_without_run_json_are_a_problem(self):
        from hushprobe import validate
        with tempfile.TemporaryDirectory() as t:
            f = run_dir(Path(t), "webauthn", [webauthn_row()])
            (Path(t) / "RUN.json").unlink()
            v = validate.validate(f)
        self.assertFalse(v.ok)
        self.assertIn("no RUN.json", v.problems[0])

    def test_nothing_to_validate_is_not_a_pass(self):
        from hushprobe import validate
        with tempfile.TemporaryDirectory() as t:
            v = validate.validate(Path(t))
            self.assertFalse(v.ok)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["validate", t]), 2)
            self.assertFalse(validate.validate(Path(t) / "missing").ok)

    def test_emrtd_directory_needs_its_manifest(self):
        from hushprobe import validate
        with tempfile.TemporaryDirectory() as t:
            artifact(Path(t), "a")
            with mock.patch("classifier.schema_validate.validate_run_artifact", return_value=[]):
                v = validate.validate(Path(t))
        self.assertEqual(v.checked, 1)
        self.assertEqual(len(v.problems), 1)
        self.assertIn("no artifact-manifest.json", v.problems[0])

    def test_emrtd_record_names_its_harness_commit(self):
        from hushprobe import validate
        with tempfile.TemporaryDirectory() as t:
            f = artifact(Path(t), "a", provenance={"profile_path": "p", "harness_commit": ""})
            with mock.patch("classifier.schema_validate.validate_run_artifact", return_value=[]):
                v = validate.validate(f)
        self.assertEqual(v.problems, [f"{f}: provenance names no harness commit"])


class DeliveryCrossCheckTests(unittest.TestCase):
    """A record whose trace shows the injected status word answering the targeted command must have fired true."""

    def check(self, **kw):
        from hushprobe import validate
        with tempfile.TemporaryDirectory() as tmp:
            f = artifact(Path(tmp), "a", **kw)
            with mock.patch("classifier.schema_validate.validate_run_artifact", return_value=[]):
                return validate.validate(f).problems

    def test_lost_delivery_report_is_caught(self):
        problems = self.check(observation=obs(fired=False))
        self.assertEqual(len(problems), 1)
        self.assertIn("answered with the injected 6A80, but fired is false", problems[0])

    def test_delivered_and_fired_is_consistent(self):
        self.assertEqual(self.check(), [])

    def test_other_commands_do_not_count(self):
        trace = [{"label": "SELECT", "capdu": "00A4020C02011E", "rapdu": "6A80", "success": False}]
        self.assertEqual(self.check(observation=obs(fired=False), trace=trace), [])


class SourceTests(unittest.TestCase):
    def test_source_entries_reuse_the_newest_pin(self):
        pace = catalogue.load_suite("pace")["entries"]
        out = runner.apply_sources(pace, {"gmrtd": "/src/gmrtd"})
        basis = [e for e in pace if e.get("gmrtd_pin") == runner.SOURCE_BASIS_PIN]
        self.assertEqual(len(out), len(basis))
        self.assertTrue(out)
        for n, b in zip(out, basis):
            self.assertEqual(n["gmrtd_pin"], "source")
            self.assertEqual(n["gmrtd_source"], "/src/gmrtd")
            self.assertTrue(n["variant"].startswith("source-"))
            self.assertEqual(n["profile"], b["profile"])
            self.assertEqual(n["expect_outcome"], b["expect_outcome"])
            self.assertIn(runner.SOURCE_BASIS_PIN, n["expect_basis"])
        self.assertEqual({n["variant"] for n in out}, {"source-default", "source-allow-fallback", "source-guard"})

    def test_other_libraries_are_refused(self):
        with self.assertRaises(ValueError):
            runner.apply_sources(catalogue.load_suite("smoke")["entries"], {"jmrtd": "/x"})

    def test_cli_rejects_a_malformed_source(self):
        self.assertEqual(cli.main(["run", "smoke", "--source", "gmrtd"]), 2)


class GenerateTests(unittest.TestCase):
    def test_selection_reuses_suite_entries(self):
        from hushprobe import generate
        g = generate.generate(["harness:PACE/mse_set_at/*"], ["gmrtd/*"], "t")
        pace = {e["scenario_id"]: e for e in catalogue.load_suite("pace")["entries"]}
        self.assertEqual(len(g.cells), 16)
        self.assertEqual(len(g.suite["entries"]), 16 * 8)
        for e in g.suite["entries"]:
            self.assertEqual(e, pace[e["scenario_id"]])
        self.assertEqual(g.missing, [])

    def test_pairs_without_an_entry_are_reported_not_invented(self):
        from hushprobe import generate
        g = generate.generate(["harness:CA/*/*"], ["passauf/default"], "t")   # passauf has no Chip Authentication
        self.assertEqual(g.suite["entries"], [])
        self.assertEqual(len(g.missing), 13)

    def test_cli_writes_a_runnable_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "mine.json"
            code = cli.main(["generate", "--cells", "*:AA/*/6A80", "--arms", "jmrtd/*", "--suite-id", "mine",
                             "--out", str(out)])
            self.assertEqual(code, 0)
            d = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(d["suite_id"], "mine")
            self.assertEqual({e["library"] for e in d["entries"]}, {"jmrtd"})
            self.assertEqual(catalogue.load_suite(str(out))["suite_id"], "mine")


class CliTests(unittest.TestCase):
    def run_cli(self, *argv) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(list(argv))
        return code, buf.getvalue()

    def test_subcommands(self):
        sub = next(a for a in cli.parser()._actions if a.dest == "command")
        self.assertEqual(set(sub.choices), {"doctor", "list", "run", "explain", "replay", "crosscheck", "report", "generate",
                                            "validate"})

    def test_list(self):
        for what in ("suites", "drivers", "faults"):
            code, out = self.run_cli("list", what)
            self.assertEqual(code, 0)
            self.assertTrue(out.strip())
        code, out = self.run_cli("list", "coverage", "smoke")
        self.assertIn("suite smoke:", out)

    def test_doctor_reports_every_component(self):
        code, out = self.run_cli("doctor")
        self.assertIn(code, (0, 1))
        for c in ("core", "gmrtd", "jmrtd", "dotnet", "dart", "rust", "independent", "webauthn", "tls"):
            self.assertIn(c, out)

    def test_explain_and_report_on_a_log_dir(self):
        with tempfile.TemporaryDirectory() as t:
            artifact(Path(t), "a")
            code, out = self.run_cli("explain", t)
            self.assertEqual(code, 0)
            self.assertIn("decided by rule 3 of 5", out)
            j, s = Path(t) / "j.xml", Path(t) / "s.sarif"
            code, _ = self.run_cli("report", t, "--junit", str(j), "--sarif", str(s))
            self.assertEqual(code, 0)
            self.assertTrue(j.is_file() and s.is_file())

    def test_report_refuses_an_empty_log_dir(self):
        with tempfile.TemporaryDirectory() as t:
            j = Path(t) / "j.xml"
            with redirect_stderr(io.StringIO()) as err:
                code, _ = self.run_cli("report", t, "--junit", str(j))
            self.assertEqual(code, 2)
            self.assertFalse(j.exists())
            self.assertIn("no run records", err.getvalue())

    def test_report_names_a_malformed_record(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "broken.json").write_text("{", encoding="utf-8")
            with redirect_stderr(io.StringIO()) as err:
                code, _ = self.run_cli("report", t, "--junit", str(Path(t) / "j.xml"))
            self.assertEqual(code, 2)
            self.assertIn("broken.json", err.getvalue())

    def test_unknown_suite_is_a_plain_error(self):
        self.assertEqual(cli.main(["list", "coverage", "no-such-suite"]), 2)


class IcaoCoverageTests(unittest.TestCase):
    """docs/ICAO-COVERAGE.md agrees with the profiles and suites that carry icao_p4."""

    HARNESS_STEP = {"mse_set_at": "PACE, MSE:Set AT", "general_authenticate": "PACE, General Authenticate step 1"}
    INDEPENDENT_STEP = {"mse": "PACE, MSE:Set AT", **{f"ga{n}": f"PACE, General Authenticate step {n}" for n in range(1, 5)}}

    @classmethod
    def setUpClass(cls):
        cls.rows = {}
        for line in (ROOT / "docs/ICAO-COVERAGE.md").read_text(encoding="utf-8").splitlines():
            if line.startswith("| ISO7816_"):
                case, step, sw, harness, independent, suites = [c.strip() for c in line.strip("|").split("|")]
                assert case not in cls.rows, f"{case} listed twice"
                cls.rows[case] = {"step": step, "sw": sw, "profiles": {harness, independent} - {"none"},
                                  "suites": {s.strip() for s in suites.split(",")}}
        cls.profiles = {}
        for path in sorted((ROOT / "profiles").glob("*/*.json")):
            p = json.loads(path.read_text(encoding="utf-8"))
            if p.get("icao_p4"):
                cls.profiles[p["id"]] = p
        cls.suites = {}
        for path in sorted((ROOT / "suites").glob("*.json")):
            for e in json.loads(path.read_text(encoding="utf-8"))["entries"]:
                if e.get("icao_p4"):
                    cls.suites.setdefault(e["icao_p4"], set()).add(path.stem)

    def step_and_sw(self, p: dict) -> tuple[str, str]:
        if "ca_injection" in p:
            return "Chip Authentication", p["ca_injection"]["ca_sw"]
        if p.get("peer") == "vsmartcard":
            return self.INDEPENDENT_STEP[p["vsmartcard"]["pace_step"]], p["vsmartcard"]["pace_sw"]
        return self.HARNESS_STEP[p["injection"]["pace_fail_on"]], p["injection"]["pace_sw"]

    def test_every_tagged_case_is_on_the_page(self):
        self.assertEqual(len(self.rows), 21)
        self.assertEqual(set(self.rows), {p["icao_p4"] for p in self.profiles.values()})

    def test_profiles_match_step_and_status_word(self):
        for case, row in self.rows.items():
            tagged = {pid for pid, p in self.profiles.items() if p["icao_p4"] == case}
            self.assertEqual(tagged, row["profiles"], case)
            for pid in tagged:
                self.assertEqual(self.step_and_sw(self.profiles[pid]), (row["step"], row["sw"]), pid)

    def test_suites_match(self):
        for case, row in self.rows.items():
            self.assertEqual(self.suites.get(case, set()), row["suites"], case)


if __name__ == "__main__":
    unittest.main()
