"""The WebAuthn and TLS suites: every (library or arm, case) pair the runners execute is a suite entry with an
expected outcome and the reason for it found in the library's source, as every eMRTD suite entry has."""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hushprobe import catalogue, generate, records, runner  # noqa: E402

OUTCOMES = {"surfaced", "status_only", "silent", "not_applicable"}


def literal(path: Path, name: str):
    """A module-level constant, read without importing the module (the peers need their own packages)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    node = next(n for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == name)
    return ast.literal_eval(node.value)


class OraclePinTests(unittest.TestCase):
    def test_tls_runner_pins_the_current_oracle(self) -> None:
        # tls/run.py refuses to run when the oracle file differs from its pin, so any edit of the file,
        # comments included, must update the pin in the same commit.
        pinned = literal(ROOT / "tls/run.py", "ORACLE_SHA256")
        actual = hashlib.sha256((ROOT / "classifier/observability.py").read_bytes()).hexdigest()
        self.assertEqual(pinned, actual, "update ORACLE_SHA256 in tls/run.py")


class DomainSuiteTests(unittest.TestCase):
    def check(self, name: str, arms: list[str], cases: list[str]) -> dict:
        suite = catalogue.load_suite(name)
        self.assertEqual(suite["domain"], name)
        exp = {f"{e['variant']}|{e['test_case']}": e for e in suite["entries"]}
        self.assertEqual(len(exp), len(suite["entries"]), f"{name}: a pair appears twice")
        want = {f"{a}|{c}" for a in arms for c in cases}
        self.assertEqual(set(exp), want, f"{name}: pairs differ from the runner's arms and cases")
        cells = set(catalogue.catalogue(domain=name).values())
        for key, e in exp.items():
            self.assertIn(e["expect_outcome"], OUTCOMES, key)
            self.assertGreater(len(e.get("reason", "").strip()), 10, f"{key}: no reason")
            self.assertEqual(e["domain"], name, key)
            self.assertIn(e["profile"], cells, key)
            self.assertEqual(e["scenario_id"], f"{name}-{e['variant']}-{e['test_case']}", key)
        return exp

    def test_webauthn(self) -> None:
        libs = list(json.loads((ROOT / "webauthn/drivers.json").read_text(encoding="utf-8")))
        cases = [c[0] for c in literal(ROOT / "webauthn/authenticator.py", "CASES")]
        exp = self.check("webauthn", libs, cases)
        for lib in libs:
            for c in ("R-OK-NONE", "R-OK-PACKED", "A-OK"):
                self.assertEqual(exp[f"{lib}|{c}"]["expect_outcome"], "not_applicable")

    def test_tls(self) -> None:
        arms = list(json.loads((ROOT / "tls/arms.json").read_text(encoding="utf-8")))
        cases = literal(ROOT / "tls/run.py", "CASES")
        exp = self.check("tls", arms, cases)
        for arm in arms:
            self.assertEqual(exp[f"{arm}|P-OK"]["expect_outcome"], "not_applicable")

    def test_tls_file_matches_its_generator(self) -> None:
        p = subprocess.run([sys.executable, str(ROOT / "tls/expectations.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_full_suites_cover_every_cell(self) -> None:
        for name in ("webauthn", "tls"):
            cov = catalogue.coverage(catalogue.load_suite(name))
            self.assertEqual(len(cov.cells_covered), cov.cells_total, name)


class DomainExpectationTests(unittest.TestCase):
    def rec(self, arm: str, case: str, outcome: str, accepted: bool | None = None) -> records.CaseRecord:
        if accepted is None:
            accepted = outcome != "surfaced"
        return records.CaseRecord(domain="tls", case=case, library=arm.split("-")[0], arm=arm, fault=case,
                                  observation={}, outcome=outcome, source="t", accepted=accepted)

    def baseline(self, t: str, exp: dict) -> Path:
        p = Path(t) / "b.json"
        p.write_text(json.dumps({"expectations": exp}), encoding="utf-8")
        return p

    def test_suite_file_as_expect(self) -> None:
        res = runner.RunResult("tls", Path("."), [self.rec("python-none", "T-EXP", "silent"),
                                                  self.rec("openssl-strict", "T-EXP", "silent")])
        runner.apply_expectations(res, ROOT / "suites/tls.json", complete=False)
        self.assertEqual([r.as_expected for r in res.records], [True, False])
        self.assertFalse(res.ok)

    def test_baseline_file_still_read(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            p = self.baseline(t, {"openssl-none|T-EXP": "silent"})
            res = runner.RunResult("tls", Path(t), [self.rec("openssl-none", "T-EXP", "silent")])
            runner.apply_expectations(res, p)
            self.assertTrue(res.records[0].as_expected)
            self.assertTrue(res.ok)

    def test_baseline_fails_on_a_run_it_does_not_name(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            p = self.baseline(t, {"openssl-none|T-EXP": "silent", "openssl-none|T-HOST": "silent"})
            res = runner.RunResult("tls", Path(t), [self.rec("gnutls-strict", "T-CN", "silent")])
            runner.apply_expectations(res, p)
            self.assertIsNone(res.records[0].as_expected)
            self.assertFalse(res.ok)
            self.assertTrue(any("no expectation" in e for e in res.errors))
            self.assertTrue(any("were not run" in e for e in res.errors))

    def test_baseline_fails_on_a_case_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            p = self.baseline(t, {"openssl-none|T-EXP": "silent", "openssl-none|T-HOST": "silent"})
            res = runner.RunResult("tls", Path(t), [self.rec("openssl-none", "T-EXP", "silent")])
            runner.apply_expectations(res, p)
            self.assertTrue(res.records[0].as_expected)
            self.assertFalse(res.ok)

    def test_baseline_with_a_mistyped_key_fails(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            p = self.baseline(t, {"openssl-none|T-EXPP": "silent"})
            res = runner.RunResult("tls", Path(t), [self.rec("openssl-none", "T-EXP", "silent")])
            runner.apply_expectations(res, p)
            self.assertFalse(res.ok)

    def test_narrowed_run_lists_cases_not_run_as_a_note(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            p = self.baseline(t, {"openssl-none|T-EXP": "silent", "openssl-none|T-HOST": "silent"})
            res = runner.RunResult("tls", Path(t), [self.rec("openssl-none", "T-EXP", "silent")])
            notes = runner.apply_expectations(res, p, complete=False)
            self.assertEqual(len(notes), 1)
            self.assertTrue(res.ok)

    def test_baseline_replaces_the_suite_expectation(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            p = self.baseline(t, {"openssl-none|T-HOST": "silent"})
            r = self.rec("openssl-none", "T-EXP", "silent")
            r.expected = ["silent"]          # from the suite; the baseline does not name this case
            res = runner.RunResult("tls", Path(t), [r, self.rec("openssl-none", "T-HOST", "silent")])
            runner.apply_expectations(res, p)
            self.assertIsNone(r.as_expected)
            self.assertFalse(res.ok)

    def test_positive_control_refused_fails(self) -> None:
        # A positive control is not applicable whether the call is accepted or refused; acceptance decides.
        entries = [e for e in catalogue.load_suite("tls")["entries"]
                   if e["variant"] == "openssl-strict" and e["test_case"] == "P-OK"]
        self.assertEqual(len(entries), 1)
        exp = runner.expectations_of(entries)
        refused = self.rec("openssl-strict", "P-OK", "not_applicable", accepted=False)
        accepted = self.rec("openssl-strict", "P-OK", "not_applicable", accepted=True)
        for r in (refused, accepted):
            res = runner.RunResult("tls", Path("."), [r])
            runner.set_expectations(res, exp)
        self.assertFalse(refused.as_expected)
        self.assertTrue(accepted.as_expected)

    def test_webauthn_positive_controls_require_acceptance(self) -> None:
        controls = [e for e in catalogue.load_suite("webauthn")["entries"] if e["cell"] == "control"]
        self.assertTrue(controls)
        self.assertTrue(all(records.expected_accepted(e) is True for e in controls))
        for e in controls:
            self.assertEqual(runner.expectations_of([e])[f"{e['variant']}|{e['test_case']}"]["accepted"], True)

    def test_tls_positive_controls_require_acceptance_except_the_refusing_arm(self) -> None:
        for e in catalogue.load_suite("tls")["entries"]:
            if e["test_case"].startswith("P-") and e["variant"] != "mbedtls368-nohost":
                self.assertIs(records.expected_accepted(e), True, e["scenario_id"])

    def test_baseline_records_acceptance(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            res = runner.RunResult("tls", Path(t), [self.rec("openssl-strict", "P-OK", "not_applicable", True)])
            f = Path(t) / "base.json"
            runner.write_expectations(res, f)
            saved = json.loads(f.read_text(encoding="utf-8"))["expectations"]
            self.assertEqual(saved["openssl-strict|P-OK"], {"outcome": "not_applicable", "accepted": True})
            res.records[0].accepted = False
            runner.apply_expectations(res, f)
            self.assertFalse(res.records[0].as_expected)
            self.assertFalse(res.ok)

    def test_generate_one_domain_only(self) -> None:
        g = generate.generate(["tlspeer:TLS/identity/*"], ["tls/mbedtls*"], "t")
        self.assertEqual(g.suite["domain"], "tls")
        self.assertNotIn("n", g.suite)
        self.assertEqual(len(g.suite["entries"]), 3 * len(g.arms))
        self.assertFalse(g.missing)
        with self.assertRaises(ValueError):
            generate.generate(["*"], ["*"], "mixed")


if __name__ == "__main__":
    unittest.main()
