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
    def rec(self, arm: str, case: str, outcome: str) -> records.CaseRecord:
        return records.CaseRecord(domain="tls", case=case, library=arm.split("-")[0], arm=arm, fault=case,
                                  observation={}, outcome=outcome, source="t")

    def test_suite_file_as_expect(self) -> None:
        res = runner.RunResult("tls", Path("."), [self.rec("python-none", "T-EXP", "silent"),
                                                  self.rec("openssl-strict", "T-EXP", "silent")])
        runner.apply_expectations(res, ROOT / "suites/tls.json")
        self.assertEqual([r.as_expected for r in res.records], [True, False])
        self.assertFalse(res.ok)

    def test_baseline_file_still_read(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "b.json"
            p.write_text(json.dumps({"expectations": {"openssl-none|T-EXP": "silent"}}), encoding="utf-8")
            res = runner.RunResult("tls", Path(t), [self.rec("openssl-none", "T-EXP", "silent")])
            runner.apply_expectations(res, p)
            self.assertTrue(res.records[0].as_expected)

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
