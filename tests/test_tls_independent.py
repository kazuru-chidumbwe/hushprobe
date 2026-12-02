"""The TLS two-peer check without toolchains: the Certificate-message parser of tls/independent/serve.py, the
case lists of the runner and the independent peer, and ``hushprobe crosscheck tls`` on stored records.

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hushprobe import cli, crosscheck  # noqa: E402
from hushprobe.records import CaseRecord  # noqa: E402


def module(rel: str):
    spec = importlib.util.spec_from_file_location(rel.replace("/", "_")[:-3], ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


serve = module("tls/independent/serve.py")


def u24(n: int) -> bytes:
    return n.to_bytes(3, "big")


def message(body: bytes) -> bytes:
    return bytes([11]) + u24(len(body)) + body


def tls12(*ders: bytes) -> bytes:
    entries = b"".join(u24(len(d)) + d for d in ders)
    return message(u24(len(entries)) + entries)


def tls13(*ders: bytes, ext: bytes = b"") -> bytes:
    entries = b"".join(u24(len(d)) + d + len(ext).to_bytes(2, "big") + ext for d in ders)
    return message(b"\x00" + u24(len(entries)) + entries)


class CertificateMessageTests(unittest.TestCase):
    A, B = b"\x30\x03\x01\x01\xff", b"\x30\x82" + b"\x00" * 300

    def test_tls12_and_tls13_layouts(self):
        self.assertEqual(serve.certificate_list(tls12(self.A, self.B)), [self.A, self.B])
        self.assertEqual(serve.certificate_list(tls13(self.A, self.B)), [self.A, self.B])
        self.assertEqual(serve.certificate_list(tls13(self.A, ext=b"\x00\x05\x00\x00")), [self.A])

    def test_not_a_certificate_message(self):
        self.assertIsNone(serve.certificate_list(b""))
        self.assertIsNone(serve.certificate_list(bytes([2]) + tls12(self.A)[1:]))      # ServerHello type
        self.assertIsNone(serve.certificate_list(tls12(self.A)[:-1]))                  # truncated
        bad = bytearray(tls12(self.A, self.B))
        bad[7] ^= 0x01                                                                 # entry length off by one
        self.assertIsNone(serve.certificate_list(bytes(bad)))

    def test_empty_list_is_no_chain(self):
        self.assertEqual(serve.certificate_list(tls12()), [])


class CaseListTests(unittest.TestCase):
    def test_runner_and_peer_agree_on_the_shared_cases(self):
        run = module("tls/run.py")
        self.assertEqual(run.INDEPENDENT_CASES, crosscheck.tls_shared_cases())
        self.assertEqual(set(run.CASES) - set(run.INDEPENDENT_CASES), {"T-CV", "T-REV"})


def rec(arm: str, case: str, outcome: str) -> CaseRecord:
    return CaseRecord(domain="tls", case=case, library=arm.split("-")[0], arm=arm, fault=case,
                      observation={}, outcome=outcome, source="t")


class CompareSidesTests(unittest.TestCase):
    def test_same_different_one_sided_unpaired(self):
        c = crosscheck.compare_sides({
            "go": [rec("a-x", "T-EXP", "surfaced"), rec("a-x", "T-SIG", "silent"), rec("a-x", "P-OK", "not_applicable"),
                   rec("a-x", "T-CN", "silent")],
            "independent": [rec("a-x", "T-EXP", "surfaced"), rec("a-x", "T-SIG", "surfaced"),
                            rec("a-x", "P-OK", "not_applicable"), rec("a-x", "T-HOST", "silent")]})
        self.assertEqual(len(c.same), 2)
        self.assertEqual(len(c.different), 1)
        self.assertEqual(len(c.unpaired), 2)
        self.assertFalse(c.ok)
        out = list(crosscheck.lines(c))
        self.assertIn("DIFFERENT  tls a-x T-SIG  go silent  independent surfaced", out)
        self.assertEqual(out[-1], "crosscheck FAILED")

    def test_a_silent_peer_is_never_an_agreement(self):
        c = crosscheck.compare_sides({"go": [rec("a-x", "T-EXP", "surfaced")], "independent": []})
        self.assertEqual(c.unavailable, ["independent"])
        self.assertFalse(c.ok)

    def test_a_fault_case_not_delivered_on_one_peer_fails(self):
        c = crosscheck.compare_sides({"go": [rec("a-x", "T-EXP", "surfaced"), rec("a-x", "P-OK", "not_applicable")],
                                      "independent": [rec("a-x", "T-EXP", "not_applicable"),
                                                      rec("a-x", "P-OK", "not_applicable")]},
                                     controls=crosscheck.TLS_CONTROLS)
        self.assertEqual([r[2] for r in c.undelivered], ["T-EXP"])
        self.assertEqual(len(c.same), 1)                     # the control
        self.assertFalse(c.ok)
        out = list(crosscheck.lines(c))
        self.assertIn("NOT DELIVERED  tls a-x T-EXP  go surfaced  independent not_applicable", out)
        self.assertEqual(out[-1], "crosscheck FAILED")

    def test_a_fault_case_not_delivered_on_both_peers_fails(self):
        c = crosscheck.compare_sides({"go": [rec("a-x", "T-EXP", "not_applicable")],
                                      "independent": [rec("a-x", "T-EXP", "not_applicable")]},
                                     controls=crosscheck.TLS_CONTROLS)
        self.assertEqual(len(c.undelivered), 1)
        self.assertEqual(c.same, [])
        self.assertFalse(c.ok)

    def test_controls_are_the_cases_that_inject_nothing(self):
        run = module("tls/run.py")
        self.assertEqual(crosscheck.TLS_CONTROLS, serve.CONTROLS)
        self.assertEqual(crosscheck.TLS_CONTROLS, {c for c in run.CASES if c.startswith("P-")})
        self.assertLessEqual(crosscheck.TLS_CONTROLS, set(crosscheck.tls_shared_cases()))


class CrosscheckCliTests(unittest.TestCase):
    def write(self, d: Path, rows: list[tuple[str, str, str]]) -> None:
        d.mkdir(parents=True)
        (d / "RUN.json").write_text(json.dumps({"arms": ["a-x"]}), encoding="utf-8")
        with (d / "results.jsonl").open("w", encoding="utf-8") as f:
            for arm, case, outcome in rows:
                f.write(json.dumps({"arm": arm, "case": case, "outcome": outcome, "observation": {}, "pass": 1}) + "\n")

    def test_from_stored_records(self):
        with tempfile.TemporaryDirectory() as t:
            self.write(Path(t) / "go", [("a-x", "T-EXP", "surfaced"), ("a-x", "T-CN", "silent")])
            self.write(Path(t) / "independent", [("a-x", "T-EXP", "surfaced"), ("a-x", "T-CN", "silent")])
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli.main(["crosscheck", "tls", "--from", t])
        self.assertEqual(code, 0, buf.getvalue())
        self.assertIn("pairs 2: same 2, different 0", buf.getvalue())

    def test_from_with_a_peer_that_never_fired_fails(self):
        with tempfile.TemporaryDirectory() as t:
            self.write(Path(t) / "go", [("a-x", "T-EXP", "surfaced"), ("a-x", "P-OK", "not_applicable")])
            self.write(Path(t) / "independent", [("a-x", "T-EXP", "not_applicable"), ("a-x", "P-OK", "not_applicable")])
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["crosscheck", "tls", "--from", t]), 1)
        self.assertIn("NOT DELIVERED  tls a-x T-EXP", buf.getvalue())

    def test_from_with_one_peer_missing_fails(self):
        with tempfile.TemporaryDirectory() as t:
            self.write(Path(t) / "go", [("a-x", "T-EXP", "surfaced")])
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["crosscheck", "tls", "--from", t]), 1)


if __name__ == "__main__":
    unittest.main()
