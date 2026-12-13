"""Independent chip: Chip Authentication's General Authenticate after the injected CA failure is counted."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "vsmartcard"))

HAVE_VSMARTCARD = importlib.util.find_spec("virtualsmartcard") is not None


class FakeOS:
    def __init__(self) -> None:
        self.seen: list[bytes] = []

    def execute(self, msg: bytes) -> bytes:
        self.seen.append(msg)
        return b"\x69\x85"


@unittest.skipUnless(HAVE_VSMARTCARD, "vsmartcard not installed")
class CaAfterFault(unittest.TestCase):
    def setUp(self) -> None:
        import emrtd_card

        self.tmp = tempfile.TemporaryDirectory()
        self.report = emrtd_card.Report(str(Path(self.tmp.name) / "report.json"))
        self.report.delivered["CA"] = False
        self.os = FakeOS()
        emrtd_card.install_ca_after_fault(self.os, self.report)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def written(self) -> dict:
        return json.loads((Path(self.tmp.name) / "report.json").read_text(encoding="utf-8"))

    def test_general_authenticate_after_the_fault_is_counted(self) -> None:
        self.report.mark("CA")
        self.assertEqual(self.os.execute(bytes.fromhex("0C86000000")), b"\x69\x85")
        self.assertEqual(self.report.after.get("CA"), 1)
        rep = self.written()
        self.assertFalse(rep["fault_delivered"]["CA"])
        self.assertEqual(rep["after_fault"], {"CA": 1})
        self.assertEqual(rep["recovered_by_resend"], {})

    def test_not_counted_before_the_fault(self) -> None:
        self.os.execute(bytes.fromhex("0C86000000"))
        self.assertNotIn("CA", self.report.after)

    def test_plain_general_authenticate_is_not_ca(self) -> None:
        self.report.mark("CA")
        self.os.execute(bytes.fromhex("1086000000"))  # PACE, no secure messaging
        self.os.execute(bytes.fromhex("0C84000008"))  # another command under secure messaging
        self.assertNotIn("CA", self.report.after)
        self.assertTrue(self.written()["fault_delivered"]["CA"])


if __name__ == "__main__":
    unittest.main()
