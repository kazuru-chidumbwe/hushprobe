"""Independent chip: a protected Chip or Active Authentication command after that mechanism's injected failure is
counted, whether or not its secure messaging verifies."""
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
    """Answers 6985, or runs handler(msg) first: a stand-in for a card handler that counts the command itself."""

    def __init__(self) -> None:
        self.seen: list[bytes] = []
        self.handler = None

    def execute(self, msg: bytes) -> bytes:
        self.seen.append(msg)
        if self.handler is not None:
            return self.handler(msg)
        return b"\x69\x85"


@unittest.skipUnless(HAVE_VSMARTCARD, "vsmartcard not installed")
class AfterFault(unittest.TestCase):
    def setUp(self) -> None:
        import emrtd_card

        self.tmp = tempfile.TemporaryDirectory()
        self.report = emrtd_card.Report(str(Path(self.tmp.name) / "report.json"))
        self.report.delivered["CA"] = False
        self.os = FakeOS()
        emrtd_card.install_after_fault(self.os, self.report)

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

    def test_rejected_at_secure_messaging_is_counted(self) -> None:
        # The card's secure messaging check rejects the command before any handler sees it.
        self.os.handler = lambda msg: b"\x69\x88"
        self.report.mark("CA")
        self.report.mark("AA")
        self.assertEqual(self.os.execute(bytes.fromhex("0C86000000")), b"\x69\x88")
        self.os.execute(bytes.fromhex("0C2241A400"))  # MSE:Set AT for CA
        self.os.execute(bytes.fromhex("0C2241A600"))  # MSE:Set KAT for CA
        self.os.execute(bytes.fromhex("0C88000000"))  # INTERNAL AUTHENTICATE
        self.assertEqual(self.report.after, {"CA": 3, "AA": 1})
        rep = self.written()
        self.assertFalse(rep["fault_delivered"]["CA"])
        self.assertFalse(rep["fault_delivered"]["AA"])
        self.assertEqual(rep["recovered_by_resend"], {})

    def test_command_a_handler_counted_is_not_counted_twice(self) -> None:
        def handler(msg: bytes) -> bytes:
            self.report.note_after("AA", resend_ok=True)
            return b"\x90\x00"

        self.os.handler = handler
        self.report.mark("AA")
        self.os.execute(bytes.fromhex("0C88000000"))
        self.assertEqual(self.report.after, {"AA": 1})
        self.assertEqual(self.report.recovered, {"AA": True})

    def test_aa_not_counted_before_the_fault_or_for_other_commands(self) -> None:
        self.os.execute(bytes.fromhex("0C88000000"))  # before the AA fault
        self.report.mark("AA")
        self.os.execute(bytes.fromhex("0088000000"))  # INTERNAL AUTHENTICATE without secure messaging
        self.os.execute(bytes.fromhex("0C22C1A400"))  # MSE for PACE, not Chip Authentication
        self.os.execute(bytes.fromhex("0CB0000000"))  # READ BINARY
        self.assertEqual(self.report.after, {})


if __name__ == "__main__":
    unittest.main()
