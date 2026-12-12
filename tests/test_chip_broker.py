"""tools/chip_broker.py refuses headers that would write or read outside its directories."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from chip_broker import check_header  # noqa: E402

PROFILE = "profiles/pace/PACE-mse-set-at-6a80.json"


class TestCheckHeader(unittest.TestCase):
    def test_accepts_a_plain_run(self) -> None:
        self.assertEqual(check_header({"run_id": "PACE-mse-set-at-6a80-ios-000001", "profile": PROFILE}),
                         ("PACE-mse-set-at-6a80-ios-000001", PROFILE))

    def test_refuses_a_run_id_with_a_path(self) -> None:
        for run_id in ("../x", "a/b", "..", ".hidden", "", None, 5):
            with self.subTest(run_id=run_id), self.assertRaises(ValueError):
                check_header({"run_id": run_id, "profile": PROFILE})

    def test_refuses_a_profile_outside_profiles(self) -> None:
        for profile in ("../outside.json", "profiles/../pyproject.toml", "suites/pace.json", "/etc/passwd", None):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                check_header({"run_id": "r1", "profile": profile})


if __name__ == "__main__":
    unittest.main()
