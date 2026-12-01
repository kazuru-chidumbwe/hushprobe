"""Where things live: the repository root and the folder of pinned third-party sources."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDOR = Path(os.environ.get("VENDOR_DIR", str(ROOT.parent / "_vendor")))
SUITES = ROOT / "suites"
PROFILES = ROOT / "profiles"

# The oracle and the eMRTD runner live in classifier/, which is imported as a namespace package.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
