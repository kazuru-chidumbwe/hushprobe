"""The fault catalogue: every (peer, mechanism, step, fault) a fault peer can inject, and suite coverage.

The eMRTD catalogue is read from the profiles themselves (``profiles/**.json``), and the WebAuthn and TLS
catalogues from their peers' case lists (``webauthn/authenticator.py``, ``tls/run.py``), so each always matches
what the peers can deliver. Each profile or case is one cell; a suite covers a cell for an arm when it has an
entry with that profile and arm. WebAuthn and TLS cells name their profile as ``webauthn:CASE`` or ``tls:CASE``.
"""

from __future__ import annotations

import ast
import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from hushprobe.paths import PROFILES, ROOT, SUITES

CHANNEL_FAULTS = {"no_response", "timeout", "transport_abort"}


@dataclass(frozen=True, order=True)
class Cell:
    peer: str          # harness or independent
    mechanism: str     # PACE, CA, AA
    step: str          # where the failure is injected
    fault: str         # status word or channel fault; for a control, the profile id

    def label(self) -> str:
        return f"{self.peer}:{self.mechanism}/{self.step}/{self.fault}"


def cell_of(profile: dict) -> Cell:
    mech = profile.get("mechanism", "").upper()
    peer = "independent" if profile.get("peer") == "vsmartcard" else "harness"
    control = Cell(peer, mech, "control", profile.get("id", "?"))   # positive or interoperability control
    if peer == "independent":
        v = profile.get("vsmartcard") or {}
        if mech == "AA" and v.get("aa_sw"):
            return Cell(peer, mech, "internal_authenticate", v["aa_sw"].upper())
        if mech == "CA" and v.get("ca_sw"):
            return Cell(peer, mech, "mse_set_at", v["ca_sw"].upper())
        if v.get("pace_channel"):
            return Cell(peer, mech, v.get("pace_step", ""), v["pace_channel"])
        if v.get("pace_sw"):
            return Cell(peer, mech, v.get("pace_step", ""), v["pace_sw"].upper())
        return control
    if "injection" in profile:
        inj = profile["injection"]
        fault = inj.get("pace_channel") or inj.get("pace_sw", "").upper()
        return Cell(peer, mech, inj.get("pace_fail_on", ""), fault)
    if "ca_injection" in profile:
        inj = profile["ca_injection"]
        return Cell(peer, mech, inj.get("ca_fail_on", ""), inj.get("ca_sw", "").upper())
    if "aa_injection" in profile:
        inj = profile["aa_injection"]
        return Cell(peer, mech, inj.get("aa_fail_on", ""), inj.get("aa_sw", "").upper())
    return control


def profiles(root: Path = PROFILES) -> dict[str, dict]:
    """Every profile, keyed by its path relative to the repository root."""
    out = {}
    for p in sorted(root.rglob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(d, dict) and "mechanism" in d and "id" in d:
            out[p.relative_to(ROOT).as_posix()] = d
    return out


def _literal(path: Path, name: str):
    """A module-level constant, read without importing the module (the peers need their own packages)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    node = next(n for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == name)
    return ast.literal_eval(node.value)


def domain_cells(domain: str) -> dict[Cell, str]:
    """WebAuthn or TLS: one cell per case the fault peer can deliver, grouped by ceremony or by rule."""
    out: dict[Cell, str] = {}
    if domain == "webauthn":
        for case, ceremony, fault, _fmt in _literal(ROOT / "webauthn/authenticator.py", "CASES"):
            out[Cell("authenticator", "WebAuthn", "control" if fault is None else ceremony, case)] = f"webauthn:{case}"
    elif domain == "tls":
        exp = ROOT / "tls/expectations.py"
        groups = {**{c: "control" for c in _literal(exp, "CONTROLS")}, **{c: "path" for c in _literal(exp, "CHAIN")},
                  **{c: "identity" for c in _literal(exp, "NAME")}, "T-CV": "handshake", "T-REV": "revocation"}
        for case in _literal(ROOT / "tls/run.py", "CASES"):
            out[Cell("tlspeer", "TLS", groups[case], case)] = f"tls:{case}"
    else:
        raise ValueError(domain)
    return out


def catalogue(root: Path = PROFILES, domain: Optional[str] = None) -> dict[Cell, str]:
    """Cell -> profile path (eMRTD) or ``domain:CASE``; every domain unless one is named."""
    cat: dict[Cell, str] = {}
    if domain in (None, "emrtd"):
        cat.update({cell_of(d): path for path, d in profiles(root).items()})
    for dom in ("webauthn", "tls"):
        if domain in (None, dom):
            cat.update(domain_cells(dom))
    return cat


def load_suite(name_or_path: str) -> dict:
    p = Path(name_or_path)
    if not p.suffix:
        p = SUITES / f"{name_or_path}.json"
    elif not p.is_absolute() and not p.is_file():
        p = ROOT / p
    if not p.is_file():
        raise FileNotFoundError(f"no suite {name_or_path!r} (looked for {p})")
    d = json.loads(p.read_text(encoding="utf-8"))
    d["_path"] = str(p)
    return d


def suites() -> list[dict]:
    out = []
    for p in sorted(SUITES.glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(d, dict) and "entries" in d:
            d["_path"] = str(p)
            out.append(d)
    return out


def arm_of(entry: dict) -> str:
    """eMRTD: library/variant (gmrtd/64bd6ab-default); WebAuthn and TLS: domain/arm (tls/openssl-strict)."""
    if entry.get("domain") in ("webauthn", "tls"):
        return f"{entry['domain']}/{entry['variant']}"
    return f"{entry['library']}/{entry['variant']}"


@dataclass
class Coverage:
    suite_id: str
    arms: list[str]
    cells_total: int
    cells_covered: dict[Cell, set[str]]          # cell -> arms that run it
    by_group: dict[tuple[str, str, str], tuple[int, int]]   # (peer, mechanism, step) -> (covered, total)


def coverage(suite: dict, cat: Optional[dict[Cell, str]] = None) -> Coverage:
    cat = cat if cat is not None else catalogue(domain=suite.get("domain", "emrtd"))
    by_profile = {path: cell for cell, path in cat.items()}
    covered: dict[Cell, set[str]] = defaultdict(set)
    arms = set()
    for e in suite["entries"]:
        arms.add(arm_of(e))
        cell = by_profile.get(e["profile"])
        if cell is not None:
            covered[cell].add(arm_of(e))
    groups: dict[tuple[str, str, str], list[int]] = defaultdict(lambda: [0, 0])
    for cell in cat:
        g = groups[(cell.peer, cell.mechanism, cell.step)]
        g[1] += 1
        if cell in covered:
            g[0] += 1
    return Coverage(suite.get("suite_id", "?"), sorted(arms), len(cat), dict(covered),
                    {k: (v[0], v[1]) for k, v in sorted(groups.items())})


def coverage_lines(cov: Coverage) -> Iterable[str]:
    yield (f"suite {cov.suite_id}: {len(cov.cells_covered)} of {cov.cells_total} catalogue cells, "
           f"{len(cov.arms)} arms")
    yield f"  {'peer':12} {'mechanism':9} {'step':22} covered"
    for (peer, mech, step), (c, t) in cov.by_group.items():
        bar = "#" * c + "." * (t - c)
        yield f"  {peer:12} {mech:9} {step:22} {c:3d}/{t:<3d} {bar}"
