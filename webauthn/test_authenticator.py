"""Tests of the WebAuthn fault peer (webauthn/authenticator.py).

Every case is compared with the positive control of its ceremony on a set of properties a relying party checks
(webauthn/FAULTS.md). The properties that differ must be exactly the ones the fault names, so a case can neither
miss its fault nor carry a second one. Signatures are verified with the credential's public key.

Run: python3 -m unittest webauthn/test_authenticator.py   (needs webauthn/requirements.txt)
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parent))
import authenticator as au  # noqa: E402


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def valid(sig: bytes, data: bytes) -> bool:
    try:
        au.KEY.public_key().verify(sig, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def properties(case: str, ceremony: str, fault: str | None, fmt: str | None) -> dict:
    """What a relying party checks, read back from the bytes the peer produced."""
    options, response = au.build(case, ceremony, fault, fmt)
    r = response["response"]
    cdata = unb64u(r["clientDataJSON"])
    c = json.loads(cdata)
    if ceremony == "registration":
        att = cbor2.loads(unb64u(r["attestationObject"]))
        adata = att["authData"]
    else:
        adata = unb64u(r["authenticatorData"])
    flags = adata[32]
    count = struct.unpack(">I", adata[33:37])[0]
    signed = adata + hashlib.sha256(cdata).digest()
    p = {
        "uv_required": options["requireUserVerification"],
        "type": c["type"],
        "challenge_issued": c["challenge"] == options["challenge"],
        "origin": c["origin"],
        "crossOrigin": c["crossOrigin"],
        "topOrigin": c.get("topOrigin"),
        "rpIdHash_ok": adata[:32] == hashlib.sha256(au.RP_ID.encode()).digest(),
        "UP": bool(flags & au.UP), "UV": bool(flags & au.UV), "BE": bool(flags & au.BE), "BS": bool(flags & au.BS),
        "params": tuple(options["pubKeyCredParams"]),
        "response_matches_authData": unb64u(r["authenticatorData"]) == adata,
    }
    if ceremony == "registration":
        p["AT"] = bool(flags & au.AT)
        p["count"] = count
        p["fmt"] = att["fmt"]
        stmt = att["attStmt"]
        p["stmt_empty"] = stmt == {}
        p["att_sig_valid"] = valid(stmt["sig"], signed) if att["fmt"] == "packed" else None
        p["cred_id"] = adata[55:55 + struct.unpack(">H", adata[53:55])[0]] == au.CRED_ID
    else:
        p["count"] = "higher" if count > au.STORED_COUNT else "equal" if count == au.STORED_COUNT else "lower"
        p["sig_valid"] = valid(unb64u(r["signature"]), signed)
        p["userHandle_ok"] = unb64u(r["userHandle"]) == au.USER_ID
        p["allowed"] = options["allowCredentials"] == [response["id"]]
        p["stored_key"] = options["credential"]["publicKeyCose"] == au.b64u(au.cose_key())
    return p


# The properties each fault changes relative to the control of its ceremony (and attestation format).
EXPECTED = {
    "R-TYPE": {"type"}, "R-CHAL": {"challenge_issued"}, "R-ORIG": {"origin"}, "R-RPID": {"rpIdHash_ok"},
    "R-UP": {"UP", "UV", "uv_required"}, "R-UV": {"UV"}, "R-BS": {"BS"}, "R-ASIG": {"att_sig_valid"}, "R-UPUV": {"UP"},
    "R-ORIGPORT": {"origin"}, "R-XORIG": {"crossOrigin", "topOrigin"}, "R-NONESTMT": {"stmt_empty"},
    "R-ALG": {"params"},
    "A-TYPE": {"type"}, "A-CHAL": {"challenge_issued"}, "A-ORIG": {"origin"}, "A-RPID": {"rpIdHash_ok"},
    "A-UP": {"UP", "UV", "uv_required"}, "A-UV": {"UV"}, "A-BS": {"BS"}, "A-SIG": {"sig_valid"}, "A-CNT": {"count"},
    "A-UPUV": {"UP"}, "A-ORIGPORT": {"origin"}, "A-XORIG": {"crossOrigin", "topOrigin"}, "A-UH": {"userHandle_ok"},
    "A-CRED": {"allowed"}, "A-CNTEQ": {"count"},
}


class PeerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.props = {c[0]: properties(*c) for c in au.CASES}

    def test_every_fault_listed(self) -> None:
        faults = {c[2] for c in au.CASES if c[2]}
        self.assertEqual(faults, set(EXPECTED))
        doc = (Path(au.__file__).parent / "FAULTS.md").read_text(encoding="utf-8")
        for f in EXPECTED:
            self.assertIn(f"| {f} |", doc, f"{f} missing from FAULTS.md")

    def test_controls_are_correct(self) -> None:
        for case in ("R-OK-NONE", "R-OK-PACKED", "A-OK"):
            p = self.props[case]
            want_type = "webauthn.create" if case.startswith("R") else "webauthn.get"
            self.assertEqual(p["type"], want_type, case)
            self.assertTrue(p["challenge_issued"] and p["rpIdHash_ok"] and p["UP"] and p["UV"], case)
            self.assertEqual((p["origin"], p["crossOrigin"], p["topOrigin"], p["BS"]), (au.ORIGIN, False, None, False))
            self.assertEqual(p["params"], (au.ES256,), case)
        self.assertTrue(self.props["R-OK-PACKED"]["att_sig_valid"])
        self.assertTrue(self.props["R-OK-NONE"]["stmt_empty"])
        a = self.props["A-OK"]
        self.assertTrue(a["sig_valid"] and a["userHandle_ok"] and a["allowed"] and a["stored_key"])
        self.assertEqual(a["count"], "higher")

    def test_one_fault_each(self) -> None:
        for case, ceremony, fault, fmt in au.CASES:
            if fault is None:
                continue
            control = "A-OK" if ceremony == "authentication" else ("R-OK-PACKED" if fmt == "packed" else "R-OK-NONE")
            p, c = self.props[case], self.props[control]
            differ = {k for k in c if p[k] != c[k]}
            self.assertEqual(differ, EXPECTED[fault], f"{case}: differs from {control} in {sorted(differ)}")

    def test_signatures_cover_the_faulted_bytes(self) -> None:
        # Only the signature faults carry a bad signature: every other fault is signed correctly, so a library
        # has to reject it for the reason the fault names, not for a broken signature.
        for case, ceremony, fault, fmt in au.CASES:
            p = self.props[case]
            if ceremony == "authentication":
                self.assertEqual(p["sig_valid"], fault != "A-SIG", case)
            elif fmt == "packed":
                self.assertEqual(p["att_sig_valid"], fault != "R-ASIG", case)

    def test_deterministic_and_report_hash(self) -> None:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            for d in (d1, d2):
                subprocess.run([sys.executable, au.__file__, "--out", d], check=True, capture_output=True)
            for case, _, fault, _ in au.CASES:
                b1 = (Path(d1) / case / "response.json").read_bytes()
                self.assertEqual(b1, (Path(d2) / case / "response.json").read_bytes(), case)
                rep = json.loads((Path(d1) / case / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(rep["response_sha256"], hashlib.sha256(b1).hexdigest(), case)
                self.assertEqual(rep["injected"], fault is not None, case)
                self.assertEqual(rep["fault"], fault, case)


if __name__ == "__main__":
    unittest.main()
