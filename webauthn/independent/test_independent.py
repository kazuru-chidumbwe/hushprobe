"""Both WebAuthn fault peers, read back with cbor2 and cryptography (not with python-fido2, which builds the
independent peer's bytes): every case differs from its control in exactly its fault, the controls verify, the
delivery report hashes the response as written, and the two peers write the same cases with the same faults.

    ../_vendor/webauthn-venv/bin/python webauthn/independent/test_independent.py

Run it as a script: with ``-m unittest`` the path becomes the module ``webauthn.independent``, and ``webauthn`` is
the installed py_webauthn package in that venv.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlparse

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[2]
PEERS = {"harness": ROOT / "webauthn/authenticator.py", "independent": ROOT / "webauthn/independent/authenticator.py"}

# what each fault case changes relative to its control (R-ASIG: R-OK-PACKED; other R-: R-OK-NONE; A-: A-OK)
EXPECTED_DIFF = {
    "R-TYPE": {"type_ok"}, "R-CHAL": {"challenge_ok"}, "R-ORIG": {"origin_ok"}, "R-RPID": {"rp_ok"},
    "R-UP": {"UP", "UV", "uv_required"}, "R-UV": {"UV"}, "R-BS": {"BS"}, "R-ASIG": {"sig_ok"}, "R-UPUV": {"UP"},
    "R-ORIGPORT": {"origin_ok", "origin_port"}, "R-XORIG": {"cross_origin"}, "R-NONESTMT": {"stmt_empty", "sig_ok"},
    "R-ALG": {"alg_ok"},
    "A-TYPE": {"type_ok"}, "A-CHAL": {"challenge_ok"}, "A-ORIG": {"origin_ok"}, "A-RPID": {"rp_ok"},
    "A-UP": {"UP", "UV", "uv_required"}, "A-UV": {"UV"}, "A-BS": {"BS"}, "A-SIG": {"sig_ok"}, "A-CNT": {"counter"}, "A-UPUV": {"UP"},
    "A-ORIGPORT": {"origin_ok", "origin_port"}, "A-XORIG": {"cross_origin"}, "A-UH": {"user_ok"},
    "A-CRED": {"allowed"}, "A-CNTEQ": {"counter"},
}
CONTROLS = {"R-OK-NONE", "R-OK-PACKED", "A-OK"}


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verifies(key: ec.EllipticCurvePublicKey, sig: bytes, message: bytes) -> bool:
    try:
        key.verify(sig, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def cose_to_key(cose: dict) -> ec.EllipticCurvePublicKey:
    assert cose[1] == 2 and cose[3] == -7 and cose[-1] == 1, cose
    nums = ec.EllipticCurvePublicNumbers(int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"),
                                         ec.SECP256R1())
    return nums.public_key()


def properties(d: Path) -> dict:
    """What a relying party checks, read from the files of one case."""
    opts = json.loads((d / "options.json").read_text(encoding="utf-8"))
    body = (d / "response.json").read_bytes()
    report = json.loads((d / "report.json").read_text(encoding="utf-8"))
    resp = json.loads(body)
    r = resp["response"]
    cdj = b64d(r["clientDataJSON"])
    cd = json.loads(cdj)
    reg = report["ceremony"] == "registration"
    p = {"uv_required": opts["requireUserVerification"],
         "type_ok": cd["type"] == ("webauthn.create" if reg else "webauthn.get"),
         "challenge_ok": cd["challenge"] == opts["challenge"],
         "origin_ok": cd["origin"] == opts["origin"],
         "origin_port": urlparse(cd["origin"]).port is not None,
         "cross_origin": bool(cd.get("crossOrigin")) or "topOrigin" in cd,
         "id_is_raw_id": resp["id"] == resp["rawId"], "type": resp["type"],
         "hash_ok": report["response_sha256"] == hashlib.sha256(body).hexdigest()}
    if reg:
        att = cbor2.loads(b64d(r["attestationObject"]))
        ad = att["authData"]
        n = int.from_bytes(ad[53:55], "big")
        cose = cbor2.loads(ad[55 + n:])
        key = cose_to_key(cose)
        stmt = att["attStmt"]
        p.update(fmt=att["fmt"], stmt_empty=stmt == {}, alg_ok=cose[3] in opts["pubKeyCredParams"],
                 cred_id_ok=ad[55:55 + n] == b64d(resp["rawId"]),
                 l3_fields_ok=b64d(r["authenticatorData"]) == ad and r["publicKeyAlgorithm"] == cose[3] and
                 serialization.load_der_public_key(b64d(r["publicKey"])).public_numbers() == key.public_numbers(),
                 sig_ok=verifies(key, stmt["sig"], ad + hashlib.sha256(cdj).digest()) if "sig" in stmt else None)
    else:
        ad = b64d(r["authenticatorData"])
        c = opts["credential"]
        key = cose_to_key(cbor2.loads(b64d(c["publicKeyCose"])))
        spki = serialization.load_der_public_key(b64d(c["publicKeySpki"]))
        count = int.from_bytes(ad[33:37], "big")
        p.update(sig_ok=verifies(key, b64d(r["signature"]), ad + hashlib.sha256(cdj).digest()),
                 counter="higher" if count > c["signCount"] else "equal" if count == c["signCount"] else "lower",
                 stored_nonzero=c["signCount"] > 0 and count > 0,
                 user_ok=b64d(r["userHandle"]) == b64d(c["userId"]) == b64d(opts["userId"]),
                 allowed=resp["rawId"] in opts["allowCredentials"],
                 cred_id_ok=resp["rawId"] == c["id"], keys_agree=spki.public_numbers() == key.public_numbers())
    flags = ad[32]
    p.update(rp_ok=ad[:32] == hashlib.sha256(opts["rpId"].encode()).digest(), UP=bool(flags & 0x01),
             UV=bool(flags & 0x04), BE=bool(flags & 0x08), BS=bool(flags & 0x10), AT=bool(flags & 0x40),
             ED=bool(flags & 0x80))
    return p


def control_of(case: str) -> str:
    return "R-OK-PACKED" if case == "R-ASIG" else "R-OK-NONE" if case.startswith("R-") else "A-OK"


class PeerTests(unittest.TestCase):
    out: dict[str, Path]

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = {}
        for name, script in PEERS.items():
            cls.out[name] = Path(cls.tmp.name) / name
            subprocess.run([sys.executable, str(script), "--out", str(cls.out[name])], check=True,
                           capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def reports(self, peer: str) -> dict[str, dict]:
        return {d.name: json.loads((d / "report.json").read_text(encoding="utf-8"))
                for d in sorted(self.out[peer].iterdir()) if d.is_dir()}

    def test_same_cases_ceremonies_and_faults(self):
        keep = ("case", "ceremony", "fault", "injected")
        a, b = self.reports("harness"), self.reports("independent")
        self.assertEqual(set(a), set(EXPECTED_DIFF) | CONTROLS)
        self.assertEqual({k: [v[x] for x in keep] for k, v in a.items()},
                         {k: [v[x] for x in keep] for k, v in b.items()})

    def test_controls_are_valid_ceremonies(self):
        for peer in PEERS:
            for case in CONTROLS:
                p = properties(self.out[peer] / case)
                with self.subTest(peer=peer, case=case):
                    for k in ("type_ok", "challenge_ok", "origin_ok", "rp_ok", "UP", "UV", "hash_ok", "id_is_raw_id",
                              "cred_id_ok", "uv_required"):
                        self.assertTrue(p[k], k)
                    for k in ("origin_port", "cross_origin", "BE", "BS", "ED"):
                        self.assertFalse(p[k], k)
                    if case.startswith("R-"):
                        self.assertTrue(p["alg_ok"] and p["AT"] and p["l3_fields_ok"])
                        self.assertEqual((p["fmt"], p["stmt_empty"], p["sig_ok"]),
                                         ("none", True, None) if case == "R-OK-NONE" else ("packed", False, True))
                    else:
                        self.assertTrue(p["sig_ok"] and p["user_ok"] and p["allowed"] and p["keys_agree"])
                        self.assertEqual((p["counter"], p["stored_nonzero"], p["AT"]), ("higher", True, False))

    def test_each_fault_case_differs_from_its_control_in_exactly_its_fault(self):
        for peer in PEERS:
            for case, want in EXPECTED_DIFF.items():
                p, q = properties(self.out[peer] / case), properties(self.out[peer] / control_of(case))
                with self.subTest(peer=peer, case=case):
                    self.assertEqual({k for k in p if p[k] != q[k]}, want)

    def test_up_and_upuv_are_different_inputs(self):
        for peer in PEERS:
            for c in ("R", "A"):
                up, upuv = properties(self.out[peer] / f"{c}-UP"), properties(self.out[peer] / f"{c}-UPUV")
                with self.subTest(peer=peer, case=c):
                    self.assertEqual((up["UP"], up["UV"], up["uv_required"]), (False, False, False))
                    self.assertEqual((upuv["UP"], upuv["UV"], upuv["uv_required"]), (False, True, True))

    def test_counter_faults(self):
        for peer in PEERS:
            self.assertEqual(properties(self.out[peer] / "A-CNT")["counter"], "lower")
            self.assertEqual(properties(self.out[peer] / "A-CNTEQ")["counter"], "equal")

    def test_independent_peer_draws_fresh_material(self):
        with tempfile.TemporaryDirectory() as t:
            subprocess.run([sys.executable, str(PEERS["independent"]), "--out", t], check=True, capture_output=True)
            for case in ("R-OK-NONE", "A-OK"):
                a = json.loads((Path(t) / case / "options.json").read_text(encoding="utf-8"))
                b = json.loads((self.out["independent"] / case / "options.json").read_text(encoding="utf-8"))
                self.assertNotEqual(a["challenge"], b["challenge"])
                self.assertNotEqual(a["userId"], b["userId"])
        h = json.loads((self.out["harness"] / "A-OK" / "options.json").read_text(encoding="utf-8"))
        i = json.loads((self.out["independent"] / "A-OK" / "options.json").read_text(encoding="utf-8"))
        self.assertNotEqual(h["rpId"], i["rpId"])
        self.assertNotEqual(h["credential"]["publicKeyCose"], i["credential"]["publicKeyCose"])

    def test_report_names_the_peer_and_library(self):
        r = self.reports("independent")["A-OK"]
        self.assertEqual(r["peer"], "independent")
        self.assertRegex(r["fido2"], r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
