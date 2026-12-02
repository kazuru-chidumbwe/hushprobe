"""Tests of the independent TLS fault peer (tls/independent): the PKI from the OpenSSL command line, and delivery.

Every case's chain is compared with the positive control P-OK on the properties a verifier checks
(tls/DESIGN.md). The properties that differ must be exactly the ones the fault names, so a case can neither miss
its fault nor carry a second one. Then the peer serves cases to a Python ssl client over TLS 1.3 and TLS 1.2:
the Certificate message it sent must be the case's chain, ``fired`` must follow, and the controls must complete.

Run: python3 -m unittest tls/independent/test_independent.py   (needs openssl and the cryptography package,
both in the image; make test-peers runs it with the WebAuthn venv)
"""

from __future__ import annotations

import json
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gencerts  # noqa: E402

UNKNOWN = x509.ObjectIdentifier("2.999.7.1")
EXPECTED_DIFF = {
    "P-WILD": {"leaf_names"},
    "T-EXP": {"leaf_validity"},
    "T-NYV": {"leaf_validity"},
    "T-ROOT": {"anchored"},
    "T-SELF": {"length", "self_signed", "anchored", "inter_bc", "inter_ku", "inter_nc"},
    "T-SIG": {"leaf_signature"},
    "T-CAFALSE": {"inter_bc"},
    "T-NOBC": {"inter_bc"},
    "T-KU": {"inter_ku"},
    "T-PATHLEN": {"length", "inter_bc"},
    "T-NC": {"inter_nc"},
    "T-CRIT": {"leaf_unknown_critical"},
    "T-EKU": {"leaf_eku"},
    "T-HOST": {"leaf_names"},
    "T-WILD": {"leaf_names"},
    "T-CN": {"leaf_names"},
}


def certs(path: Path) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(path.read_bytes())


def signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        return True
    except InvalidSignature:
        return False


def ext(cert: x509.Certificate, cls):
    try:
        return cert.extensions.get_extension_for_class(cls)
    except x509.ExtensionNotFound:
        return None


def properties(chain: list[x509.Certificate], root: x509.Certificate) -> dict:
    leaf, inters = chain[0], chain[1:]
    san = ext(leaf, x509.SubjectAlternativeName)
    eku = ext(leaf, x509.ExtendedKeyUsage)
    cn = leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    bcs, kus, ncs = set(), set(), set()
    for c in inters:
        bc = ext(c, x509.BasicConstraints)
        bcs.add((bc is not None, bc.value.ca if bc else None, bc.value.path_length if bc else None))
        ku = ext(c, x509.KeyUsage)
        kus.add(bool(ku and ku.value.key_cert_sign))
        nc = ext(c, x509.NameConstraints)
        ncs.add(tuple(sorted(n.value for n in nc.value.permitted_subtrees)) if nc else None)
    return {
        "length": len(chain),
        "leaf_validity": (leaf.not_valid_before_utc, leaf.not_valid_after_utc),
        "leaf_names": (cn, tuple(san.value.get_values_for_type(x509.DNSName)) if san else None),
        "leaf_eku": tuple(sorted(o.dotted_string for o in eku.value)) if eku else None,
        "leaf_unknown_critical": any(e.oid == UNKNOWN and e.critical for e in leaf.extensions),
        "leaf_signature": signed_by(leaf, inters[0] if inters else leaf),
        "self_signed": leaf.issuer == leaf.subject,
        "anchored": signed_by(chain[-1], root),
        "inter_bc": frozenset(bcs),
        "inter_ku": frozenset(kus),
        "inter_nc": frozenset(ncs),
    }


class PkiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pki = Path(cls.tmp.name) / "pki"
        cls.manifest = gencerts.generate(cls.pki)
        cls.root = certs(cls.pki / "root.pem")[0]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_case_is_written(self):
        self.assertEqual(sorted(k for k in self.manifest if k != "root"), sorted(gencerts.CASES))
        self.assertEqual(set(EXPECTED_DIFF) | {"P-OK"}, set(gencerts.CASES))

    def test_control_is_a_valid_chain(self):
        p = properties(certs(self.pki / "P-OK" / "chain.pem"), self.root)
        self.assertEqual(p["length"], 2)
        self.assertTrue(p["leaf_signature"] and p["anchored"] and not p["self_signed"])
        self.assertEqual(p["leaf_names"], ("service.example.test", ("service.example.test",)))
        self.assertEqual(p["leaf_eku"], ("1.3.6.1.5.5.7.3.1",))
        self.assertEqual(p["inter_bc"], frozenset({(True, True, None)}))

    def test_each_case_differs_from_the_control_only_in_its_fault(self):
        base = properties(certs(self.pki / "P-OK" / "chain.pem"), self.root)
        for case, want in EXPECTED_DIFF.items():
            with self.subTest(case=case):
                p = properties(certs(self.pki / case / "chain.pem"), self.root)
                self.assertEqual({k for k in p if p[k] != base[k]}, want)

    def test_key_matches_the_leaf(self):
        for case in gencerts.CASES:
            with self.subTest(case=case):
                key = serialization.load_pem_private_key((self.pki / case / "key.pem").read_bytes(), None)
                self.assertEqual(key.public_key(), certs(self.pki / case / "chain.pem")[0].public_key())

    def test_manifest_hashes_the_chain(self):
        import hashlib
        for case in gencerts.CASES:
            ders = [c.public_bytes(serialization.Encoding.DER) for c in certs(self.pki / case / "chain.pem")]
            self.assertEqual(self.manifest[case]["chain_sha256"],
                             ",".join(hashlib.sha256(d).hexdigest() for d in ders))

    def connect(self, case: str, version: ssl.TLSVersion, verify: bool = True) -> dict:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        report = Path(self.tmp.name) / f"{case}-{version.name}-{verify}.json"
        peer = subprocess.Popen([sys.executable, str(HERE / "serve.py"), "--pki", str(self.pki), "--fault", case,
                                 "--port", str(port), "--report", str(report), "--wait", "20s"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertTrue(peer.stdout.readline().startswith("READY"))
        ctx = ssl.create_default_context(cafile=str(self.pki / "root.pem"))
        ctx.minimum_version = ctx.maximum_version = version
        if not verify:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
                with ctx.wrap_socket(raw, server_hostname="service.example.test") as tls:
                    tls.sendall(b"ping\n")
                    tls.recv(16)
        except ssl.SSLError:
            pass
        _, err = peer.communicate(timeout=30)
        self.assertEqual(peer.returncode, 0, err)
        return json.loads(report.read_text(encoding="utf-8"))

    def test_delivery_is_read_from_the_certificate_message(self):
        for version in (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
            with self.subTest(version=version.name):
                ok = self.connect("P-OK", version)
                self.assertEqual(ok["sent_chain_sha256"], ok["chain_sha256"])
                self.assertFalse(ok["fired"])                 # a control injects nothing
                self.assertTrue(ok["app_ok"])
                exp = self.connect("T-EXP", version)          # the client rejects the chain it was sent
                self.assertEqual(exp["sent_chain_sha256"], exp["chain_sha256"])
                self.assertTrue(exp["fired"])
                self.assertFalse(exp["app_ok"])
                sig = self.connect("T-SIG", version, verify=False)  # delivered and accepted unverified
                self.assertTrue(sig["fired"] and sig["app_ok"])

    def test_no_connection_is_not_fired(self):
        report = Path(self.tmp.name) / "none.json"
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        p = subprocess.run([sys.executable, str(HERE / "serve.py"), "--pki", str(self.pki), "--fault", "T-EXP",
                            "--port", str(port), "--report", str(report), "--wait", "1s"], capture_output=True)
        self.assertEqual(p.returncode, 0)
        r = json.loads(report.read_text(encoding="utf-8"))
        self.assertTrue(r["accept_timeout"])
        self.assertFalse(r["fired"])


if __name__ == "__main__":
    unittest.main()
