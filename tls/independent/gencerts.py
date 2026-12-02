#!/usr/bin/env python3
"""Test PKI for the independent TLS fault peer, made by the OpenSSL command line.

The Go peer (tls/peer) builds its certificates with Go's crypto/x509. This generator builds the same chains
with ``openssl genpkey``, ``openssl req`` and ``openssl ca`` (OpenSSL 3.0 or later), so the two peers share
no certificate code. Python only runs the commands and, for T-SIG, flips the last byte of the leaf's DER
signature, as the Go peer does. Shapes follow tls/DESIGN.md: ECDSA P-256 keys, SHA-256 signatures, validity
2026-01-01 to 2036-01-01 unless the case changes it, the reference name service.example.test.

T-CV and T-REV are not made: OpenSSL will not serve a leaf with a key that does not match it, and Python's
ssl module cannot staple an OCSP response. CASES lists what this peer covers.

Writes root.pem (the only trust anchor), and per case <case>/chain.pem (leaf first), <case>/key.pem and
MANIFEST.json (SHA-256 of every DER certificate per case).

Usage: python3 tls/independent/gencerts.py --out DIR
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

REF = "service.example.test"
CASES = ["P-OK", "P-WILD", "T-EXP", "T-NYV", "T-ROOT", "T-SELF", "T-SIG", "T-CAFALSE", "T-NOBC", "T-KU",
         "T-PATHLEN", "T-NC", "T-CRIT", "T-EKU", "T-HOST", "T-WILD", "T-CN"]
FROM, TO = "20260101000000Z", "20360101000000Z"
ORG = "HushProbe independent test PKI"

# One section per certificate profile (openssl x509v3_config). Key identifiers on every certificate; the
# fault is the one line that differs from the correct profile above it.
EXTENSIONS = """
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[ca_false]
basicConstraints = critical, CA:FALSE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[ca_no_bc]
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[ca_ku_ds]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[ca_pathlen0]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[ca_nc]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
nameConstraints = critical, permitted;DNS:.other.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:{dns}
authorityKeyIdentifier = keyid

[leaf_nosan]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid

[leaf_crit]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:{dns}
authorityKeyIdentifier = keyid
2.999.7.1 = critical, DER:0500

[leaf_clientauth]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:{dns}
authorityKeyIdentifier = keyid
"""

CA_CONFIG = """
[ca]
default_ca = hp

[hp]
dir = {dir}
database = $dir/index.txt
new_certs_dir = $dir/new
serial = $dir/serial
default_md = sha256
policy = any
unique_subject = no
email_in_dn = no
copy_extensions = none
preserve = yes

[any]
commonName = supplied
organizationName = optional
"""


class Pki:
    def __init__(self, work: Path):
        self.work = work
        (work / "new").mkdir(parents=True)
        (work / "index.txt").write_text("", encoding="utf-8")
        (work / "serial").write_text("2000\n", encoding="utf-8")
        self.config = work / "ca.cnf"
        self.config.write_text(CA_CONFIG.format(dir=work.as_posix()), encoding="utf-8", newline="\n")
        self.n = 0

    def run(self, *args: str) -> None:
        p = subprocess.run(["openssl", *args], capture_output=True, text=True)
        if p.returncode != 0:
            raise SystemExit(f"openssl {args[0]} failed: {p.stderr.strip()[-600:]}")

    def cert(self, cn: str, profile: str, parent: dict | None, *, dns: str = "", org: bool = False,
             start: str = FROM, end: str = TO) -> dict:
        """A new P-256 key and a certificate for it, signed by parent (or self-signed)."""
        self.n += 1
        base = self.work / f"c{self.n:02d}"
        key, csr, crt, ext = (base.with_suffix(s) for s in (".key", ".csr", ".pem", ".ext"))
        self.run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key))
        subj = f"/O={ORG}/CN={cn}" if org else f"/CN={cn}"
        self.run("req", "-new", "-key", str(key), "-subj", subj, "-out", str(csr))
        ext.write_text(EXTENSIONS.replace("{dns}", dns), encoding="utf-8", newline="\n")
        sign = ["-cert", parent["crt"], "-keyfile", parent["key"]] if parent else ["-selfsign", "-keyfile", str(key)]
        self.run("ca", "-batch", "-config", str(self.config), "-in", str(csr), "-out", str(crt), "-notext",
                 "-startdate", start, "-enddate", end, "-extfile", str(ext), "-extensions", profile, *sign)
        return {"crt": str(crt), "key": str(key), "der": der_of(Path(crt).read_text(encoding="ascii"))}


def der_of(pem: str) -> bytes:
    body = pem.split("-----BEGIN CERTIFICATE-----")[1].split("-----END CERTIFICATE-----")[0]
    return base64.b64decode("".join(body.split()))


def pem_of(der: bytes) -> str:
    b = base64.b64encode(der).decode("ascii")
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + \
        "\n-----END CERTIFICATE-----\n"


def generate(out: Path) -> dict:
    if shutil.which("openssl") is None:
        raise SystemExit("openssl not found")
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        p = Pki(Path(tmp) / "ca")
        root = p.cert("HushProbe Test Root", "ca", None, org=True)
        inter = p.cert("HushProbe Test Intermediate", "ca", root, org=True)
        other = p.cert("HushProbe Untrusted Root", "ca", None, org=True)
        other_inter = p.cert("HushProbe Untrusted Intermediate", "ca", other, org=True)

        def leaf(parent, profile="leaf", cn=REF, dns=REF, **kw):
            return p.cert(cn, profile, parent, dns=dns, **kw)

        ca_false = p.cert("HushProbe Intermediate cA FALSE", "ca_false", root, org=True)
        no_bc = p.cert("HushProbe Intermediate no basicConstraints", "ca_no_bc", root, org=True)
        ku = p.cert("HushProbe Intermediate keyUsage digitalSignature", "ca_ku_ds", root, org=True)
        pl0 = p.cert("HushProbe Intermediate pathLen 0", "ca_pathlen0", root, org=True)
        below = p.cert("HushProbe Intermediate below pathLen 0", "ca", pl0, org=True)
        nc = p.cert("HushProbe Intermediate name constraints", "ca_nc", root, org=True)

        sig = leaf(inter)
        bad = bytearray(sig["der"])
        bad[-1] ^= 0x01
        sig_bad = {"der": bytes(bad), "key": sig["key"]}

        chains = {
            "P-OK": [leaf(inter), inter],
            "P-WILD": [leaf(inter, cn="*.example.test", dns="*.example.test"), inter],
            "T-EXP": [leaf(inter, start="20190101000000Z", end="20200101000000Z"), inter],
            "T-NYV": [leaf(inter, start="20990101000000Z", end="21000101000000Z"), inter],
            "T-ROOT": [leaf(other_inter), other_inter],
            "T-SELF": [leaf(None)],
            "T-SIG": [sig_bad, inter],
            "T-CAFALSE": [leaf(ca_false), ca_false],
            "T-NOBC": [leaf(no_bc), no_bc],
            "T-KU": [leaf(ku), ku],
            "T-PATHLEN": [leaf(below), below, pl0],
            "T-NC": [leaf(nc), nc],
            "T-CRIT": [leaf(inter, "leaf_crit"), inter],
            "T-EKU": [leaf(inter, "leaf_clientauth"), inter],
            "T-HOST": [leaf(inter, cn="other.example.test", dns="other.example.test"), inter],
            "T-WILD": [leaf(inter, cn="*.example.test", dns="*.example.test"), inter],
            "T-CN": [leaf(inter, "leaf_nosan"), inter],
        }
        assert list(chains) == CASES
        (out / "root.pem").write_text(pem_of(root["der"]), encoding="ascii", newline="\n")
        manifest = {"root": {"sha256": hashlib.sha256(root["der"]).hexdigest()}}
        for case, chain in chains.items():
            d = out / case
            d.mkdir(exist_ok=True)
            (d / "chain.pem").write_text("".join(pem_of(n["der"]) for n in chain), encoding="ascii", newline="\n")
            shutil.copyfile(chain[0]["key"], d / "key.pem")
            manifest[case] = {"chain_sha256": ",".join(hashlib.sha256(n["der"]).hexdigest() for n in chain)}
    (out / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    m = generate(Path(a.out))
    print(f"wrote {len(m) - 1} cases and root.pem to {a.out}")


if __name__ == "__main__":
    main()
