#!/usr/bin/env python3
"""Independent WebAuthn fault peer, built on Yubico's python-fido2 rather than on the harness peer.

It writes the same three files per case as webauthn/authenticator.py (options.json, response.json, report.json),
for the same case IDs and faults (webauthn/FAULTS.md), but shares no code with it. The client data, the
authenticator data, the attested credential data, the attestation object, the COSE key and the JSON serialisation
of the response all come from python-fido2 (``fido2.webauthn``, ``fido2.cose``, ``fido2.cbor``); the relying-party
names differ; and the credential key, the credential ID, the user handles and every challenge are drawn fresh on
each run, so no byte of a response is fixed in advance.

Usage: python3 webauthn/independent/authenticator.py --out DIR [--list]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from importlib.metadata import version
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.utils import websafe_encode
from fido2.webauthn import (
    Aaguid,
    AttestationObject,
    AttestedCredentialData,
    AuthenticationResponse,
    AuthenticatorAssertionResponse,
    AuthenticatorAttachment,
    AuthenticatorAttestationResponse,
    AuthenticatorData,
    CollectedClientData,
    RegistrationResponse,
)
from fido2.cose import ES256

RP = "webauthn.example.org"
ORIGIN = "https://webauthn.example.org"
ELSEWHERE = "elsewhere.example.org"
ELSEWHERE_ORIGIN = "https://elsewhere.example.org"
PORT_ORIGIN = "https://webauthn.example.org:4443"
STORED = 1000                       # the stored signature counter of the credential
FLAG = AuthenticatorData.FLAG

# case ID -> (ceremony, attestation format); a case whose ID is not a control injects the fault of that ID
CASES = {
    "R-OK-NONE": ("registration", "none"), "R-OK-PACKED": ("registration", "packed"),
    "R-TYPE": ("registration", "none"), "R-CHAL": ("registration", "none"), "R-ORIG": ("registration", "none"),
    "R-RPID": ("registration", "none"), "R-UP": ("registration", "none"), "R-UV": ("registration", "none"),
    "R-BS": ("registration", "none"), "R-ASIG": ("registration", "packed"), "R-UPUV": ("registration", "none"),
    "R-ORIGPORT": ("registration", "none"), "R-XORIG": ("registration", "none"),
    "R-NONESTMT": ("registration", "none"), "R-ALG": ("registration", "none"),
    "A-OK": ("authentication", None), "A-TYPE": ("authentication", None), "A-CHAL": ("authentication", None),
    "A-ORIG": ("authentication", None), "A-RPID": ("authentication", None), "A-UP": ("authentication", None),
    "A-UV": ("authentication", None), "A-BS": ("authentication", None), "A-SIG": ("authentication", None),
    "A-CNT": ("authentication", None), "A-UPUV": ("authentication", None), "A-ORIGPORT": ("authentication", None),
    "A-XORIG": ("authentication", None), "A-UH": ("authentication", None), "A-CRED": ("authentication", None),
    "A-CNTEQ": ("authentication", None),
}
CONTROLS = {"R-OK-NONE", "R-OK-PACKED", "A-OK"}


class Credential:
    """A fresh ES256 credential, as an authenticator would make it."""

    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id = os.urandom(32)
        self.user = os.urandom(24)
        self.cose = ES256.from_cryptography_key(self.key.public_key())

    def sign(self, message: bytes) -> bytes:
        return self.key.sign(message, ec.ECDSA(hashes.SHA256()))

    def spki(self) -> bytes:
        return self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)


def client_data(case: str, ceremony: str, issued: bytes) -> CollectedClientData:
    kind = {"registration": CollectedClientData.TYPE.CREATE, "authentication": CollectedClientData.TYPE.GET}[ceremony]
    fault = case[2:]
    if fault == "TYPE":
        kind = CollectedClientData.TYPE.GET if ceremony == "registration" else CollectedClientData.TYPE.CREATE
    challenge = os.urandom(32) if fault == "CHAL" else issued
    origin = {"ORIG": ELSEWHERE_ORIGIN, "ORIGPORT": PORT_ORIGIN}.get(fault, ORIGIN)
    if fault == "XORIG":
        return CollectedClientData.create(kind, challenge, origin, cross_origin=True, topOrigin=ELSEWHERE_ORIGIN)
    return CollectedClientData.create(kind, challenge, origin)


def flags(case: str, ceremony: str) -> FLAG:
    f = {"UP": FLAG(0), "UV": FLAG.UP, "BS": FLAG.UP | FLAG.UV | FLAG.BS, "UPUV": FLAG.UV}.get(case[2:],
                                                                                         FLAG.UP | FLAG.UV)
    return f | FLAG.AT if ceremony == "registration" else f


def authenticator_data(case: str, ceremony: str, cred: Credential) -> AuthenticatorData:
    rp_hash = hashlib.sha256((ELSEWHERE if case[2:] == "RPID" else RP).encode()).digest()
    if ceremony == "registration":
        attested = AttestedCredentialData.create(Aaguid.NONE, cred.id, cred.cose)
        return AuthenticatorData.create(rp_hash, flags(case, ceremony), 0, attested)
    counter = {"CNT": STORED // 2, "CNTEQ": STORED}.get(case[2:], STORED + 1)
    return AuthenticatorData.create(rp_hash, flags(case, ceremony), counter)


def signed_over(case: str, adata: AuthenticatorData, cdata: CollectedClientData) -> bytes:
    """The bytes the signature covers: for a signature fault, the hash of other client data."""
    if case[2:] in ("ASIG", "SIG"):
        return bytes(adata) + hashlib.sha256(b"client data the relying party never saw").digest()
    return bytes(adata) + cdata.hash


def build(case: str) -> tuple[dict, dict]:
    ceremony, fmt = CASES[case]
    cred = Credential()
    issued = os.urandom(32)
    cdata = client_data(case, ceremony, issued)
    adata = authenticator_data(case, ceremony, cred)
    options = {"rpId": RP, "rpName": "Independent peer RP", "origin": ORIGIN, "challenge": websafe_encode(issued),
               "userId": websafe_encode(cred.user), "userName": "independent-user",
               "requireUserVerification": case not in ("R-UP", "A-UP"),
               "pubKeyCredParams": [-257] if case == "R-ALG" else [ES256.ALGORITHM]}
    if ceremony == "registration":
        statement = {}
        if fmt == "packed" or case == "R-NONESTMT":
            statement = {"alg": ES256.ALGORITHM, "sig": cred.sign(signed_over(case, adata, cdata))}
        attestation = AttestationObject.create(fmt, adata, statement)
        options["attestation"] = "direct" if fmt == "packed" else "none"
        response = dict(RegistrationResponse(
            raw_id=cred.id,
            response=AuthenticatorAttestationResponse(client_data=cdata, attestation_object=attestation),
            authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM))
        response["response"] = dict(response["response"])
        # the Level 3 fields of AuthenticatorAttestationResponseJSON that python-fido2 does not serialise
        response["response"].update({"authenticatorData": websafe_encode(adata), "transports": ["usb"],
                                     "publicKey": websafe_encode(cred.spki()), "publicKeyAlgorithm": ES256.ALGORITHM})
    else:
        handle = os.urandom(24) if case == "A-UH" else cred.user
        options["credential"] = {"id": websafe_encode(cred.id), "publicKeyCose": websafe_encode(cbor.encode(cred.cose)),
                                 "publicKeySpki": websafe_encode(cred.spki()), "alg": ES256.ALGORITHM,
                                 "signCount": STORED, "userId": websafe_encode(cred.user)}
        options["allowCredentials"] = [websafe_encode(os.urandom(32) if case == "A-CRED" else cred.id)]
        response = dict(AuthenticationResponse(
            raw_id=cred.id,
            response=AuthenticatorAssertionResponse(client_data=cdata, authenticator_data=adata,
                                                    signature=cred.sign(signed_over(case, adata, cdata)),
                                                    user_handle=handle),
            authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM))
        response["response"] = dict(response["response"])
    response.setdefault("clientExtensionResults", {})
    response["clientExtensionResults"] = dict(response["clientExtensionResults"])
    return options, response


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    if a.list:
        print("\n".join(CASES))
        return
    out = Path(a.out)
    me = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    for case, (ceremony, _) in CASES.items():
        options, response = build(case)
        d = out / case
        d.mkdir(parents=True, exist_ok=True)
        (d / "options.json").write_text(json.dumps(options, indent=2) + "\n", encoding="utf-8")
        body = (json.dumps(response, indent=2) + "\n").encode()
        (d / "response.json").write_bytes(body)
        fault = None if case in CONTROLS else case
        report = {"case": case, "ceremony": ceremony, "fault": fault, "injected": fault is not None,
                  "response_sha256": hashlib.sha256(body).hexdigest(), "peer_sha256": me,
                  "peer": "independent", "fido2": version("fido2")}
        (d / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"{len(CASES)} cases written to {out}")


if __name__ == "__main__":
    main()
