#!/usr/bin/env python3
"""Independent TLS fault peer: one connection, served by Python's ssl module (OpenSSL).

The Go peer (tls/peer) serves with Go's crypto/tls. This peer serves the chains that gencerts.py made with
the OpenSSL command line, through OpenSSL, so the two peers share no TLS or certificate code. Both write a
delivery report in the same place in a results.jsonl row, and tls/run.py derives the observations from either.

Delivery evidence is taken from the handshake itself. OpenSSL's message callback hands over every handshake
message the server writes; the Certificate message is parsed (TLS 1.2 and TLS 1.3 layouts), and ``fired`` is
true only when the certificates in it are, byte for byte, the case's chain (SHA-256 of each DER certificate).
Positive controls (P-OK, P-WILD) inject nothing, so ``fired`` is false for them.

After a completed handshake the peer reads one line; on ``ping`` it answers ``pong`` (``app_ok``), as the Go
peer does.

Usage: python3 tls/independent/serve.py --pki DIR --fault ID --port N --report FILE [--wait 90s]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path

CONTROLS = {"P-OK", "P-WILD"}
HANDSHAKE, CERTIFICATE = 22, 11


def utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def pem_ders(path: Path) -> list[bytes]:
    text = path.read_text(encoding="ascii")
    out = []
    for block in text.split("-----BEGIN CERTIFICATE-----")[1:]:
        out.append(ssl.PEM_cert_to_DER_cert("-----BEGIN CERTIFICATE-----" + block.split("-----END CERTIFICATE-----")[0]
                                            + "-----END CERTIFICATE-----\n"))
    return out


def certificate_list(msg: bytes) -> list[bytes] | None:
    """The DER certificates in a Certificate handshake message (with its 4-byte header), or None.

    TLS 1.3 (RFC 8446 4.4.2): context<0..255>, then entries of cert_data<1..2^24-1> and extensions<0..2^16-1>.
    TLS 1.2 (RFC 5246 7.4.2): certificate_list of ASN.1Cert<1..2^24-1>. A server's TLS 1.3 message has an
    empty context, so the two layouts are told apart by which one accounts for every byte.
    """
    if len(msg) < 7 or msg[0] != CERTIFICATE or int.from_bytes(msg[1:4], "big") != len(msg) - 4:
        return None
    body = msg[4:]

    def parse(b: bytes, with_ext: bool) -> list[bytes] | None:
        if len(b) < 3 or int.from_bytes(b[:3], "big") != len(b) - 3:
            return None
        b, certs = b[3:], []
        while b:
            if len(b) < 3:
                return None
            n = int.from_bytes(b[:3], "big")
            if len(b) < 3 + n:
                return None
            certs.append(b[3:3 + n])
            b = b[3 + n:]
            if with_ext:
                if len(b) < 2:
                    return None
                e = int.from_bytes(b[:2], "big")
                if len(b) < 2 + e:
                    return None
                b = b[2 + e:]
        return certs

    if body[0] == 0:                      # TLS 1.3: empty certificate_request_context
        certs = parse(body[1:], True)
        if certs is not None:
            return certs
    return parse(body, False)


def serve(pki: Path, fault: str, port: int, report_path: Path, wait: float) -> dict:
    case = pki / fault
    chain = pem_ders(case / "chain.pem")
    rep = {"peer": "independent", "fault": fault, "openssl": ssl.OPENSSL_VERSION, "started_utc": utc(),
           "chain_sha256": [hashlib.sha256(d).hexdigest() for d in chain], "chain_bytes": sum(map(len, chain)),
           "sent_chain_sha256": None, "client_sni": "", "version": "", "handshake_error": "", "app_received": "",
           "app_ok": False, "fired": False, "accept_timeout": False}
    sent: list[bytes] = []

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(case / "chain.pem"), str(case / "key.pem"))

    def on_message(conn, direction, version, content_type, msg_type, data):
        if direction == "write" and content_type == HANDSHAKE and msg_type == CERTIFICATE:
            sent.append(bytes(data))

    def on_sni(sslobj, name, context):
        rep["client_sni"] = name or ""

    ctx._msg_callback = on_message        # OpenSSL's SSL_CTX_set_msg_callback, as Python's own tests use it
    ctx.sni_callback = on_sni

    ln = socket.create_server(("127.0.0.1", port))
    ln.settimeout(wait)
    print("READY", port, flush=True)
    try:
        raw, _ = ln.accept()
    except socket.timeout:
        rep["accept_timeout"] = True
        return finish(rep, report_path)
    finally:
        ln.close()
    raw.settimeout(30)
    tls = None
    try:
        tls = ctx.wrap_socket(raw, server_side=True)
        rep["version"] = tls.version() or ""
        line = b""
        while not line.endswith(b"\n") and len(line) < 64:
            chunk = tls.recv(64)
            if not chunk:
                break
            line += chunk
        rep["app_received"] = line.decode("ascii", "replace").strip()
        if rep["app_received"] == "ping":
            tls.sendall(b"pong\n")
            rep["app_ok"] = True
    except (ssl.SSLError, OSError) as exc:
        if not rep["version"]:
            rep["handshake_error"] = f"{type(exc).__name__}: {exc}"
    finally:
        (tls or raw).close()
    if sent:
        certs = certificate_list(sent[-1])
        rep["sent_chain_sha256"] = [hashlib.sha256(c).hexdigest() for c in certs] if certs is not None else None
    delivered = rep["sent_chain_sha256"] == rep["chain_sha256"]
    rep["fired"] = delivered and fault not in CONTROLS
    return finish(rep, report_path)


def finish(rep: dict, path: Path) -> dict:
    rep["finished_utc"] = utc()
    path.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    return rep


def seconds(text: str) -> float:
    return float(text[:-1]) if text.endswith("s") else float(text)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pki", required=True)
    ap.add_argument("--fault", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--wait", default="90s")
    a = ap.parse_args()
    if not (Path(a.pki) / a.fault / "chain.pem").is_file():
        sys.exit(f"serve: no chain for {a.fault} in {a.pki} (this peer covers the cases in gencerts.CASES)")
    serve(Path(a.pki), a.fault, a.port, Path(a.report), seconds(a.wait))


if __name__ == "__main__":
    main()
