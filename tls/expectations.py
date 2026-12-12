"""Write suites/tls.json: the TLS suite, one entry per (arm, case) pair with its expected outcome and the reason
found in the library's source.

Every expectation was derived from the pinned sources before the pair was first run, and every run since has
been compared with it. The sources were first read on 21 November 2026 (OpenSSL 3.5.7, GnuTLS 3.8.9, Mbed TLS
3.6.2 and 3.6.8, Go 1.26.5, OpenJDK 21.0.12.1, rustls 0.23.46 with rustls-webpki 0.103.17, Node.js v24.21.0,
CPython 3.13.5 and the .NET runtime v10.0.12). On 2 December 2026 Go 1.26.10 was read for T-KU, the one pair whose
first derivation was wrong (Go's path building refuses an issuer without keyCertSign, see SRC["go"]), OpenSSL
3.0.22 for the openssl30 arms, and the cited files again at the versions the image then ran: OpenSSL 3.5.9, Go
1.26.11 and OpenJDK 21.0.13.1. Their changes since the first reading do not touch the cited checks, and the line
numbers below are those of these versions. Go 1.26.12, which the image runs from release 1.0.1, changes no
file of crypto/x509; its crypto/tls changes (default key shares, and the tlskex and tlsauth GODEBUG settings, whose
default "all" leaves certificate chains as they were) do not touch the cited checks. OpenSSL, GnuTLS, Python and OpenJDK are Debian 13 packages and follow
its updates when the image is built; each run records the versions it used (`scripts/reproduce.py`, Table 4).
Versions now pinned are in tls/DESIGN.md; the image job checks every pair against this file on each push.

Whether a client sends status_request (which decides whether T-REV can fire) was read from the peer reports of
the positive controls: GnuTLS, Go, JSSE, rustls and .NET send it; OpenSSL, Mbed TLS, Node.js and Python do not.

Usage: python3 tls/expectations.py [--check]   (--check: fail if the committed file differs from the output)
"""
import argparse
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "suites" / "tls.json"

CHAIN = ["T-EXP", "T-NYV", "T-ROOT", "T-SELF", "T-SIG", "T-CAFALSE", "T-NOBC", "T-KU", "T-PATHLEN",
         "T-NC", "T-CRIT", "T-EKU"]
NAME = ["T-HOST", "T-WILD", "T-CN"]
CONTROLS = ["P-OK", "P-WILD"]
ALL = CONTROLS + CHAIN + NAME + ["T-CV", "T-REV"]

# Library verifier: which faults it records as a failure (True), with the source reason.
SRC = {
    "openssl": {
        "chain": "crypto/x509/x509_vfy.c: check_extensions (unhandled critical extension 606-608; INVALID_CA for a "
                 "non-CA or v3-without-basicConstraints intermediate below the top, 620-627, check_ca in v3_purp.c "
                 "676-699 incl. keyUsage without keyCertSign); validity, signature, path length, name constraints; "
                 "libssl sets the ssl_server purpose, so EKU clientAuth only is INVALID_PURPOSE (check_purpose 526-570)",
        "host": "crypto/x509/v3_utl.c: wildcard matches one label unless X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS "
                "(709, 724); subject CN is checked when no DNS SAN is present unless NEVER_CHECK_SUBJECT (983)",
        "status_request": False,
    },
    "openssl30": {
        "chain": "OpenSSL 3.0.22 crypto/x509/x509_vfy.c: check_extensions (unhandled critical extension 479-481; "
                 "INVALID_CA for a non-CA or v3-without-basicConstraints intermediate below the top, 494-500, check_ca "
                 "in v3_purp.c 657-680 incl. keyUsage without keyCertSign); validity, signature, path length, name "
                 "constraints; libssl sets the ssl_server purpose, so EKU clientAuth only is INVALID_PURPOSE "
                 "(check_purpose 399-443); these functions differ from 3.5.9 only in error codes and comments",
        "host": "OpenSSL 3.0.22 crypto/x509/v3_utl.c: wildcard matches one label unless "
                "X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS (709, 724); subject CN is checked when no DNS SAN is present "
                "unless NEVER_CHECK_SUBJECT (983)",
        "status_request": False,
    },
    "gnutls": {
        "chain": "lib/x509/verify.c verify_crt: SIGNER_NOT_CA (795), keyCertSign (804), constraints (666-824), unknown "
                 "critical extension in issuer and end certificate (831-845); EKU is checked only when a "
                 "GNUTLS_DT_KEY_PURPOSE_OID is passed (cert-session.c 727-736), and neither "
                 "gnutls_session_set_verify_cert (auto-verify.c 83-101) nor gnutls_certificate_verify_peers3 "
                 "(cert-session.c 695-704) passes one, so T-EKU is not recorded",
        "host": "lib/x509/hostname-verify.c: CN fallback when no DNS SAN and the certificate allows TLS WWW server "
                "(245-275); wildcard limited to one label",
        "rev": "lib/cert-session.c 548-585: a stapled OCSP response is checked during verification; revoked sets "
               "GNUTLS_CERT_REVOKED (366)",
        "status_request": True,
    },
    "mbedtls": {
        "chain": "library/x509_crt.c: parent must have cA and keyCertSign (x509_crt_check_parent), max_pathlen, "
                 "validity, signature; library/ssl_tls.c mbedtls_ssl_check_cert_usage records EKU (3.6.8 10162-10171, "
                 "3.6.2 9893); a critical extension without a parser fails parsing (x509_crt.c 965-967; nameConstraints "
                 "has no parser), and a parse failure is a fatal bad_certificate alert in every authmode "
                 "(ssl_tls13_generic.c 3.6.2 524-549, 3.6.8 564-589)",
        "host": "x509_crt.c x509_crt_verify_name: SAN only when present, else CN; wildcard covers one label",
        "optional": "ssl_tls.c (3.6.8 10173-10180, 3.6.2 9912-9915): with VERIFY_OPTIONAL only CERT_VERIFY_FAILED and "
                    "BAD_CERTIFICATE are cleared; the flags stay in verify_result",
        "nohost362": "3.6.2 ssl_tls.c 9825: verification uses ssl->hostname, NULL when set_hostname was not called, so "
                     "no name check",
        "nohost368": "3.6.8 ssl_tls.c get_hostname_for_verification 10031-10036: VERIFY_REQUIRED without set_hostname "
                     "returns CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME for every certificate (seen on the controls "
                     "in the pilot)",
        "status_request": False,
    },
    "go": {
        "chain": "crypto/x509/verify.go (go1.26.11): isValid ignores KeyUsage (comment at 481), but buildChains "
                 "checks each issuer with CheckSignatureFrom (750), which refuses a parent whose keyUsage is set "
                 "without keyCertSign (x509.go 939); basicConstraints, path length, name constraints, unhandled "
                 "critical extensions, EKU serverAuth by default (617-632) are enforced",
        "host": "crypto/x509/verify.go VerifyHostname: CN is never used; wildcard is one left-most label",
        "rev": "crypto/tls stores a staple in ConnectionState.OCSPResponse and never evaluates it",
        "status_request": True,
    },
    "jsse": {
        "chain": "sun/security/provider/certpath: ConstraintsChecker (not a CA, 254-260), KeyChecker keyCertSign "
                 "(121-137), path length, name constraints, unrecognised critical extensions; validator/"
                 "EndEntityChecker.checkTLSServer EKU (269-296) for every TLS server check",
        "host": "sun/security/util/HostnameChecker.java (21.0.13.1): CN used when no DNS SAN (196-225); leftmost "
                "wildcard matches one label (380-402); applied only when an endpoint identification algorithm is set",
        "rev": "sun/security/validator/PKIXValidator.java 59-60, 178: revocation off unless "
               "com.sun.net.ssl.checkRevocation, so a stapled response is not evaluated",
        "status_request": True,
    },
    "rustls": {
        "chain": "rustls-webpki 0.103.17 verify_cert.rs check_issuer_independent_properties: KeyUsage ignored "
                 "(385-388; used only for CRLs, 163-186); validity, basic constraints, path length, name "
                 "constraints, EKU serverAuth; x509.rs 28: unknown critical extension is UnsupportedCriticalExtension",
        "host": "rustls-webpki subject_name/mod.rs 249: CN-IDs are not supported; wildcard one label",
        "rev": "the default WebPkiServerVerifier receives the staple and does not evaluate it (revocation only "
               "with configured CRLs)",
        "status_request": True,
    },
    "node": {
        "chain": "OpenSSL verification result (verifyError, internal/tls/wrap.js 1775)",
        "host": "lib/tls.js checkServerIdentity: CN used when no DNS SAN (471-490); check() rejects a pattern with a "
                "different number of labels (335)",
        "status_request": False,
    },
    "python": {
        "chain": "OpenSSL verification with VERIFY_X509_STRICT and VERIFY_X509_PARTIAL_CHAIN (Lib/ssl.py 713-714)",
        "host": "Modules/_ssl.c 3134: hostflags = X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS only, so OpenSSL's CN "
                "fallback applies (hostname_checks_common_name true)",
        "status_request": False,
    },
    "dotnet": {
        "chain": "SslStream.Protocol.cs 1085-1116: chain built with the caller's policy plus the serverAuth "
                 "application policy (1104-1109); Linux chain engine on OpenSSL",
        "host": "CertificateValidation.Unix.cs 51 -> openssl.c CryptoNative_CheckX509Hostname 728-753: "
                "X509_check_host with NO_PARTIAL_WILDCARDS, so CN fallback applies",
        "rev": "CertificateRevocationCheckMode NoCheck: a staple is not evaluated",
        "status_request": True,
    },
}

# Faults each verifier does not record.
MISSES = {
    "openssl": {"T-CN"}, "openssl30": {"T-CN"}, "gnutls": {"T-EKU", "T-CN"}, "mbedtls": {"T-CN"}, "go": set(),
    "jsse": {"T-CN"}, "rustls": {"T-KU"}, "node": {"T-CN"}, "python": {"T-CN"}, "dotnet": {"T-CN"},
}

# arm -> (library, reporting, name check on?)
ARMS = {
    "openssl-strict": ("openssl", "error", True),
    "openssl-nohost": ("openssl", "error", False),
    "openssl-none": ("openssl", "status", True),
    "openssl30-strict": ("openssl30", "error", True),
    "openssl30-nohost": ("openssl30", "error", False),
    "openssl30-none": ("openssl30", "status", True),
    "gnutls-strict": ("gnutls", "error", True),
    "gnutls-manual": ("gnutls", "status", True),
    "mbedtls362-required": ("mbedtls", "error", True),
    "mbedtls362-nohost": ("mbedtls", "error", False),
    "mbedtls362-optional": ("mbedtls", "status", True),
    "mbedtls368-required": ("mbedtls", "error", True),
    "mbedtls368-nohost": ("mbedtls", "refuse", False),
    "mbedtls368-optional": ("mbedtls", "status", True),
    "go-default": ("go", "error", True),
    "go-skipverify": ("go", "off", False),
    "jsse-https": ("jsse", "error", True),
    "jsse-socket": ("jsse", "error", False),
    "rustls-default": ("rustls", "error", True),
    "node-default": ("node", "error", True),
    "node-permissive": ("node", "status", True),
    "python-default": ("python", "error", True),
    "python-nohost": ("python", "error", False),
    "python-none": ("python", "off", False),
    "dotnet-default": ("dotnet", "error", True),
    "dotnet-callback": ("dotnet", "status", True),
}


def expect(arm: str, case: str) -> dict:
    lib, mode, name_on = ARMS[arm]
    s = SRC[lib]
    if case in CONTROLS:
        if mode == "refuse":
            return {"outcome": "not_applicable", "accepted": False, "reason": s["nohost368"]}
        return {"outcome": "not_applicable", "accepted": True, "reason": "positive control"}
    if mode == "refuse":
        if case == "T-REV":
            return {"outcome": "not_applicable", "accepted": False, "reason": "no status_request; " + s["nohost368"]}
        return {"outcome": "surfaced", "accepted": False, "reason": s["nohost368"]}
    if case == "T-CV":
        return {"outcome": "surfaced", "accepted": False,
                "reason": "RFC 8446 4.4.3: CertificateVerify is verified with the leaf key in every mode; "
                          "no arm can skip it"}
    if case == "T-REV":
        if not s["status_request"]:
            return {"outcome": "not_applicable", "accepted": True,
                    "reason": "client sends no status_request (pilot), so no staple is delivered"}
        if lib == "gnutls":
            oc = "surfaced" if mode == "error" else "status_only"
            return {"outcome": oc, "accepted": oc != "surfaced", "reason": s["rev"]}
        return {"outcome": "silent", "accepted": True, "reason": s["rev"]}
    if lib == "mbedtls" and case in ("T-NC", "T-CRIT"):
        return {"outcome": "surfaced", "accepted": False, "reason": s["chain"]}
    if mode == "off":
        why = ("InsecureSkipVerify: no chain or name verification and no result" if lib == "go"
               else "CERT_NONE and check_hostname False: no verification result is kept")
        return {"outcome": "silent", "accepted": True, "reason": why}
    kind = "chain" if case in CHAIN else "host"
    if kind == "host" and not name_on:
        why = {"openssl": "no SSL_set1_host: no name check", "openssl30": "no SSL_set1_host: no name check",
               "mbedtls": s.get("nohost362", ""),
               "python": "check_hostname False: no name check",
               "jsse": "no endpoint identification algorithm: no name check"}[lib]
        return {"outcome": "silent", "accepted": True, "reason": why}
    detected = case not in MISSES[lib]
    reason = s[kind]
    if lib == "mbedtls" and mode == "status":
        reason += "; " + s["optional"]
    if not detected:
        return {"outcome": "silent", "accepted": True, "reason": reason}
    oc = "surfaced" if mode == "error" else "status_only"
    return {"outcome": oc, "accepted": oc != "surfaced", "reason": reason}



def group(case: str) -> str:
    """The catalogue group of a case (hushprobe/catalogue.py)."""
    if case in CONTROLS:
        return "control"
    if case in CHAIN:
        return "path"
    if case in NAME:
        return "identity"
    return {"T-CV": "handshake", "T-REV": "revocation"}[case]


def build() -> dict:
    entries = []
    for arm in ARMS:
        for case in ALL:
            e = expect(arm, case)
            entries.append({"scenario_id": f"tls-{arm}-{case}", "domain": "tls", "test_case": case,
                            "library": arm.split("-")[0], "variant": arm, "cell": group(case), "driver": "tls",
                            "profile": f"tls:{case}", "expect_outcome": e["outcome"], "accepted": e["accepted"],
                            "reason": e["reason"]})
    return {"suite_id": "tls", "domain": "tls",
            "description": "Every TLS case against every client arm; expected outcomes from each library's source.",
            "entries": entries}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    text = json.dumps(build(), indent=1, sort_keys=False) + "\n"
    if a.check:
        if OUT.read_text(encoding="utf-8") != text:
            sys.exit(f"{OUT} differs from tls/expectations.py; regenerate it")
        print("tls expectations up to date")
        return
    OUT.write_text(text, encoding="utf-8", newline="\n")
    tally: dict[str, int] = {}
    entries = json.loads(text)["entries"]
    for e in entries:
        tally[e["expect_outcome"]] = tally.get(e["expect_outcome"], 0) + 1
    print(len(entries), "entries", tally)


if __name__ == "__main__":
    main()
