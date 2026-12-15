# TLS domain: server certificate verification in TLS client libraries

The third domain of HushProbe, after eMRTD and WebAuthn. The oracle is `classifier/observability.py`, shared by all domains; `tls/run.py` checks its SHA-256 before a run. Everything specific to TLS is in this folder: the fault peer, the drivers, the status-field rule and the runner.

## Why TLS

A TLS client library verifies the server's certificate chain and name on behalf of an application, and the application decides what to send over the connection. Most libraries offer the caller a choice of how verification failures are reported: as a failed handshake, as a verification result the caller can read after a handshake that completed, or not at all. This is the same structure as the eMRTD and WebAuthn domains. TLS differs from both in its specifications (X.509 path validation and service identity rather than ICAO Doc 9303 or W3C WebAuthn), its peers (servers), and its developers.

## Normative basis

- RFC 5280, Section 6.1.3 (basic certificate processing: (a)(1) signature, (a)(2) validity period, (a)(3) revocation, (b) and (c) name constraints), Section 6.1.4 (preparation for the next certificate: (k) basicConstraints cA, (m) pathLenConstraint, (n) keyUsage keyCertSign, (o) unrecognised critical extensions), Section 6.1.5 (f) (unrecognised critical extension in the end-entity certificate), Section 4.2.1.12 (extended key usage). Path validation starts at a trust anchor (Section 6.1, inputs (d)).
- RFC 9525, Section 6.3 (DNS name matching; a wildcard is the complete left-most label and matches one label), Section 2 ("The Common Name RDN MUST NOT be used to identify a service"), Section 6.6 (an automated client that finds no match SHOULD terminate with a bad certificate error and MUST NOT disable this check by default).
- RFC 8446, Section 4.4.3 (CertificateVerify: if the signature does not verify, the receiver MUST terminate the handshake with a decrypt_error alert).
- RFC 6960 and RFC 6066, Section 8 (a stapled OCSP response). Whether a client asks for and acts on stapled status is client policy; see T-REV.

## Fault peer

`tls/peer` is a Go TLS server (`crypto/tls`, TLS 1.2 and 1.3) that accepts one connection, presents a chain that is correct except for one injected fault, and writes a delivery report. `tls/peer gencerts` makes the certificates with fresh keys at the start of each run, in the run directory (`<out>/pki`); `MANIFEST.json` there holds the SHA-256 of every certificate, and `RUN.json` records the manifest's SHA-256. The reference name is `service.example.test`, and every driver trusts only that run's `pki/root.pem`.

The report names the fault, the SHA-256 of each DER certificate sent, whether the client's ClientHello carried `status_request`, whether a staple was sent, the number of bytes written after the certificate was selected, the server's handshake error, and whether the application exchange (`ping` / `pong`) completed. **`fired`** is true when the certificate was selected and at least as many bytes as the DER chain were written after selection (the Certificate message left the server); for T-REV it additionally requires that the staple was sent, which needs a client that asked for it; for T-CV it additionally requires that the CertificateVerify was produced by the wrong key (the peer's signer records each signature it made).

## Independent peer and the two-peer check

`tls/independent` is a second fault peer that shares no code with the Go peer. `gencerts.py` makes the same chains
with the OpenSSL command line (`openssl genpkey`, `req` and `ca`, OpenSSL 3.0 or later): ECDSA P-256 keys, SHA-256
signatures, the same names, validity and extensions, and the same one fault per case. `serve.py` serves one
connection through Python's `ssl` module, that is, through OpenSSL, and answers `ping` with `pong` as the Go peer
does. Its delivery evidence comes from the handshake: OpenSSL's message callback hands over the Certificate message
the server wrote, and `fired` is true only when the certificates in it are, byte for byte, the case's chain. The
callback is reached through `SSLContext._msg_callback`, a private attribute of CPython's `ssl` module; if a Python
release drops it, no case fires, `test_independent.py` fails, and the two-peer check reports every fault case as
not delivered. It
serves every case except `T-CV` (OpenSSL will not serve a leaf with a key that does not match it) and `T-REV`
(Python's `ssl` module cannot staple an OCSP response). `tls/independent/test_independent.py` checks that each case
differs from `P-OK` in exactly its fault and that delivery is read from the message the client received.

`tls/run.py --peer independent` runs the arms against it. `hushprobe crosscheck tls` runs every arm on the 17 cases
both peers serve, once against each, and fails if any arm gets a different outcome from the two. Because a TLS
server sends its Certificate before the client can decide, a fault case that did not fire on either peer is a
delivery failure and also fails the check, even when both peers agree. CI runs it in the image on every push.

## Faults (one per run)

| ID | Fault | Rule |
| --- | --- | --- |
| T-EXP | leaf notAfter in the past (2020-01-01) | RFC 5280 6.1.3 (a)(2) |
| T-NYV | leaf notBefore in the future (2099-01-01) | RFC 5280 6.1.3 (a)(2) |
| T-ROOT | chain issued by a root the client does not trust | RFC 5280 6.1 (path from a trust anchor) |
| T-SELF | self-signed leaf for the reference name | RFC 5280 6.1 (path from a trust anchor) |
| T-SIG | leaf signature altered (last byte of the signature value) | RFC 5280 6.1.3 (a)(1) |
| T-CAFALSE | intermediate has basicConstraints cA FALSE | RFC 5280 6.1.4 (k) |
| T-NOBC | v3 intermediate without basicConstraints (keyUsage keyCertSign present) | RFC 5280 6.1.4 (k) |
| T-KU | intermediate keyUsage digitalSignature only (no keyCertSign) | RFC 5280 6.1.4 (n) |
| T-PATHLEN | intermediate 1 has pathLenConstraint 0 and issues intermediate 2, which issues the leaf | RFC 5280 6.1.4 (m) |
| T-NC | intermediate permits only `.other.test` (dNSName); leaf for `service.example.test` | RFC 5280 6.1.3 (b) |
| T-CRIT | leaf carries an unrecognised extension marked critical | RFC 5280 6.1.5 (f) |
| T-EKU | leaf extendedKeyUsage clientAuth only | RFC 5280 4.2.1.12 |
| T-HOST | leaf names `other.example.test` only | RFC 9525 6.3, 6.6 |
| T-WILD | leaf names `*.example.test`; reference name `a.service.example.test` is two labels below | RFC 9525 6.3 |
| T-CN | leaf has no subjectAltName; subject CN is `service.example.test` | RFC 9525 Section 2 |
| T-CV | valid chain; CertificateVerify signed with a key that does not match the leaf | RFC 8446 4.4.3 |
| T-REV | valid chain; stapled OCSP response, signed by the issuing CA, says the leaf is revoked | RFC 5280 6.1.3 (a)(3); policy (see below) |

Positive controls: **P-OK** (leaf, intermediate, root; correct) and **P-WILD** (leaf `*.example.test`, reference name `wild.example.test`). Nothing is injected; the outcome is not applicable and the connection must complete.

T-WILD connects with the reference name `a.service.example.test`; P-WILD with `wild.example.test`; every other case with `service.example.test`.

T-REV is the one case left to the client's policy: RFC 5280 requires that the certificate is not revoked "at the current time", determined by whatever status information the client obtains, and no client is obliged to ask for a staple. If the client does not send `status_request`, the staple is not sent and the run is **not applicable** (`fired` false). If it asks and is given the staple, the oracle records what the caller is told.

## Arms: a library plus a caller choice

Each driver connects to `127.0.0.1:<port>` with the reference name as SNI and verification name, trusts `root.pem` only, and sends `ping` after the handshake.

| Library | Version | Arm | Caller choice |
| --- | --- | --- | --- |
| OpenSSL (C) | 3.5 (Debian 13; 3.5.10 at release) | `openssl-strict` | `SSL_VERIFY_PEER`, `SSL_set1_host` |
| | | `openssl-nohost` | `SSL_VERIFY_PEER`, no `SSL_set1_host` |
| | | `openssl-none` | `SSL_VERIFY_NONE`, `SSL_set1_host`, caller reads `SSL_get_verify_result` |
| | 3.0.22 (built from the release tarball) | `openssl30-strict`, `openssl30-nohost`, `openssl30-none` | as the three arms above, the same driver linked statically against 3.0.22 |
| GnuTLS (C) | 3.8.9 (Debian 13) | `gnutls-strict` | `gnutls_session_set_verify_cert(session, name, 0)` |
| | | `gnutls-manual` | no automatic verification; caller calls `gnutls_certificate_verify_peers3(session, name, &status)` after the handshake |
| Mbed TLS (C) | 3.6.2, 3.6.8 | `mbedtls-required` | `MBEDTLS_SSL_VERIFY_REQUIRED`, `mbedtls_ssl_set_hostname` |
| | | `mbedtls-nohost` | `MBEDTLS_SSL_VERIFY_REQUIRED`, no `mbedtls_ssl_set_hostname` |
| | | `mbedtls-optional` | `MBEDTLS_SSL_VERIFY_OPTIONAL`, `mbedtls_ssl_set_hostname`, caller reads `mbedtls_ssl_get_verify_result` |
| Go crypto/tls | Go 1.26.12 | `go-default` | `tls.Config{ServerName, RootCAs}` |
| | | `go-skipverify` | `InsecureSkipVerify: true` |
| JSSE (Java) | OpenJDK 21 (Debian 13; 21.0.13.1 at release) | `jsse-https` | `SSLSocket`, `SSLParameters.setEndpointIdentificationAlgorithm("HTTPS")` |
| | | `jsse-socket` | `SSLSocket` with the factory defaults (no endpoint identification) |
| rustls (Rust) | 0.23.46, ring provider | `rustls-default` | `ClientConfig::builder().with_root_certificates(..)` |
| Node.js tls | 24.21.0 | `node-default` | `tls.connect({servername, ca})` |
| | | `node-permissive` | `rejectUnauthorized: false`; caller reads `socket.authorized` |
| Python ssl | 3.13.5 | `python-default` | `ssl.create_default_context(cafile=..)` |
| | | `python-nohost` | as default with `check_hostname = False` |
| | | `python-none` | `check_hostname = False`, `verify_mode = CERT_NONE` |
| .NET SslStream (C#) | .NET 10 (SDK 10.0.401) | `dotnet-default` | `AuthenticateAsClientAsync` with a custom trust store (`X509ChainTrustMode.CustomRootTrust`), revocation off |
| | | `dotnet-callback` | `RemoteCertificateValidationCallback` that returns true; caller reads `sslPolicyErrors` |

Mbed TLS arms are run at both releases (`mbedtls362-*`, `mbedtls368-*`); 3.6.3 changed how `MBEDTLS_SSL_VERIFY_REQUIRED` treats a missing host name. OpenSSL is run at the Debian 13 release (3.5) and at 3.0.22, the long-term-support line that older distributions still ship (`openssl30-*`). That gives 26 arms.

## Observations and the status-field rule

The five observations are those of the other domains:

- `fired`: from the peer's report (above).
- `returned_error`: the call that establishes the connection (handshake or connect) returned an error code, raised an exception or a non-nil error. A failure of the later `ping` is recorded separately (`app_ok`) and is not `returned_error`.
- `status_signal`: a field or call result the library makes available to the caller after a completed handshake whose value alone states that verification did not succeed. Counted fields: `SSL_get_verify_result() != X509_V_OK` (OpenSSL), the status of `gnutls_certificate_verify_peers3` non-zero (GnuTLS), `mbedtls_ssl_get_verify_result() != 0` (Mbed TLS), `socket.authorized === false` (Node.js), `sslPolicyErrors != None` passed to the callback (.NET). Raw values the caller would have to evaluate are not counted: Go's `ConnectionState.VerifiedChains` (always empty when verification is skipped), `ConnectionState.OCSPResponse` and JSSE's peer certificates. The driver records every counted field whether or not the arm's caller reads it.
- `failed`: `returned_error` or `status_signal`.
- `succeeded`: the handshake completed and no counted field records a failure.

## Running

```
hushprobe doctor --component tls                   # toolchains and bin/tls
hushprobe run tls                                  # every arm by every case, against suites/tls.json
hushprobe run tls --arm openssl-none --case T-EXP  # one run
hushprobe run tls --record-expectations tls-baseline.json
hushprobe run tls --expect tls-baseline.json --junit tls.xml
```

## Expected outcomes

The suite `suites/tls.json` has one entry per (arm, case) pair with its expected outcome and the reason found in
the library's source; `tls/expectations.py` writes it from the per-library rules (which faults each verifier
records, whether the client asks for a staple, how each caller choice reports) and `--check` confirms the committed
file is its output. `hushprobe run tls` compares every run with its entry, and the image job runs the whole suite
on every push.

`tls/build.sh` builds the peer and the drivers into `bin/tls`. `tls/run.py` writes one JSON line per run to
`results.jsonl` (driver record, peer report, observations, outcome; `schemas/tls-result-v1.json`) and `RUN.json`
(commit, oracle hash, binaries, PKI manifest; `schemas/tls-run-v1.json`). With `--passes 2` every (arm, case) pair runs twice, which checks that the outcome is deterministic.

## Limits

Revocation by CRL or OCSP fetch is not injected (no network responder). Trust stores are the test root only, so platform trust stores and their policies are not measured. Two TLS stacks play the server (Go, and OpenSSL through Python); `T-CV` and `T-REV` are served by the Go peer only.
