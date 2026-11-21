# TLS arm: server certificate verification in TLS client libraries

Third domain for the caller-boundary oracle, written 21 November 2026 before any fault run. The oracle is `classifier/observability.py`, unchanged since`f9f253d` (SHA-256 `e29e03eca5bfd6b935453a5bac7af68a6449564ede074e284c6156e4014a1bb9`, `classifier/ORACLE-NOTE.md`). Everything specific to TLS is in this folder: the fault peer, the drivers, the status-field rule and the runner.

## Why TLS

A TLS client library verifies the server's certificate chain and name on behalf of an application, and the application decides what to send over the connection. Most libraries offer the caller a choice of how verification failures are reported: as a failed handshake, as a verification result the caller can read after a handshake that completed, or not at all. This is the same structure as the eMRTD and WebAuthn domains. TLS differs from both in its specifications (X.509 path validation and service identity rather than ICAO Doc 9303 or W3C WebAuthn), its peers (servers), and its developers.

## Normative basis

- RFC 5280, Section 6.1.3 (basic certificate processing: (a)(1) signature, (a)(2) validity period, (a)(3) revocation, (b) and (c) name constraints), Section 6.1.4 (preparation for the next certificate: (k) basicConstraints cA, (m) pathLenConstraint, (n) keyUsage keyCertSign, (o) unrecognised critical extensions), Section 6.1.5 (f) (unrecognised critical extension in the end-entity certificate), Section 4.2.1.12 (extended key usage). Path validation starts at a trust anchor (Section 6.1, inputs (d)).
- RFC 9525, Section 6.3 (DNS name matching; a wildcard is the complete left-most label and matches one label), Section 2 ("The Common Name RDN MUST NOT be used to identify a service"), Section 6.6 (an automated client that finds no match SHOULD terminate with a bad certificate error and MUST NOT disable this check by default).
- RFC 8446, Section 4.4.3 (CertificateVerify: if the signature does not verify, the receiver MUST terminate the handshake with a decrypt_error alert).
- RFC 6960 and RFC 6066, Section 8 (a stapled OCSP response). Whether a client asks for and acts on stapled status is client policy; see T-REV.

## Fault peer

`tls/peer` is a Go TLS server (`crypto/tls`, TLS 1.2 and 1.3) that accepts one connection, presents a chain that is correct except for one injected fault, and writes a delivery report. Certificates are generated deterministically by `tls/peer` (`gencerts`) from fixed seeds into `tls/pki/`; the reference name is `service.example.test` and every driver trusts only `tls/pki/root.pem`.

The report names the fault, the SHA-256 of each DER certificate sent, whether the client's ClientHello carried `status_request`, whether a staple was sent, the number of bytes written after the certificate was selected, the server's handshake error, and whether the application exchange (`ping` / `pong`) completed. **`fired`** is true when the certificate was selected and at least as many bytes as the DER chain were written after selection (the Certificate message left the server); for T-REV it additionally requires that the staple was sent, which needs a client that asked for it; for T-CV it additionally requires that the CertificateVerify was produced by the wrong key (the peer's signer records each signature it made).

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
| OpenSSL (C) | 3.5.7 (Debian 13) | `openssl-strict` | `SSL_VERIFY_PEER`, `SSL_set1_host` |
| | | `openssl-nohost` | `SSL_VERIFY_PEER`, no `SSL_set1_host` |
| | | `openssl-none` | `SSL_VERIFY_NONE`, `SSL_set1_host`, caller reads `SSL_get_verify_result` |
| GnuTLS (C) | 3.8.9 (Debian 13) | `gnutls-strict` | `gnutls_session_set_verify_cert(session, name, 0)` |
| | | `gnutls-manual` | no automatic verification; caller calls `gnutls_certificate_verify_peers3(session, name, &status)` after the handshake |
| Mbed TLS (C) | 3.6.2, 3.6.8 | `mbedtls-required` | `MBEDTLS_SSL_VERIFY_REQUIRED`, `mbedtls_ssl_set_hostname` |
| | | `mbedtls-nohost` | `MBEDTLS_SSL_VERIFY_REQUIRED`, no `mbedtls_ssl_set_hostname` |
| | | `mbedtls-optional` | `MBEDTLS_SSL_VERIFY_OPTIONAL`, `mbedtls_ssl_set_hostname`, caller reads `mbedtls_ssl_get_verify_result` |
| Go crypto/tls | Go 1.26.5 | `go-default` | `tls.Config{ServerName, RootCAs}` |
| | | `go-skipverify` | `InsecureSkipVerify: true` |
| JSSE (Java) | OpenJDK 21.0.12 | `jsse-https` | `SSLSocket`, `SSLParameters.setEndpointIdentificationAlgorithm("HTTPS")` |
| | | `jsse-socket` | `SSLSocket` with the factory defaults (no endpoint identification) |
| rustls (Rust) | 0.23.46, ring provider | `rustls-default` | `ClientConfig::builder().with_root_certificates(..)` |
| Node.js tls | 24.21.0 | `node-default` | `tls.connect({servername, ca})` |
| | | `node-permissive` | `rejectUnauthorized: false`; caller reads `socket.authorized` |
| Python ssl | 3.13.5 | `python-default` | `ssl.create_default_context(cafile=..)` |
| | | `python-nohost` | as default with `check_hostname = False` |
| | | `python-none` | `check_hostname = False`, `verify_mode = CERT_NONE` |
| .NET SslStream (C#) | .NET 10 (SDK 10.0.401) | `dotnet-default` | `AuthenticateAsClientAsync` with a custom trust store (`X509ChainTrustMode.CustomRootTrust`), revocation off |
| | | `dotnet-callback` | `RemoteCertificateValidationCallback` that returns true; caller reads `sslPolicyErrors` |

Mbed TLS arms are run at both releases (`mbedtls362-*`, `mbedtls368-*`); 3.6.3 changed how `MBEDTLS_SSL_VERIFY_REQUIRED` treats a missing host name. That gives 23 arms.

## Observations and the status-field rule

The five observations are those of the other domains:

- `fired`: from the peer's report (above).
- `returned_error`: the call that establishes the connection (handshake or connect) returned an error code, raised an exception or a non-nil error. A failure of the later `ping` is recorded separately (`app_ok`) and is not `returned_error`.
- `status_signal`: a field or call result the library makes available to the caller after a completed handshake whose value alone states that verification did not succeed. Counted fields: `SSL_get_verify_result() != X509_V_OK` (OpenSSL), the status of `gnutls_certificate_verify_peers3` non-zero (GnuTLS), `mbedtls_ssl_get_verify_result() != 0` (Mbed TLS), `socket.authorized === false` (Node.js), `sslPolicyErrors != None` passed to the callback (.NET). Raw values the caller would have to evaluate are not counted: Go's `ConnectionState.VerifiedChains` (always empty when verification is skipped), `ConnectionState.OCSPResponse` and JSSE's peer certificates. The driver records every counted field whether or not the arm's caller reads it.
- `failed`: `returned_error` or `status_signal`.
- `succeeded`: the handshake completed and no counted field records a failure.

Rule fixed with this file, as in `webauthn/STATUS-SIGNALS.md`.

## Expectations

1. Pilot: P-OK and P-WILD only, on every arm, to check the plumbing. No fault case runs before step 2.
2. Expectations: for every (arm, case) pair, the expected outcome and its reason from the pinned release's source, in `tls/expectations.json`, committed before the first fault run.
3. Reference run: all 23 arms by 19 cases, twice (the second pass checks determinism), at one clean harness commit; `tls/run.py --expectations tls/expectations.json` scores the run and lists every mismatch. A mismatch is reported as a result and traced to its cause in the source; expectations are not edited after the run.

## Baselines on the same runs

Three other ways of reading the same runs, each computed from the recorded observations by `tls/baselines.py`:

- **Any error**: a failure is reported if the connect call returned an error.
- **Accept or reject differential** (as in differential testing of certificate validation): for each case, compare whether the connection was accepted (`app_ok`) across arms; a case is flagged if the arms disagree, and an arm's run counts as reported if it rejected.
- **Error-code specification**: a failure is reported if any library function in the caller's path returned a value its documentation lists as an error or failure value, whether or not the caller's control flow must handle it (the specification idea of error-handling checkers, applied to the runs). For the arms above this is `returned_error` or a counted status field.

The question is which of the oracle's three outcomes each reading can tell apart.

## Limits stated here once

Revocation by CRL or OCSP fetch is not injected (no network responder). Trust stores are the test root only, so platform trust stores and their policies are not measured. One TLS stack (Go) plays the server.
