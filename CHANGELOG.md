# Changelog

## 1.0.1 (unreleased)

- `--expect` fails a run that has a case the expectations file does not name, and a run that did not make a case the file names (a note instead when `--library`, `--arm` or `--case` narrows the run). The file replaces the suite's own expectations for every case. Before, such cases were skipped and the run could pass.
- Positive controls of WebAuthn and TLS now require the call to be accepted under `hushprobe run`: a control is not applicable whether the library accepts or refuses, so a library that refused everything passed. Baselines record whether each call was accepted.

## 1.0.0 (2026-12-03)

First release.

- The `hushprobe` command: `run` (suites, WebAuthn, TLS; JUnit XML, SARIF, run times, expectation baselines; `--source gmrtd=PATH` to test a gmrtd checkout), `list` (suites, drivers, faults, fault-space coverage of a suite), `generate` (a suite from the fault catalogue), `explain` (the rule that decided an outcome and what the library returned), `replay` (one case from its record), `doctor` (toolchains and pinned sources, with a fix for each gap), `crosscheck` (the two fault peers of eMRTD, TLS or WebAuthn must give the same outcome), `report` and `validate` (records checked against the schema, the oracle, the delivery evidence in the trace and the manifest hashes without running anything).
- A GitHub Action (`action.yml`, example in `examples/`) that runs a suite from the published image in another project's CI.
- User and developer documentation in `docs/`, and `make reproduce`, which regenerates the tables, figure and examples of the paper describing HushProbe.
- The caller-boundary oracle with five outcomes (surfaced, status-only, silent, not applicable, invalid), implemented in Python, Go, Java, C#, Dart and Rust and checked against shared vectors that cover all 32 combinations of the observations.
- eMRTD: harness chip with failure injection at PACE (MSE:Set AT, General Authenticate), Chip Authentication and Active Authentication, with 13 status words and 3 channel faults; independent chip on vsmartcard and OpenPACE for PACE positive controls, PACE failures at every General Authenticate step, and Active Authentication under secure messaging; drivers for gmrtd (three pins), JMRTD 0.8.9, emrtd-dotnet, dmrtd, passauf (v0.2.0 and v0.2.1) and NFCPassportReader (iOS Simulator).
- WebAuthn: a software authenticator as fault peer and drivers for six relying-party libraries, fido2-net-lib at two releases (4.2.0 and 4.3.3); an independent second authenticator built on python-fido2 for every case; `hushprobe crosscheck webauthn` compares the two in CI.
- TLS: a Go server as fault peer with 17 certificate and handshake faults and two positive controls, and drivers for nine client libraries in 26 caller configurations (OpenSSL at 3.5 and 3.0.22, Mbed TLS at 3.6.2 and 3.6.8); an independent second peer (certificates from the OpenSSL command line, served through Python's ssl) for 15 of the faults and both controls, with delivery read from the Certificate message it sent; `hushprobe crosscheck tls` compares the two in CI.
- Suite manifests with expected outcomes, aggregation with per-run hashes, manifest verification, and JSON Schemas for the run records of all three domains; `validate` derives the WebAuthn and TLS observations again from each row's driver record and the peer's delivery report.
- Self-checks of the harness: a run without records, a driver that cannot start or exceeds `--timeout`, a malformed record and an unavailable fault peer are reported as harness errors and never pass; `not_applicable` runs are skipped, not passed, in JUnit; a library call still running at the driver's limit keeps its outcome and is printed with `(hang)` in the run line, JUnit and SARIF.
- Container image with every toolchain and pinned library source, on a base image pinned by digest, published with a provenance attestation, and an SPDX SBOM of the image, itself attested, attached to the GitHub release; CI for Linux (unit, Go, eMRTD, crosscheck gate, coverage with a floor, ruff and gofmt, govulncheck and pip-audit) and the iOS Simulator; Dependabot for the harness's own dependencies.
