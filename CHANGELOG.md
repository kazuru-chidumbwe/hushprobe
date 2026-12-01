# Changelog

## 1.0.0 (unreleased)

First release.

- The `hushprobe` command: `run` (suites, WebAuthn, TLS; JUnit XML, SARIF, run times, expectation baselines), `list` (suites, drivers, faults, fault-space coverage of a suite), `explain` (the rule that decided an outcome and what the library returned), `replay` (one case from its record), `doctor` (toolchains and pinned sources, with a fix for each gap), `crosscheck` (the two eMRTD fault peers must give the same outcome) and `report`.
- The caller-boundary oracle with five outcomes (surfaced, status-only, silent, not applicable, invalid), implemented in Go, Python, Java, C# and Dart and checked against shared vectors.
- eMRTD: harness chip with failure injection at PACE (MSE:Set AT, General Authenticate), Chip Authentication and Active Authentication, with 13 status words and 3 channel faults; independent chip on vsmartcard and OpenPACE for PACE positive controls, PACE failures at every General Authenticate step, and Active Authentication under secure messaging; drivers for gmrtd (three pins), JMRTD 0.8.9, emrtd-dotnet, dmrtd, passauf (v0.2.0 and v0.2.1) and NFCPassportReader (iOS Simulator).
- WebAuthn: a software authenticator as fault peer and drivers for six relying-party libraries.
- TLS: a Go server as fault peer with 17 certificate and handshake faults and two positive controls, and drivers for nine client libraries in 23 caller configurations.
- Suite manifests with expected outcomes, aggregation with per-run hashes, manifest verification, and JSON Schemas for run records.
- Container image with every toolchain and pinned library source; CI for Linux (unit, Go, eMRTD, crosscheck gate, coverage) and the iOS Simulator.
