# Schemas (version 1)

JSON Schemas for the files the harness writes. Change a schema only together with a version bump and a migration note.

| Schema | Validates |
| --- | --- |
| [`run-artifact-v1.json`](run-artifact-v1.json) | One run artifact (one library, one profile, one run) |
| [`provenance-v1.json`](provenance-v1.json) | The provenance block inside each run artifact |
| [`artifact-manifest-v1.json`](artifact-manifest-v1.json) | The per-suite `artifact-manifest.json` written by aggregation |
| [`webauthn-result-v1.json`](webauthn-result-v1.json) | One row of a WebAuthn `results.jsonl` (driver record and the peer's delivery report) |
| [`webauthn-run-v1.json`](webauthn-run-v1.json) | The `RUN.json` of a WebAuthn run directory (harness commit, oracle hash, drivers) |
| [`tls-result-v1.json`](tls-result-v1.json) | One row of a TLS `results.jsonl` (driver record and the peer's delivery report) |
| [`tls-run-v1.json`](tls-run-v1.json) | The `RUN.json` of a TLS run directory (harness commit, oracle hash, binaries, PKI manifest) |

`classifier/verify_manifest.py` validates each manifest and every run it references against these schemas, and `hushprobe validate` checks WebAuthn and TLS run directories against theirs (both need `jsonschema`, installed by `make venv`).

```bash
make verify-manifest LOG_DIR=logs/suite-pace-<timestamp> MANIFEST=suites/pace.json
```
