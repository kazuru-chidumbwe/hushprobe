# Add a library

This page shows how to test one more eMRTD reader library with HushProbe. The library gets a driver, the suites
get entries with an expected outcome for each arm, and the runner and `hushprobe doctor` learn how to build it.
The passauf driver (`drivers/rust/`, Rust) is the worked example throughout. For a WebAuthn relying party or a TLS
client, see the last section.

## 1. The driver contract

A driver is one executable. For one run it must:

1. **Read the arguments the runner passes.** Every eMRTD driver receives `-profile PATH`, `-suite-id`,
   `-suite-seed`, `-suite-n`, `-run-index`, `-variant` and `-log-dir DIR` (`common_flags` in
   `classifier/run_suite.py`). Drivers that use the harness chip also receive `-chip-serve PATH`, the built chip
   server.
2. **Start the peer and connect the library to it.** The driver starts the chip named by the profile, the harness
   chip (`cmd/chip-serve -profile ... -port ... -report ...`) or the independent chip
   (`tools/vsmartcard/emrtd_card.py --port ... --profile ... --report ...`), and acts as the reader on the vpcd
   socket. The library sees a card, nothing more.
3. **Call the library as an application would.** Use the library's public reading API with the caller's options
   of the arm (for example, a BAC fallback switched on or off). Do not reach into the library's internals to learn
   what happened; what the application cannot see does not count.
4. **Derive the five observations.**

   | Observation | Where it comes from |
   | --- | --- |
   | `fired` | The peer's report file: `fault_delivered[<mechanism>]` is true. Never from the driver's own guess |
   | `failed` | The library's own record that the targeted step failed |
   | `succeeded` | The library's own record that the targeted step succeeded |
   | `returned_error` | The call returned an error or threw |
   | `status_signal` | A field the call returned reports the failure, so a caller that reads it can tell |

5. **Apply the oracle** in the driver's language, in the order `invalid`, `not_applicable`, `surfaced`,
   `status_only`, `silent`, and support `-check-vectors testdata/observability-vectors.json`, which checks the
   implementation against the shared vectors and exits non-zero on any difference.
6. **Write exactly one run record** to the log directory, valid against `schemas/run-artifact-v1.json`. Required
   fields: `run_id`, `test_case`, `library`, `mechanism`, `condition`, `tier`, `variant`, `provenance`,
   `observability_score` (2 surfaced, 1 status_only, 0 silent, otherwise null; an ordinal sort key, not a
   security score), `outcome`, `observation` (the five booleans) and `fault_point`. The provenance block
   (`schemas/provenance-v1.json`) requires `harness_commit`, `harness_dirty`, `profile_path`, `profile_sha256`,
   `suite_id`, `suite_seed`, `driver` and `variant`; `harness_dirty` is null when no work tree at the recorded
   commit could be checked (the image). Copy the peer's report into the record as `peer_report`, so its
   `after_fault` and `recovered_by_resend` counts reach `hushprobe run` (a run whose library sent the faulted command
   again is reported apart). Keep what the library returned (errors, status fields) and the exchange trace in the
   record too, because `hushprobe explain` shows them.

The runner treats a driver that exits with an error, or that leaves no record or more than one, as a failed run.

## 2. Worked example: passauf

passauf reads a passport through `read_document` with a `CallbackSmartcard`, which the driver
(`drivers/rust/src/main.rs`) implements on top of the vpcd socket.

- **Peer.** The driver starts `cmd/chip-serve` or the independent chip with a report path, and after the call
  reads `fault_delivered` for the mechanism from that report to set `fired`.
- **What the application can see.** On a PACE error passauf falls back to BAC. It records the failed PACE attempt
  only in its log ("Falling back to BAC") and in the returned document, whose `authentication` names BAC. So the
  driver sets `failed` from the log line, `succeeded` when PACE was used, and `status_signal` when the document
  reports an access control other than PACE: that field is what a caller can check.
- **Two driver rules, stated where they apply** (`drivers/README.md`):
  1. passauf panics when a response is missing or too short. Its own application integration (`src/ffi/mod.rs`)
     wraps `read_document` in `catch_unwind` and hands the panic to the application as an error, so the driver does
     the same, and a panic counts as `returned_error`.
  2. A call still running after 120 s is recorded as a hang (`"hang": true`). No error and no status reached the
     caller, so the oracle classifies the observations as usual, and the record says why. The run line, JUnit and
     SARIF print the outcome with `(hang)`, so a hang is not read as a quiet return.
- **Limits.** The trace keeps the first 500 exchanges and the library log the first 2,000 lines, with counts of
  what was dropped, so a retry loop cannot grow a record without bound.
- **A second build.** `drivers/rust-v0.2.1` is the same driver against passauf v0.2.1;
  `HUSHPROBE_PASSAUF_DRIVER=drivers/rust-v0.2.1` selects it. The build script compiles in the passauf checkout each
  build links, so every record names the commit it ran (`passauf_commit`).

## 3. Expected outcomes for the suites

Suite entries are written by `suites/generate_suites.py`, never by hand. For a library with one arm, add it to
`SINGLE_ARMS` (library name and driver name), then give its expected outcome per mechanism in the expectation
table, with the reason as a comment that points to the library's source. passauf's entries read:

```python
# passauf v0.2.0 (48b7cc7): session.rs read_document logs warn!(error) and falls back to BAC
# on any PACE error ...; the returned DocumentRead names the authentication used (Authentication::Bac)
"passauf": ST,          # PACE: status-only
"passauf": None,        # CA: passauf has Chip Authentication only as PACE-CAM, no MSE:Set KAT/AT CA after BAC
"passauf": None,        # AA: passauf implements no Active Authentication
```

`None` means the library does not implement the step, and the generator writes no entry for that mechanism.
Cases where one profile changes the expectation go into a function such as `pace_expect` (passauf: the three
channel faults give `surfaced`, through the caught panic; status word 6C00 at MSE:Set AT gives `silent`, through
the call limit).

Each generated entry carries `scenario_id`, `test_case`, `library`, `variant`, `arm`, `cell`, `driver`,
`profile` and `expect_outcome`, plus `icao_p4` when the profile reproduces an ICAO conformity case and
`expect_observation` when single observations are pinned. Regenerate the suites after any change:

```bash
python3 suites/generate_suites.py
hushprobe crosscheck --write-suite
```

Write the expectation from the library's source before the first run. If a run then differs, the difference is a
finding about the library or a defect in the driver, and it is investigated, not absorbed by changing the
expectation.

## 4. Wire the driver into the runner and the doctor

- **Build.** Add an `ensure_<name>_driver` function in `classifier/run_suite.py` that builds the driver (passauf:
  `cargo build --release --locked` in `drivers/rust`), and call it from `build()` in `hushprobe/runner.py` when an
  entry uses the driver.
- **Run.** Add a `run_<name>` function in `classifier/run_suite.py` and a branch for the driver name in
  `run_emrtd()` in `hushprobe/runner.py`. An entry with an unknown driver name is reported as a failed run.
- **Doctor.** Add a `Component` in `hushprobe/doctor.py` with a check for the toolchain and the pinned library
  source, and the bootstrap script that installs them (passauf: `scripts/bootstrap-passauf.sh`, which fetches
  passauf at its pinned commit into `../_vendor`).
- **Container.** Call the bootstrap script in the `Dockerfile`, and list the library and its licence in
  `THIRD-PARTY.md`.

## 5. Check it

```bash
.venv/bin/hushprobe doctor --component <name>
<driver> -check-vectors testdata/observability-vectors.json
.venv/bin/hushprobe run smoke --library <name>
.venv/bin/hushprobe explain logs/<run> --case <case>
.venv/bin/hushprobe crosscheck
```

Add the vector check to `make test` and to CI, so that the driver's oracle stays in step with the other four.

## WebAuthn relying parties and TLS clients

These domains need no suite entries. A WebAuthn driver is a command in `webauthn/drivers.json` that takes a case
directory, calls the relying-party library's verification API, and prints one JSON line with `returned_error`, the
returned `fields`, and `passed_sha256` (the SHA-256 of the bytes it passed to the library). Declare which returned
field reports which failure in `STATUS_FIELDS` in `webauthn/run.py`, and explain it in
`webauthn/STATUS-SIGNALS.md`. A TLS driver is a command in `tls/arms.json` that connects to the peer with the
arm's caller options and prints `returned_error`, `status_signal` and `handshake_done`. In both domains the runner
derives the observations and applies the oracle; see [Add a domain](ADD-A-DOMAIN.md).
