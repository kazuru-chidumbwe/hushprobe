# Troubleshooting

Start with `hushprobe doctor`. It checks every component the suites need and prints, for each gap, the command
that fixes it; `hushprobe doctor --fix` runs those commands. The messages below are the ones HushProbe prints, with
what they mean and what to do.

## Setup

| Message | Meaning | What to do |
| --- | --- | --- |
| `not ready: <components> (run: hushprobe doctor --fix)` (exit 3) | A toolchain or pinned library source that the selected entries need is missing | `hushprobe doctor --suite <suite>` shows which, `--fix` installs them; `--skip-doctor` runs anyway |
| `go ... install Go 1.26.0 or newer ... and put it first on PATH` | Go is missing or too old; HushProbe sets `GOTOOLCHAIN=local`, so Go does not download a newer toolchain itself | Install Go 1.26 or newer first on `PATH` |
| `gmrtd <pin> ... run: bash scripts/bootstrap-vendor.sh` | A pinned gmrtd source is missing from `../_vendor` | Run the script (it needs network access) |
| `jmrtd 0.8.9 ... run: bash scripts/install-jmrtd-local.sh` | JMRTD is not in the local Maven repository | Run the script; it checks the SHA-256 of the download |
| `.NET SDK (pinned)`, `emrtd-dotnet`: `run: bash scripts/bootstrap-dotnet.sh` | The pinned .NET SDK or emrtd-dotnet is missing | Run the script; the SDK goes into `../_vendor`, not the system |
| `Dart SDK (pinned)`, `dmrtd`: `run: bash scripts/bootstrap-dart.sh` | The pinned Dart SDK or dmrtd is missing | Run the script |
| `cargo ... install Rust with rustup` or `passauf ... run: bash scripts/bootstrap-passauf.sh` | Rust or the pinned passauf source is missing | Install Rust with rustup, then run the script |
| `vsmartcard and OpenPACE ... install autoconf automake libtool ...` | The independent chip is not built | Install the listed packages, then `make vsmartcard` |
| `java 21 (WebAuthn Java drivers)` | The WebAuthn Java drivers build for Java 21 (the eMRTD Java driver needs 17) | Install a JDK 21 or newer first on `PATH` |
| `WebAuthn peer venv` or `Node.js (pinned)` | The WebAuthn peer or the pinned Node.js is missing | `bash scripts/bootstrap-webauthn.sh`, after `bootstrap-dotnet.sh` |
| `TLS peer and drivers` | The TLS peer and client drivers are not built | Install cmake, gcc, libssl-dev and libgnutls28-dev, then `bash tls/build.sh` |
| `jsonschema ... not importable by this Python` | HushProbe runs outside its virtual environment | `make venv`, then use `.venv/bin/hushprobe` |

Inside the container all of these are already in place. If a record shows `unknown` as the harness commit, the
image was built without `--build-arg HARNESS_COMMIT=$(git rev-parse HEAD)`.

## Running

| Message | Meaning | What to do |
| --- | --- | --- |
| `no suite entries match the filters` (exit 2) | `--library`, `--arm` or `--case` selected nothing | Check the names with `hushprobe list drivers` and `hushprobe list suites` |
| `<scenario> run <i>: driver failed (...)` | The driver exited with an error | Read `hushprobe-drivers.log` in the log directory: it holds the drivers' error and library log output |
| `driver build failed (...); last lines of .../hushprobe-build.log` | Building a driver failed before any run | The message shows the last 20 lines; the whole build output is in `hushprobe-build.log` in the log directory |
| `<scenario> run <i>: expected one run record, found <n>` | The driver wrote no record, or more than one | Usually a driver crash before it wrote its record; see `hushprobe-drivers.log` |
| `aggregate failed: ...` or `verification failed: ...` | After the suite, aggregation or the manifest check found a difference: an outcome or pinned observation differs from the manifest, or a record fails its schema | `hushprobe explain <logdir>` on the cases marked `DIFFERS` |
| `<scenario> run <i>: driver stopped after <s> s (timeout)` | A driver run took longer than `--timeout` (default 600 s) | See `hushprobe-drivers.log`; a library call that hangs is already stopped by the driver after 120 s, so this points to a driver or chip that hangs outside that call |
| `<scenario> run <i>: driver could not start (...)` or `<domain> runner could not start (...)` | A driver or runner executable is missing | `hushprobe doctor` |
| `<domain> runner stopped after <s> s (timeout)` | The WebAuthn or TLS runner took longer than `--timeout` (default 3600 s) | Run one library with `--library` to find the case that hangs |
| `<domain> runner wrote no records (...)` | The runner exited without writing `results.jsonl` rows | Run it again without `--quiet`; check the filters |
| `<domain> runner failed (exit <n>)` | The WebAuthn or TLS runner stopped | The message ends with the runner's last output; `hushprobe doctor --component webauthn` or `--component tls` |
| A line ends in `DIFFERS` | The outcome differs from the entry's expectation | `hushprobe explain` shows the deciding rule, what the library returned and the delivery evidence; `hushprobe replay` reruns the one case |
| An outcome is `not_applicable` where a fault was meant | The peer did not deliver the failure, so the case is not counted | `hushprobe explain` shows the delivery evidence; check the profile and the driver's connection to the chip. On a fault case this points to a peer or driver defect, not to the library |
| `expectations NOT written: a baseline needs a complete run (...)` (exit 1) | `--record-expectations` refuses to record a baseline from a run with no records, an error, or an invalid or failed run | Fix the cause (see the errors above it) and record again |
| `--source takes LIBRARY=PATH` (exit 2) | The option was not written as `LIBRARY=PATH` | For example `--source gmrtd=../gmrtd` |
| `--source supports gmrtd for now, not ...` (exit 2) | Only gmrtd can be run from a checkout | Use a pinned release for other libraries |
| `... is not a Go module (no go.mod); pass the root of a gmrtd checkout` | `--source` points at a subdirectory or a non-Go folder | Pass the directory that holds gmrtd's `go.mod` |

## Rerunning and explaining

| Message | Meaning | What to do |
| --- | --- | --- |
| `replay needs exactly one record (<n> found); use --case to pick one` (exit 2) | The record path is a log directory or `results.jsonl` with several cases | Add `--case <case>` |
| `note profile <path> changed since the record (SHA-256 differs)` | The profile is not the one the record was made with | The replay is valid for the current profile only; compare with care |
| `note harness commit differs: recorded <a>, now <b>` | The tool changed since the record | As above; check out the recorded commit for an exact rerun |
| `result DIFFERENT` | The rerun gave another outcome or other observations | Compare the two records with `hushprobe explain`; a nondeterministic case (for example PACE on the independent chip, which uses random ephemeral keys, so gmrtd and dmrtd occasionally fail PACE there) needs repeated runs |
| `WARNING the record says ..., but the oracle gives ...` | A record's stored outcome does not follow from its observations | The record was written by a driver whose oracle disagrees with the shared rule; run `make test` |
| `<file>: the trace shows <command> answered with the injected <SW>, but fired is false` (from `validate`) | The driver did not read the chip's delivery report, so the run was classified as not delivered | Rerun the case; if it repeats, check that the chip process could write its report into the log directory ([DELIVERY-EVIDENCE.md](DELIVERY-EVIDENCE.md)) |
| `<file>: not a run record (...)` (exit 2) | A file in the log directory, or a line of `results.jsonl`, is not valid JSON or has no outcome and observation | Remove or restore the file; records are written whole by the drivers, so a truncated one points to an interrupted run |
| `no run records in <dir>; nothing to report` (exit 2, from `report`) | The directory holds no run records | Check the path; `report` never writes an empty JUnit or SARIF file that would pass |
| `no records found` (exit 2, from `explain`) | The path holds no run records, or `--case` matched none | Point `explain` at a log directory, a `results.jsonl` or a record file |

## Self-checks

| Symptom | Meaning | What to do |
| --- | --- | --- |
| `crosscheck NOT RUN: a fault peer is unavailable` (exit 3) | The independent chip (vsmartcard and OpenPACE) or a driver is not built | `hushprobe doctor --component independent`, then `make vsmartcard` |
| `unavailable independent peer: no run record from it` | The compared records hold no run on one chip | Run `hushprobe crosscheck` without `--from`, or point `--from` at a log directory with both |
| `hushprobe crosscheck` fails | An arm gives different outcomes for the same failure on the two eMRTD chips | A defect in one of the chips or in a driver; compare the two records with `hushprobe explain` |
| `hushprobe crosscheck tls` fails | An arm gives different outcomes for the same case from the Go and the independent TLS peer | Compare `<log-dir>/go` and `<log-dir>/independent` with `hushprobe explain --case`; check `sent_chain_sha256` against `chain_sha256` in the independent peer's report |
| `NOT DELIVERED  tls <arm> <case>` from `crosscheck tls` | A fault case did not fire on one or both TLS peers | Read `handshake_error` and `fired` in that peer's report for the case; for the independent peer, check that `sent_chain_sha256` was recorded (OpenSSL message callback) |
| `hushprobe crosscheck webauthn` fails | A library gives different outcomes for the same case from the two authenticators, or accepts a control from one and refuses it from the other | Compare `<log-dir>/harness` and `<log-dir>/independent` with `hushprobe explain --case`; `webauthn/independent/test_independent.py` checks that both peers write the same faults |
| `No module named 'fido2'` from `webauthn/independent/authenticator.py` | The WebAuthn venv predates python-fido2 in `webauthn/requirements.txt` | `bash scripts/bootstrap-webauthn.sh` |
| `the independent peer does not serve T-CV, T-REV` | `tls/run.py --peer independent` was given a case only the Go peer serves | Leave out `T-CV` and `T-REV`, or use the Go peer |
| `make test` fails on the vectors | One of the six oracle implementations disagrees with `testdata/observability-vectors.json` | Fix that implementation; every record it writes is suspect until it passes |
| iOS suite does not run | The NFCPassportReader driver needs macOS with Xcode and the iOS Simulator | Run it on macOS, or through `.github/workflows/ios.yml` |
