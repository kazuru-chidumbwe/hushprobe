# HushProbe

[![CI](https://github.com/kazuru-chidumbwe/hushprobe/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kazuru-chidumbwe/hushprobe/actions/workflows/ci.yml)
[![Software DOI](https://img.shields.io/badge/software-10.5281%2Fzenodo.24784033-blue)](https://doi.org/10.5281/zenodo.24784033)

HushProbe tests whether a security library tells the application that called it when an authentication step
fails. It makes a peer below the library fail exactly one step, drives the library through the API an application
would use, and classifies what reached the caller: an error, a status field the caller must read, or nothing.

It covers three domains with one oracle: electronic passport (eMRTD) reader libraries, WebAuthn relying-party
libraries and TLS client libraries. Everything runs against emulated peers; no passport, NFC reader or
authenticator hardware is needed.

## What problem it solves

When a security step inside a library fails (a passport chip fails PACE, a server certificate fails a check, a
WebAuthn assertion breaks a verification rule), the application that called the library has to learn about it.
Some libraries raise an error. Some return normally and record the failure only in a field the caller must read.
Some record it nowhere the caller can see. Tests that only check whether a library accepts or rejects an input do
not tell these apart, and a new version or a caller option can move a failure from one channel to another without
any change to the API. HushProbe makes one step fail on purpose, proves that the failure was delivered, and
reports which of the three reached the caller.

## Who it is for

- **Library maintainers:** run a suite against your own checkout before a release (`--source`, gmrtd for now) and
  compare it with a recorded baseline, so a change in how a failure reaches the caller shows up. The GitHub Action
  (JUnit XML, SARIF) runs the library releases HushProbe pins, not your checkout.
- **Application developers:** see, for the library version and options you use, whether a failed step reaches
  your code as an error, as a status field you must read, or not at all.
- **Testers and researchers:** reproducible fault cases with recorded delivery evidence, a documented oracle, and
  run records that `explain`, `replay` and `validate` can check.

## Quick start

With Docker (every toolchain and pinned library source is in the image):

```bash
git clone https://github.com/kazuru-chidumbwe/hushprobe.git
cd hushprobe
docker build --build-arg HARNESS_COMMIT=$(git rev-parse HEAD) -t hushprobe .
docker run --rm hushprobe            # runs: hushprobe run smoke
```

Expected output (one line per case, then a summary):

```
ok      gmrtd         8fea245-default          PACE-mse-set-at-6fff               status_only       0.02s (expected status_only)
ok      gmrtd         64bd6ab-default          PACE-mse-set-at-6fff               surfaced          0.01s (expected surfaced)
ok      gmrtd         64bd6ab-allow-fallback   PACE-mse-set-at-6fff               status_only       0.02s (expected status_only)
ok      gmrtd         8fea245-guard            PACE-mse-set-at-6fff               surfaced          0.01s (expected surfaced)
ok      gmrtd         64bd6ab-guard            PACE-mse-set-at-6fff               surfaced          0.01s (expected surfaced)
ok      gmrtd         b861835-default          PACE-mse-set-at-6fff               surfaced          0.01s (expected surfaced)
ok      gmrtd         b861835-allow-fallback   PACE-mse-set-at-6fff               status_only       0.01s (expected status_only)
ok      gmrtd         b861835-guard            PACE-mse-set-at-6fff               surfaced          0.01s (expected surfaced)
ok      jmrtd         propagate                PACE-mse-set-at-6fff               surfaced          0.70s (expected surfaced)
ok      jmrtd         catch-continue           PACE-mse-set-at-6fff               silent            0.98s (expected silent)
ok      emrtd-dotnet  default                  PACE-mse-set-at-6fff               status_only       1.39s (expected status_only)
ok      dmrtd         default                  PACE-mse-set-at-6fff               surfaced          0.21s (expected surfaced)
ok      passauf       default                  PACE-mse-set-at-6fff               status_only       1.24s (expected status_only)
smoke: 13 runs (silent 1, status_only 5, surfaced 7); 0 differ from expectation; 0 errors; 4.6 s (build 14.3 s, median 0.016 s per case)
records in /workspace/hushprobe/logs/suite-smoke-20261202T010544Z
RESULT PASS
```

Each line shows whether the outcome matches the entry's expectation (`ok` or `DIFFERS`), the library, the arm,
the case, the outcome, the run time and the expected outcome. The last line is `RESULT PASS` when every outcome
matches. Run times and the records directory differ from run to run.

From a clone, without Docker:

```bash
make venv                              # Python environment with the hushprobe command
.venv/bin/hushprobe doctor --fix       # checks toolchains and pinned sources, runs the bootstrap scripts for what is missing
.venv/bin/hushprobe run smoke
```

## Requirements

For a clone: Go 1.26, Java 21 and Maven (the eMRTD Java driver builds for 17, the WebAuthn Java driver for 21), Python 3.10 or later, Rust (1.92.0 used) with cargo, and the build tools
for OpenPACE (Debian: `autoconf automake libtool pkg-config libssl-dev swig python3-dev gengetopt help2man`). The
.NET SDK and the Dart SDK are installed into `../_vendor` by their bootstrap scripts. `hushprobe doctor` lists what
is missing and the command that installs it. The iOS driver needs macOS with Xcode (see [iOS](docs/LIBRARIES.md#ios)).

## Commands

| Command | What it does |
| --- | --- |
| `hushprobe doctor [--fix] [--suite NAME]` | Checks toolchains and pinned sources; `--fix` runs the bootstrap scripts for what is missing |
| `hushprobe list suites\|drivers\|faults` | What can be run |
| `hushprobe list coverage SUITE` | How much of the fault catalogue a suite covers |
| `hushprobe generate --cells PATTERN [--arms PATTERN] --suite-id ID --out FILE` | Builds an eMRTD suite from the fault catalogue: every matching cell and arm, with the expected outcome taken from the built-in suites; pairs no suite covers are listed, never given an expectation |
| `hushprobe run SUITE` | Runs an eMRTD suite (by name or manifest path), or `webauthn`, or `tls`; options `--library`, `--arm`, `--case`, `--junit`, `--sarif`, `--expect`, `--record-expectations`, and `--source gmrtd=PATH` to run against your own gmrtd checkout |
| `hushprobe explain RECORD\|LOGDIR` | Shows which observation decided each outcome and what the library returned |
| `hushprobe replay RECORD` | Reruns one case from its record and compares the outcome |
| `hushprobe crosscheck [emrtd\|tls\|webauthn] [--all]` | Runs the same faults on the two fault peers of a domain; fails on any difference (a self-check of the harness) |
| `hushprobe report LOGDIR --junit F --sarif F` | JUnit XML or SARIF 2.1.0 from an existing log directory |
| `hushprobe validate RECORD\|LOGDIR` | Checks records without running anything: JSON Schema, stored outcome against the oracle, and the manifest's hashes and expected outcomes |

The [user guide](docs/USER-GUIDE.md) explains each command with examples, and the
[command reference](docs/CLI-REFERENCE.md) lists every option.

## Use in continuous integration

- **GitHub Action.** `action.yml` runs a suite from the published image, against the library releases the image
  pins, and writes JUnit XML and SARIF;
  [examples/github-workflow.yml](examples/github-workflow.yml) is a workflow to copy into a library's repository.
- **Regression baselines.** `hushprobe run SUITE --record-expectations FILE` records today's outcomes and whether
  each call was accepted, and `--expect FILE` fails a later run on any difference, on a case the file does not
  name, and on a case the file names that the run did not make. Every suite entry in all three domains already carries its
  expected outcome and the reason found in the library's source.
- **A library's own checkout.** `hushprobe run pace --source gmrtd=PATH` runs the passport suites against a local
  gmrtd checkout instead of the pinned release, so a change can be tested before it is merged.

## The oracle

Each run records five observations. `fired` comes from the peer (the injected failure was actually delivered); the
other four come from the library and the calling code. [docs/DELIVERY-EVIDENCE.md](docs/DELIVERY-EVIDENCE.md)
states, for each peer, what `fired` proves and what it does not.

| Observation | Meaning |
| --- | --- |
| `fired` | The peer delivered the injected failure |
| `failed` | The library recorded the targeted step as failed |
| `succeeded` | The library recorded the targeted step as successful |
| `returned_error` | The call returned an error or threw |
| `status_signal` | The failure is visible in a returned status field |

The outcome is decided in this order:

| Outcome | Rule |
| --- | --- |
| `invalid` | `failed` and `succeeded` both true |
| `not_applicable` | the failure was not delivered |
| `surfaced` | an error reached the caller |
| `status_only` | the call succeeded; the failure is only in a status field |
| `silent` | the call succeeded and nothing the caller can see records the failure |

A run whose failure was not delivered gets `not_applicable`, so it is never counted as `surfaced`, `status_only` or `silent`. The same rule is implemented in Python (`classifier/`), Go, Java,
C#, Dart and Rust (`drivers/`), and every implementation is checked against the shared vectors in
`testdata/observability-vectors.json`, which cover all 32 combinations of the five observations.

Run records also carry `observability_score`: 2 for `surfaced`, 1 for `status_only`, 0 for `silent`, and null
otherwise. It is an ordinal key for sorting runs by the channel that reached the caller, not a security score:
the steps between the values mean nothing, values are not added or averaged across runs, and a higher value
says how the failure reached the caller, not that a library is safer.

## What it covers

- **eMRTD readers:** gmrtd (three pins), JMRTD, emrtd-dotnet, dmrtd, passauf (Linux) and NFCPassportReader (iOS
  Simulator), against two independent emulated chips with failures at PACE, Chip Authentication and Active
  Authentication ([peers and fault space](docs/EMRTD.md), [ICAO conformity cases](docs/ICAO-COVERAGE.md)).
- **WebAuthn relying parties:** six libraries in five languages, against a software authenticator that violates one
  verification step per case, and a second authenticator built on python-fido2 that must give the same outcomes.
- **TLS clients:** nine libraries in 26 caller configurations, against a server with 17 certificate and handshake
  faults and two positive controls.

[docs/LIBRARIES.md](docs/LIBRARIES.md) lists every library with its pin and the interface its driver calls, and
the small patches applied to third-party code. The built-in suites are listed in
[docs/SUITE-FORMAT.md](docs/SUITE-FORMAT.md#built-in-suites), the repository layout in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#7-repository-map).

## Extending HushProbe

- [Add a library](docs/ADD-A-LIBRARY.md): the driver contract, the five observations, the run-record schema
  (`schemas/run-artifact-v1.json`) and the suite entry fields, with the passauf driver as the worked example.
- [Add a domain](docs/ADD-A-DOMAIN.md): a fault peer with a delivery report, the `observe()` step and a runner, with
  WebAuthn and TLS as the worked examples.
- [Architecture](docs/ARCHITECTURE.md): peers, drivers, oracle, runner, records and gates.
- [Maintenance](docs/MAINTENANCE.md): where each pin is set, how a newer library release is added, and when a
  baseline may change.

## Run records and provenance

Each run record names the harness commit and whether the tree was clean, the library commit or version, the
toolchain versions, the profile path and its SHA-256, the suite and the run index (`schemas/run-artifact-v1.json`,
`schemas/provenance-v1.json`). Aggregation writes `artifact-manifest.json` per suite with per-run hashes;
`make verify-manifest LOG_DIR=... MANIFEST=...` re-checks a log directory against its manifest.

## Reproducing the published tables and figure

`make reproduce` (or, with Docker, `docker run --rm -v "$PWD/out:/out" hushprobe python3 scripts/reproduce.py --out /out`)
regenerates the architecture figure, the table of driven libraries, the run-time table and the examples of the
paper describing HushProbe, through the `hushprobe` command, in about 10 minutes. Output goes to `reproduce/out/`
with a summary of every step and its exit code.

## Defects reported upstream

Every defect found with HushProbe was reported to the library's maintainers first. Fixes have landed in gmrtd,
JMRTD, vsmartcard, passauf, NFCPassportReader and fido2-net-lib, and SimpleWebAuthn fixed the same gap through another
team's report; [docs/UPSTREAM.md](docs/UPSTREAM.md) lists each report, its fix, and the reports still open.

## Security

See [SECURITY.md](SECURITY.md). Defects found in third-party libraries are reported to their maintainers before
they are described here.

## Citation

If you use HushProbe, please cite the archived release. The DOI below resolves to the latest version; Zenodo lists a DOI for each version.

> Seke Kazuru. HushProbe, version 1.0.2. Zenodo, 2026. https://doi.org/10.5281/zenodo.24784033

```bibtex
@software{kazuru_hushprobe_2026,
  author    = {Kazuru, Seke},
  title     = {{HushProbe}},
  version   = {1.0.2},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.24784033},
  url       = {https://doi.org/10.5281/zenodo.24784033}
}
```

[CITATION.cff](CITATION.cff) carries the same metadata; GitHub shows it as "Cite this repository".

## Licence

MIT, see [LICENSE](LICENSE), except `tools/vsmartcard/emrtd_card.py` and `tools/vsmartcard/vsmartcard-python3.patch`,
which build on vsmartcard and are GPL-3.0-or-later ([LICENSES/GPL-3.0-or-later.txt](LICENSES/GPL-3.0-or-later.txt)).
The libraries under test, vsmartcard and OpenPACE keep their own licences; [THIRD-PARTY.md](THIRD-PARTY.md) lists
every fetched component, its pin and its licence.
