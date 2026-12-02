# HushProbe

[![CI](https://github.com/kazuru-chidumbwe/hushprobe/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kazuru-chidumbwe/hushprobe/actions/workflows/ci.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24725975.svg)](https://doi.org/10.5281/zenodo.24725975)

HushProbe tests whether a security library tells the application that called it when an authentication step
fails. It makes a peer below the library fail exactly one step, drives the library through the API an application
would use, and classifies what reached the caller: an error, a status field the caller must read, or nothing.

It covers three domains with one oracle: electronic passport (eMRTD) reader libraries, WebAuthn relying-party
libraries and TLS client libraries. Everything runs against emulated peers; no passport, NFC reader or
authenticator hardware is needed.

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
is missing and the command that installs it. The iOS driver needs macOS with Xcode (see [iOS](#ios)).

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
| `hushprobe crosscheck [--all]` | Runs the same faults on both eMRTD peers; fails on any difference (a self-check of the harness) |
| `hushprobe report LOGDIR --junit F --sarif F` | JUnit XML or SARIF 2.1.0 from an existing log directory |
| `hushprobe validate RECORD\|LOGDIR` | Checks records without running anything: JSON Schema, stored outcome against the oracle, and the manifest's hashes and expected outcomes |

The [user guide](docs/USER-GUIDE.md) explains each command with examples, and the
[command reference](docs/CLI-REFERENCE.md) lists every option.

## Use in continuous integration

- **GitHub Action.** `action.yml` runs a suite from the published image and writes JUnit XML and SARIF;
  [examples/github-workflow.yml](examples/github-workflow.yml) is a workflow to copy into a library's repository.
- **Regression baselines.** `hushprobe run SUITE --record-expectations FILE` records today's outcomes, and
  `--expect FILE` fails a later run on any difference. WebAuthn and TLS carry baselines recorded in the container
  (`suites/expectations/`).
- **A library's own checkout.** `hushprobe run pace --source gmrtd=PATH` runs the passport suites against a local
  gmrtd checkout instead of the pinned release, so a change can be tested before it is merged.

## The oracle

Each run records five observations. `fired` comes from the peer (the injected failure was actually delivered); the
other four come from the library and the calling code.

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
C# and Dart (`drivers/`), and every implementation is checked against the shared vectors in
`testdata/observability-vectors.json`.

Run records also carry `observability_score`: 2 for `surfaced`, 1 for `status_only`, 0 for `silent`, and null
otherwise. It is an ordinal key for sorting runs by the channel that reached the caller, not a security score:
the steps between the values mean nothing, values are not added or averaged across runs, and a higher value
says how the failure reached the caller, not that a library is safer.

## Supported libraries

**eMRTD readers** (`drivers/`, `cmd/gmrtd-read`):

| Library | Language | Pinned at | Driven through |
| --- | --- | --- | --- |
| [gmrtd](https://github.com/gmrtd/gmrtd) | Go | v0.45.0 (8fea245), v1.1.3 (64bd6ab), v1.3.2 (b861835) | `reader.ReadDocument`: default, opt-in BAC fallback, and with the caller guard in `guard/` |
| [JMRTD](https://jmrtd.org) | Java | 0.8.9 | `PassportService`, with two caller patterns: propagate, and catch-and-continue |
| [emrtd-dotnet](https://github.com/chamnan/emrtd-dotnet) | C# | 0433b3a | `DocumentReader.Read` |
| [dmrtd](https://github.com/ZeroPass/dmrtd) | Dart | 3b6c091 | `Passport.startSessionPACE` / `startSession`, `activeAuthenticate` |
| [NFCPassportReader](https://github.com/AndyQ/NFCPassportReader) | Swift (iOS) | 2.3.3 (6e37f1a) | `PassportReader.startReading`, in the iOS Simulator |
| [passauf](https://github.com/aveao/passauf) | Rust | v0.2.0 (48b7cc7); v0.2.1 as a second build (`HUSHPROBE_PASSAUF_DRIVER=drivers/rust-v0.2.1`) | `read_document` through `CallbackSmartcard` |

All three gmrtd versions build from one source tree (`internal/gmrtdcompat`, build tags and `gomod/`).

**WebAuthn relying parties** (`webauthn/drivers/`): py_webauthn 3.0.1, `@simplewebauthn/server` 14.0.3,
go-webauthn v0.18.2, java-webauthn-server 2.10.0, webauthn4j 0.31.11 (strict and non-strict manager) and
fido2-net-lib 4.2.0. The fault peer is a software authenticator (`webauthn/authenticator.py`) that violates one
verification step per case ([fault list](webauthn/FAULTS.md)).

**TLS clients** (`tls/drivers/`): nine client libraries in 23 caller configurations (`tls/arms.json`), in C, C#,
Go, Java, Node.js, Python and Rust. The fault peer is a Go server (`tls/`) with 17 certificate and handshake faults
and two positive controls ([design](tls/DESIGN.md)).

## eMRTD peers

Two independent chips answer the libraries.

1. **Harness chip** (`simulator/`, served over a socket by `cmd/chip-serve`). Deterministic; fails exactly the
   configured step with the configured status word or channel fault; reports whether the failure was delivered.
2. **Independent chip** (`tools/vsmartcard/emrtd_card.py`). The [vsmartcard](https://github.com/frankmorgner/vsmartcard)
   nPA card with [OpenPACE](https://github.com/frankmorgner/openpace) for PACE, plus an eMRTD application, BAC,
   Active Authentication, and secure messaging that follows ICAO Doc 9303 Part 11. It shares no code with the
   harness chip or the libraries. It provides the PACE positive controls, fails PACE at MSE:Set AT and at each
   General Authenticate step, and rejects Active Authentication under secure messaging.

Both chips write the same delivered-fault report, so every driver decides `fired` the same way, and
`hushprobe crosscheck` compares their outcomes.

## eMRTD fault space

- **PACE:** failure at MSE:Set AT and at General Authenticate steps 1 to 4 (steps 2 to 4 need real PACE, so they
  run on the independent chip).
- **Chip Authentication:** rejected at MSE:Set AT. **Active Authentication:** rejected at INTERNAL AUTHENTICATE.
- **Status words:** 6300, 6700, 6800, 6900, 6982, 6A00, 6A80, 6A88, 6B00, 6C00, 6E00, 6F00, 6FFF. **Channel
  faults:** no response, timeout, transport abort.
- The status-word sets include every PACE and Chip Authentication status-word case of the ICAO inspection-system
  conformity tests (ICAO TR RF and Protocol Testing Part 4, cases C_08, C_10, C_12, C_18, C_24 and G_15). Profiles
  that reproduce one carry its case ID in `icao_p4`. Those tests have no status-word case for Active
  Authentication; the Active Authentication cells here do.
- **Controls:** a chip without PACE (BAC only), PACE with proprietary domain parameters, and PACE positive controls
  on the independent chip.

`hushprobe list faults` prints the catalogue and `hushprobe list coverage SUITE` shows which cells a suite covers.

## Suites

Every suite entry states its expected outcome (`suites/generate_suites.py` writes them; the reasons are in the
comments there). `classifier/verify_manifest.py` fails a run if any outcome or pinned observation differs.

| Suite | Entries | Contents |
| --- | --- | --- |
| `smoke` | 13 | One PACE profile across every Linux arm |
| `pace` | 416 | PACE failures on the harness chip, every arm |
| `ca-aa` | 273 | Chip and Active Authentication rejections |
| `controls` | 26 | No-injection and interoperability controls |
| `independent` | 325 | Independent chip: PACE positive controls, PACE failures at every step, Active Authentication under secure messaging |
| `crosscheck` | 74 | The same failure at the same step from both chips, for every arm |
| `ios` | 87 | NFCPassportReader, every profile (macOS) |
| `webauthn` | 217 | Every WebAuthn case against every relying-party driver; baseline `suites/expectations/webauthn.json` |
| `tls` | 437 | Every TLS case against every client arm; baseline `suites/expectations/tls.json` |

## Extending HushProbe

- [Add a library](docs/ADD-A-LIBRARY.md): the driver contract, the five observations, the run-record schema
  (`schemas/run-artifact-v1.json`) and the suite entry fields, with the passauf driver as the worked example.
- [Add a domain](docs/ADD-A-DOMAIN.md): a fault peer with a delivery report, the `observe()` step and a runner, with
  WebAuthn and TLS as the worked examples.
- [Architecture](docs/ARCHITECTURE.md): peers, drivers, oracle, runner, records and gates.

## iOS

NFCPassportReader runs in the iOS Simulator under XCTest with a socket-backed tag (`drivers/ios/`). The Simulator
has no NFC, so `tools/chip_broker.py` on the macOS host connects each run to either chip.
`.github/workflows/ios.yml` builds everything, runs `suites/ios.json`, and verifies it with the same manifest check
as Linux.

## Patches to third-party code

Kept small and listed so their effect can be checked.

| Patch | What it changes | Why it cannot change the measured behaviour |
| --- | --- | --- |
| `drivers/ios/nfcpassportreader-test-visibility.patch` | Eight `private var` properties of `PassportReader` become internal | Access level only, so the test can set read options and call `startReading` without an NFC session |
| `drivers/ios/nfcpassportreader-test-visibility-3.0.0.patch`, `-3.0.1.patch` | The same access change for 3.0.0 and 3.0.1 | As above |
| `drivers/ios/nfcpr-optin-4b0d6f6.patch` | The opt-ins proposed upstream in NFCPassportReader #285, on top of 3.0.1 | Applied only when `scripts/bootstrap-ios.sh` runs with `NFCPR_VERSION=3.0.1-optin`, to try the proposal; the default build runs the released code |
| `drivers/dart/` stubs | Stand-ins for `flutter_nfc_kit`, `expandable` and `diffie_hellman` | dmrtd declares them but its reader code does not use them; `scripts/bootstrap-dart.sh` checks these import facts against the pinned dmrtd. No dmrtd code is changed |
| `tools/vsmartcard/vsmartcard-python3.patch` | Four str/bytes fixes in vsmartcard | Affects the independent chip only, not a library under test |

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

## Layout

```
hushprobe/    the hushprobe command: run, list, explain, replay, crosscheck, report, doctor
classifier/   oracle (Python), suite runner, aggregation, manifest verification
cmd/          gmrtd driver (gmrtd-read) and the socket chip server (chip-serve)
drivers/      eMRTD drivers: JMRTD (Java), emrtd-dotnet (C#), dmrtd (Dart), NFCPassportReader (Swift), passauf (Rust)
guard/        opt-in caller guard for gmrtd (require PACE, Chip or Active Authentication)
internal/     gmrtd version shims, run logic, profiles, provenance, output
simulator/    harness chip
profiles/     chip profiles and their generators
suites/       suite manifests with expected outcomes, and their generator
schemas/      JSON Schemas for run records, provenance and manifests
testdata/     shared oracle vectors, DG14 and DG15 samples
webauthn/     WebAuthn fault peer, relying-party drivers and runner
tls/          TLS fault peer, client drivers and runner
tools/        independent chip card script, iOS broker
scripts/      bootstrap and run scripts
tests/        tests of the hushprobe command
docs/         user guide, architecture, suite format, drivers, extension guides, troubleshooting, command reference
examples/     GitHub workflow that uses the HushProbe Action (action.yml)
gomod/        go.mod and go.sum for the older gmrtd pins
```

## Defects reported upstream

Every defect found with HushProbe was reported to the library's maintainers first. Fixes that have landed:

| Project | Report | Fix |
| --- | --- | --- |
| gmrtd | PACE advertised but unsupported, no BAC fallback | [#523](https://github.com/gmrtd/gmrtd/pull/523), merged |
| gmrtd | ECDH shared secret not encoded at field size | [#524](https://github.com/gmrtd/gmrtd/pull/524), merged |
| gmrtd | No way to fail a read when Chip or Active Authentication fails ([#525](https://github.com/gmrtd/gmrtd/issues/525)) | `RequireAuthenticDocument` option ([#537](https://github.com/gmrtd/gmrtd/pull/537)), v1.4.0 |
| gmrtd | `ReadDocument` returns no error when BAC fails ([#572](https://github.com/gmrtd/gmrtd/issues/572)) | [#582](https://github.com/gmrtd/gmrtd/pull/582), merged, v1.10.0 |
| JMRTD | Active Authentication rejection reported as success; PACE step 4 failure (SourceForge bugs 90 and 91) | Fixed in 0.8.10 |
| vsmartcard | Secure messaging send sequence counter MACed at variable length ([#341](https://github.com/frankmorgner/vsmartcard/issues/341)) | [#344](https://github.com/frankmorgner/vsmartcard/pull/344), merged |
| vsmartcard | Responses omit the protected status word DO'99' ([#342](https://github.com/frankmorgner/vsmartcard/issues/342)) | [#343](https://github.com/frankmorgner/vsmartcard/pull/343), merged |
| passauf | 6CXX status word retried without a limit ([#16](https://github.com/aveao/passauf/issues/16)); short response panics ([#17](https://github.com/aveao/passauf/issues/17)) | Fixed in v0.2.1 |
| NFCPassportReader | `TagReader.send()` checks success and error the wrong way round (third-party [#272](https://github.com/AndyQ/NFCPassportReader/pull/272), confirmed with HushProbe) | Applied by the maintainer, 3.0.0 |
| fido2-net-lib | WebAuthn Level 3 cross-origin and backup-state checks ([#689](https://github.com/passwordless-lib/fido2-net-lib/issues/689)) | [#690](https://github.com/passwordless-lib/fido2-net-lib/pull/690), merged, 4.3.1 |

Open: dmrtd [#51](https://github.com/ZeroPass/dmrtd/issues/51) and [#52](https://github.com/ZeroPass/dmrtd/issues/52)
(fix proposed in [#54](https://github.com/ZeroPass/dmrtd/pull/54)), emrtd-dotnet
[#3](https://github.com/chamnan/emrtd-dotnet/issues/3) (fix proposed in [#4](https://github.com/chamnan/emrtd-dotnet/pull/4)), passauf [#18](https://github.com/aveao/passauf/pull/18)
and [#19](https://github.com/aveao/passauf/pull/19), NFCPassportReader [#285](https://github.com/AndyQ/NFCPassportReader/pull/285)
(opt-ins to fail a read on Chip or Active Authentication failure; `NFCPR_VERSION=3.0.1-optin` builds it),
py_webauthn [#289](https://github.com/duo-labs/py_webauthn/issues/289) and [#294](https://github.com/duo-labs/py_webauthn/issues/294), and java-webauthn-server
[#526](https://github.com/Yubico/java-webauthn-server/issues/526).

## Security

See [SECURITY.md](SECURITY.md). Defects found in third-party libraries are reported to their maintainers before
they are described here.

## Citation

If you use HushProbe, please cite the archived release:

> Seke Kazuru. HushProbe, version 1.0.0. Zenodo, 2026. https://doi.org/10.5281/zenodo.24725975

```bibtex
@software{kazuru_hushprobe_2026,
  author    = {Kazuru, Seke},
  title     = {{HushProbe}},
  version   = {1.0.0},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.24725975},
  url       = {https://doi.org/10.5281/zenodo.24725975}
}
```

[CITATION.cff](CITATION.cff) carries the same metadata; GitHub shows it as "Cite this repository".

## Licence

MIT, see [LICENSE](LICENSE), except `tools/vsmartcard/emrtd_card.py` and `tools/vsmartcard/vsmartcard-python3.patch`,
which build on vsmartcard and are GPL-3.0-or-later ([LICENSES/GPL-3.0-or-later.txt](LICENSES/GPL-3.0-or-later.txt)).
The libraries under test, vsmartcard and OpenPACE keep their own licences; [THIRD-PARTY.md](THIRD-PARTY.md) lists
every fetched component, its pin and its licence.
