# HushProbe user guide

This guide shows how to install HushProbe, run a suite, read an outcome, rerun one case, keep a baseline, and use
the results in continuous integration. The [README](../README.md) gives the overview; the
[architecture](ARCHITECTURE.md) explains how the parts fit together.

## 1. Install

### With the container

The image holds every toolchain and every pinned library source, so nothing else is needed.

```bash
docker build --build-arg HARNESS_COMMIT=$(git rev-parse HEAD) -t hushprobe .
docker run --rm hushprobe                                      # hushprobe run smoke
docker run --rm hushprobe hushprobe list suites
docker run --rm -v "$PWD/out:/out" hushprobe hushprobe run pace --log-dir /out/pace --junit /out/pace.xml
```

`HARNESS_COMMIT` is recorded in every run record, because the image has no `.git`. Mount a directory at `/out` to
keep the records after the container exits.

### From a clone

```bash
make venv                          # .venv with the hushprobe command (pip install -e .)
.venv/bin/hushprobe doctor         # what is ready and what is missing
.venv/bin/hushprobe doctor --fix   # runs the bootstrap script of each missing component
```

`doctor` checks one component at a time and prints a fix line for each gap. `--fix` runs the component's bootstrap
script (it needs network access) and checks again. To check only what one suite needs, use
`hushprobe doctor --suite pace`; to check one component, use `--component` with one of `core`, `verify`, `gmrtd`,
`jmrtd`, `dotnet`, `dart`, `rust`, `independent`, `webauthn` or `tls`. `hushprobe run` calls the same check
before an eMRTD suite and stops with exit code 3 if something is missing (`--skip-doctor` skips the check).

The commands below are written as `hushprobe ...`; from a clone, use `.venv/bin/hushprobe ...`, and in the
container, `docker run --rm hushprobe hushprobe ...`.

## 2. See what can be run

| Command | Prints |
| --- | --- |
| `hushprobe list suites` | Each eMRTD suite with its number of runs, arms and description, then the WebAuthn and TLS domains |
| `hushprobe list drivers` | Every arm: eMRTD arms with their driver, WebAuthn relying parties, TLS client arms |
| `hushprobe list faults` | The eMRTD fault catalogue, one cell per line |
| `hushprobe list coverage pace` | How many catalogue cells the suite covers, by peer, mechanism and step |

An arm is a library together with the choices its caller makes, for example gmrtd at one pin with the BAC fallback
switched on, or OpenSSL with host-name checking switched off.

### Make your own eMRTD suite

```bash
hushprobe generate --cells 'harness:PACE/mse_set_at/*' --arms 'gmrtd/*' --suite-id my-pace --out my-pace.json
hushprobe run my-pace.json
```

`--cells` is a glob over the cell labels that `hushprobe list faults` prints, and `--arms` a glob over the arms that
`hushprobe list drivers` prints (every arm if omitted); both can be repeated. Every matching pair of cell and arm
becomes one entry, copied with its expected outcome from the built-in suites, so a generated suite expects exactly
what the suites it draws from expect. A selected pair that no built-in suite contains is listed as having no
expectation; it is never given one. The command then prints the new suite's coverage, and the file is a normal
manifest for `hushprobe run`. Exit code 2 means the patterns matched no entry.

## 3. Run a suite

```bash
hushprobe run smoke                              # an eMRTD suite by name
hushprobe run suites/pace.json                   # or by manifest path
hushprobe run pace --library jmrtd               # one library
hushprobe run pace --arm 64bd6ab-default         # one arm
hushprobe run pace --case PACE-mse-set-at-6fff   # one test case
hushprobe run webauthn                           # every WebAuthn case against every relying-party driver
hushprobe run tls --arm openssl-strict           # TLS, one client arm
```

Each run prints one line per case:

```
ok      gmrtd         64bd6ab-default          PACE-mse-set-at-6fff               surfaced          0.84s (expected surfaced)
```

The first column is `ok` when the outcome matches the entry's expected outcome, `DIFFERS` when it does not, and
empty when the entry has no expectation. Then come the library, the arm, the case, the outcome, the run time and
the expected outcome. The example line shows the format; the values come from your run.

The summary line gives the number of runs per outcome, the number that differ from their expectation, the number
of driver errors, and the run times (suite, build, median per case). The last line is `RESULT PASS` or
`RESULT FAIL`.

| Exit code | Meaning |
| --- | --- |
| 0 | Every outcome as expected, no driver error, no invalid run |
| 1 | At least one outcome differs, a driver failed or was stopped by `--timeout`, a run is invalid, verification failed, or the run produced no record |
| 2 | The suite, record or filter matched nothing |
| 3 | A toolchain or pinned source is missing (run `hushprobe doctor --fix`) |

### Where the records go

By default each run writes to `logs/<suite>-<UTC time>/`; `--log-dir` chooses the directory. An eMRTD run leaves
one JSON record per run (schema `schemas/run-artifact-v1.json`), the suite as run (`hushprobe-suite.json`), the
tool versions (`environment.json`), the run times (`hushprobe-timing.json`), the drivers' error and library log
output (`hushprobe-drivers.log`; their standard output is discarded when the console is quiet), and the aggregation with per-run hashes (`artifact-manifest.json`). A WebAuthn or
TLS run writes one line per case to `results.jsonl`. Files the command writes are named `hushprobe-*`, and every
reader skips them, so they are never taken for run records.

After an eMRTD suite the runner aggregates the records and checks them against the manifest
(`classifier/aggregate.py`, `classifier/verify_manifest.py`); any outcome or pinned observation that differs from
the manifest fails the run.

## 4. Read an outcome

Every run records five observations: `fired` (the peer delivered the failure), `failed` and `succeeded` (what the
library recorded about the step), `returned_error` (the call returned an error or threw) and `status_signal` (a
returned field reports the failure). The oracle turns them into one outcome, checking the rules in this order:

1. `invalid`: the library recorded the step as both failed and successful.
2. `not_applicable`: the failure was not delivered. Such a run is never counted as `surfaced`, `status_only` or `silent`.
3. `surfaced`: an error reached the caller.
4. `status_only`: the call succeeded, and only a returned field reports the failure; the caller must read it.
5. `silent`: the call succeeded and nothing the caller can see records the failure.

Run records also carry `observability_score`: 2 for `surfaced`, 1 for `status_only`, 0 for `silent`, and null
otherwise. It is an ordinal key for sorting runs by the channel that reached the caller, not a security score:
the steps between the values mean nothing, values are not added or averaged across runs, and a higher value
says how the failure reached the caller, not that a library is safer.

`hushprobe explain` shows why a run got its outcome:

```bash
hushprobe explain logs/smoke-20261201T120000Z                 # every record in a log directory
hushprobe explain logs/smoke-20261201T120000Z --case PACE-mse-set-at-6fff
```

For each record it prints the outcome and the expected outcome, the rule that decided it and the rules before it
that did not apply, the five observations with what each means, what the library returned to its caller (errors,
status fields, the caller's options), the delivery evidence (for eMRTD, the failed exchanges with the chip, where
the injected status word shows, and the last exchange; for WebAuthn and TLS, the peer's delivery report), and the provenance (harness commit, profile and its SHA-256, driver). The outcome is recomputed
from the recorded observations, and a record whose stored outcome differs from the oracle's is flagged with a
warning.

## 5. Rerun one case

```bash
hushprobe replay logs/smoke-20261201T120000Z --case PACE-mse-set-at-6fff
```

`replay` finds the suite entry the record came from, reruns that one case, and compares the new outcome and
observations with the recorded ones. Before an eMRTD rerun it compares the profile's SHA-256 and the harness
commit with the recorded values and prints a note if either changed, so a replay on changed inputs is visible. It
ends with `SAME` or `DIFFERENT` and the path of the new record, and exits with 0 only when the result is the same
and the rerun had no error. WebAuthn and TLS records are rerun through their runners for the one arm and case.

## 6. Expectations and baselines

Suite entries carry their expected outcome (`expect_outcome`) and its reason: the eMRTD suites are written by
`suites/generate_suites.py`, the TLS suite by `tls/expectations.py`, and the WebAuthn suite records the source line
behind each entry. For any domain, a run can also be compared with an expectations file:

```bash
hushprobe run webauthn --record-expectations baseline-webauthn.json   # today's outcomes as a baseline
hushprobe run webauthn --expect baseline-webauthn.json                # later: fail on any change
```

An expectations file maps `"<arm>|<case>"` (or `"<library>|<case>"`) to an outcome, a list of allowed outcomes, or
an object with the outcome and whether the call was accepted. A baseline recorded today turns a library's current
reporting behaviour into a regression test: after a library upgrade, any case whose outcome or acceptance changes
is reported as `DIFFERS`, a run the file does not name is reported with `NO EXPECTATION`, and a case the file names
that the run did not make fails the run (a note when `--library`, `--arm` or `--case` narrows the run).

### Test your own gmrtd checkout

```bash
hushprobe run pace --source gmrtd=../my-gmrtd
```

`--source LIBRARY=PATH` runs a library's entries against a checkout of your own instead of a pinned release. It is
repeatable, and supports gmrtd for now; any other library is refused with exit code 2. HushProbe builds the gmrtd
driver against the checkout (a temporary module file that points gmrtd at PATH, the build tag for gmrtd v1.4.0 and
later, and the checkout's commit compiled in and recorded in every run). It then takes the suite's entries for the
newest pinned release, v1.3.2 (b861835), as the arms `source-default`, `source-allow-fallback` and `source-guard`,
with v1.3.2's outcomes as their expectations; each entry says so in `expect_basis`. A `DIFFERS` line therefore
means that your checkout reports this failure differently from v1.3.2, which is what a maintainer wants to see
before a release.

## 7. Results for CI: JUnit and SARIF

```bash
hushprobe run pace --junit pace.xml --sarif pace.sarif
hushprobe report logs/pace-20261201T120000Z --junit pace.xml --sarif pace.sarif   # from records already written
```

- **JUnit XML:** one test case per run. A test fails when its outcome differs from the expectation, when the run is
  invalid, or when the driver failed. A `not_applicable` run is reported as skipped, never as passed, because the
  peer did not deliver the failure. Other runs without an expectation pass and carry the outcome as a property.
  `hushprobe report` refuses a directory without run records (exit 2), so an empty or wrong path cannot pass
  a CI job.
- **SARIF 2.1.0:** one result per run whose failure did not reach the caller as an error, and per run that differs
  from its expectation, so that code-scanning views list them. Rules: `HP001` silent (error level), `HP002`
  status-only (warning level), `HP003` unexpected outcome (error level).

### GitHub Action

The repository is also a GitHub Action (`action.yml`) that runs a suite from the published image and writes JUnit
XML and SARIF into the workspace. It runs the library releases the image pins; it has no `--source`, so to test
your own gmrtd checkout run `hushprobe run --source` (above) in your workflow instead. Inputs: `suite` (default `smoke`), `library`, `arm`, `case`, `expect` (an
expectations file in the workspace), `output-dir` (default `hushprobe-out`) and `image` (default
`ghcr.io/kazuru-chidumbwe/hushprobe:1.0.1`). Outputs: `junit` and `sarif`, the paths of the two files.
`examples/github-workflow.yml` is a complete workflow.

## 8. Check the tool itself

```bash
hushprobe crosscheck            # the gate pairs (suites/crosscheck.json)
hushprobe crosscheck --all      # every pair the suites contain
hushprobe crosscheck tls        # every TLS arm on the cases both TLS peers serve
hushprobe crosscheck webauthn   # every WebAuthn library on every case, from both authenticators
```

The two eMRTD peers, the harness chip and the independent chip, share no code. `crosscheck` makes both inject the
same failure at the same step and fails if any arm gives a different outcome on the two, because a difference means
a defect in a peer or a driver, not a property of the library. CI runs it on every change. `--from LOGDIR`
compares records that already exist instead of running. TLS has two peers as well, the Go server and an
independent server built on OpenSSL; `crosscheck tls` compares them on the 17 cases both serve. WebAuthn has a
second authenticator built on python-fido2; `crosscheck webauthn` compares the two on every case. CI runs both in
the image.

The oracle has six implementations (Python, Go, Java, C#, Dart, Rust). `make test` checks each against the shared vectors
in `testdata/observability-vectors.json`, with the Go tests at all four gmrtd pins.

```bash
hushprobe validate logs/suite-smoke-20261201T120000Z   # records from any earlier run, or someone else's
```

`validate` checks records without running anything: each must parse, carry all five observations and the outcome
the oracle gives for them, and, for eMRTD, pass the run-record schema; the directory's manifest must list every
run with its hash. A changed or truncated record, or one whose outcome does not follow from its observations,
fails. Use it on records you receive before you rely on them.

## 9. iOS

NFCPassportReader runs only on macOS, in the iOS Simulator (`drivers/ios/`, `tools/chip_broker.py`).
`.github/workflows/ios.yml` builds it, runs `suites/ios.json`, and verifies the records with the same manifest
check as Linux. `scripts/bootstrap-ios.sh` selects the release with `NFCPR_VERSION`.
