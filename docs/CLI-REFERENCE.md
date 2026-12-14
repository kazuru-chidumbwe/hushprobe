# hushprobe command reference

```
hushprobe [--version] COMMAND [options]
```

Commands: `doctor`, `list`, `generate`, `run`, `explain`, `replay`, `crosscheck`, `report`. The
[user guide](USER-GUIDE.md) shows them in use. Unless a command says otherwise, it exits with 0 on success and 2
when a path, suite, record or filter is not found.

## doctor

```
hushprobe doctor [--fix] [--suite NAME] [--component NAME ...]
```

Checks the toolchains and pinned library sources and prints a fix line for each gap.

| Option | Meaning |
| --- | --- |
| `--fix` | Run the bootstrap script of each missing component (needs network), then check again |
| `--suite NAME` | Check only what this suite needs |
| `--component NAME` | Check one component; repeatable. One of `core`, `verify`, `gmrtd`, `jmrtd`, `dotnet`, `dart`, `rust`, `independent`, `webauthn`, `tls` |

Exit code: 0 when everything checked is ready, 1 otherwise.

## list

```
hushprobe list suites|drivers|faults
hushprobe list coverage SUITE
```

| Argument | Prints |
| --- | --- |
| `suites` | Each eMRTD suite with its runs, arms and description, then the `webauthn` and `tls` domains |
| `drivers` | Every arm with its driver (eMRTD), every relying party (WebAuthn), every client arm (TLS) |
| `faults` | The eMRTD fault catalogue, one cell per line, and the number of cells |
| `coverage SUITE` | How many catalogue cells the suite covers, by peer, mechanism and step |

## generate

```
hushprobe generate --cells PATTERN [--cells PATTERN ...] [--arms PATTERN ...] --suite-id ID --out FILE
```

Writes an eMRTD suite manifest from the fault catalogue. Every pair of a matching cell and a matching arm becomes
one entry, copied with its expected outcome from the built-in suites; pairs that no built-in suite contains are
listed and left out, never given an expectation. Prints the new suite's coverage.

| Option | Meaning |
| --- | --- |
| `--cells PATTERN` | Glob over cell labels from `hushprobe list faults`, for example `'harness:PACE/mse_set_at/*'`; repeatable; required |
| `--arms PATTERN` | Glob over arms from `hushprobe list drivers`, for example `'gmrtd/*'`; repeatable; default every arm |
| `--suite-id ID` | The new suite's ID; required |
| `--out FILE` | Manifest to write; required |

Exit code 2 when the patterns match no entry.

## run

```
hushprobe run SUITE [--library NAME] [--arm NAME] [--case ID] [--n N] [--expect FILE]
                    [--record-expectations FILE] [--skip-doctor] [--timeout SECONDS] [--source LIBRARY=PATH ...]
                    [--junit FILE] [--sarif FILE] [--log-dir DIR] [--quiet]
```

`SUITE` is a suite name (`hushprobe list suites`), a manifest path, `webauthn` or `tls`.

| Option | Meaning |
| --- | --- |
| `--library NAME` | Only this library |
| `--arm NAME` | Only this arm (the variant, or `library/variant`) |
| `--case ID` | Only this test case |
| `--n N` | Runs per entry (eMRTD; default the manifest's `n`) |
| `--expect FILE` | Compare with this expectations file or suite instead of the suite's own `expect_outcome`; a WebAuthn arm `library@release`, and a TLS arm that differs only in its release (`mbedtls368-nohost` against `mbedtls362-nohost`), take the baseline arm's expectations |
| `--record-expectations FILE` | Write today's outcomes as a baseline; refused (nothing written, exit 1) when the run had no records, an error, or an invalid or failed run |
| `--skip-doctor` | Do not check toolchains before the run |
| `--timeout SECONDS` | Stop a run that takes longer and report it as a harness error, never as an outcome. eMRTD: each run (default 600 s; the drivers already stop a library call after 120 s). WebAuthn and TLS: the whole runner (default 3600 s) |
| `--source LIBRARY=PATH` | Run the library's entries against your own checkout at PATH instead of the pinned release; gmrtd only for now; repeatable. Expectations are those measured for gmrtd v1.3.2 (b861835) |
| `--junit FILE` | Write JUnit XML |
| `--sarif FILE` | Write SARIF 2.1.0 |
| `--log-dir DIR` | Directory for the run records (default `logs/suite-<suite id>-<UTC time>` for eMRTD, `logs/<domain>-<UTC time>` for WebAuthn and TLS) |
| `--quiet` | No line per case; a case whose outcome differs from its expectation is still printed (`DIFFERS`) |

For `webauthn` and `tls`, `--library` or `--arm` selects the relying party or client arm, and `--case` the case.

Exit codes: 0 when every outcome is as expected and nothing failed; 1 when an outcome differs, a run is invalid,
a driver failed, could not start or was stopped by the timeout, verification failed, or the run produced no
record (a run without records never passes); 2 when nothing matches the filters or an option is malformed; 3 when a
toolchain or source is missing.

## explain

```
hushprobe explain RECORD|LOGDIR|results.jsonl [--case ID]
```

For each record: the outcome and the expected outcome, the deciding rule and the rules before it, the five
observations, what the library returned to the caller, the delivery evidence, and the provenance. A record whose
stored outcome differs from the oracle's is flagged.

| Option | Meaning |
| --- | --- |
| `--case ID` | Only this case |

## replay

```
hushprobe replay RECORD [--case ID] [--suite SUITE] [--log-dir DIR]
```

Reruns one case from its record and compares the outcome and the observations.

| Option | Meaning |
| --- | --- |
| `--case ID` | Pick one case from a log directory or `results.jsonl` |
| `--suite SUITE` | Suite to find the entry in (default the one the record names) |
| `--log-dir DIR` | Directory for the new record |

Exit code: 0 when the rerun gives the same outcome and observations without an error, 1 otherwise, 2 when the
path does not hold exactly one matching record.

## crosscheck

```
hushprobe crosscheck [emrtd|tls|webauthn] [--all] [--from LOGDIR] [--write-suite] [--junit FILE] [--log-dir DIR] [--quiet]
```

`emrtd` (the default) runs the same failure at the same step on both eMRTD chips and fails if any arm gets
different outcomes. `tls` runs every TLS arm on the 17 cases that both TLS peers serve (all but `T-CV` and `T-REV`),
once against the Go peer and once against the independent OpenSSL peer, into `<log-dir>/go` and
`<log-dir>/independent`, and fails if any (arm, case) gets different outcomes or if any fault case (every case but
`P-OK` and `P-WILD`) is `not_applicable` on either peer, because a TLS server always sends its Certificate before
the client decides, so such a case was not delivered (`NOT DELIVERED` lines); with `--from LOGDIR` it compares the
records in `LOGDIR/go` and `LOGDIR/independent`. `webauthn` does the same for every library and every case, with
the harness authenticator and the independent python-fido2 authenticator (`<log-dir>/harness`,
`<log-dir>/independent`); every case but `R-OK-NONE`, `R-OK-PACKED` and `A-OK` must fire on both. For `tls` and
`webauthn` a control (a case that injects nothing) must also be accepted, or refused, alike on both peers.

| Option | Meaning |
| --- | --- |
| `--all` | eMRTD: every pair in the suites, not only the gate pairs of `suites/crosscheck.json` |
| `--from LOGDIR` | Compare records that already exist instead of running |
| `--write-suite` | eMRTD: write `suites/crosscheck.json` (with `--all`, `suites/crosscheck-all.json`) and stop |
| `--junit FILE` | Write JUnit XML |
| `--log-dir DIR` | Directory for the run records |
| `--quiet` | No line per case |

Before running, the command checks that both chips and the drivers are ready; if one is missing it prints
`crosscheck NOT RUN` and exits 3, so an unavailable peer is never reported as an agreement. With `--from`, a peer
with no record at all is reported as `unavailable` and the check fails.

Exit code: 0 when at least one pair was compared, both chips answered, the two chips agree on every pair, every
step has at least one pair that reached the library on both chips (a step whose pairs are all `not_applicable` on
a chip prints `NOT DELIVERED  step ...`) and nothing failed; 1 otherwise; 3 when a chip or driver is not ready.

## report

```
hushprobe report LOGDIR [--junit FILE] [--sarif FILE] [--expect FILE]
```

Writes JUnit XML or SARIF 2.1.0 from records that already exist. Expected outcomes come from the suite saved in
the log directory (`hushprobe-suite.json`), or from `--expect`.

## validate

```
hushprobe validate RECORD|LOGDIR|results.jsonl [--manifest SUITE] [--release]
```

Checks records that already exist, without running anything. For every record: it parses, it has an outcome and
all five observations, the run completed, and the stored outcome is the one the oracle gives for the stored
observations. eMRTD records must also pass `schemas/run-artifact-v1.json` and name a harness commit, and a record
whose trace shows the targeted command answered with the injected status word must have `fired` true (a lost
delivery report would otherwise read as not delivered). For an eMRTD
log directory, `artifact-manifest.json` is checked as well: every run file is listed with its SHA-256, tables
and findings match their hashes, and outcomes match the suite saved in the directory. WebAuthn and TLS rows must
pass `schemas/webauthn-result-v1.json` or `schemas/tls-result-v1.json`, the run directory's `RUN.json` must pass
its schema and name a harness commit, and the five observations are derived again from each row's driver record
and the peer's delivery report. For WebAuthn this repeats the delivery rule: `fired` holds only when a fault was
injected and the library was passed exactly the bytes the peer reported.

| Option | Meaning |
| --- | --- |
| `--manifest SUITE` | Suite manifest to check outcomes against (default `hushprobe-suite.json` in the directory) |
| `--release` | Also require a clean checkout and passed pipeline gates, as for published artifacts |

Exit code: 0 when every check passes; 1 when any fails; 2 when the path holds no run record.
