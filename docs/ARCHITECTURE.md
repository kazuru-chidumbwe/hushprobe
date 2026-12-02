# HushProbe architecture

HushProbe answers one question per case: when a peer fails one security step, does the library tell the
application that called it? Six parts work together to answer it: the peers that inject the failure, the drivers
that call the library as an application would, the oracle that classifies what reached the caller, the runners,
the records, and the gates that check the tool itself.

```
            suite entry (profile, arm, expected outcome)
                               |
                               v
  +-----------+  one failed  +---------+  library API  +----------+
  |   peer    |<------------>| library |<------------->|  driver  |
  | (chip,    |    step      | under   |   (as an      | (caller) |
  | authent., |              |  test   |  application) |          |
  | TLS srv)  |              +---------+               +----------+
  +-----------+                                            |
        | delivery report                                  | error? status field? step result?
        v                                                  v
        +-------------------> five observations <----------+
                                      |
                                      v
                             oracle: one outcome
                                      |
                                      v
                    run record -> expectations -> JUnit, SARIF
```

## 1. Peers

A peer stands below the library and fails exactly one configured step. Every peer also writes a delivery report,
which decides `fired`: a failure that was not delivered gives `not_applicable` and is never counted as `surfaced`, `status_only` or `silent`. [DELIVERY-EVIDENCE.md](DELIVERY-EVIDENCE.md) gives the exact condition per peer.

| Domain | Peer | Code | Delivery rule |
| --- | --- | --- | --- |
| eMRTD | Harness chip: deterministic; fails the configured step with a status word or a channel fault | `simulator/`, served over a socket by `cmd/chip-serve` | The report's `fault_delivered` entry for the mechanism under test |
| eMRTD | Independent chip: vsmartcard and OpenPACE, with an eMRTD application, BAC, Active Authentication and ICAO secure messaging; shares no code with the harness chip | `tools/vsmartcard/emrtd_card.py` | The same report format, so every driver decides `fired` the same way |
| WebAuthn | Software authenticator that violates one verification step per case | `webauthn/authenticator.py` | A fault was injected, and the driver passed the library exactly the bytes the peer reported (SHA-256 match) |
| WebAuthn | Independent authenticator: the same cases built with python-fido2, other names, fresh keys and challenges; shares no code with the first | `webauthn/independent/` | The same rule and the same report format |
| TLS | Go server with one certificate or handshake fault per case, and two positive controls | `tls/peer/` | The faulty certificate was selected and every chain byte was sent after it; per-fault rules for a wrong signer (`T-CV`) and a stapled revocation response (`T-REV`); the positive controls never fire |
| TLS | Independent server: certificates from the OpenSSL command line, served through Python's `ssl` (OpenSSL); every case except `T-CV` and `T-REV`; shares no code with the Go server | `tls/independent/` | The Certificate message the server wrote holds exactly the case's chain (SHA-256 of each certificate); the positive controls never fire |

Each fault is described by a profile (eMRTD: `profiles/`) or a case list (WebAuthn: `webauthn/FAULTS.md`; TLS:
`tls/DESIGN.md`).

## 2. Drivers

A driver is a small program in the library's own language. It starts the peer, connects the library to it, calls
the library through the API an application would use, with the caller's options of its arm, and records what came
back. eMRTD drivers talk to either chip over the vpcd socket protocol; the iOS driver reaches the chips through
`tools/chip_broker.py`, because the iOS Simulator has no NFC.

| Domain | Drivers | Registry |
| --- | --- | --- |
| eMRTD | `cmd/gmrtd-read` (Go), `drivers/jmrtd` (Java), `drivers/dotnet` (C#), `drivers/dart` (Dart), `drivers/rust` (Rust), `drivers/ios` (Swift) | Suite entries (`driver` field) |
| WebAuthn | `webauthn/drivers/` (Python, Node.js, Go, Java, C#) | `webauthn/drivers.json` (command per relying party) |
| TLS | `tls/drivers/` (C, C#, Go, Java, Node.js, Python, Rust) | `tls/arms.json` (command per client arm) |

Drivers never decide the outcome alone. eMRTD drivers derive the five observations and apply the oracle in their
own language; WebAuthn and TLS drivers print what the library returned, and their runner derives the observations.

## 3. Oracle

Five observations (`fired`, `failed`, `succeeded`, `returned_error`, `status_signal`) map to one outcome, checked in
order: `invalid`, `not_applicable`, `surfaced`, `status_only`, `silent`. The rule is implemented in Python
(`classifier/observability.py`, used by `hushprobe/oracle.py`), Go, Java, C#, Dart and Rust (in the drivers). All six
are checked against the same vectors (`testdata/observability-vectors.json`), which cover all 32 combinations of the
five observations: drivers take `-check-vectors`, and `make test` runs every check.

`status_signal` needs a declaration of which returned field reports which failure. For WebAuthn it is a table per
library (`STATUS_FIELDS` in `webauthn/run.py`, explained in `webauthn/STATUS-SIGNALS.md`); TLS drivers report it
together with whether the handshake completed; eMRTD drivers read the library's own record of the step.

## 4. Runners

| Domain | Runner | What it does |
| --- | --- | --- |
| eMRTD | `hushprobe/runner.py` (`run_emrtd`), using `classifier/run_suite.py` | Builds the drivers once, runs each suite entry `n` times with the common flags (`-profile`, `-suite-id`, `-suite-seed`, `-suite-n`, `-run-index`, `-variant`, `-log-dir`), expects exactly one record per run, then aggregates and verifies the suite |
| WebAuthn | `webauthn/run.py` | Generates the cases with the authenticator, runs every driver on every case, derives the observations (`observe()`), classifies, writes `results.jsonl` |
| TLS | `tls/run.py` | Starts the peer per (arm, case), runs the client driver, reads the peer's report, derives the observations, classifies, writes `results.jsonl` |

`hushprobe run` hides the differences: `run_domain` calls the WebAuthn or TLS runner, and `records.py` turns every
record into one `CaseRecord` shape (domain, case, library, arm, fault, observations, outcome, raw returned fields,
delivery evidence, provenance), which `explain`, `replay`, `report` and `crosscheck` all use.

## 5. Records and provenance

- eMRTD: one JSON file per run, valid against `schemas/run-artifact-v1.json`. Its provenance block
  (`schemas/provenance-v1.json`) requires the harness commit and whether the tree was clean, the profile path and
  its SHA-256, the suite ID and seed, the driver and the arm.
- WebAuthn and TLS: one JSON line per case in `results.jsonl`, valid against `schemas/webauthn-result-v1.json` or
  `schemas/tls-result-v1.json`, with the driver's raw record and the peer's delivery report, so `hushprobe validate`
  can derive the observations again. The run directory's `RUN.json` (`schemas/webauthn-run-v1.json`,
  `schemas/tls-run-v1.json`) names the harness commit and whether the tree was clean, and the oracle's SHA-256.
- Every eMRTD log directory also holds the suite as run (`hushprobe-suite.json`), the tool versions
  (`environment.json`), the run times (`hushprobe-timing.json`) and the drivers' error and library log output
  (`hushprobe-drivers.log`).
  Aggregation adds `artifact-manifest.json` with a hash per run (`schemas/artifact-manifest-v1.json`). Readers skip
  these files when they collect run records.

## 6. Gates

| Gate | Where | Fails when |
| --- | --- | --- |
| Expected outcomes | `expect_outcome` in each suite entry (all three domains); `--expect FILE` for a baseline | An outcome differs from its expectation |
| Manifest verification | `classifier/verify_manifest.py` after every eMRTD suite | An outcome or pinned observation differs from the manifest, or a record fails its schema |
| Oracle vectors | `make test` | Any of the six oracle implementations disagrees with the shared vectors |
| Peer cross-check | `hushprobe crosscheck`, `crosscheck tls` and `crosscheck webauthn`, in CI | The two peers of a domain give an arm different outcomes for the same failure, a fault is not delivered, or a control is accepted on one peer and refused on the other |
| Doctor | `hushprobe doctor`, before every eMRTD run | A toolchain or pinned library source is missing |

## 7. Repository map

| Path | Part |
| --- | --- |
| `hushprobe/` | The `hushprobe` command: `doctor`, `list`, `generate`, `run`, `explain`, `replay`, `crosscheck`, `report`, `validate` |
| `classifier/` | Oracle (Python), eMRTD suite runner, aggregation, manifest verification |
| `simulator/`, `cmd/chip-serve` | Harness chip |
| `tools/vsmartcard/` | Independent chip |
| `tools/chip_broker.py`, `drivers/ios/` | iOS Simulator connection to either chip |
| `cmd/gmrtd-read`, `drivers/` | eMRTD drivers |
| `guard/` | Opt-in caller guard for gmrtd ([what it enforces and what it does not](../guard/README.md)) |
| `internal/`, `gomod/` | gmrtd version shims and shared Go run logic |
| `profiles/`, `suites/` | Fault profiles and suite manifests with expected outcomes, and their generators |
| `webauthn/`, `tls/` | The two further domains: peer, drivers, runner |
| `schemas/`, `testdata/` | JSON Schemas; oracle vectors and chip data samples |
| `action.yml`, `examples/` | GitHub Action and an example workflow |
| `scripts/` | Bootstrap scripts for the pinned sources, run scripts, `reproduce.py` |
| `tests/` | Tests of the `hushprobe` command |
| `docs/` | User guide, command reference, architecture, suite format, drivers, libraries, extension guides, troubleshooting |
