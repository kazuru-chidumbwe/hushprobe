# Suite format reference

An eMRTD case is described by two files: a **profile**, which tells a chip what to serve and which step to fail,
and a **suite entry**, which names the profile, the arm that reads it, and the expected outcome. Both are
generated (`profiles/generate_profiles.py`, `suites/generate_suites.py`), never edited by hand. WebAuthn and TLS
need no suite files; their cases live with their peers (see the end of this page).

## Built-in suites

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
| `webauthn` | 248 | Every WebAuthn case against every relying-party driver; expected outcomes from each library's source |
| `tls` | 494 | Every TLS case against every client arm; expected outcomes from each library's source (`tls/expectations.py`) |

## 1. Profiles (`profiles/`)

| Directory | Peer | Contents |
| --- | --- | --- |
| `pace/` | Harness chip | PACE failing at MSE:Set AT or General Authenticate, with 13 status words and 3 channel faults |
| `ca/` | Harness chip | Chip Authentication rejected at MSE:Set AT |
| `aa/` | Harness chip | Active Authentication rejected at INTERNAL AUTHENTICATE |
| `controls/` | Harness chip | No PACE on offer (BAC only); PACE with proprietary domain parameters |
| `independent/` | Independent chip | PACE positive controls, PACE failing at each step, Active Authentication rejected under secure messaging |

Fields:

| Field | Meaning |
| --- | --- |
| `id` | Test case ID, also the file name |
| `name` | One line in plain words |
| `mechanism` | `PACE`, `CA` or `AA` |
| `condition` | The situation the chip creates, for example `pace_fail_then_bac`, `ca_reject_after_bac`, `aa_reject_after_pace`, `pace_not_advertised` |
| `tier` | `wire` (harness chip) or `independent` (independent chip) |
| `mrz` | Document number, date of birth and date of expiry the reader derives its keys from |
| `card_access_hex` | EF.CardAccess the chip serves (PACE profiles); absent when PACE is not offered |
| `injection` | Harness chip, PACE: `pace_fail_on` (`mse_set_at` or `general_authenticate`), `pace_sw` (status word), and optionally `pace_channel` (`no_response`, `timeout`, `transport_abort`) |
| `ca_injection` | Harness chip, CA: `ca_fail_on` (`mse_set_at`) and `ca_sw`; with `dg14_hex_path`, the DG14 the chip serves |
| `aa_injection` | Harness chip, AA: `aa_fail_on` (`internal_authenticate`) and `aa_sw`; with `dg15_hex_path`, the DG15 the chip serves |
| `peer`, `vsmartcard` | Independent chip: `peer` is `vsmartcard`; `vsmartcard` holds the fault, for example `pace_step` (`mse`, `ga1` to `ga4`) and `pace_sw`, or `dg15` and `aa_sw` |
| `icao_p4` | The ICAO inspection-system conformity case the profile reproduces, for example `ISO7816_G_15a` |

Examples:

```json
{"id": "PACE-mse-set-at-6fff", "mechanism": "PACE", "condition": "pace_fail_then_bac", "tier": "wire",
 "card_access_hex": "31143012060A04007F0007020204020402010202010D",
 "injection": {"pace_fail_on": "mse_set_at", "pace_sw": "6FFF"}}

{"id": "VSC-pace-ga1-6a80", "mechanism": "PACE", "condition": "pace_fail_independent", "tier": "independent",
 "peer": "vsmartcard", "vsmartcard": {"pace_sw": "6A80", "pace_step": "ga1"}, "icao_p4": "ISO7816_C_10a"}
```

(`name` and `mrz` are left out of the examples.) The chips serve the EF.SOD, DG1 and other files from
`simulator/fixtures/`, written by `profiles/generate_chip_fixtures.py`.

## 2. Suite manifests (`suites/`)

A manifest is one JSON object:

| Field | Meaning |
| --- | --- |
| `suite_id` | Name used by `hushprobe run` and in every record |
| `description` | One line |
| `seed` | Recorded in every run's provenance |
| `n` | Runs per entry, unless an entry sets its own `n` (`hushprobe run --n` overrides) |
| `entries` | The cases |

Entry fields:

| Field | Meaning |
| --- | --- |
| `scenario_id` | Unique per entry: test case, library and arm |
| `test_case` | The profile's `id` |
| `library` | Library under test |
| `variant` | The arm within the library. gmrtd: `<pin>-default`, `<pin>-allow-fallback`, `<pin>-guard` (pins 8fea245, 64bd6ab, b861835); JMRTD: `propagate`, `catch-continue`; single-arm libraries: `default` |
| `arm` | Arm name for single-arm libraries (`emrtd-dotnet`, `dmrtd`, `passauf`) |
| `cell` | `PACE`, `CA`, `AA` or a control cell |
| `driver` | `go`, `java`, `dotnet`, `dart`, `rust` (Linux) or the iOS driver |
| `profile` | Path of the profile |
| `expect_outcome` | The expected outcome (see below) |
| `command`, `gmrtd_pin`, `allow_bac_fallback`, `guard` | gmrtd only: the Go command, the pin, and the caller's two options |
| `integrator` | JMRTD only: the caller pattern, `propagate` or `catch-continue` |
| `icao_p4` | Copied from the profile |
| `expect_observation` | Observations pinned in addition to the outcome, for example `{"succeeded": true, "returned_error": false}` for a positive control |
| `expect_reason` | Optional: why the entry expects this outcome, where it differs from the rest of its cell |
| `n` | Optional: runs of this entry, instead of the manifest's `n` |
| `source_suite` | Optional, in derived manifests (`heldout-passauf-v021`): the manifest the entry was copied from |

`hushprobe list suites`, `list drivers` and `list coverage SUITE` print what the manifests hold, and
`hushprobe generate` builds a new manifest from them ([user guide](USER-GUIDE.md)).

### Expected outcomes

`expect_outcome` takes one of three forms:

- one outcome: `"status_only"`;
- a list of allowed outcomes: `["surfaced", "status_only"]`;
- outcomes by gmrtd pin, keyed by a commit prefix: `{"8fea245": "status_only", "64bd6ab": "surfaced"}`; the
  run's recorded gmrtd commit picks the value.

A positive control or a no-injection control expects `not_applicable` (nothing was injected, so nothing is
counted), usually with `expect_observation` to pin what must have happened instead. After every eMRTD suite,
`classifier/verify_manifest.py` compares each record with its entry and fails the run on any difference in the
outcome or a pinned observation.

The reasons for every expectation are comments in `suites/generate_suites.py`, next to the table entry they
explain, each pointing to the library's source.

### Derived suites

- `crosscheck.json` pairs the same failure at the same step on both chips, for every arm. It is written by
  `hushprobe crosscheck --write-suite`; regenerate it after `generate_suites.py`.
- `hushprobe run --source gmrtd=PATH` builds entries on the fly: the gmrtd entries at b861835 (v1.3.2), rebuilt
  against your gmrtd checkout as `source-*` arms, with v1.3.2's outcomes as their expectations. A difference
  then means your checkout reports that failure differently from v1.3.2. Only gmrtd is supported for now.

## 3. WebAuthn and TLS suites; expectations files (any domain)

`suites/webauthn.json` and `suites/tls.json` have `"domain": "webauthn"` or `"tls"` and one entry per (arm, case)
pair: `variant` is the relying-party library or the TLS client arm, `test_case` the case, `profile` is
`webauthn:CASE` or `tls:CASE` (a cell of `hushprobe list faults`), and `expect_outcome` and `reason` say what the
library's source makes us expect and why. An entry may also require whether the caller's call is accepted, that
is, returns without an error: `expect_accepted` (WebAuthn positive controls) or `accepted` (every TLS entry). A
positive control is not applicable whether the library accepts or refuses, so this is what catches a library
that refuses everything. There is no `n`: the domain runner makes one run per pair. `hushprobe generate` writes
suites of the same form from these entries, one domain per suite.

`hushprobe run --record-expectations FILE` writes, and `--expect FILE` reads (a suite file is also accepted):

```json
{"recorded_utc": "2026-12-01T12:00:00Z", "suite": "webauthn",
 "expectations": {"py_webauthn|R-UV": {"outcome": "status_only", "accepted": true},
                  "openssl-nohost|T-HOST": "silent"}}
```

Keys are `"<arm>|<case>"` or `"<library>|<case>"`; a value is an outcome, a list of outcomes, or an object with an
`outcome` field and, optionally, an `accepted` field. `--record-expectations` writes both. The values in the
example only show the format.

With `--expect`, the file replaces the suite's own expectations, and a run passes only if every run it made has an
expectation in the file and matches it, and every case the file names was run. When `--library`, `--arm` or
`--case` narrows the run, the cases of the file that were not run are listed as a note instead.

## 4. WebAuthn and TLS cases

- WebAuthn: `webauthn/authenticator.py --out DIR` writes one directory per case. Case IDs and the steps they
  violate are in `webauthn/FAULTS.md`; relying-party drivers are listed in `webauthn/drivers.json`.
- TLS: case IDs and the clauses they test are in `tls/DESIGN.md` (`CASES` in `tls/run.py`); client arms are in
  `tls/arms.json`.

`hushprobe run webauthn` and `hushprobe run tls` run every case against every driver or arm; `--library`,
`--arm` and `--case` narrow the run.

## 5. Regenerate after a change

```bash
python3 profiles/generate_profiles.py       # after changing profiles
python3 suites/generate_suites.py           # always after profiles or expectations change
hushprobe crosscheck --write-suite          # keeps suites/crosscheck.json in step
```
