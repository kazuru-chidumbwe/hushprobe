# Suite manifests

Each manifest lists runs (library, arm, profile) and the outcome the oracle is expected to report, written by `generate_suites.py`. The reasons for each expectation are comments in that script.

| Manifest | Contents |
| --- | --- |
| `pace.json` | PACE failures on the harness chip, every arm |
| `ca-aa.json` | Chip and Active Authentication rejections |
| `controls.json` | No-injection and interoperability controls |
| `independent.json` | Independent chip: PACE positive controls, PACE failures at each step, Active Authentication under secure messaging |
| `independent-repeat.json` | Independent chip: the PACE positive control 100 times per library |
| `independent-pace-steps.json` | Independent chip: every other status word and channel fault at General Authenticate steps 2 to 4 |
| `independent-ca.json` | Independent chip: Chip Authentication rejected under secure messaging, 13 status words |
| `pace-body-jmrtd.json` | Independent chip: PACE step 4 answered 9000 with a changed body, JMRTD |
| `bac-only.json` | Independent chip without PACE, serving LDS files after a failed BAC: right and wrong MRZ |
| `bac-only-access.json` | As `bac-only.json`, on a serving and on an enforcing chip |
| `passauf-v021.json` | passauf v0.2.1: the passauf entries of `pace`, `independent`, `controls` and `independent-repeat` |
| `crosscheck-passauf.json`, `crosscheck-passauf-v021.json` | passauf (v0.2.0, v0.2.1) on both chips at all 16 PACE failure kinds of MSE:Set AT and step 1, in pairs (`hushprobe crosscheck`) |
| `ios.json` | NFCPassportReader in the iOS Simulator |
| `smoke.json` | One PACE profile across every Linux arm |
| `crosscheck.json` | The same failure at the same step from both eMRTD peers, for every arm (`hushprobe crosscheck`) |

Regenerate after changing profiles: `python3 profiles/generate_profiles.py && python3 suites/generate_suites.py && hushprobe crosscheck --write-suite`, then each `profiles/generate_*_profiles.py` other than `generate_profiles.py` (they read `suites/independent.json` and `suites/pace.json`).

The passauf v0.2.1 suites need the v0.2.1 build: `HUSHPROBE_PASSAUF_DRIVER=drivers/rust-v0.2.1`.

Build your own suite from the fault catalogue with `hushprobe generate` (see `hushprobe list faults`).
