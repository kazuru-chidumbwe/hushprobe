# Chip profiles

Each profile describes one chip behaviour: which mechanism is targeted, which step fails and how, and what the chip serves. Profiles are generated, not edited by hand.

| Directory | Contents |
| --- | --- |
| `pace/` | Harness chip: PACE failing at MSE:Set AT or General Authenticate, 13 status words and 3 channel faults |
| `ca/` | Harness chip: Chip Authentication rejected at MSE:Set AT |
| `aa/` | Harness chip: Active Authentication rejected at INTERNAL AUTHENTICATE |
| `controls/` | No PACE on offer (BAC only); PACE with proprietary domain parameters |
| `independent/` | Independent chip: PACE positive controls, PACE failing at each step, AA rejected under secure messaging |
| `independent-steps/` | Independent chip: the other status words and the channel faults at General Authenticate steps 2 to 4 (`generate_independent_steps_profiles.py`) |
| `independent-ca/` | Independent chip: Chip Authentication rejected under secure messaging, 13 status words (`generate_independent_ca_profiles.py`) |
| `crosscheck-passauf/` | Independent chip: the other status words and the channel faults at MSE:Set AT and step 1 (`generate_crosscheck_passauf_profiles.py`) |
| `pace-body/` | Independent chip: PACE step 4 answered 9000 with a changed body (`generate_pace_body_profiles.py`) |
| `bac-only/`, `bac-only-access/` | Independent chip without PACE: BAC with the right and a wrong MRZ, serving or enforcing (`generate_bac_only_profiles.py`, `generate_bac_only_access_profiles.py`) |

Profiles that reproduce an ICAO inspection-system conformity case carry its ID in `icao_p4`.

`generate_profiles.py` writes the profiles; `generate_chip_fixtures.py` writes the EF.SOD, DG1 and other fixtures the chips serve (`simulator/fixtures/`). After changing either, regenerate the suites: `python3 suites/generate_suites.py`.
