# ICAO conformity cases and HushProbe's coverage

ICAO TR RF and Protocol Testing Part 4, Conformity test for inspection systems, Version 3.0 (November 2025),
defines test cases in which a simulated chip answers a protocol step with an error status word. For the PACE cases
the inspection procedure must be aborted, and for the Chip Authentication case the inspection system must indicate
to the tester that the inspection procedure failed. These tests judge a complete inspection system. HushProbe
returns the same status word at the same step to a reader library and records at the library's interface whether
the failure reached the caller.

A profile that reproduces an ICAO case carries the case ID in `icao_p4` ([SUITE-FORMAT.md](SUITE-FORMAT.md)), and
the suites and run records copy it. `tests/test_hushprobe.py` (`IcaoCoverageTests`) checks this page against the
profiles and suites, so the table below cannot drift from them.

## Reproduced cases

The harness chip fails General Authenticate only at its first call, so General Authenticate steps 2 to 4 run on
the independent chip, which performs real PACE ([EMRTD.md](EMRTD.md)).

| Case | Step | Status word | Harness chip profile | Independent chip profile | Suites |
| --- | --- | --- | --- | --- | --- |
| ISO7816_C_08a | PACE, MSE:Set AT | 6A80 | PACE-mse-set-at-6a80 | VSC-pace-mse-6a80 | pace, independent, crosscheck, ios |
| ISO7816_C_08b | PACE, MSE:Set AT | 6A88 | PACE-mse-set-at-6a88 | VSC-pace-mse-6a88 | pace, independent, ios |
| ISO7816_C_08c | PACE, MSE:Set AT | 6F00 | PACE-mse-set-at-6f00 | VSC-pace-mse-6f00 | pace, independent, ios |
| ISO7816_C_10a | PACE, General Authenticate step 1 | 6A80 | PACE-general-authenticate-6a80 | VSC-pace-ga1-6a80 | pace, independent, ios |
| ISO7816_C_10b | PACE, General Authenticate step 1 | 6F00 | PACE-general-authenticate-6f00 | VSC-pace-ga1-6f00 | pace, independent, crosscheck, ios |
| ISO7816_C_12a | PACE, General Authenticate step 2 | 6A80 | none | VSC-pace-ga2-6a80 | independent, ios |
| ISO7816_C_12b | PACE, General Authenticate step 2 | 6F00 | none | VSC-pace-ga2-6f00 | independent, ios |
| ISO7816_C_18a | PACE, General Authenticate step 3 | 6A80 | none | VSC-pace-ga3-6a80 | independent, ios |
| ISO7816_C_18b | PACE, General Authenticate step 3 | 6F00 | none | VSC-pace-ga3-6f00 | independent, ios |
| ISO7816_C_24a | PACE, General Authenticate step 4 | 6300 | none | VSC-pace-ga4-6300 | independent, ios |
| ISO7816_C_24b | PACE, General Authenticate step 4 | 6A80 | none | VSC-pace-ga4-6a80 | independent, ios |
| ISO7816_C_24c | PACE, General Authenticate step 4 | 6F00 | none | VSC-pace-ga4-6f00 | independent, ios |
| ISO7816_G_15a | Chip Authentication | 6300 | CA-mse-set-at-6300 | none | ca-aa, ios |
| ISO7816_G_15b | Chip Authentication | 6700 | CA-mse-set-at-6700 | none | ca-aa, ios |
| ISO7816_G_15c | Chip Authentication | 6800 | CA-mse-set-at-6800 | none | ca-aa, ios |
| ISO7816_G_15d | Chip Authentication | 6900 | CA-mse-set-at-6900 | none | ca-aa, ios |
| ISO7816_G_15e | Chip Authentication | 6A00 | CA-mse-set-at-6a00 | none | ca-aa, ios |
| ISO7816_G_15f | Chip Authentication | 6B00 | CA-mse-set-at-6b00 | none | ca-aa, ios |
| ISO7816_G_15g | Chip Authentication | 6C00 | CA-mse-set-at-6c00 | none | ca-aa, ios |
| ISO7816_G_15h | Chip Authentication | 6E00 | CA-mse-set-at-6e00 | none | ca-aa, ios |
| ISO7816_G_15i | Chip Authentication | 6F00 | CA-mse-set-at-6f00 | none | ca-aa, ios |

ISO7816_G_15 gives the status word as the response to Chip Authentication without naming the command. HushProbe
returns it to the Chip Authentication MSE:Set AT command.

## Cases not reproduced

- **ISO7816_C_09** returns a wrong encrypted nonce in the response to the first General Authenticate and then
  status word 6300 to General Authenticate step 4. That is two faults in one run, and HushProbe injects one failure
  per run. The status word at step 4 on its own is ISO7816_C_24a.
- **Every other case of unit ISO7816_C (PACE) and unit ISO7816_G (Chip Authentication)** either checks correct
  execution (for example ISO7816_C_01 and ISO7816_G_01) or puts wrong data or a wrong tag into a chip response, or
  wrong content into a file the reader parses (for example ISO7816_C_11, ISO7816_C_14, ISO7816_C_27 and
  ISO7816_G_06). None of them answers with an error status word. Those faults are outside HushProbe's eMRTD fault
  space, which is status words and channel faults.
- **Unit ISO7816_E (Active Authentication)** has eleven cases, ISO7816_E_01 to ISO7816_E_11, and none of them
  answers INTERNAL AUTHENTICATE with an error status word.

## Cells beyond the tests

- **Active Authentication:** all 13 status words at INTERNAL AUTHENTICATE, on the harness chip (`AA-*`, suite
  ca-aa) and under secure messaging on the independent chip (`VSC-aa-*`, suite independent).
- **Status words:** the eleven words of the ICAO cases above, plus 6982 and 6FFF, which exercise error-mapping
  code. Each harness chip cell (PACE at MSE:Set AT and at General Authenticate step 1, Chip Authentication, Active
  Authentication) uses all 13.
- **Channel faults:** no response, timeout and transport abort at both PACE injection points on the harness chip.
- **Controls:** a chip without PACE, PACE with proprietary domain parameters, and PACE positive controls on the
  independent chip ([EMRTD.md](EMRTD.md#fault-space)).
