# eMRTD peers and fault space

The passport domain has two fault peers and a catalogue of the failures they inject. [DRIVERS.md](DRIVERS.md) describes the drivers that read from them, and [SUITE-FORMAT.md](SUITE-FORMAT.md) the
profiles and suites that select the failures.

## Peers

Two independent chips answer the libraries.

1. **Harness chip** (`simulator/`, served over a socket by `cmd/chip-serve`). Deterministic; fails the configured
   step with the configured status word or channel fault; reports whether the failure was delivered. It refuses
   plain reads of EF.COM, EF.SOD and the data groups before BAC or PACE with 6982, as Doc 9303 requires; a profile
   with `"access_control": "serve"` serves them instead, as a chip that does not enforce access control would.
2. **Independent chip** (`tools/vsmartcard/emrtd_card.py`). The [vsmartcard](https://github.com/frankmorgner/vsmartcard)
   nPA card with [OpenPACE](https://github.com/frankmorgner/openpace) for PACE, plus an eMRTD application, BAC,
   Active Authentication, and secure messaging that follows ICAO Doc 9303 Part 11. It shares no code with the
   harness chip or the libraries. It provides the PACE positive controls, fails PACE at MSE:Set AT and at each
   General Authenticate step, and rejects Active Authentication under secure messaging.

Both chips write the same delivered-fault report, so every driver decides `fired` the same way, and
`hushprobe crosscheck` compares their outcomes. The independent chip enforces access control the same way
(`vsmartcard.access_control`, `"enforce"` by default or `"serve"`).

## One fault per run

Each injected fault fires once per library run, on both chips. The fault state survives a card reset, so a
library that resets the card and starts again does not meet the fault a second time. A later command of the
faulted mechanism (a resend, or the step started again) is counted in the report's `after_fault`, and the fault is
then not counted as delivered: the run is `not_applicable` and reported apart, because it tested something the
profile did not configure. The harness chip answers such a command 6985. The independent chip passes it to its own
implementation; when the first of them resends the failed command and is answered 9000, the resend completed the
step and the report says `recovered_by_resend`. Run records carry both counts, and `hushprobe run` prints how many
runs were reported apart.

## Fault space

- **PACE:** failure at MSE:Set AT and at General Authenticate steps 1 to 4 (steps 2 to 4 need real PACE, so they
  run on the independent chip).
- **Chip Authentication:** rejected at MSE:Set AT. **Active Authentication:** rejected at INTERNAL AUTHENTICATE.
- **Status words:** 6300, 6700, 6800, 6900, 6982, 6A00, 6A80, 6A88, 6B00, 6C00, 6E00, 6F00, 6FFF. **Channel
  faults:** `no_response` answers with an empty frame (a response without a status word); `timeout` sends no
  answer, so the reader's own wait runs out; `transport_abort` closes the connection to the reader.
- The status-word sets include every PACE and Chip Authentication case of the ICAO inspection-system conformity
  tests (ICAO TR RF and Protocol Testing Part 4, Version 3.0) whose one fault is an error status word: C_08, C_10,
  C_12, C_18, C_24 and G_15. Profiles that reproduce one carry its case ID in `icao_p4`. Those tests have no
  status-word case for Active Authentication; the Active Authentication cells here do.
  [ICAO-COVERAGE.md](ICAO-COVERAGE.md) maps each case to its profiles and suites and lists the cases left out.
- **Controls:** a chip without PACE (BAC only), PACE with proprietary domain parameters, and PACE positive controls
  on the independent chip. A harness chip whose profile configures no PACE failure refuses MSE:Set AT with 6A80
  (it cannot run the offered parameters) and records no delivered fault; an MSE for another protocol (Chip or
  Terminal Authentication) is answered 6A86 and never counts as PACE.

`hushprobe list faults` prints the catalogue and `hushprobe list coverage SUITE` shows which cells a suite covers.
