# eMRTD peers and fault space

The passport domain has two fault peers and a catalogue of the failures they inject. [DRIVERS.md](DRIVERS.md) describes the drivers that read from them, and [SUITE-FORMAT.md](SUITE-FORMAT.md) the
profiles and suites that select the failures.

## Peers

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

## Fault space

- **PACE:** failure at MSE:Set AT and at General Authenticate steps 1 to 4 (steps 2 to 4 need real PACE, so they
  run on the independent chip).
- **Chip Authentication:** rejected at MSE:Set AT. **Active Authentication:** rejected at INTERNAL AUTHENTICATE.
- **Status words:** 6300, 6700, 6800, 6900, 6982, 6A00, 6A80, 6A88, 6B00, 6C00, 6E00, 6F00, 6FFF. **Channel
  faults:** no response, timeout, transport abort.
- The status-word sets include every PACE and Chip Authentication case of the ICAO inspection-system conformity
  tests (ICAO TR RF and Protocol Testing Part 4, Version 3.0) whose one fault is an error status word: C_08, C_10,
  C_12, C_18, C_24 and G_15. Profiles that reproduce one carry its case ID in `icao_p4`. Those tests have no
  status-word case for Active Authentication; the Active Authentication cells here do.
  [ICAO-COVERAGE.md](ICAO-COVERAGE.md) maps each case to its profiles and suites and lists the cases left out.
- **Controls:** a chip without PACE (BAC only), PACE with proprietary domain parameters, and PACE positive controls
  on the independent chip.

`hushprobe list faults` prints the catalogue and `hushprobe list coverage SUITE` shows which cells a suite covers.
