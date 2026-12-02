# eMRTD drivers

Each driver reads one profile, connects its library to a chip, calls the library as an application would, derives
the five observations, applies the oracle in its own language, and writes one run record. This page says, for
each library, where each observation comes from. All drivers set `fired` the same way, from the chip's report
(`fault_delivered` for the mechanism under test), and all check their oracle against
`testdata/observability-vectors.json` (`-check-vectors`; for Go, the tests run by `make test-go`).

`status_signal` is true only when a value the call returns to the application records the failure. A library that
records a failure only in a log, or in an object the application never receives, gives no status signal.

| Library | Driver | Called through | `failed` / `succeeded` | `returned_error` | `status_signal` |
| --- | --- | --- | --- | --- | --- |
| gmrtd | `cmd/gmrtd-read`, `internal/gmrtdrun/` (Go) | `reader.ReadDocument` | From the session in the returned document: `PaceErr` or `BacErr`, `ChipAuthErr`, `ActiveAuthErr`, and the matching success results | `ReadDocument` returned an error, or the caller guard refused the document | The session records the failure; the session is part of the value `ReadDocument` returns |
| JMRTD 0.8.9 | `drivers/jmrtd/` (Java) | `PassportService`, in two caller patterns | JMRTD reports a failed step (`doPACE`, `doBAC`, `doEACCA`, `doAA`) by throwing; the driver records which step threw or completed | With `propagate`, the step exception leaves the read routine; with `catch-continue`, the routine catches it, logs it and goes on (BAC after a failed PACE, reading on after a failed CA or AA) | Always false: neither pattern returns a status object, so a caught failure is silent |
| emrtd-dotnet | `drivers/dotnet/` (C#) | `DocumentReader.Read` | `failed` from the library's log callback ("PACE failed"); `succeeded` when the returned access control is PACE | `Read` threw or returned an error | The returned document names an access control other than PACE, which is how a caller can tell that PACE did not complete |
| dmrtd | `drivers/dart/` (Dart) | `Passport.startSessionPACE` or `startSession`, `activeAuthenticate` | From the outcome of each call | A call threw | Always false: the caller chooses PACE or BAC up front, and a failure throws |
| passauf | `drivers/rust/` (Rust) | `read_document` through `CallbackSmartcard` | `failed` from passauf's log line "Falling back to BAC"; `succeeded` when PACE was used | `read_document` returned an error, or panicked (caught, as passauf's own FFI does) | The returned document's `authentication` names an access control other than PACE |
| NFCPassportReader | `drivers/ios/` (Swift, XCTest), `tools/ios_collect.py` | `PassportReader.startReading`, in the iOS Simulator | From the returned passport's `PACEStatus`, `chipAuthenticationStatus`, and Active Authentication supported and passed | `startReading` reported an error | The failed status on the returned passport object |

## Arms

| Library | Arms (the caller's choices) |
| --- | --- |
| gmrtd | Pins 8fea245 (v0.45.0), 64bd6ab (v1.1.3), b861835 (v1.3.2); for each: `default`, `allow-fallback` (the opt-in BAC fallback after a PACE failure), `guard` (the caller guard in `guard/`, which turns a PACE, Chip or Active Authentication failure recorded in the session into an error; see [guard/README.md](../guard/README.md)) |
| JMRTD | `propagate` (the application lets the exception through), `catch-continue` (the application catches it and goes on reading, the pattern found in public JMRTD integrations) |
| emrtd-dotnet, dmrtd, passauf | `default` |
| NFCPassportReader | `default`, run by `.github/workflows/ios.yml`; `scripts/bootstrap-ios.sh` selects the release with `NFCPR_VERSION` |

## Connection to the chips

| Driver | Chip connection |
| --- | --- |
| gmrtd | The chip is an in-process `iso7816.Transceiver` (`internal/gmrtdrun`); the independent chip is reached over the vpcd socket through `simulator/vpcd_peer.go` |
| JMRTD, emrtd-dotnet, dmrtd, passauf | `cmd/chip-serve` or the independent chip, over the vpcd socket (each driver acts as the reader) |
| NFCPassportReader | A socket-backed tag in the iOS Simulator; `tools/chip_broker.py` on the macOS host connects each run to either chip |

## Driver rules

- **passauf** (`drivers/README.md`): a panic on a missing or short response is caught at the call boundary and
  counted as an error, as passauf's own application integration does; a call still running after 120 s is recorded
  as a hang (`"hang": true`), with no error and no status reaching the caller; the run line, JUnit and SARIF print
  its outcome with `(hang)`. The trace keeps the first 500
  exchanges and the library log the first 2,000 lines, with counts of what was dropped.
- **iOS patches** ([LIBRARIES.md](LIBRARIES.md#patches-to-third-party-code)): access-level changes only, so the test can set read
  options and call `startReading` without an NFC session.
- **dmrtd stubs** ([LIBRARIES.md](LIBRARIES.md#patches-to-third-party-code)): stand-ins for packages dmrtd declares but its reader code does not use;
  `scripts/bootstrap-dart.sh` checks this against the pinned dmrtd.

To add a library, see [Add a library](ADD-A-LIBRARY.md).
