# Libraries under test

Every library HushProbe drives, the version it is pinned at, and the interface its driver calls. The pins are
fetched by the bootstrap scripts (`hushprobe doctor --fix`); [THIRD-PARTY.md](../THIRD-PARTY.md) lists each
fetched component with its licence.

## Supported libraries

**eMRTD readers** (`drivers/`, `cmd/gmrtd-read`):

| Library | Language | Pinned at | Driven through |
| --- | --- | --- | --- |
| [gmrtd](https://github.com/gmrtd/gmrtd) | Go | v0.45.0 (8fea245), v1.1.3 (64bd6ab), v1.3.2 (b861835) | `reader.ReadDocument`: default, opt-in BAC fallback, and with the caller guard in `guard/` ([guard/README.md](../guard/README.md)) |
| [JMRTD](https://jmrtd.org) | Java | 0.8.9 | `PassportService`, with two caller patterns: propagate, and catch-and-continue |
| [emrtd-dotnet](https://github.com/chamnan/emrtd-dotnet) | C# | 0433b3a | `DocumentReader.Read` |
| [dmrtd](https://github.com/ZeroPass/dmrtd) | Dart | 3b6c091 | `Passport.startSessionPACE` / `startSession`, `activeAuthenticate` |
| [NFCPassportReader](https://github.com/AndyQ/NFCPassportReader) | Swift (iOS) | 2.3.3 (6e37f1a) | `PassportReader.startReading`, in the iOS Simulator |
| [passauf](https://github.com/aveao/passauf) | Rust | v0.2.0 (48b7cc7); v0.2.1 as a second build (`HUSHPROBE_PASSAUF_DRIVER=drivers/rust-v0.2.1`) | `read_document` through `CallbackSmartcard` |

All three gmrtd versions, and v1.11.4 for the trusted-chip tests, build from one source tree (`internal/gmrtdcompat`, build tags and `gomod/`).

**WebAuthn relying parties** (`webauthn/drivers/`): py_webauthn 3.0.1, `@simplewebauthn/server` 14.0.3,
go-webauthn v0.18.2, java-webauthn-server 2.10.0, webauthn4j 0.31.11 (strict and non-strict manager) and
fido2-net-lib 4.2.0 and 4.3.3 (arm `fido2-net-lib@4.3.3`, the same driver built against the later release). The
fault peer is a software authenticator (`webauthn/authenticator.py`) that violates one
verification step per case ([fault list](../webauthn/FAULTS.md)).

**TLS clients** (`tls/drivers/`): nine client libraries in 26 caller configurations (`tls/arms.json`), in C, C#,
Go, Java, Node.js, Python and Rust. The fault peer is a Go server (`tls/`) with 17 certificate and handshake faults
and two positive controls ([design](../tls/DESIGN.md)).

## iOS

NFCPassportReader runs in the iOS Simulator under XCTest with a socket-backed tag (`drivers/ios/`). The Simulator
has no NFC, so `tools/chip_broker.py` on the macOS host connects each run to either chip.
`.github/workflows/ios.yml` builds everything, runs `suites/ios.json`, and verifies it with the same manifest check
as Linux.

## Patches to third-party code

Kept small and listed so their effect can be checked.

| Patch | What it changes | Why it cannot change the measured behaviour |
| --- | --- | --- |
| `drivers/ios/nfcpassportreader-test-visibility.patch` | Eight `private var` properties of `PassportReader` become internal | Access level only, so the test can set read options and call `startReading` without an NFC session |
| `drivers/ios/nfcpassportreader-test-visibility-3.0.0.patch`, `-3.0.1.patch` | The same access change for 3.0.0 and 3.0.1 | As above |
| `drivers/ios/nfcpr-optin-4b0d6f6.patch` | The opt-ins proposed upstream in NFCPassportReader #285, on top of 3.0.1 | Applied only when `scripts/bootstrap-ios.sh` runs with `NFCPR_VERSION=3.0.1-optin`, to try the proposal; the default build runs the released code |
| `drivers/dart/` stubs | Stand-ins for `flutter_nfc_kit`, `expandable` and `diffie_hellman` | dmrtd declares them but its reader code does not use them; `scripts/bootstrap-dart.sh` checks these import facts against the pinned dmrtd. No dmrtd code is changed |
| `tools/vsmartcard/vsmartcard-python3.patch` | Four str/bytes fixes in vsmartcard | Affects the independent chip only, not a library under test |
