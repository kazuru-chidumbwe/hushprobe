# Third-party components

HushProbe is released under the MIT licence (`LICENSE`), except the files listed under "Files under another
licence". The libraries it tests and the tools it builds on are not part of this repository. The bootstrap scripts
fetch each one at the version or commit pinned below into `../_vendor`, next to the checkout, and the drivers build
against those copies. Licences were read from each project's repository or package registry on 1 December 2026.

## Files under another licence

| Files | Licence | Why |
| --- | --- | --- |
| `tools/vsmartcard/emrtd_card.py` | GPL-3.0-or-later | Builds on vsmartcard's card emulation (imports and subclasses its classes) |
| `tools/vsmartcard/vsmartcard-python3.patch` | GPL-3.0-or-later | Modifies vsmartcard source files |
| `drivers/ios/*.patch` | MIT | Modify NFCPassportReader (MIT) so that its tests can reach internal types |

The GPL text is in `LICENSES/GPL-3.0-or-later.txt`.

## The container image

The image `ghcr.io/kazuru-chidumbwe/hushprobe` is an aggregate of separately licensed programs: HushProbe under the
licences above, and the components listed below, each under its own licence. vsmartcard and OpenPACE are under
the GPL. The image is built from their source trees, fetched at the pinned commits, and keeps them under
`/workspace/_vendor`, so these components come with their complete source. OpenSSL, GnuTLS, Python and OpenJDK
are the Debian 13 packages, whose sources Debian publishes.

## Libraries under test (eMRTD readers)

| Component | Version or commit | Licence | Fetched by |
| --- | --- | --- | --- |
| [gmrtd](https://github.com/gmrtd/gmrtd) | v0.45.0 (8fea245), v1.1.3 (64bd6ab), v1.3.2 (b861835) | MIT | `scripts/bootstrap-vendor.sh` |
| [JMRTD](https://jmrtd.org) | 0.8.9 | LGPL | Maven (`drivers/jmrtd/pom.xml`) |
| [emrtd-dotnet](https://github.com/chamnan/emrtd-dotnet) | 0433b3a | MIT | `scripts/bootstrap-dotnet.sh` |
| [dmrtd](https://github.com/ZeroPass/dmrtd) | 3b6c091 | LGPL-3.0 or commercial (dual) | `scripts/bootstrap-dart.sh` |
| [NFCPassportReader](https://github.com/AndyQ/NFCPassportReader) | 2.3.3 (6e37f1a), 3.0.0 (8e1758e), 3.0.1 (e52a401) | MIT | `scripts/bootstrap-ios.sh` |
| [passauf](https://github.com/aveao/passauf) | v0.2.0 (48b7cc7), v0.2.1 (05098d8) | MIT | `scripts/bootstrap-passauf.sh` |

## Libraries under test (WebAuthn relying parties)

| Component | Version | Licence | Fetched by |
| --- | --- | --- | --- |
| [py_webauthn](https://github.com/duo-labs/py_webauthn) | 3.0.1 | BSD-3-Clause | pip (`webauthn/requirements.txt`, hashes pinned) |
| [SimpleWebAuthn](https://github.com/MasterKale/SimpleWebAuthn) (`@simplewebauthn/server`) | 14.0.3 | MIT | npm (`webauthn/drivers/node/package-lock.json`) |
| [go-webauthn](https://github.com/go-webauthn/webauthn) | v0.18.2 | BSD-3-Clause | Go modules (`webauthn/drivers/go/go.mod`) |
| [java-webauthn-server](https://github.com/Yubico/java-webauthn-server) | 2.10.0 | BSD-2-Clause | Maven (`webauthn/drivers/java/pom.xml`) |
| [webauthn4j](https://github.com/webauthn4j/webauthn4j) | 0.31.11 | Apache-2.0 | Maven (`webauthn/drivers/java/pom.xml`) |
| [fido2-net-lib](https://github.com/passwordless-lib/fido2-net-lib) (Fido2) | 4.2.0, 4.3.3 | MIT | NuGet (`webauthn/drivers/dotnet`, `webauthn/drivers/dotnet433`) |

## Libraries under test (TLS clients)

| Component | Version | Licence | Source |
| --- | --- | --- | --- |
| OpenSSL | 3.5 (Debian 13 package) | Apache-2.0 | system package |
| OpenSSL | 3.0.22 | Apache-2.0 | release tarball, checksum in `tls/VERSIONS.lock` (`tls/build.sh`) |
| GnuTLS | 3.8.9 (Debian 13 package) | LGPL-2.1-or-later | system package |
| [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) | 3.6.2, 3.6.8 (release archives, SHA-256 in `tls/VERSIONS.lock`) | Apache-2.0 OR GPL-2.0-or-later | `tls/build.sh` |
| Go `crypto/tls` | Go toolchain | BSD-3-Clause | toolchain |
| [rustls](https://github.com/rustls/rustls) | 0.23.46 | Apache-2.0 OR MIT OR ISC | crates.io (`tls/drivers/rust`) |
| Java JSSE | OpenJDK 21 | GPL-2.0 with Classpath Exception | toolchain |
| Node.js `tls` | Node.js 24.21.0 | MIT | `scripts/bootstrap-webauthn.sh` |
| .NET `SslStream` | .NET 10 | MIT | `scripts/bootstrap-dotnet.sh` |
| Python `ssl` | Python 3.13 (with OpenSSL) | PSF-2.0 | system |

## Fault peers and supporting tools

| Component | Version or commit | Licence | Fetched by |
| --- | --- | --- | --- |
| [vsmartcard](https://github.com/frankmorgner/vsmartcard) (virtualsmartcard) | 82bc5ad, plus `tools/vsmartcard/vsmartcard-python3.patch` | GPL-3.0-or-later | `scripts/bootstrap-vsmartcard.sh` |
| [OpenPACE](https://github.com/frankmorgner/openpace) | 7bc871a | GPL-3.0 | `scripts/bootstrap-vsmartcard.sh` |
| pycryptodomex | 3.23.0 | BSD and Public Domain (as listed on PyPI) | `scripts/bootstrap-vsmartcard.sh` |
| Bouncy Castle (`bcprov-jdk18on`) | 1.86 | MIT (bc-java LICENSE.html) | Maven (`drivers/jmrtd/pom.xml`) |
| [tripledes_nullsafety](https://pub.dev/packages/tripledes_nullsafety) | 1.0.3 | BSD-3-Clause | `scripts/bootstrap-dart.sh` |
| Dart SDK | 3.13.5 | BSD-3-Clause | `scripts/bootstrap-dart.sh` |
| [python-fido2](https://github.com/Yubico/python-fido2) (`fido2`) | 2.2.1 | BSD-2-Clause (its HID modules Apache-2.0 and its public suffix list MPL-2.0, which the peer does not use) | pip (`webauthn/requirements.txt`, hashes pinned) |

## Container image

The container image (`ghcr.io/kazuru-chidumbwe/hushprobe`) contains built copies of the components above. To meet
the GPL and LGPL terms, the image also keeps the fetched source trees of vsmartcard, OpenPACE, JMRTD and dmrtd at
the pinned commits, under `/opt/hushprobe/_vendor`, and this file.
