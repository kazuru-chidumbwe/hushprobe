# Maintenance: pins, newer releases and baselines

HushProbe's outcomes are only comparable when every library and toolchain is fixed. This page lists where each pin
is set, how a newer release of a library is added, and when a recorded baseline may change.

## Where each pin is set

| Component | Pinned at | Set in | Checked by |
| --- | --- | --- | --- |
| gmrtd | three measured commits: v0.45.0 (8fea245), v1.1.3 (64bd6ab), v1.3.2 (b861835); v1.11.4 (8d2dc5e) for the trusted-chip tests | `scripts/gmrtd-pin.sh`; `gomod/gmrtd-*.mod` for every pin but 64bd6ab | `make verify-gmrtd-pin` (`scripts/verify_gmrtd_pin.sh`); `make test-go` builds and tests against all four |
| JMRTD | 0.8.9 from Maven Central | `drivers/jmrtd/pom.xml` | SHA-256 at the image build (Dockerfile) |
| emrtd-dotnet, .NET SDK | commit 0433b3a, SDK 10.0.401 | `scripts/bootstrap-dotnet.sh` | the bootstrap script |
| dmrtd, Dart SDK | commit 3b6c091, Dart 3.13.5 | `scripts/bootstrap-dart.sh` | the bootstrap script, which also checks the stub imports ([LIBRARIES.md](LIBRARIES.md#patches-to-third-party-code)) |
| passauf | v0.2.0 (48b7cc7) and v0.2.1 (05098d8) | `scripts/bootstrap-passauf.sh`; `drivers/rust*/Cargo.lock` | the bootstrap script |
| NFCPassportReader | 2.3.3 by default; 3.0.0, 3.0.1 and 3.0.1-optin selectable with `NFCPR_VERSION` | `scripts/bootstrap-ios.sh` | the bootstrap script; `.github/workflows/ios.yml` |
| OpenPACE, vsmartcard (independent chip) | commits 7bc871a and 82bc5ad | `scripts/bootstrap-vsmartcard.sh` | the bootstrap script |
| WebAuthn relying parties | versions in [LIBRARIES.md](LIBRARIES.md#supported-libraries) | `webauthn/requirements.txt` and the lock files under `webauthn/drivers/` | the WebAuthn baseline in the image job |
| TLS clients | versions in [tls/DESIGN.md](../tls/DESIGN.md) | Mbed TLS tarballs by SHA-256 in `tls/VERSIONS.lock`; OpenSSL, GnuTLS, OpenJDK and Python from the Debian 13 image; the Go, Rust and .NET drivers' module and lock files | the TLS baseline in the image job |
| Toolchains | Go and Rust versions, Go by SHA-256 | `Dockerfile` (`ARG`), the `setup-*` steps of `.github/workflows/` | the image build; every run record names the toolchain versions |

`hushprobe doctor` reports any toolchain or pinned source that is missing, and `hushprobe doctor --fix` runs the
bootstrap scripts, which fetch each source at its pin.

## Adding a newer release of a library

A newer release is added next to the existing pin, not in place of it, so a change of reporting between releases
stays visible. gmrtd runs at three pins, passauf at two, and NFCPassportReader can be built at four versions.

1. Pin the release by commit or by release and checksum, in the file the table above names.
2. Build the driver against it. For gmrtd, add a `gomod/` file and a build tag; for other libraries, a second
   driver build as for passauf v0.2.1 ([ADD-A-LIBRARY.md](ADD-A-LIBRARY.md)).
3. Derive the expected outcome of every case from the library's source at that release, with the reason, as for the
   existing pins (`suites/generate_suites.py`, [webauthn/STATUS-SIGNALS.md](../webauthn/STATUS-SIGNALS.md)).
4. Regenerate the suites (`python suites/generate_suites.py`), run them, and read every case whose outcome differs
   from its expectation in the library's source before anything is recorded.
5. Update [LIBRARIES.md](LIBRARIES.md), [THIRD-PARTY.md](../THIRD-PARTY.md) and the CHANGELOG.

To see what a newer release changed, record a baseline on the older arm and run the newer one against it with
`--expect`. A WebAuthn arm `library@release` and a TLS arm whose name differs only in the release
(`mbedtls362-nohost`, `mbedtls368-nohost`) take the older arm's expectations, and each case that changed is printed
as `DIFFERS`.

## When a baseline may change

In every domain the expectations are the `expect_outcome` fields of the suite entries, each with the reason
found in the library's source (`suites/webauthn.json`, `suites/tls.json` and the eMRTD suites). The image job in
`.github/workflows/ci.yml` runs the WebAuthn and TLS suites on every push and pull request, and fails on any
difference.

- A plain baseline of a user's own runs is recorded from the container image with `--record-expectations`, which
  refuses a run with no records, an error, or an invalid or failed run ([CLI-REFERENCE.md](CLI-REFERENCE.md)).
- A baseline changes only in a commit of its own. The commit message or its pull request lists every changed
  (arm, case) pair with the old and the new outcome, and the reason found in the library's source or release notes.
- A changed outcome without such a reason is treated as a harness fault until it is explained: the run is repeated
  from a clean image before the baseline is touched.
- A change of the oracle itself (`hushprobe/oracle.py`, the shared vectors in `testdata/`) is a release of its own
  and is named in the CHANGELOG.

## Dependencies and supply chain

- **Vulnerability checks.** The `vulnerabilities` job in `.github/workflows/ci.yml` runs govulncheck on every Go
  module, with gmrtd at each of its three pins, and pip-audit on `webauthn/requirements.txt`,
  `classifier/requirements-verify.txt` and the package itself. govulncheck fails a run only for a vulnerability the
  code calls; a finding is fixed by updating the dependency or the toolchain pin, never by an exception list.
- **Dependabot** (`.github/dependabot.yml`) proposes monthly updates of the harness's own dependencies: GitHub
  Actions, the base image, the fault peers and the drivers' supporting packages. It ignores the libraries under
  test, which change only as described in [Adding a newer release](#adding-a-newer-release-of-a-library). An update
  that touches a fault peer or a driver is merged only after the image job's WebAuthn and TLS baselines pass.
- **Image.** The base image is pinned by digest in the `Dockerfile`, and the Go toolchain by version and SHA-256.
  The image job writes an SPDX SBOM of the image with a provenance attestation, and on a version tag publishes the
  image with a provenance attestation
  (`gh attestation verify oci://ghcr.io/kazuru-chidumbwe/hushprobe:VERSION --repo kazuru-chidumbwe/hushprobe`).
  The SBOM is larger than the 16 MiB that an attestation may carry, so it is attached to the GitHub release
  instead (`gh attestation verify hushprobe-sbom.spdx.json --repo kazuru-chidumbwe/hushprobe`).
- **Lint.** The `lint` job runs ruff with the rules set in `pyproject.toml` and gofmt.

## Supported environments

What CI runs is what is supported: the `unit`, `go` and `emrtd` jobs on Linux for every push and pull request, the
container image job on version tags and manual dispatch, and the NFCPassportReader job in the iOS Simulator on a
macOS runner (`.github/workflows/ios.yml`). From a clone, Python 3.10 or later is required (`pyproject.toml`).

Questions and defects go to the issue tracker; security reports follow [SECURITY.md](../SECURITY.md).
