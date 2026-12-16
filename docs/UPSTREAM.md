# Defects reported upstream

Every defect found with HushProbe was reported to the library's maintainers first. Status on 16 December 2026.
Fixes that have landed:

| Project | Report | Fix |
| --- | --- | --- |
| gmrtd | PACE advertised but unsupported, no BAC fallback | [#523](https://github.com/gmrtd/gmrtd/pull/523), merged, released in 1.4.0 |
| gmrtd | ECDH shared secret not encoded at field size | [#524](https://github.com/gmrtd/gmrtd/pull/524), merged, released in 1.4.0 |
| gmrtd | No way to fail a read when Chip or Active Authentication fails ([#525](https://github.com/gmrtd/gmrtd/issues/525)) | `RequireAuthenticDocument` option ([#537](https://github.com/gmrtd/gmrtd/pull/537)), v1.4.0 |
| gmrtd | `ReadDocument` returns no error when BAC fails ([#572](https://github.com/gmrtd/gmrtd/issues/572)) | [#582](https://github.com/gmrtd/gmrtd/pull/582), merged, v1.10.0 |
| JMRTD | Active Authentication rejection reported as success; PACE step 4 failure (SourceForge bugs 90 and 91) | Fixed in 0.8.10 |
| vsmartcard | Secure messaging send sequence counter MACed at variable length ([#341](https://github.com/frankmorgner/vsmartcard/issues/341)) | [#344](https://github.com/frankmorgner/vsmartcard/pull/344), merged |
| vsmartcard | Responses omit the protected status word DO'99' ([#342](https://github.com/frankmorgner/vsmartcard/issues/342)) | [#343](https://github.com/frankmorgner/vsmartcard/pull/343), merged |
| passauf | 6CXX status word retried without a limit ([#16](https://github.com/aveao/passauf/issues/16)); short response panics ([#17](https://github.com/aveao/passauf/issues/17)) | Fixed in v0.2.1 |
| passauf | Errors give a status word only as hex ([#18](https://github.com/aveao/passauf/pull/18)); a failed PACE falls back to BAC with nothing in the result for the caller ([#19](https://github.com/aveao/passauf/pull/19)) | Merged, released in v0.3.0 (`DocumentRead.warnings`, `ReadOptions::require_pace`) |
| NFCPassportReader | `TagReader.send()` checks success and error the wrong way round (third-party [#272](https://github.com/AndyQ/NFCPassportReader/pull/272), confirmed with HushProbe) | Applied by the maintainer, 3.0.0 |
| fido2-net-lib | WebAuthn Level 3 cross-origin and backup-state checks ([#689](https://github.com/passwordless-lib/fido2-net-lib/issues/689)) | [#690](https://github.com/passwordless-lib/fido2-net-lib/pull/690), merged, released in 4.3.0 |
| SimpleWebAuthn | Registration accepts an unexpected cross-origin response (discussion [#815](https://github.com/MasterKale/SimpleWebAuthn/discussions/815)) | Fixed in v14.2.0 through [#825](https://github.com/MasterKale/SimpleWebAuthn/issues/825), opened by another team |

Open: dmrtd [#51](https://github.com/ZeroPass/dmrtd/issues/51) and [#52](https://github.com/ZeroPass/dmrtd/issues/52)
(fixes proposed in [#54](https://github.com/ZeroPass/dmrtd/pull/54) and, by another contributor,
[#53](https://github.com/ZeroPass/dmrtd/pull/53)), emrtd-dotnet
[#3](https://github.com/chamnan/emrtd-dotnet/issues/3) (fix proposed in [#4](https://github.com/chamnan/emrtd-dotnet/pull/4)), NFCPassportReader [#285](https://github.com/AndyQ/NFCPassportReader/pull/285)
(opt-ins to fail a read on Chip or Active Authentication failure; `NFCPR_VERSION=3.0.1-optin` builds it),
py_webauthn [#289](https://github.com/duo-labs/py_webauthn/issues/289) and [#294](https://github.com/duo-labs/py_webauthn/issues/294), java-webauthn-server
[#526](https://github.com/Yubico/java-webauthn-server/issues/526) (third-party fix proposed in
[#538](https://github.com/Yubico/java-webauthn-server/pull/538)), a comment on GnuTLS
[#808](https://gitlab.com/gnutls/gnutls/-/issues/808), and, for a reader application, passport-reader
[#104](https://github.com/tananaev/passport-reader/issues/104) (a failed PACE is only logged).

The author's own change [#446](https://github.com/gmrtd/gmrtd/pull/446) (released in 1.1.3) made gmrtd fail closed on a
PACE error unless the caller opts in to the BAC fallback.
