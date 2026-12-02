# WebAuthn fault model: one fault per run, mapped to the relying-party steps

Source: W3C Web Authentication Level 3, W3C Recommendation of 25 August 2026 (https://www.w3.org/TR/webauthn-3/), section 7.1 "Registering a New Credential" and section 7.2 "Verifying an Authentication Assertion". Step numbers are the top-level steps of those sections (7.1 has 29, 7.2 has 25), counted in the published HTML of the Recommendation.

The fault peer is a deterministic software authenticator (`webauthn/authenticator.py`). It builds a registration response or an assertion response that is correct except for one injected fault, and writes a delivery report naming the fault and the SHA-256 of the response it produced. A driver passes that response to the library unchanged; the run's `fired` observation is true when the hash of what the driver passed equals the reported hash and the report names an injected fault.

| ID | Ceremony | Fault | Step | What the step requires |
| --- | --- | --- | --- | --- |
| R-TYPE | registration | `clientDataJSON.type` is `webauthn.get` | 7.1 step 7 | Verify that C.type is `webauthn.create` |
| R-CHAL | registration | challenge differs from the one the relying party issued | 7.1 step 8 | Verify that C.challenge equals the base64url encoding of the issued challenge |
| R-ORIG | registration | origin is not the relying party's origin | 7.1 step 9 | Verify that C.origin is an origin expected by the relying party |
| R-RPID | registration | `rpIdHash` is the hash of another RP ID | 7.1 step 14 | Verify that the rpIdHash in authData is the SHA-256 hash of the expected RP ID |
| R-UP | registration | UP and UV flags clear, while the relying party does not require user verification (so only the UP check can fail) | 7.1 step 15 | Unless mediation is conditional, verify that the UP bit is set |
| R-UV | registration | UV flag clear while the relying party requires user verification | 7.1 step 16 | If the relying party requires user verification, verify that the UV bit is set |
| R-BS | registration | BS flag set while BE is clear | 7.1 step 17 | If the BE bit is not set, verify that the BS bit is not set |
| R-ASIG | registration | packed self-attestation with an invalid attestation signature | 7.1 step 22 | Verify that attStmt is a correct attestation statement, conveying a valid attestation signature |
| R-UPUV | registration | UV flag set with the UP flag clear, while user verification is required (whether the library takes UV to imply UP) | 7.1 step 15 | Unless mediation is conditional, verify that the UP bit is set |
| R-ORIGPORT | registration | origin is the relying party's origin with a port added (`https://rp.hushprobe.test:8443`) | 7.1 step 9 | Verify that C.origin is an origin expected by the relying party; section 13.4.9: the relying party MUST NOT accept unexpected values of origin |
| R-XORIG | registration | `crossOrigin` is true and `topOrigin` is another origin, while the relying party expects no iframe | 7.1 steps 10 and 11 | If C.crossOrigin is true, verify that the relying party expects a credential created in a cross-origin iframe; if C.topOrigin is present, verify that the relying party expects that and that C.topOrigin is a page it expects to be framed within |
| R-NONESTMT | registration | `fmt` is `none` with a non-empty attestation statement (`alg` and `sig`) | 7.1 step 22 | Verify that attStmt is a correct attestation statement by the verification procedure of fmt; section 8.7 defines the none statement as an empty map |
| R-ALG | registration | the credential public key is ES256 while the relying party requested only RS256 | 7.1 step 20 | Verify that the alg of the credential public key matches one of the items in pkOptions.pubKeyCredParams |
| A-TYPE | authentication | `clientDataJSON.type` is `webauthn.create` | 7.2 step 10 | Verify that C.type is `webauthn.get` |
| A-CHAL | authentication | challenge differs | 7.2 step 11 | Verify that C.challenge equals the base64url encoding of the issued challenge |
| A-ORIG | authentication | origin differs | 7.2 step 12 | Verify that C.origin is an origin expected by the relying party |
| A-RPID | authentication | `rpIdHash` is the hash of another RP ID | 7.2 step 15 | Verify that the rpIdHash in authData is the SHA-256 hash of the expected RP ID |
| A-UP | authentication | UP and UV flags clear, while user verification is not required (so only the UP check can fail) | 7.2 step 16 | Verify that the UP bit is set |
| A-UV | authentication | UV flag clear while user verification is required | 7.2 step 17 | If user verification is required, verify that the UV bit is set |
| A-BS | authentication | BS flag set while BE is clear | 7.2 step 18 | If the BE bit is not set, verify that the BS bit is not set |
| A-SIG | authentication | assertion signature invalid | 7.2 step 21 | Verify that sig is a valid signature over authData and the client data hash |
| A-CNT | authentication | `signCount` lower than the stored count (both nonzero) | 7.2 step 22 | A count that does not increase "is a signal, but not proof, that the authenticator may be cloned"; whether to fail the ceremony is relying-party policy |
| A-UPUV | authentication | UV flag set with the UP flag clear, while user verification is required (whether the library takes UV to imply UP) | 7.2 step 16 | Verify that the UP bit is set |
| A-ORIGPORT | authentication | origin is the relying party's origin with a port added | 7.2 step 12 | Verify that C.origin is an origin expected by the relying party; section 13.4.9 as for R-ORIGPORT |
| A-XORIG | authentication | `crossOrigin` is true and `topOrigin` is another origin, while the relying party expects no iframe | 7.2 steps 13 and 14 | If C.crossOrigin is true, verify that the relying party expects use in a cross-origin iframe; if C.topOrigin is present, verify that the relying party expects that and that C.topOrigin is a page it expects to be framed within |
| A-UH | authentication | `userHandle` is another user's handle | 7.2 step 6 | If the user was identified before the ceremony and response.userHandle is present, verify that it equals the user handle of that account; if not, verify that the account it identifies holds a credential record whose id equals credential.rawId |
| A-CRED | authentication | the credential used is not in `allowCredentials` (the relying party allowed only another credential ID) | 7.2 step 5 | If pkOptions.allowCredentials is not empty, verify that credential.id identifies one of the credentials it lists |
| A-CNTEQ | authentication | `signCount` equal to the stored count (both nonzero) | 7.2 step 22 | A count less than or equal to the stored count "is a signal, but not proof, that the authenticator may be cloned"; whether to fail the ceremony is relying-party policy |

A second, independent peer (`webauthn/independent/authenticator.py`) writes the same cases with the same faults
and shares no code with the first: python-fido2 (Yubico, 2.2.1) builds the client data, the authenticator data, the
attestation object, the COSE key and the response JSON; the relying-party names differ; and the key, the credential
ID, the user handles and the challenges are drawn fresh on each run. `webauthn/independent/test_independent.py`
reads both peers' output back with cbor2 and cryptography and checks that every case differs from its control in
exactly the fault in this table. `hushprobe crosscheck webauthn` runs every library on both peers and fails on any
difference.

Positive controls: one correct registration and one correct authentication per library; nothing injected, outcome not applicable, and the ceremony must succeed.

Every step in the table except 7.2 step 22 is a mandatory check: a failure that the library does not turn into an error is a failure the caller can only learn about from a status field, or not at all. A-CNT and A-CNTEQ are the cases the specification leaves to policy; a library that reports them in a field without failing behaves as the specification allows, and the oracle still records what the caller is told.

Attestation trust (7.1 step 24) is not injected: whether an attestation is trusted depends on the relying party's trust anchors, which each library configures differently, so a fault there would measure configuration rather than failure reporting. This is stated as a limitation.
