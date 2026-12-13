# Delivery evidence: what `fired` proves and what it does not

`fired` is the one observation that comes from the peer, not from the library. It decides whether a run is
classified at all: a run whose failure was not delivered is `not_applicable`, never `surfaced`, `status_only` or
`silent`. Each peer therefore writes a delivery report, and `fired` is read from that report, never assumed from
the configuration. This page states, per peer, the exact condition behind `fired`, what it establishes, and what
it leaves to the other four observations or to other checks. `hushprobe explain` prints the delivery evidence of
every record.

## eMRTD: harness chip (`simulator/`, `cmd/chip-serve`)

`chip-serve` writes `{"fault_delivered": {...}, "after_fault": {...}, "sessions": N}` per mechanism
(`FaultDelivered` and `AfterFault` in `simulator/document_chip.go`). The fault fires once per run: a reset starts a
new chip session that keeps the fault state. Any later command of the faulted mechanism is answered 6985 and
counted in `after_fault` (a protected one whose secure messaging does not verify is answered 6988 and counted the
same way), and `fault_delivered` is then false, so the run is `not_applicable` and reported apart.

- **PACE:** true once the chip has answered the targeted command with the injected failure, MSE:Set AT (P1P2 C1A4)
  or the first General Authenticate depending on the profile (`PaceBacTransceiver` in
  `simulator/pace_bac_transceiver.go`), and no PACE command followed. The failure is the configured status word, or
  a channel fault: an empty frame (`no_response`), no answer at all (`timeout`), or the connection closed
  (`transport_abort`).
- **Chip Authentication:** true when a status word is configured, the library has sent the Chip Authentication
  MSE:Set AT, and it sent no second one.
- **Active Authentication:** true when a status word or a wrong signature is configured, the library has sent
  INTERNAL AUTHENTICATE, and it sent no second one. The wrong signature needs the trusted chip, which holds an
  Active Authentication key.

**Proves:** the library issued the command of the targeted step, and the chip answered it with the injected
failure.

**Does not prove:** that the library parsed or acted on the answer (that is `failed`, `succeeded` and the two
caller observations). The channel faults are abstractions at the command boundary, not radio timing. The harness
chip fails General Authenticate only at its first call; failures at steps 2 to 4 need real PACE and run on the
independent chip.

## eMRTD: independent chip (`tools/vsmartcard/emrtd_card.py`)

The card writes the same report (`Report.mark`) as soon as it sends an injected failure: a status word or channel
fault at MSE:Set AT or at the targeted General Authenticate step, a changed step 4 response body (`ga4_body`), or
an Active Authentication or Chip Authentication rejection. The fault fires once per card process, so a reset does
not re-arm it. A later command of the faulted mechanism reaches the card's own implementation and is counted in
`after_fault` (`Report.note_after`); a protected Chip or Active Authentication command that fails the secure
messaging check is counted as well (`install_after_fault`). Either makes `fault_delivered` false; when the first such command resends the
failed one and the card answers 9000, the report also says `recovered_by_resend`. With `observe_refusals`, the card's own refusals (a
status word other than 9000 or 61XX to PACE General Authenticate, BAC EXTERNAL AUTHENTICATE or INTERNAL
AUTHENTICATE) are recorded the same way, so a wrong-key case is classified like an injected one.

**Proves:** the card chose to answer the targeted command with the failure. PACE itself is real (OpenPACE), so a
failure at a later General Authenticate step is delivered inside a genuine key agreement.

**Does not prove:** the same limits as the harness chip. The report is written before the answer leaves the card,
so a transport error after that point would still read as delivered; such a run shows as an error or an empty
exchange in the trace, which `hushprobe explain` prints.

**Cross-check:** the two chips share no code. `hushprobe crosscheck` runs the same failure at the same step on both
and fails on any difference, so a defect in either chip's delivery shows as a disagreement, not as a library
outcome. A library may stop before the targeted command on one chip, so a pair that is `not_applicable` on one side
only is listed, not failed; but each step needs at least one pair delivered on both chips, so a chip whose delivery
stops working fails the check.

## WebAuthn: software authenticator (`webauthn/authenticator.py`, `webauthn/run.py`)

For each case the authenticator writes the response and a `report.json` naming the fault, whether one was
injected, and the SHA-256 of the response bytes. Each relying-party driver records the SHA-256 of the bytes it
passed to the library (`passed_sha256`). `fired` is true only when a fault was injected and the two hashes are
equal.

**Proves:** the library's verification call received exactly the response the peer built, byte for byte, with the
fault in it.

**Does not prove:** that the library evaluated the violated rule. That is read from what the call returned
(`returned_error`) and from result fields that report the specific check (`status_signal`, listed per library in
`webauthn/STATUS-SIGNALS.md`). Cases without a fault show that the unchanged response verifies.

**Cross-check:** a second authenticator (`webauthn/independent/authenticator.py`, `run.py --peer independent`)
builds every response with python-fido2 instead of the harness peer's own encoding, with other names, fresh keys
and fresh challenges, and writes the same delivery report. `hushprobe crosscheck webauthn` runs every library on
both and fails on any difference, on a fault case that did not fire on either peer (a driver passes the whole
response, so a fault case that did not fire was not delivered), and on a control that a library accepts from one
peer and refuses from the other.

## TLS: fault server (`tls/peer`, `tls/run.py`)

The server accepts one connection and writes a report with the SHA-256 of each certificate it sent, the bytes
written after the certificate was selected, whether the client asked for a status staple, and how many signatures
it made (`tls/DESIGN.md`). `fired` is true when the certificate was selected and at least the length of the DER
chain was written after selection, so the Certificate message left the server. For `T-REV` the staple must also
have been sent, which needs a client that asked for it; for `T-CV` the CertificateVerify must have been made with
the wrong key. The positive controls (`P-OK`, `P-WILD`) never fire.

**Proves:** the faulty chain, staple or signature left the server on the connection the client opened.

**Does not prove:** that the client read it before deciding (a client may abort for another reason; that shows in
`returned_error` and in the server's handshake error). A `T-REV` run whose client never asks for a staple is
`not_applicable`, because no client is obliged to ask.

## TLS: independent server (`tls/independent`, `tls/run.py --peer independent`)

The certificates are made by the OpenSSL command line and served through Python's `ssl` module, so this peer shares
no code with the Go peer. OpenSSL's message callback hands the server every handshake message it writes; the
Certificate message is parsed (TLS 1.2 and TLS 1.3 layouts) and its certificates are hashed. `fired` is true only
when they are, byte for byte, the case's chain. The positive controls never fire. `T-CV` and `T-REV` are not served.

**Proves:** the client was sent exactly the faulty chain, read from the message itself rather than from a byte
count.

**Does not prove:** the same as the Go peer: that the client read the chain before it decided.

**Cross-check:** `hushprobe crosscheck tls` runs every arm on the 17 cases both TLS peers serve and fails on any
difference, so a defect in either peer's certificates or delivery shows as a disagreement, not as a library outcome.
A fault case that did not fire on a peer also fails it, even when both peers agree, so a peer whose delivery
evidence stops working cannot pass the check; and a control must be accepted, or refused, by a client on both
peers alike.

## Limits shared by every peer

- Every peer is emulated. A real chip, server or authenticator may answer differently around the injected step;
  the delivery report covers only what the peer did.
- `fired` covers one injected failure per run, delivered once. A run in which the library sent the faulted
  command again is not counted as delivered (`after_fault`). The rest of the exchange is built to be valid, and
  the positive and no-injection controls in the suites check that it is.
- A delivery report that is missing or cannot be read never counts as a pass. TLS records it as `run_error`, and
  the WebAuthn runner stops; both are harness errors. The eMRTD drivers read it as "not delivered", so the run is
  `not_applicable` (every eMRTD driver, including a report that was cut short): a fault case whose expectation
  needs delivery then fails its suite, JUnit reports the run as
  skipped, and `hushprobe validate` flags any record whose trace shows the targeted command answered with the
  injected status word while `fired` is false.
