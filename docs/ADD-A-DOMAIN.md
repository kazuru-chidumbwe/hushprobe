# Add a domain

HushProbe's oracle does not know about passports, WebAuthn or TLS. It needs five observations per case, and a
domain is whatever produces them: a peer that fails one step, drivers that call the libraries, and a runner that
turns what came back into observations. WebAuthn (`webauthn/`) and TLS (`tls/`) were added this way, on top of
the eMRTD harness, without changing the oracle, and they are the worked examples below.

## 1. Choose the steps and the faults

List the security steps a library performs for its caller, and for each step the faults that must make it fail,
with the clause of the specification that requires the check. Each fault becomes one case with an ID.

- WebAuthn: `webauthn/FAULTS.md` lists each case with its ceremony (registration `R-`, authentication `A-`), the
  fault, the verification step it violates, and what that step requires.
- TLS: `tls/DESIGN.md` lists 17 faults (`T-` cases, for example `T-SIG`, leaf signature altered, RFC 5280 6.1.3
  (a)(1); `T-HOST`, leaf names another host, RFC 9525 6.3 and 6.6) and two positive controls (`P-OK`, `P-WILD`)
  in which nothing is injected.

Include positive controls: a case with no fault must succeed on every arm, or the arm is broken.

## 2. Build a peer that proves delivery

The peer plays the other side of the protocol and fails exactly one step per case. It must also write a delivery
report, because `fired` is decided from evidence that the fault reached the library, never assumed. A case whose
fault was not delivered is `not_applicable` and is never counted as `surfaced`, `status_only` or `silent`.

| Domain | Peer | Delivery evidence |
| --- | --- | --- |
| WebAuthn | `webauthn/authenticator.py` writes one directory per case with the response and a report: `case`, `ceremony`, `fault`, `injected`, `response_sha256` | `fired` = a fault was injected, and the driver passed the library exactly the bytes the peer reported (the driver's `passed_sha256` equals `response_sha256`) |
| TLS | `tls/peer/` (Go) serves one case per connection and writes a report with what it sent | `fired` = the faulty certificate was selected and every chain byte was sent after it; `T-CV` also needs a CertificateVerify signed by the wrong key, and `T-REV` a stapled revocation response; the positive controls never fire |

Keep the peer independent of the libraries under test, and record its own hash or version in the report, so a
record can name the peer that produced it.

## 3. Write one driver per library

A driver calls the library through the API an application would use, with the caller's options of its arm, and
prints one JSON line with what the library returned. It does not classify.

| Domain | Registry | A driver prints |
| --- | --- | --- |
| WebAuthn | `webauthn/drivers.json`: relying-party name to command line, with `{ROOT}` and `{VENDOR}` placeholders | `returned_error`, the result's `fields`, and `passed_sha256` |
| TLS | `tls/arms.json`: arm name to command line; an arm is a library plus a caller choice (for example `openssl-strict` and `openssl-nohost`) | `returned_error`, `status_signal`, `handshake_done` |

## 4. Declare the status signals

`status_only` needs to know which returned field reports which failure. Declare it per library, from the library's
documentation or source, before running:

- WebAuthn: `STATUS_FIELDS` in `webauthn/run.py` maps each library to (field, value that means failure, the
  faults it reports). For example, py_webauthn reports user verification through `user_verified`, and go-webauthn
  reports a counter problem through `clone_warning`. `webauthn/STATUS-SIGNALS.md` gives the reason for each entry.
- TLS: the driver reports `status_signal` itself, from the verification result the arm's caller reads (for
  example `SSL_get_verify_result` in `openssl-none`), and the runner counts it only when the handshake completed.

## 5. Write the runner

The runner generates or loads the cases, runs every driver on every case, and derives the five observations from
the driver's line and the peer's report. WebAuthn's `observe()` in `webauthn/run.py`:

```python
fired = bool(report["injected"]) and rec.get("passed_sha256") == report["response_sha256"]
# status_signal / succeeded: a declared field reports the violated check as failed / as passed
return {"fired": fired, "failed": rec["returned_error"] or status, "succeeded": succeeded and not status,
        "returned_error": rec["returned_error"], "status_signal": status}
```

It then classifies with the shared oracle (`classifier/observability.py`) and writes one line per case to
`<out>/results.jsonl`, with the observations, the outcome, the driver's record, the peer's report and provenance.
Accept `--out`, a filter for libraries or arms, and a filter for cases, as `webauthn/run.py` (`--only`, `--case`)
and `tls/run.py` (`--arms`, `--cases`) do.

## 6. Connect it to the hushprobe command

- `hushprobe/cli.py`: add the domain name to `DOMAINS`, so `hushprobe run <domain>` reaches it.
- `hushprobe/runner.py`: add a branch to `run_domain()` that calls the runner with `--out` and the filters.
- `hushprobe/records.py`: teach `load()` to recognise the domain's `results.jsonl` (TLS is told apart from WebAuthn
  by its `RUN.json`), and add a branch to `from_result_row()` that maps a row to a `CaseRecord`: case, library, arm,
  fault, observations, outcome, the returned fields, and the delivery report. `explain`, `replay`, `report` and
  `--expect` then work for the domain without further change.
- `schemas/`: add `<domain>-result-v1.json` for a row and `<domain>-run-v1.json` for `RUN.json`, and register them
  in `classifier/schema_validate.py`. Write the harness commit with `classifier.provenance._git_head`, which reads
  `HUSHPROBE_COMMIT` in the image. Keep the observations in a function `observe()` in the runner, and keep the
  peer's delivery report in each row: `hushprobe/validate.py` calls `observe()` on every row to check the stored
  observations.
- `hushprobe/doctor.py`: add a `Component` that checks the peer and the drivers are built, with the script that
  builds them (WebAuthn: `scripts/bootstrap-webauthn.sh`; TLS: `tls/build.sh`).
- `Dockerfile`: build the peer and the drivers into the image, and list every fetched library in `THIRD-PARTY.md`.

## 7. Check it

```bash
.venv/bin/hushprobe doctor --component <domain>
.venv/bin/hushprobe run <domain>                         # positive controls succeed on every arm
.venv/bin/hushprobe explain logs/<run> --case <case>
.venv/bin/hushprobe run <domain> --record-expectations baseline-<domain>.json
```

Before relying on the outcomes, check three things on the records: every positive control succeeded on every arm;
every fault case fired (a `not_applicable` result points to a peer or driver defect); and each `status_only` result
names the declared field in its returned fields. A baseline recorded afterwards turns the domain into a regression
test for later library releases.
