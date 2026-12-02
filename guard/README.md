# guard: a caller-side check for gmrtd

`guard` is the caller-side mitigation that the HushProbe suites evaluate as the `<pin>-guard` arm of gmrtd. gmrtd's
`ReadDocument` can return a document without an error while its session records that a security step failed. The
guard turns such a recorded failure into an error that the caller cannot miss.

## What it enforces

`Require(session, mechanisms...)` returns an error that wraps `ErrRecordedFailure` when the session gmrtd returned
records a failure of any listed mechanism:

| Mechanism | Error when the session holds |
| --- | --- |
| `guard.PACE` | `PaceErr`, or `BacErr` when `PaceErr` is empty (the access-control step, whichever protocol ran) |
| `guard.CA` | `ChipAuthErr` |
| `guard.AA` | `ActiveAuthErr` |

A nil session is an error too. An unknown mechanism returns an error that does not wrap `ErrRecordedFailure`,
because it is a programming error, not a failure of the document.

## What it does not enforce

- **That a mechanism ran or succeeded.** The guard reads recorded errors only. When the chip does not offer Chip or
  Active Authentication, or the reader never attempted it, nothing is recorded and `Require` returns nil. A caller
  that needs a mechanism to have succeeded must also check that mechanism's result in the session, or use gmrtd's
  own `RequireAuthenticDocument` option (gmrtd v1.4.0 and later).
- **Document authenticity.** Passive Authentication (`PassiveAuthErr`) and the document checks (`DocumentVerifyErr`)
  are not inspected.
- **Failures gmrtd does not record.** The guard sees only the session fields above; anything gmrtd does not write
  there is invisible to it.
- **Other libraries.** It is written against gmrtd's `document.Session`. The same idea applies elsewhere, but the
  check has to be written against each library's own result type.

## How to use it

Call it after `ReadDocument` returns without an error, with the mechanisms your application relies on
(gmrtd v1.3.2 signature shown):

```go
docEx, _, err := r.ReadDocument(pass, atr, ats)
if err != nil {
	return err
}
if err := guard.Require(&docEx.Session, guard.PACE, guard.AA); err != nil {
	return err // errors.Is(err, guard.ErrRecordedFailure)
}
```

The package is one file with no dependency beyond gmrtd's `document` package, so it is easiest to copy into an
application. It is not published as a separate Go module: this repository's `go.mod` points gmrtd at the pinned
sources, and a `replace` directive does not carry over to modules that import it.

## Tests and evaluation

`go test ./guard/` covers every mechanism, a BAC error counted as an access-control failure, a mechanism not
listed being ignored, a nil session and an unknown mechanism. The suites run each gmrtd pin with and without the
guard (`cmd/gmrtd-read -guard`), so the effect of the guard on what reaches the caller is measured, not assumed.
