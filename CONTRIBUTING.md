# Contributing to HushProbe

Thank you for helping. Issues and pull requests are welcome on GitHub.

## Before you open a pull request

```bash
make venv
.venv/bin/hushprobe doctor          # toolchains and pinned sources
make test                           # oracle vectors in five languages, Go and Python tests
.venv/bin/hushprobe run smoke       # one case per eMRTD arm
.venv/bin/hushprobe crosscheck      # the two eMRTD fault peers must agree
```

The container gives the same environment: `docker build -t hushprobe .`, then `docker run --rm hushprobe make test`.
CI runs these checks on every push and pull request.

## Adding a library or a domain

Read [docs/ADD-A-LIBRARY.md](docs/ADD-A-LIBRARY.md) or [docs/ADD-A-DOMAIN.md](docs/ADD-A-DOMAIN.md). A new driver
implements the oracle in its language and passes `testdata/observability-vectors.json`; its expected outcomes are
written in `suites/generate_suites.py` from the library's source, with the reason as a comment, before the first run.
An outcome that later differs is investigated, not absorbed by changing the expectation.

## Changes to the oracle

`classifier/observability.py` and its four other implementations must stay equivalent. Change all five together,
extend the shared vectors, and run `make test`.

## Defects in the libraries under test

If HushProbe shows that a library does not report a failure to its caller, report it to that library's maintainers
first, through their own channels, and give them time to respond before describing it in public. See
[SECURITY.md](SECURITY.md).

## Style

Commits: short, plain messages in the imperative or as a statement of what changed. Code: the formatter of each
language (`gofmt`, the Python style of the surrounding code). Documentation: plain English, short sentences.

## Conduct

This project follows the [code of conduct](CODE_OF_CONDUCT.md).
