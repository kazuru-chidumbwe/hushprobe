"""hushprobe: one command for the harness.

  hushprobe doctor [--fix] [--suite NAME]   check toolchains and pinned sources; --fix runs the bootstraps
  hushprobe list suites|drivers|faults      what can be run
  hushprobe list coverage SUITE             how much of the fault catalogue a suite covers
  hushprobe run SUITE [options]             run a suite (eMRTD, webauthn or tls; by name or manifest path)
  hushprobe explain RECORD|LOGDIR           why each run got its outcome
  hushprobe replay RECORD                   rerun one case from its record and compare
  hushprobe crosscheck [tls] [--all]        two independent fault peers must agree (self-check)
  hushprobe report LOGDIR --junit F --sarif F
  hushprobe validate RECORD|LOGDIR          check records and manifests without running anything
  hushprobe generate --cells PATTERN [--arms PATTERN] --suite-id ID --out FILE
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from hushprobe import __version__, catalogue, crosscheck, doctor, explain, records, replay, report, runner
from hushprobe.paths import ROOT

DOMAINS = ("webauthn", "tls")


def _line(r: records.CaseRecord) -> str:
    mark = {True: "ok      ", False: "DIFFERS ", None: "        "}[r.as_expected]
    exp = f"(expected {' or '.join(r.expected)})" if r.expected else ""
    secs = f"{r.seconds:6.2f}s" if r.seconds is not None else "       "
    return f"{mark}{r.library:13} {r.arm:24} {r.case:34} {r.shown:15} {secs} {exp}"


def _log_dir(name: str, given: str | None) -> Path:
    if given:
        return Path(given)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return ROOT / "logs" / f"{name}-{ts}"


def cmd_doctor(a) -> int:
    only = None
    if a.suite:
        only = doctor.needed_for_suite(catalogue.load_suite(a.suite))
    elif a.component:
        only = a.component
    results = doctor.diagnose(only)
    ok = doctor.report(results)
    if not ok and a.fix:
        doctor.fix(results)
        ok = doctor.report(doctor.diagnose(only))
    print("doctor: " + ("everything needed is ready" if ok else "some components are missing (see fix lines above)"))
    return 0 if ok else 1


def cmd_list(a) -> int:
    if a.what == "suites":
        for s in catalogue.suites():
            arms = {catalogue.arm_of(e) for e in s["entries"]}
            print(f"{s['suite_id']:20} {len(s['entries']):4} runs  {len(arms):3} arms   {s.get('description', '')}")
    elif a.what == "drivers":
        arms = {}
        for s in catalogue.suites():
            if s.get("domain", "emrtd") != "emrtd":
                continue
            for e in s["entries"]:
                arms[catalogue.arm_of(e)] = e["driver"]
        for arm, drv in sorted(arms.items()):
            print(f"emrtd     {arm:36} driver {drv}")
        for name in json.loads((ROOT / "webauthn/drivers.json").read_text(encoding="utf-8")):
            print(f"webauthn  {name}")
        for name in json.loads((ROOT / "tls/arms.json").read_text(encoding="utf-8")):
            print(f"tls       {name}")
    elif a.what == "faults":
        cat = catalogue.catalogue()
        for cell in sorted(cat):
            print(f"{cell.label():48} {cat[cell]}")
        per = {d: sum(1 for p in cat.values() if (p.split(":")[0] if ":" in p else "emrtd") == d)
               for d in ("emrtd", "webauthn", "tls")}
        print(f"{len(cat)} cells: " + ", ".join(f"{d} {n}" for d, n in per.items()))
    elif a.what == "coverage":
        if not a.suite:
            print("usage: hushprobe list coverage SUITE", file=sys.stderr)
            return 2
        for line in catalogue.coverage_lines(catalogue.coverage(catalogue.load_suite(a.suite))):
            print(line)
    return 0


def _narrowed(a) -> bool:
    """True when a filter selected part of the suite, so a baseline may name cases this run did not make."""
    return bool(getattr(a, "library", None) or getattr(a, "arm", None) or getattr(a, "case", None))


def _finish(res: runner.RunResult, a) -> int:
    if a.expect:
        for note in runner.apply_expectations(res, Path(a.expect), complete=not _narrowed(a)):
            print("note: " + note, file=sys.stderr)
    # --quiet drops the line per case, not the cases that differ; with --expect the live lines could not mark them
    if a.expect or a.quiet:
        for r in res.mismatches:
            print(_line(r))
    for r in res.unexpected:
        print(_line(r) + " NO EXPECTATION")
    if a.record_expectations:
        bad = [r for r in res.records if r.outcome in report.BAD_OUTCOMES]
        if not res.records or res.errors or bad:
            print(f"expectations NOT written: a baseline needs a complete run ({len(res.records)} runs, "
                  f"{len(res.errors)} errors, {len(bad)} invalid or failed runs)", file=sys.stderr)
            res.errors.append("--record-expectations refused: incomplete run")
        else:
            runner.write_expectations(res, Path(a.record_expectations))
            print(f"expectations written to {a.record_expectations}")
    t = runner.timing(res)
    (res.log_dir / "hushprobe-timing.json").write_text(json.dumps(t, indent=2) + "\n", encoding="utf-8", newline="\n")
    if a.junit:
        report.junit(res.records, res.suite_id, Path(a.junit), res.errors)
    if a.sarif:
        report.sarif(res.records, res.suite_id, Path(a.sarif), a.suite if a.suite.endswith(".json") else
                     f"suites/{a.suite}.json")
    for e in res.errors:
        print("error: " + e, file=sys.stderr)
    counts: dict[str, int] = {}
    for r in res.records:
        counts[r.outcome] = counts.get(r.outcome, 0) + 1
    retried = sum(1 for r in res.records if r.after_fault and not r.recovered_by_resend)
    recovered = sum(1 for r in res.records if r.recovered_by_resend)
    if retried or recovered:
        print(f"reported apart: {retried} retried after the fault, {recovered} recovered by resend "
              "(the fault is not counted as delivered)")
    print(f"{res.suite_id}: {len(res.records)} runs ({', '.join(f'{k} {v}' for k, v in sorted(counts.items()))}); "
          f"{len(res.mismatches)} differ from expectation; {len(res.unexpected)} without expectation; "
          f"{len(res.errors)} errors; "
          f"{t['suite_seconds']} s (build {t['build_seconds']} s, median {t['per_case_median']} s per case)")
    print(f"records in {res.log_dir}")
    print("RESULT " + ("PASS" if res.ok else "FAIL"))
    return 0 if res.ok else 1


def _run_domain_suite(suite: dict, domain: str, a, show) -> int:
    """A WebAuthn or TLS suite: run its (arm, case) pairs through the domain runner; each entry's expect_outcome is
    the expectation unless --expect names another file."""
    if a.source:
        print(f"--source supports eMRTD suites only, not {domain}", file=sys.stderr)
        return 2
    if a.n:
        print(f"--n is for eMRTD suites; the {domain} runner makes one run per pair", file=sys.stderr)
        return 2
    entries = runner.select(suite["entries"], a.library, a.arm, a.case)
    if not entries:
        print("no suite entries match the filters", file=sys.stderr)
        return 2
    missing = [c for c, checks in doctor.diagnose(doctor.needed_for_suite({"entries": entries}))
               if not all(ch.ok for ch in checks)]
    if missing and not a.skip_doctor:
        print("not ready: " + ", ".join(c.name for c in missing) + " (run: hushprobe doctor --fix)", file=sys.stderr)
        return 3
    arms = sorted({e["variant"] for e in entries})
    cases = sorted({e["test_case"] for e in entries})
    log_dir = _log_dir(suite["suite_id"], a.log_dir)
    res = runner.run_domain(domain, log_dir, only=",".join(arms), cases=",".join(cases), timeout=a.timeout)
    res.suite_id = suite["suite_id"]
    wanted = {f"{e['variant']}|{e['test_case']}" for e in entries}
    res.records = [r for r in res.records if f"{r.arm}|{r.case}" in wanted]
    got = {f"{r.arm}|{r.case}" for r in res.records}
    lost = sorted(wanted - got)
    if lost and not res.errors:
        res.errors.append(f"{len(lost)} suite pairs produced no record: {', '.join(lost[:10])}"
                          + (" ..." if len(lost) > 10 else ""))
    if not a.expect:
        runner.set_expectations(res, runner.expectations_of(entries))
    saved = {k: v for k, v in suite.items() if not k.startswith("_")}
    saved["entries"] = entries
    (log_dir / "hushprobe-suite.json").write_text(json.dumps(saved, indent=1) + "\n", encoding="utf-8", newline="\n")
    for r in res.records:
        show(r)
    return _finish(res, a)


def cmd_run(a) -> int:
    show = (lambda r: None) if a.quiet else (lambda r: print(_line(r), flush=True))
    suite = catalogue.load_suite(a.suite)
    domain = suite.get("domain", "emrtd")
    if domain in DOMAINS:
        return _run_domain_suite(suite, domain, a, show)
    pool = suite["entries"]
    if a.source:
        sources = {}
        for s in a.source:
            lib, sep, path = s.partition("=")
            if not sep or not path:
                print(f"--source takes LIBRARY=PATH, got {s!r}", file=sys.stderr)
                return 2
            sources[lib] = path
        try:
            pool = runner.apply_sources(pool, sources)
        except ValueError as exc:
            print(f"hushprobe: {exc}", file=sys.stderr)
            return 2
        print(f"--source: {len(pool)} entries rebuilt against {', '.join(f'{k}={v}' for k, v in sources.items())}; "
              f"expected outcomes are those measured for {runner.SOURCE_BASIS_PIN}")
    entries = runner.select(pool, a.library, a.arm, a.case)
    if not entries:
        print("no suite entries match the filters", file=sys.stderr)
        return 2
    missing = [c for c, checks in doctor.diagnose(doctor.needed_for_suite({"entries": entries}))
               if not all(ch.ok for ch in checks)]
    if missing and not a.skip_doctor:
        print("not ready: " + ", ".join(c.name for c in missing) + " (run: hushprobe doctor --fix)", file=sys.stderr)
        return 3
    res = runner.run_emrtd(suite, entries, _log_dir(f"suite-{suite['suite_id']}", a.log_dir), n=a.n, on_record=show,
                           timeout=a.timeout)
    return _finish(res, a)


def cmd_explain(a) -> int:
    recs = list(records.load(Path(a.record)))
    if a.case:
        recs = [r for r in recs if r.case == a.case or a.case in r.source]
    if not recs:
        print("no records found", file=sys.stderr)
        return 2
    for i, r in enumerate(recs):
        if i:
            print("\n" + "-" * 72 + "\n")
        for line in explain.explain(r):
            print(line)
    return 0


def cmd_replay(a) -> int:
    recs = list(records.load(Path(a.record)))
    if a.case:
        recs = [r for r in recs if r.case == a.case]
    if len(recs) != 1:
        print(f"replay needs exactly one record ({len(recs)} found); use --case to pick one", file=sys.stderr)
        return 2
    rp = replay.replay(recs[0], Path(a.log_dir) if a.log_dir else None, a.suite)
    for line in replay.lines(rp):
        print(line)
    return 0 if rp.same and not rp.errors else 1


TWO_PEER = {"tls": (("go", "independent"), crosscheck.TLS_CONTROLS),
            "webauthn": (("harness", "independent"), crosscheck.WEBAUTHN_CONTROLS)}


def _crosscheck_two_peers(a) -> int:
    peers, controls = TWO_PEER[a.domain]
    errors: list[str] = []
    if a.log_dir_in:
        sides = {p: list(records.load(Path(a.log_dir_in) / p)) if (Path(a.log_dir_in) / p).is_dir() else []
                 for p in peers}
    else:
        base = _log_dir(f"crosscheck-{a.domain}", a.log_dir)
        show = (lambda r: None) if a.quiet else (lambda r: print(_line(r), flush=True))
        sides = {}
        for p in peers:
            cases = ",".join(crosscheck.tls_shared_cases()) if a.domain == "tls" else None
            res = runner.run_domain(a.domain, base / p, cases=cases, peer=p, on_record=show)
            sides[p] = res.records
            errors += [f"{p} peer: {e}" for e in res.errors]
        if a.junit:
            report.junit(sides[peers[0]] + sides[peers[1]], f"crosscheck-{a.domain}", Path(a.junit), errors)
    for e in errors:
        print("error: " + e, file=sys.stderr)
    c = crosscheck.compare_sides(sides, controls=controls)
    for line in crosscheck.lines(c):
        print(line)
    return 0 if c.ok and not errors else 1


def cmd_crosscheck(a) -> int:
    if a.domain in TWO_PEER:
        return _crosscheck_two_peers(a)
    if a.write_suite:
        print(f"wrote {crosscheck.write_gate(a.all)}")
        return 0
    if a.log_dir_in:
        recs = list(records.load(Path(a.log_dir_in)))
        errors: list[str] = []
    else:
        suite = crosscheck.build_gate(a.all)
        missing = [c for c, checks in doctor.diagnose(doctor.needed_for_suite(suite)) if not all(ch.ok for ch in checks)]
        if missing:
            print("not ready: " + ", ".join(c.name for c in missing) + " (run: hushprobe doctor --fix)", file=sys.stderr)
            print("crosscheck NOT RUN: a fault peer is unavailable")
            return 3
        show = (lambda r: None) if a.quiet else (lambda r: print(_line(r), flush=True))
        res = runner.run_emrtd(suite, suite["entries"], _log_dir(suite["suite_id"], a.log_dir), on_record=show)
        recs, errors = res.records, res.errors
        if a.junit:
            report.junit(recs, suite["suite_id"], Path(a.junit), errors)
    for e in errors:
        print("error: " + e, file=sys.stderr)
    c = crosscheck.compare(recs)
    for line in crosscheck.lines(c):
        print(line)
    return 0 if c.ok and not errors else 1


def cmd_report(a) -> int:
    recs = list(records.load(Path(a.log_dir_in)))
    if not recs:
        print(f"no run records in {a.log_dir_in}; nothing to report", file=sys.stderr)
        return 2
    saved = Path(a.log_dir_in) / "hushprobe-suite.json"
    suite_id = "results"
    if saved.is_file():
        suite = json.loads(saved.read_text(encoding="utf-8"))
        suite_id = suite.get("suite_id", suite_id)
        by_key = {(e["test_case"], e["library"], e["variant"]): e for e in suite["entries"]}
        for r in recs:
            e = by_key.get((r.case, r.library, r.arm))
            if e:
                r.expected = records.expected_outcomes(e, r.provenance)
                r.expected_accepted = records.expected_accepted(e)
    errors: list[str] = []
    if a.expect:
        res = runner.RunResult(suite_id, Path(a.log_dir_in), recs)
        for note in runner.apply_expectations(res, Path(a.expect), complete=True):
            print("note: " + note, file=sys.stderr)
        errors = res.errors
        for e in errors:
            print("error: " + e, file=sys.stderr)
    if a.junit:
        report.junit(recs, suite_id, Path(a.junit), errors)
    if a.sarif:
        report.sarif(recs, suite_id, Path(a.sarif))
    print(f"{len(recs)} records; " + ", ".join(p for p in (a.junit, a.sarif) if p))
    return 0


def cmd_validate(a) -> int:
    from hushprobe import validate
    v = validate.validate(Path(a.path), Path(a.manifest) if a.manifest else None, release=a.release)
    for line in validate.lines(v, Path(a.path)):
        print(line)
    if not v.checked:
        return 2
    return 0 if v.ok else 1


def cmd_generate(a) -> int:
    from hushprobe import generate
    try:
        g = generate.generate(a.cells, a.arms or ["*"], a.suite_id)
    except ValueError as exc:
        print(f"hushprobe: {exc}", file=sys.stderr)
        return 2
    if not g.suite["entries"]:
        print(f"no entries: {len(g.cells)} cells and {len(g.arms)} arms matched", file=sys.stderr)
        return 2
    generate.write(g, Path(a.out))
    print(f"wrote {a.out}: {len(g.suite['entries'])} entries, {len(g.cells)} cells, {len(g.arms)} arms")
    if g.missing:
        print(f"{len(g.missing)} selected pairs have no entry in any suite (no expectation exists for them):")
        for m in g.missing[:20]:
            print("  " + m)
    for line in catalogue.coverage_lines(catalogue.coverage(g.suite)):
        print(line)
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hushprobe", description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n\n", 1)[1])
    p.add_argument("--version", action="version", version=f"hushprobe {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("doctor", help="check toolchains and pinned sources")
    d.add_argument("--fix", action="store_true", help="run the bootstrap scripts for what is missing (needs network)")
    d.add_argument("--suite", help="check only what this suite needs")
    d.add_argument("--component", action="append", choices=[c.name for c in doctor.COMPONENTS])
    d.set_defaults(func=cmd_doctor)

    ls = sub.add_parser("list", help="suites, drivers, faults, or a suite's coverage")
    ls.add_argument("what", choices=["suites", "drivers", "faults", "coverage"])
    ls.add_argument("suite", nargs="?")
    ls.set_defaults(func=cmd_list)

    def outputs(sp):
        sp.add_argument("--junit", help="write JUnit XML here")
        sp.add_argument("--sarif", help="write SARIF 2.1.0 here")
        sp.add_argument("--log-dir", help="directory for run records (default logs/<suite>-<time>)")
        sp.add_argument("--quiet", action="store_true", help="no line per case")

    r = sub.add_parser("run", help="run a suite")
    r.add_argument("suite", help="suite name (hushprobe list suites: eMRTD suites, webauthn, tls) or a manifest path")
    r.add_argument("--library", help="only this library")
    r.add_argument("--arm", help="only this arm (variant, or library/variant)")
    r.add_argument("--case", help="only this test case")
    r.add_argument("--n", type=int, help="runs per entry (default: the manifest's n)")
    r.add_argument("--expect", help="compare with this baseline or suite instead of the suite's own expectations")
    r.add_argument("--record-expectations", help="write today's outcomes here as a baseline")
    r.add_argument("--skip-doctor", action="store_true", help="do not check toolchains first")
    r.add_argument("--timeout", type=float, metavar="SECONDS",
                   help="stop a run after this long and report a harness error (eMRTD: each run, default "
                        f"{runner.RUN_TIMEOUT:g}; webauthn and tls: the whole runner, default {runner.DOMAIN_TIMEOUT:g})")
    r.add_argument("--source", action="append", metavar="LIBRARY=PATH",
                   help="run the library's entries against your own checkout (gmrtd for now); repeatable")
    outputs(r)
    r.set_defaults(func=cmd_run)

    e = sub.add_parser("explain", help="why each run got its outcome")
    e.add_argument("record", help="a run record, a results.jsonl or a log directory")
    e.add_argument("--case", help="only this case")
    e.set_defaults(func=cmd_explain)

    rp = sub.add_parser("replay", help="rerun one case from its record")
    rp.add_argument("record")
    rp.add_argument("--case", help="pick one case from a log directory or results.jsonl")
    rp.add_argument("--suite", help="suite to find the entry in (default: the one the record names)")
    rp.add_argument("--log-dir")
    rp.set_defaults(func=cmd_replay)

    c = sub.add_parser("crosscheck", help="two independent fault peers must give the same outcome")
    c.add_argument("domain", nargs="?", choices=("emrtd", "tls", "webauthn"), default="emrtd",
                   help="emrtd (default): harness and independent chip; tls: Go and independent peer; "
                        "webauthn: harness and independent (python-fido2) peer")
    c.add_argument("--all", action="store_true", help="eMRTD: every pair in the suites, not only the gate pairs")
    c.add_argument("--from", dest="log_dir_in", help="compare existing records instead of running")
    c.add_argument("--write-suite", action="store_true", help="write suites/crosscheck.json and stop")
    c.add_argument("--junit")
    c.add_argument("--log-dir")
    c.add_argument("--quiet", action="store_true")
    c.set_defaults(func=cmd_crosscheck)

    rep = sub.add_parser("report", help="JUnit or SARIF from an existing log directory")
    rep.add_argument("log_dir_in", metavar="LOGDIR")
    rep.add_argument("--junit")
    rep.add_argument("--sarif")
    rep.add_argument("--expect")
    rep.set_defaults(func=cmd_report)

    v = sub.add_parser("validate", help="check run records and log directories (schema, oracle, manifest hashes)")
    v.add_argument("path", metavar="RECORD|LOGDIR", help="a run record, a results.jsonl or a log directory")
    v.add_argument("--manifest", help="suite manifest to check outcomes against (default: hushprobe-suite.json in LOGDIR)")
    v.add_argument("--release", action="store_true", help="also require a clean checkout and passed pipeline gates")
    v.set_defaults(func=cmd_validate)

    g = sub.add_parser("generate", help="a suite from the fault catalogue (cells and arms by pattern)")
    g.add_argument("--cells", action="append", required=True,
                   help="glob over cell labels, e.g. 'harness:PACE/mse_set_at/*' (hushprobe list faults); repeatable")
    g.add_argument("--arms", action="append", default=None,
                   help="glob over arms, e.g. 'gmrtd/*' (hushprobe list drivers); repeatable; default every arm")
    g.add_argument("--suite-id", required=True)
    g.add_argument("--out", required=True, help="manifest to write")
    g.set_defaults(func=cmd_generate)
    return p


def main(argv: list[str] | None = None) -> int:
    a = parser().parse_args(argv)
    try:
        return a.func(a)
    except (FileNotFoundError, LookupError, records.RecordError) as exc:
        print(f"hushprobe: {exc}", file=sys.stderr)
        return 2
