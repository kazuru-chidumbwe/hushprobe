#!/usr/bin/env python3
"""Regenerate the tables, figure and examples of the HushProbe paper, from this repository.

    make reproduce                                    # from a ready clone (hushprobe doctor: everything ready)
    docker run --rm -v "$PWD/out:/out" hushprobe python3 scripts/reproduce.py --out /out

Writes into --out (default reproduce/out):
  figure1-architecture.svg, .pdf, .png (300 dpi)   Figure 1, rendered from docs/figures/architecture.dot (Graphviz)
  table4-drivers.md                libraries, languages, versions and interfaces (drivers/libraries.json;
                                   versions marked "system" are read from this environment)
  table5-runtimes.md               make test, then runs and times per suite (smoke, pace, WebAuthn, TLS)
  example1-smoke.txt               the smoke suite, one line per case
  example2-explain-default.txt     hushprobe explain: gmrtd v1.1.3, default arm, PACE refused at MSE:Set AT
  example2-explain-allow-fallback.txt   the same profile with the caller's opt-in BAC fallback
  crosscheck.txt                   the two-peer gate
  coverage.txt                     hushprobe list coverage for the built-in eMRTD suites
  SUMMARY.md                       the commit, and the exit code and time of every step
Every run goes through the hushprobe command, so the numbers are what a user gets.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HP = [sys.executable, "-m", "hushprobe"]


def sh(cmd: str) -> str:
    p = subprocess.run(["bash", "-c", cmd], cwd=ROOT, capture_output=True, text=True)
    return (p.stdout or p.stderr).strip().splitlines()[0] if (p.stdout or p.stderr).strip() else ""


def commit() -> str:
    env = os.environ.get("HUSHPROBE_COMMIT")
    if env:
        return env
    p = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    return p.stdout.strip() or "unknown"


def table4() -> str:
    data = json.loads((ROOT / "drivers" / "libraries.json").read_text(encoding="utf-8"))["libraries"]
    rows = ["| Domain | Library | Language | Version | Interface called |", "| --- | --- | --- | --- | --- |"]
    for d in data:
        version = d["version"]
        if version == "system":
            version = sh(d["probe"]) or "not found"
        calls = ", ".join(f"`{c.strip()}`" for c in d["interface"].split(","))
        note = f" ({d['note']})" if d.get("note") else ""
        lib = f"`{d['library']}`" if d["library"].startswith("@") else d["library"]   # an @name is a citation in pandoc
        rows.append(f"| {d['domain']} | {lib} | {d['language']} | {version} | {calls}{note} |")
    return "\n".join(rows) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default=str(ROOT / "reproduce" / "out"))
    ap.add_argument("--skip-long", action="store_true", help="skip the pace suite (about 8 minutes)")
    ap.add_argument("--image-build-seconds", type=float, default=None,
                    help="time the container image took to build, measured outside it, for Table 5")
    a = ap.parse_args()
    out = Path(a.out)
    logs = out / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    steps: list[tuple[str, int, float]] = []

    def step(name: str, cmd: list[str], target: Path | None = None) -> tuple[int, float, str]:
        t0 = time.monotonic()
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        secs = time.monotonic() - t0
        text = p.stdout + (("\n" + p.stderr) if p.stderr.strip() else "")
        if target is not None:
            target.write_text(text, encoding="utf-8", newline="\n")
        steps.append((name, p.returncode, secs))
        print(f"{name:28} exit {p.returncode}  {secs:7.1f} s", flush=True)
        return p.returncode, secs, text

    # Figure 1
    dot = ROOT / "docs" / "figures" / "architecture.dot"
    step("figure1 svg", ["dot", "-Tsvg", str(dot), "-o", str(out / "figure1-architecture.svg")])
    step("figure1 pdf", ["dot", "-Tpdf", str(dot), "-o", str(out / "figure1-architecture.pdf")])
    step("figure1 png", ["dot", "-Tpng", "-Gdpi=300", str(dot), "-o", str(out / "figure1-architecture.png")])

    # Table 4
    (out / "table4-drivers.md").write_text(table4(), encoding="utf-8", newline="\n")
    steps.append(("table4", 0, 0.0))

    # Tests, examples, gate
    _, test_secs, _ = step("make test", ["make", "test"], logs / "make-test.log")
    step("example1 smoke", HP + ["run", "smoke", "--log-dir", str(logs / "smoke")], out / "example1-smoke.txt")
    for arm, name in (("64bd6ab-default", "default"), ("64bd6ab-allow-fallback", "allow-fallback")):
        recs = sorted((logs / "smoke").glob(f"PACE-mse-set-at-6fff-gmrtd-64bd6ab-{arm}-*.json"))
        if recs:
            step(f"example2 explain {name}", HP + ["explain", str(recs[0])], out / f"example2-explain-{name}.txt")
        else:
            steps.append((f"example2 explain {name}", 1, 0.0))
    step("crosscheck", HP + ["crosscheck", "--log-dir", str(logs / "crosscheck")], out / "crosscheck.txt")
    cov = [subprocess.run(HP + ["list", "coverage", s], cwd=ROOT, capture_output=True, text=True).stdout
           for s in ("smoke", "pace", "ca-aa", "controls", "independent", "crosscheck")]
    (out / "coverage.txt").write_text("\n".join(cov), encoding="utf-8", newline="\n")

    # Suites for Table 5
    suites = ["webauthn", "tls"] + ([] if a.skip_long else ["pace"])
    for s in suites:
        step(f"run {s}", HP + ["run", s, "--quiet", "--log-dir", str(logs / s)], logs / f"{s}.txt")

    rows = ["| Step | Runs | Driver build (s) | Total (s) | Median per case (s) | Slowest case (s) |",
            "| --- | ---: | ---: | ---: | ---: | ---: |"]
    if a.image_build_seconds is not None:
        rows.append(f"| container image build | | | {a.image_build_seconds:.0f} | | |")
    rows.append(f"| make test (oracle vectors in six languages, unit and peer tests) | | | {test_secs:.0f} | | |")
    for s in ["smoke"] + suites:
        f = logs / s / "hushprobe-timing.json"
        if f.is_file():
            t = json.loads(f.read_text(encoding="utf-8"))
            med = "" if t["per_case_median"] is None else f"{t['per_case_median']:.3f}"
            mx = "" if t["per_case_max"] is None else f"{t['per_case_max']:.2f}"
            rows.append(f"| {s} | {t['runs']} | {t['build_seconds']:.1f} | {t['suite_seconds']:.1f} | {med} | {mx} |")
    (out / "table5-runtimes.md").write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")

    ok = all(rc == 0 for _, rc, _ in steps)
    summary = [f"# HushProbe reproduction, {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}", "",
               f"Commit: {commit()}", "", "| Step | Exit | Seconds |", "| --- | ---: | ---: |"]
    summary += [f"| {n} | {rc} | {secs:.1f} |" for n, rc, secs in steps]
    summary += ["", "Result: " + ("every step passed" if ok else "a step failed; see logs/ and the step's file"), ""]
    (out / "SUMMARY.md").write_text("\n".join(summary), encoding="utf-8", newline="\n")
    print("REPRODUCE " + ("PASS" if ok else "FAIL") + f" ({out})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
