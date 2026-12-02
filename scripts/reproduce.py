#!/usr/bin/env python3
"""Regenerate the software facts the HushProbe paper reports, from this repository.

    make reproduce                       # from a ready clone (hushprobe doctor reports everything ready)
    docker run --rm -v "$PWD/out:/out" hushprobe python3 scripts/reproduce.py --out /out

Writes into --out (default reproduce/out):
  smoke.txt         the smoke suite, one line per case (the example in the paper)
  explain.txt       hushprobe explain for one smoke record
  crosscheck.txt    the two-peer gate
  drivers.txt       hushprobe list drivers (the supported libraries and arms)
  coverage.txt      hushprobe list coverage for every built-in eMRTD suite
  run-times.md      build and run time per suite (smoke, pace, WebAuthn, TLS)
  versions.txt      toolchain and library versions in this environment
  SUMMARY.md        what was produced, with the commit and the result of every step
Every step runs through the hushprobe command, so the numbers are what a user gets.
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


def run(cmd: list[str], out: Path | None = None, env: dict | None = None) -> tuple[int, float, str]:
    t0 = time.monotonic()
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, env=env)
    text = p.stdout + (("\n" + p.stderr) if p.stderr.strip() else "")
    if out is not None:
        out.write_text(text, encoding="utf-8", newline="\n")
    return p.returncode, time.monotonic() - t0, text


def commit() -> str:
    env = os.environ.get("HUSHPROBE_COMMIT")
    if env:
        return env
    p = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    return p.stdout.strip() or "unknown"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default=str(ROOT / "reproduce" / "out"))
    ap.add_argument("--skip-long", action="store_true", help="skip the pace suite (about 8 minutes)")
    a = ap.parse_args()
    out = Path(a.out)
    logs = out / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    steps: list[tuple[str, int, float]] = []

    def step(name: str, cmd: list[str], target: Path | None = None) -> str:
        rc, secs, text = run(cmd, target)
        steps.append((name, rc, secs))
        print(f"{name:12} exit {rc}  {secs:6.1f} s", flush=True)
        return text

    step("versions", ["bash", "-c", "openssl version; python3 --version; java -version 2>&1 | head -1; go version; "
                      "(cargo --version || true); (../_vendor/node/bin/node --version || true); "
                      "(../_vendor/dotnet/dotnet --version || true)"], out / "versions.txt")
    step("drivers", HP + ["list", "drivers"], out / "drivers.txt")
    cov = []
    for s in ("smoke", "pace", "ca-aa", "controls", "independent", "crosscheck"):
        cov.append(run(HP + ["list", "coverage", s])[2])
    (out / "coverage.txt").write_text("\n".join(cov), encoding="utf-8", newline="\n")
    steps.append(("coverage", 0, 0.0))

    step("smoke", HP + ["run", "smoke", "--log-dir", str(logs / "smoke")], out / "smoke.txt")
    recs = sorted((logs / "smoke").glob("PACE-*gmrtd*allow-fallback*.json"))
    if recs:
        step("explain", HP + ["explain", str(recs[0])], out / "explain.txt")
    step("crosscheck", HP + ["crosscheck", "--log-dir", str(logs / "crosscheck")], out / "crosscheck.txt")
    suites = ["webauthn", "tls"] + ([] if a.skip_long else ["pace"])
    for s in suites:
        step(s, HP + ["run", s, "--quiet", "--log-dir", str(logs / s)], out / f"{s}.txt")

    rows = ["| Suite | Runs | Driver build (s) | Suite (s) | Median per case (s) | Slowest case (s) |",
            "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for s in ["smoke"] + suites:
        f = logs / s / "hushprobe-timing.json"
        if f.is_file():
            t = json.loads(f.read_text(encoding="utf-8"))
            rows.append(f"| {s} | {t['runs']} | {t['build_seconds']} | {t['suite_seconds']} | "
                        f"{t['per_case_median']} | {t['per_case_max']} |")
    (out / "run-times.md").write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")

    ok = all(rc == 0 for _, rc, _ in steps)
    summary = [f"# HushProbe reproduction, {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}", "",
               f"Commit: {commit()}", "", "| Step | Exit | Seconds |", "| --- | ---: | ---: |"]
    summary += [f"| {n} | {rc} | {secs:.1f} |" for n, rc, secs in steps]
    summary += ["", "Result: " + ("every step passed" if ok else "a step failed; see its .txt file"), ""]
    (out / "SUMMARY.md").write_text("\n".join(summary), encoding="utf-8", newline="\n")
    print("REPRODUCE " + ("PASS" if ok else "FAIL") + f" ({out})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
