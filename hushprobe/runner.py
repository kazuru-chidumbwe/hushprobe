"""Run a suite and return one CaseRecord per run, with the wall-clock time of each case.

eMRTD suites are manifests (``suites/*.json``): each entry names a driver, a profile and the expected
outcome. The drivers are built once, every run is timed, and afterwards the existing gates check the
log directory (``classifier/aggregate.py`` and ``classifier/verify_manifest.py``). WebAuthn and TLS run
through their own runners (``webauthn/run.py``, ``tls/run.py``), and their rows are read back.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from hushprobe import records
from hushprobe.paths import ROOT, VENDOR

# Files the hushprobe command writes into a log directory start with "hushprobe-"; readers skip them.
_SKIP_FILES = {"artifact-manifest.json", "environment.json", "hushprobe-suite.json"}

# Limits after which a run is stopped and reported as a harness error, never as an outcome. One eMRTD run
# (the drivers stop a library call after 120 s); one whole WebAuthn or TLS runner (about 85 s today).
RUN_TIMEOUT = 600.0
DOMAIN_TIMEOUT = 3600.0


@dataclass
class RunResult:
    suite_id: str
    log_dir: Path
    records: list[records.CaseRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)      # driver failures and gate failures
    seconds: float = 0.0
    build_seconds: float = 0.0

    @property
    def mismatches(self) -> list[records.CaseRecord]:
        return [r for r in self.records if r.as_expected is False]

    @property
    def unexpected(self) -> list[records.CaseRecord]:
        """Records that no expectation covers: a run cannot pass on them."""
        return [r for r in self.records if r.as_expected is None]

    @property
    def ok(self) -> bool:
        """A run passes only with at least one record, no harness error, every record covered by an expectation
        and matching it, and no invalid run."""
        return bool(self.records) and not self.errors and not self.mismatches and not self.unexpected \
            and all(r.outcome != "invalid" for r in self.records)


def _source_env() -> None:
    """Put the pinned SDKs first on PATH, as the bootstrap scripts' .env files describe."""
    for name in ("vsmartcard.env", "dotnet.env", "dart.env"):
        f = VENDOR / name
        if not f.is_file():
            continue
        out = subprocess.run(["bash", "-c", f"source '{f}' && env -0"], capture_output=True, text=True)
        if out.returncode == 0:
            for item in out.stdout.split("\0"):
                if "=" in item:
                    k, v = item.split("=", 1)
                    os.environ[k] = v
    os.environ.setdefault("GOTOOLCHAIN", "local")
    venv = ROOT / ".venv" / "bin"
    if venv.is_dir() and str(venv) not in os.environ.get("PATH", ""):
        os.environ["PATH"] = f"{venv}{os.pathsep}{os.environ.get('PATH', '')}"


def select(entries: list[dict], library: Optional[str] = None, arm: Optional[str] = None,
           case: Optional[str] = None) -> list[dict]:
    def keep(e: dict) -> bool:
        if library and e["library"] != library:
            return False
        if arm and e["variant"] != arm and f"{e['library']}/{e['variant']}" != arm:
            return False
        if case and case not in (e.get("test_case"), e.get("scenario_id")):
            return False
        return True
    return [e for e in entries if keep(e)]


# --source: a library's own checkout in place of the pinned release. gmrtd only for now.
SOURCE_PIN = "source"
SOURCE_BASIS_PIN = "b861835"        # the newest pinned gmrtd release (v1.3.2): its entries and expectations are reused
SOURCE_LIBRARIES = {"gmrtd"}


def _git_commit(path: Path) -> str:
    p = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True)
    return p.stdout.strip() or "unknown"


def build_gmrtd_source(command: str, src: Path) -> Path:
    """Build cmd/<command> against a gmrtd checkout: go.mod with its gmrtd replace pointed at src, the build tag
    for gmrtd v1.4.0 and later, and the checkout's commit compiled in (it is recorded in every run)."""
    src = src.resolve()
    if not (src / "go.mod").is_file():
        raise RuntimeError(f"{src} is not a Go module (no go.mod); pass the root of a gmrtd checkout")
    bindir = ROOT / "bin"
    bindir.mkdir(exist_ok=True)
    mod = bindir / "gmrtd-source.mod"
    lines = []
    for line in (ROOT / "go.mod").read_text(encoding="utf-8").splitlines():
        if line.startswith("replace github.com/gmrtd/gmrtd =>"):
            line = f"replace github.com/gmrtd/gmrtd => {src.as_posix()}"
        lines.append(line)
    mod.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    (bindir / "gmrtd-source.sum").write_bytes((ROOT / "go.sum").read_bytes())
    dest = bindir / f"{command}-source"
    ldflags = f"-X github.com/kazuru-chidumbwe/hushprobe/internal/gmrtdcompat.Commit={_git_commit(src)}"
    env = dict(os.environ, GOFLAGS="-mod=mod")   # the checkout may need newer dependencies than go.sum lists
    subprocess.check_call(["go", "build", f"-modfile={mod}", "-tags=gmrtd_sweep_authentic", "-ldflags", ldflags,
                           "-o", str(dest), f"./cmd/{command}"], cwd=ROOT, env=env)
    return dest


def apply_sources(entries: list[dict], sources: dict[str, str]) -> list[dict]:
    """Entries for --source: the library's entries at SOURCE_BASIS_PIN, rebuilt against the checkout, as
    source-* arms. Their expected outcomes are those of the basis release, so a difference means that the
    checkout reports this failure differently from that release."""
    unknown = set(sources) - SOURCE_LIBRARIES
    if unknown:
        raise ValueError(f"--source supports {', '.join(sorted(SOURCE_LIBRARIES))} for now, not {', '.join(sorted(unknown))}")
    out = []
    for e in entries:
        lib = e["library"]
        if lib not in sources:
            continue
        if e.get("gmrtd_pin") != SOURCE_BASIS_PIN:
            continue
        n = dict(e)
        suffix = e["variant"][len(SOURCE_BASIS_PIN) + 1:] if e["variant"].startswith(SOURCE_BASIS_PIN + "-") else e["variant"]
        n["variant"] = f"source-{suffix}"
        n["scenario_id"] = e["scenario_id"].replace(e["variant"], n["variant"])
        n["gmrtd_pin"] = SOURCE_PIN
        n["gmrtd_source"] = sources[lib]
        want = e.get("expect_outcome")
        if isinstance(want, dict):
            want = next((v for k, v in want.items() if SOURCE_BASIS_PIN.startswith(k) or k.startswith(SOURCE_BASIS_PIN)), None)
        if want is None:
            n.pop("expect_outcome", None)
        else:
            n["expect_outcome"] = want
        n["expect_basis"] = f"outcome measured for {lib} at {SOURCE_BASIS_PIN}"
        out.append(n)
    return out


def build(entries: list[dict]):
    """Build the drivers these entries need (each build tool skips what is already up to date)."""
    _source_env()
    from classifier import run_suite as rs
    drivers = {e["driver"] for e in entries}
    go_builds = {(e["command"], e.get("gmrtd_pin", rs.DEFAULT_GMRTD_PIN)) for e in entries
                 if e["driver"] == "go" and e.get("gmrtd_pin") != SOURCE_PIN}
    go_bins = rs.build_go_bins(ROOT, go_builds) if go_builds else {}
    for e in entries:
        if e.get("gmrtd_pin") == SOURCE_PIN and (e["command"], SOURCE_PIN) not in go_bins:
            go_bins[(e["command"], SOURCE_PIN)] = build_gmrtd_source(e["command"], Path(e["gmrtd_source"]))
    jar = rs.ensure_jmrtd_jar(ROOT) if "java" in drivers else None
    chip = rs.ensure_chip_serve(ROOT) if drivers & {"dotnet", "dart", "java", "rust"} else None
    dll = rs.ensure_dotnet_driver(ROOT) if "dotnet" in drivers else None
    dart = rs.ensure_dart_driver(ROOT) if "dart" in drivers else None
    rust = rs.ensure_rust_driver(ROOT) if "rust" in drivers else None
    return go_bins, jar, chip, dll, dart, rust


@contextlib.contextmanager
def _output_to(path: Path):
    """Send this process's and its children's stdout and stderr to path (the build tools write to both)."""
    sys.stdout.flush()
    sys.stderr.flush()
    saved = os.dup(1), os.dup(2)
    with path.open("a", encoding="utf-8") as f:
        os.dup2(f.fileno(), 1)
        os.dup2(f.fileno(), 2)
        try:
            yield
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            os.dup2(saved[0], 1)
            os.dup2(saved[1], 2)
            os.close(saved[0])
            os.close(saved[1])


def build_all() -> None:
    """Build every Linux eMRTD driver once (the container image does this at build time)."""
    from hushprobe import catalogue
    entries = [e for s in catalogue.suites() if s["suite_id"] != "ios" and s.get("domain", "emrtd") == "emrtd"
               for e in s["entries"]]
    build(entries)


def run_emrtd(suite: dict, entries: list[dict], log_dir: Path, n: Optional[int] = None,
              on_record: Callable[[records.CaseRecord], None] = lambda r: None,
              timeout: Optional[float] = None) -> RunResult:
    _source_env()
    from classifier import run_suite as rs   # imported late: it reads the environment set above
    rs.QUIET = True
    rs.TIMEOUT = timeout if timeout is not None else RUN_TIMEOUT

    log_dir.mkdir(parents=True, exist_ok=True)
    manifest = {k: v for k, v in suite.items() if not k.startswith("_")}
    manifest["entries"] = entries
    manifest_path = log_dir / "hushprobe-suite.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    result = RunResult(manifest["suite_id"], log_dir)

    t_build = time.monotonic()
    build_log = log_dir / "hushprobe-build.log"
    try:
        with _output_to(build_log):    # driver builds are quiet; their output is kept in the log directory
            go_bins, jar, chip, dll, dart, rust = build(entries)
    except (subprocess.CalledProcessError, RuntimeError, OSError) as exc:
        tail = build_log.read_text(encoding="utf-8", errors="replace").splitlines()[-20:]
        result.errors.append(f"driver build failed ({exc}); last lines of {build_log}:\n" + "\n".join(tail))
        return result
    result.build_seconds = time.monotonic() - t_build
    (log_dir / "environment.json").write_text(json.dumps(rs.tool_versions(ROOT), indent=2) + "\n", encoding="utf-8", newline="\n")

    t_suite = time.monotonic()
    default_n = int(manifest.get("n", 1))
    for entry in entries:
        runs = int(entry.get("n", n if n is not None else default_n))
        for i in range(1, runs + 1):
            flags = rs.common_flags(entry, manifest, ROOT / entry["profile"], i, runs)
            before = {p.name for p in log_dir.glob("*.json")}
            t0 = time.monotonic()
            try:
                d = entry["driver"]
                if d == "go":
                    rs.run_go(go_bins[(entry["command"], entry.get("gmrtd_pin", rs.DEFAULT_GMRTD_PIN))], log_dir,
                              flags + rs.go_flags(entry))
                elif d == "java":
                    rs.run_java(jar, log_dir, flags + ["-integrator", entry["integrator"], "-chip-serve", str(chip)])
                elif d == "dotnet":
                    rs.run_dotnet(dll, chip, log_dir, flags)
                elif d == "dart":
                    rs.run_dart(dart, chip, log_dir, flags)
                elif d == "rust":
                    rs.run_rust(rust, chip, log_dir, flags)
                else:
                    raise RuntimeError(f"unknown driver {d!r}")
            except subprocess.TimeoutExpired:
                result.errors.append(f"{entry['scenario_id']} run {i}: driver stopped after {rs.TIMEOUT:g} s (timeout)")
                continue
            except OSError as exc:
                result.errors.append(f"{entry['scenario_id']} run {i}: driver could not start ({exc}); "
                                     "run: hushprobe doctor")
                continue
            except (subprocess.CalledProcessError, RuntimeError, KeyError) as exc:
                result.errors.append(f"{entry['scenario_id']} run {i}: driver failed ({exc})")
                continue
            dt = time.monotonic() - t0
            new = sorted({p.name for p in log_dir.glob("*.json")} - before - _SKIP_FILES)
            if len(new) != 1:
                result.errors.append(f"{entry['scenario_id']} run {i}: expected one run record, found {len(new)}")
                continue
            try:
                rec = records.from_emrtd_artifact(log_dir / new[0])
            except records.RecordError as exc:
                result.errors.append(f"{entry['scenario_id']} run {i}: {exc}")
                continue
            rec.seconds = round(dt, 3)
            rec.expected = records.expected_outcomes(entry, rec.provenance)
            rec.expected_accepted = records.expected_accepted(entry)
            rec.provenance["scenario_id"] = entry["scenario_id"]
            result.records.append(rec)
            on_record(rec)
    result.seconds = time.monotonic() - t_suite

    if not result.errors:
        py = sys.executable
        agg = subprocess.run([py, str(ROOT / "classifier/aggregate.py"), "--log-dir", str(log_dir), "--manifest",
                              str(manifest_path), "--suite-id", manifest["suite_id"], "--suite-seed",
                              str(manifest.get("seed", 1))], cwd=ROOT, capture_output=True, text=True)
        if agg.returncode != 0:
            result.errors.append("aggregate failed: " + (agg.stderr or agg.stdout).strip()[-800:])
        else:
            ver = subprocess.run([py, str(ROOT / "classifier/verify_manifest.py"), str(log_dir), "--manifest",
                                  str(manifest_path), "--no-pipeline"], cwd=ROOT, capture_output=True, text=True)
            if ver.returncode != 0:
                result.errors.append("verification failed: " + (ver.stdout + ver.stderr).strip()[-1500:])
    return result


def run_domain(domain: str, log_dir: Path, only: Optional[str] = None, cases: Optional[str] = None,
               on_record: Callable[[records.CaseRecord], None] = lambda r: None,
               timeout: Optional[float] = None, command: Optional[list[str]] = None,
               peer: Optional[str] = None) -> RunResult:
    """WebAuthn or TLS: call the domain runner, then read its rows. ``peer`` picks the fault peer."""
    _source_env()
    log_dir.mkdir(parents=True, exist_ok=True)
    if domain == "webauthn":
        # The WebAuthn peer needs its own pinned packages (cbor2, cryptography): the venv that
        # scripts/bootstrap-webauthn.sh creates.
        py = VENDOR / "webauthn-venv" / "bin" / "python"
        cmd = [str(py) if py.is_file() else sys.executable, str(ROOT / "webauthn/run.py"), "--out", str(log_dir)]
        if peer:
            cmd += ["--peer", peer]
        if only:
            cmd += ["--only", only]
        if cases:
            cmd += ["--case", cases]
    elif domain == "tls":
        cmd = [sys.executable, str(ROOT / "tls/run.py"), "--out", str(log_dir)]
        if peer:
            cmd += ["--peer", peer]
        if only:
            cmd += ["--arms", only]
        if cases:
            cmd += ["--cases", cases]
    else:
        raise ValueError(domain)
    if command is not None:      # tests put a stand-in runner here
        cmd = command
    limit = timeout if timeout is not None else DOMAIN_TIMEOUT
    result = RunResult(domain, log_dir)
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=limit)
    except subprocess.TimeoutExpired:
        result.errors.append(f"{domain} runner stopped after {limit:g} s (timeout)")
        p = None
    except OSError as exc:
        result.errors.append(f"{domain} runner could not start ({exc}); run: hushprobe doctor")
        p = None
    result.seconds = time.monotonic() - t0
    if p is not None and p.returncode != 0:
        result.errors.append(f"{domain} runner failed (exit {p.returncode}): {(p.stderr or p.stdout).strip()[-800:]}")
    rows = log_dir / "results.jsonl"
    if rows.is_file():
        try:
            for rec in records.load(rows):
                result.records.append(rec)
                if rec.outcome in ("driver_failed", "run_error"):
                    result.errors.append(f"{rec.key}: {rec.outcome}")
                on_record(rec)
        except records.RecordError as exc:
            result.errors.append(str(exc))
    if not result.records and not result.errors:
        result.errors.append(f"{domain} runner wrote no records ({rows})")
    return result


def expectations_of(entries: list[dict]) -> dict[str, dict]:
    """WebAuthn and TLS suite entries -> {"<arm>|<case>": {"outcome": [outcome], "accepted": bool}} (an entry's
    variant is its arm; "accepted" only where the entry requires it, as for every positive control)."""
    out: dict[str, dict] = {}
    for e in entries:
        v = e.get("expect_outcome")
        if isinstance(v, (str, list)):
            want: dict = {"outcome": list(v) if isinstance(v, list) else [v]}
            acc = records.expected_accepted(e)
            if acc is not None:
                want["accepted"] = acc
            out[f"{e['variant']}|{e['test_case']}"] = want
    return out


def _release_free(arm: str) -> str:
    """A TLS arm names its library's release (mbedtls362-nohost); without it, the same arm in every release."""
    lib, sep, mode = arm.partition("-")
    return lib.rstrip("0123456789") + sep + mode


def set_expectations(result: RunResult, exp: dict) -> set[str]:
    """Give each record the expectation of its key; return the keys of exp that some record used. A TLS run
    without a key of its own takes the key of the one baseline arm that differs from it only in the release."""
    used: set[str] = set()
    releases: dict[str, list[str]] = {}
    for key in exp:
        arm, _, case = key.rpartition("|")
        releases.setdefault(f"{_release_free(arm)}|{case}", []).append(key)
    for r in result.records:
        keys = [f"{r.arm}|{r.case}", f"{r.library}|{r.case}"]
        same = releases.get(f"{_release_free(r.arm)}|{r.case}", []) if r.domain == "tls" else []
        if len(same) == 1:
            keys.append(same[0])
        for key in keys:
            if key in exp:
                v = exp[key]
                acc = v.get("accepted") if isinstance(v, dict) else None
                v = v.get("outcome") if isinstance(v, dict) else v
                r.expected = list(v) if isinstance(v, list) else [v]
                r.expected_accepted = acc if isinstance(acc, bool) else None
                used.add(key)
                break
    return used


def apply_expectations(result: RunResult, path: Path, complete: bool = True) -> list[str]:
    """Compare with a baseline {"<library or arm>|<case>": "<outcome>", [outcomes] or {"outcome", "accepted"}}
    (any domain), or with a WebAuthn or TLS suite (its entries' expect_outcome), in place of the suite's own
    expectations. A run that has a case the baseline does not name fails. A case the baseline names that the run
    did not produce fails the run when ``complete`` (no filter narrowed the run); otherwise it is returned as a
    note."""
    exp = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(exp, dict) and "entries" in exp:
        exp = expectations_of(exp["entries"])
    else:
        exp = exp.get("expectations", exp)
    for r in result.records:
        r.expected = None
        r.expected_accepted = None
    used = set_expectations(result, exp)
    outside = [r.key for r in result.records if r.expected is None]
    if outside:
        result.errors.append(f"{len(outside)} runs have no expectation in {path}: {', '.join(outside[:10])}"
                             + (" ..." if len(outside) > 10 else ""))
    unseen = sorted(set(exp) - used)
    if unseen:
        msg = (f"{len(unseen)} cases in {path} were not run: {', '.join(unseen[:10])}"
               + (" ..." if len(unseen) > 10 else ""))
        if complete:
            result.errors.append(msg)
        else:
            return [msg]
    return []


def write_expectations(result: RunResult, path: Path) -> None:
    """Record today's outcomes, and whether each call was accepted, as the baseline a later run must match (a
    regression test)."""
    def want(r: records.CaseRecord):
        return r.outcome if r.accepted is None else {"outcome": r.outcome, "accepted": r.accepted}
    data = {"recorded_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "suite": result.suite_id,
            "expectations": {f"{r.arm}|{r.case}": want(r) for r in result.records}}
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def timing(result: RunResult) -> dict:
    secs = sorted(r.seconds for r in result.records if r.seconds is not None)
    def pct(q: float) -> Optional[float]:
        if not secs:
            return None
        return secs[min(len(secs) - 1, int(round(q * (len(secs) - 1))))]
    return {"suite": result.suite_id, "runs": len(result.records), "build_seconds": round(result.build_seconds, 1),
            "suite_seconds": round(result.seconds, 1), "per_case_median": pct(0.5), "per_case_p90": pct(0.9),
            "per_case_max": secs[-1] if secs else None}


if __name__ == "__main__":
    build_all()
