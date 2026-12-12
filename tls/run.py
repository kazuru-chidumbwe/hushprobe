"""TLS runner: one fault peer connection per (arm, case), observations classified by the oracle
(classifier/observability.py), optional scoring against an expectations file.

  python3 tls/run.py --out DIR [--arms a,b] [--cases P-OK,P-WILD] [--passes 2] [--expectations FILE]
                     [--peer go|independent]

--peer independent serves the cases from tls/independent (certificates made by the OpenSSL command line,
served through Python's ssl module) instead of the Go peer; it covers every case except T-CV and T-REV.

Rows of results.jsonl follow schemas/tls-result-v1.json and RUN.json follows schemas/tls-run-v1.json;
``hushprobe validate`` checks both and derives the observations again with ``observe``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from classifier.observability import Observation, classify  # noqa: E402
from classifier.provenance import _git_head  # noqa: E402

ORACLE_SHA256 = "d8124ef84d5a70f88e37a123679a9da51e9c9f2eb789d27e1d64f1a23b8a181c"
CASES = ["P-OK", "P-WILD", "T-EXP", "T-NYV", "T-ROOT", "T-SELF", "T-SIG", "T-CAFALSE", "T-NOBC", "T-KU",
         "T-PATHLEN", "T-NC", "T-CRIT", "T-EKU", "T-HOST", "T-WILD", "T-CN", "T-CV", "T-REV"]
# The independent peer (tls/independent) cannot sign with a key that does not match the leaf (T-CV) or staple
# an OCSP response (T-REV); tls/independent/gencerts.py CASES is this list.
INDEPENDENT_CASES = [c for c in CASES if c not in ("T-CV", "T-REV")]
PEERS = ("go", "independent")
REF = {"T-WILD": "a.service.example.test", "P-WILD": "wild.example.test"}
DEFAULT_REF = "service.example.test"


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def observe(drv: dict, report: dict) -> dict:
    """The five observations from the driver's record and the peer's delivery report."""
    returned_error = bool(drv["returned_error"])
    status_signal = bool(drv["status_signal"]) and bool(drv["handshake_done"])
    return {
        "fired": bool(report["fired"]),
        "failed": returned_error or status_signal,
        "succeeded": bool(drv["handshake_done"]) and not returned_error and not status_signal,
        "returned_error": returned_error,
        "status_signal": status_signal,
    }


READY_TIMEOUT = 60


def peer_command(peer: str) -> list[str]:
    if peer == "independent":
        return [sys.executable, str(ROOT / "tls/independent/serve.py")]
    return [str(ROOT / "bin/tls/tlspeer"), "serve"]


def run_one(arm: str, tmpl: str, case: str, pki: Path, rundir: Path, vendor: Path, tag: str,
            peer_name: str = "go") -> dict:
    port = free_port()
    rep = rundir / "reports" / f"{tag}.json"
    peer = subprocess.Popen([*peer_command(peer_name), "--pki", str(pki), "--fault", case,
                             "--port", str(port), "--report", str(rep), "--wait", "90s"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    # The peer prints READY once it listens; a peer that never does is killed after READY_TIMEOUT seconds.
    first: list[str] = []
    waiter = threading.Thread(target=lambda: first.append(peer.stdout.readline()), daemon=True)
    waiter.start()
    waiter.join(READY_TIMEOUT)
    ready = first[0].strip() if first else ""
    if not ready.startswith("READY"):
        peer.kill()
        return {"arm": arm, "case": case, "run_error": "peer not ready: " + (peer.stderr.read() or "")[:400]}
    name = REF.get(case, DEFAULT_REF)
    cmd = shlex.split(tmpl.format(ROOT=ROOT, VENDOR=vendor)) + [str(port), name, str(pki / "root.pem")]
    t0 = time.time()
    try:
        d = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        dout, derr, rc, timeout = d.stdout, d.stderr, d.returncode, False
    except subprocess.TimeoutExpired as e:
        dout, derr, rc, timeout = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or ""), "", None, True
    elapsed = round(time.time() - t0, 3)
    try:
        peer.wait(timeout=40)
    except subprocess.TimeoutExpired:
        peer.kill()
    rec = {"arm": arm, "case": case, "ref_name": name, "driver_rc": rc, "driver_timeout": timeout,
           "elapsed_s": elapsed, "driver_stderr": derr[-2000:]}
    lines = [ln for ln in dout.splitlines() if ln.startswith("{")]
    try:
        drv = json.loads(lines[-1])
    except (IndexError, json.JSONDecodeError):
        rec["run_error"] = "no driver JSON"
        rec["driver_stdout"] = dout[-2000:]
        return rec
    try:
        report = json.loads(rep.read_text())
    except (OSError, json.JSONDecodeError):
        rec["run_error"] = "no peer report"
        rec["driver"] = drv
        return rec
    obs = observe(drv, report)
    rec.update({"driver": drv, "peer": report, "observation": obs,
                "outcome": classify(Observation.from_dict(obs)).value,
                "accepted": bool(drv.get("app_ok")) and bool(report.get("app_ok"))})
    return rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--arms", default="")
    ap.add_argument("--cases", default="")
    ap.add_argument("--passes", type=int, default=1)
    ap.add_argument("--expectations", default="")
    ap.add_argument("--vendor", default=str(ROOT.parent / "_vendor"))
    ap.add_argument("--peer", choices=PEERS, default="go", help="fault peer (default: the Go peer)")
    a = ap.parse_args()

    oracle = sha256(ROOT / "classifier/observability.py")
    if oracle != ORACLE_SHA256:
        sys.exit(f"oracle file changed: {oracle}")
    arms = json.loads((ROOT / "tls/arms.json").read_text())
    sel_arms = a.arms.split(",") if a.arms else list(arms)
    covered = INDEPENDENT_CASES if a.peer == "independent" else CASES
    sel_cases = a.cases.split(",") if a.cases else covered
    if set(sel_cases) - set(covered):
        sys.exit(f"the {a.peer} peer does not serve {', '.join(sorted(set(sel_cases) - set(covered)))}")
    out = Path(a.out)
    (out / "reports").mkdir(parents=True, exist_ok=True)
    pki = out / "pki"
    if a.peer == "independent":
        subprocess.run([sys.executable, str(ROOT / "tls/independent/gencerts.py"), "--out", str(pki)], check=True)
    else:
        subprocess.run([str(ROOT / "bin/tls/tlspeer"), "gencerts", "--out", str(pki)], check=True)

    commit, dirty = _git_head(ROOT)  # HUSHPROBE_COMMIT in the image, which has no .git
    meta = {"harness_commit": commit, "harness_dirty": dirty,
            "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "oracle_sha256": oracle,
            "arms": sel_arms, "cases": sel_cases, "passes": a.passes, "host": socket.gethostname(),
            "pki_manifest_sha256": sha256(pki / "MANIFEST.json"),
            "binaries": {p.name: sha256(p) for p in sorted((ROOT / "bin/tls").glob("*")) if p.is_file()},
            "peer": a.peer,
            "peer_sources": {p.name: sha256(p) for p in sorted((ROOT / "tls/independent").glob("*.py"))}
            if a.peer == "independent" else {},
            "expectations": a.expectations, "expectations_sha256": sha256(Path(a.expectations)) if a.expectations else ""}
    total = a.passes * len(sel_arms) * len(sel_cases)
    n = 0
    with open(out / "results.jsonl", "w") as f:
        for p in range(1, a.passes + 1):
            for arm in sel_arms:
                for case in sel_cases:
                    n += 1
                    rec = run_one(arm, arms[arm], case, pki, out, Path(a.vendor), f"p{p}-{arm}-{case}", a.peer)
                    rec["pass"] = p
                    f.write(json.dumps(rec) + "\n")
                    f.flush()
                    (out / "PROGRESS").write_text(f"{n}/{total} {arm} {case} {rec.get('outcome', rec.get('run_error'))}\n")
    meta["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (out / "RUN.json").write_text(json.dumps(meta, indent=2))
    if a.expectations:
        score(out, Path(a.expectations))
    (out / "DONE").write_text("done\n")


def score(out: Path, exp_path: Path) -> None:
    exp = json.loads(exp_path.read_text())["expectations"]
    rows = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
    match, mism, invalid = 0, [], []
    for r in rows:
        key = f"{r['arm']}|{r['case']}"
        if "outcome" not in r:
            invalid.append(r)
            continue
        e = exp.get(key)
        if e is None:
            mism.append({"key": key, "pass": r["pass"], "expected": None, "observed": r["outcome"]})
        elif e["outcome"] == r["outcome"] and ("accepted" not in e or e["accepted"] == r["accepted"]):
            match += 1
        else:
            mism.append({"key": key, "pass": r["pass"], "expected": e, "observed": r["outcome"],
                         "accepted": r["accepted"], "error": r["driver"].get("error", ""),
                         "status": r["driver"].get("status", {})})
    s = {"runs": len(rows), "as_predicted": match, "mismatches": mism, "invalid_runs": len(invalid)}
    (out / "SCORE.json").write_text(json.dumps(s, indent=2))
    print(f"{match} of {len(rows)} as predicted; {len(mism)} mismatches; {len(invalid)} invalid runs")


if __name__ == "__main__":
    main()
