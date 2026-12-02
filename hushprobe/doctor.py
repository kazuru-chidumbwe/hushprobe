"""``hushprobe doctor``: check toolchains and pinned sources, say plainly what is missing and how to fix it.

Each component lists what it needs and the bootstrap script that provides it. ``--fix`` runs the
bootstrap scripts of the components that are not ready (needs network).
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from hushprobe.paths import ROOT, VENDOR

GO_MIN = (1, 26, 0)          # go.mod "go 1.26.0"; GOTOOLCHAIN=local, so the installed Go must be at least this
JAVA_MIN = 17
PYTHON_MIN = (3, 10)
GMRTD_PINS = ("8fea245", "64bd6ab", "b861835", "8d2dc5e")


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    fix: str = ""


@dataclass
class Component:
    name: str
    purpose: str
    checks: Callable[[], list[Check]]
    bootstrap: list[str] = field(default_factory=list)


def _run(cmd: list[str]) -> Optional[str]:
    exe = shutil.which(cmd[0])
    if exe is None:
        return None
    try:
        p = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (p.stdout + p.stderr).strip()


def _version(text: Optional[str], pattern: str) -> Optional[tuple[int, ...]]:
    if not text:
        return None
    m = re.search(pattern, text)
    return tuple(int(x) for x in m.groups() if x is not None) if m else None


def _tool(name: str, cmd: list[str], hint: str) -> Check:
    out = _run(cmd)
    if out is None:
        return Check(name, False, "not found on PATH", hint)
    return Check(name, True, out.splitlines()[0][:80])


def check_python() -> list[Check]:
    v = sys.version_info[:2]
    ok = v >= PYTHON_MIN
    return [Check("python", ok, f"{sys.version.split()[0]}",
                  "" if ok else f"install Python {PYTHON_MIN[0]}.{PYTHON_MIN[1]} or newer")]


def check_go() -> list[Check]:
    out = _run(["go", "version"])
    if out is None:
        return [Check("go", False, "not found on PATH",
                      f"install Go {'.'.join(map(str, GO_MIN))} or newer from https://go.dev/dl/ and put it first on PATH")]
    v = _version(out, r"go(\d+)\.(\d+)(?:\.(\d+))?")
    if v is None:
        return [Check("go", False, out[:80], "could not read the Go version")]
    v = tuple(list(v) + [0] * (3 - len(v)))
    ok = v >= GO_MIN
    path = shutil.which("go")
    return [Check("go", ok, f"{'.'.join(map(str, v))} at {path}",
                  "" if ok else (f"this Go is older than go.mod needs ({'.'.join(map(str, GO_MIN))}); GOTOOLCHAIN=local "
                                 f"stops Go from downloading a newer one, so put a newer Go first on PATH"))]


def check_gmrtd() -> list[Check]:
    out = []
    for pin in GMRTD_PINS:
        d = VENDOR / f"gmrtd-{pin}"
        out.append(Check(f"gmrtd {pin}", (d / "go.mod").is_file(), str(d),
                         "run: bash scripts/bootstrap-vendor.sh"))
    return out


def check_java() -> list[Check]:
    out = _run(["java", "-version"])
    if out is None:
        java = Check("java", False, "not found on PATH", f"install a JDK {JAVA_MIN} or newer")
    else:
        v = _version(out, r'version "(\d+)')
        ok = v is not None and v[0] >= JAVA_MIN
        java = Check("java", ok, out.splitlines()[0][:80], "" if ok else f"JDK {JAVA_MIN} or newer is needed")
    mvn = _tool("maven", ["mvn", "-v"], "install Apache Maven (mvn)")
    jar = Path.home() / ".m2/repository/org/jmrtd/jmrtd/0.8.9/jmrtd-0.8.9.jar"
    return [java, mvn, Check("jmrtd 0.8.9", jar.is_file(), str(jar), "run: bash scripts/install-jmrtd-local.sh")]


def check_dotnet() -> list[Check]:
    sdk = VENDOR / "dotnet" / "dotnet"
    return [Check(".NET SDK (pinned)", sdk.is_file(), str(sdk), "run: bash scripts/bootstrap-dotnet.sh"),
            Check("emrtd-dotnet", (VENDOR / "emrtd-dotnet" / ".git").exists(), str(VENDOR / "emrtd-dotnet"),
                  "run: bash scripts/bootstrap-dotnet.sh")]


def check_dart() -> list[Check]:
    sdk = VENDOR / "dart-sdk" / "bin" / "dart"
    return [Check("Dart SDK (pinned)", sdk.is_file(), str(sdk), "run: bash scripts/bootstrap-dart.sh"),
            Check("dmrtd", (VENDOR / "dmrtd" / ".git").exists(), str(VENDOR / "dmrtd"),
                  "run: bash scripts/bootstrap-dart.sh")]


def check_rust() -> list[Check]:
    cargo = _tool("cargo", ["cargo", "--version"], "install Rust with rustup (https://rustup.rs)")
    if not cargo.ok:
        home = Path.home() / ".cargo/bin/cargo"
        if home.is_file():
            cargo = Check("cargo", True, str(home))
    return [cargo, Check("passauf", (VENDOR / "passauf" / ".git").exists(), str(VENDOR / "passauf"),
                         "run: bash scripts/bootstrap-passauf.sh")]


def check_independent_chip() -> list[Check]:
    env = VENDOR / "vsmartcard.env"
    return [Check("vsmartcard and OpenPACE", env.is_file(), str(env),
                  "install autoconf automake libtool pkg-config libssl-dev swig gengetopt help2man, "
                  "then run: bash scripts/bootstrap-vsmartcard.sh")]


def check_verify() -> list[Check]:
    import importlib.util
    if importlib.util.find_spec("jsonschema") is not None:
        return [Check("jsonschema", True, "importable")]
    else:
        return [Check("jsonschema", False, "not importable by this Python",
                      "run: make venv, then use .venv/bin/python3 -m hushprobe (or pip install jsonschema)")]


def _fido2_check(py: Path) -> Check:
    """python-fido2 builds the independent WebAuthn peer's responses; a venv made before it was pinned lacks it."""
    version = None
    if py.is_file():
        try:
            p = subprocess.run([str(py), "-c", "import importlib.metadata as m, fido2; print(m.version('fido2'))"],
                               capture_output=True, text=True, timeout=60)
            version = p.stdout.strip() if p.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            version = None
    return Check("python-fido2 (independent WebAuthn peer)", version is not None, version or "not importable",
                 "run: bash scripts/bootstrap-webauthn.sh (webauthn/requirements.txt pins fido2)")


def check_webauthn() -> list[Check]:
    out = _run(["java", "-version"])
    v = _version(out, r'version "(\d+)') if out else None
    java = Check("java 21 (WebAuthn Java drivers)", v is not None and v[0] >= 21,
                 out.splitlines()[0][:80] if out else "not found on PATH",
                 "webauthn/drivers/java builds for Java 21: install a JDK 21 or newer")
    py = VENDOR / "webauthn-venv" / "bin" / "python"
    return [java, Check("WebAuthn peer venv", py.is_file(),
                  str(VENDOR / "webauthn-venv"), "run: bash scripts/bootstrap-webauthn.sh (after bootstrap-dotnet.sh)"),
            _fido2_check(py),
            Check("Node.js (pinned)", (VENDOR / "node" / "bin" / "node").is_file(), str(VENDOR / "node"),
                  "run: bash scripts/bootstrap-webauthn.sh")]


def check_tls() -> list[Check]:
    peer = ROOT / "bin" / "tls" / "tlspeer"
    return [Check("TLS peer and drivers", peer.is_file(), str(ROOT / "bin" / "tls"),
                  "install cmake, gcc, libssl-dev and libgnutls28-dev, then run: bash tls/build.sh")]


COMPONENTS: list[Component] = [
    Component("core", "the oracle, suites and the eMRTD harness chip", lambda: check_python() + check_go(), []),
    Component("verify", "schema checks of run records", check_verify, []),
    Component("gmrtd", "Go driver for gmrtd at its three measured pins and v1.11.4", check_gmrtd, ["scripts/bootstrap-vendor.sh"]),
    Component("jmrtd", "Java driver for JMRTD", check_java, ["scripts/install-jmrtd-local.sh"]),
    Component("dotnet", "C# driver for emrtd-dotnet", check_dotnet, ["scripts/bootstrap-dotnet.sh"]),
    Component("dart", "Dart driver for dmrtd", check_dart, ["scripts/bootstrap-dart.sh"]),
    Component("rust", "Rust driver for passauf", check_rust, ["scripts/bootstrap-passauf.sh"]),
    Component("independent", "second eMRTD fault peer (vsmartcard and OpenPACE)", check_independent_chip,
              ["scripts/bootstrap-vsmartcard.sh"]),
    Component("webauthn", "WebAuthn peer and relying-party drivers", check_webauthn, ["scripts/bootstrap-webauthn.sh"]),
    Component("tls", "TLS peer and client drivers", check_tls, ["tls/build.sh"]),
]

# Which components each driver needs (suite entries name their driver).
DRIVER_NEEDS = {"go": ["core", "gmrtd"], "java": ["core", "gmrtd", "jmrtd"], "dotnet": ["core", "gmrtd", "dotnet"],
                "dart": ["core", "gmrtd", "dart"], "rust": ["core", "gmrtd", "rust"],
                "webauthn": ["core", "webauthn"], "tls": ["core", "tls"]}


def needed_for_suite(suite: dict) -> list[str]:
    need = {"core", "verify"}
    for e in suite.get("entries", []):
        need.update(DRIVER_NEEDS.get(e.get("driver", ""), ["core"]))
        if "/independent/" in e.get("profile", ""):
            need.add("independent")
    return [c.name for c in COMPONENTS if c.name in need]


def diagnose(only: Optional[list[str]] = None) -> list[tuple[Component, list[Check]]]:
    return [(c, c.checks()) for c in COMPONENTS if only is None or c.name in only]


def report(results: list[tuple[Component, list[Check]]], out=print) -> bool:
    all_ok = True
    for comp, checks in results:
        ready = all(ch.ok for ch in checks)
        all_ok &= ready
        out(f"{'ready  ' if ready else 'MISSING'} {comp.name:12} {comp.purpose}")
        for ch in checks:
            if not ch.ok:
                out(f"          - {ch.name}: {ch.detail}")
                out(f"            fix: {ch.fix}")
    return all_ok


def fix(results: list[tuple[Component, list[Check]]], out=print) -> bool:
    ok = True
    for comp, checks in results:
        if all(ch.ok for ch in checks) or not comp.bootstrap:
            continue
        for script in comp.bootstrap:
            out(f"==> {comp.name}: bash {script}")
            r = subprocess.run(["bash", str(ROOT / script)], cwd=ROOT)
            if r.returncode != 0:
                out(f"    {script} failed (exit {r.returncode}); see its output above")
                ok = False
                break
    return ok
