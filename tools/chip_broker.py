#!/usr/bin/env python3
"""Chip broker for readers that cannot start processes themselves (the iOS test runs inside
the simulator). The reader connects to --port and sends one length-prefixed JSON header:

    {"run_id": "...", "profile": "profiles/pace/....json"}

The broker starts the chip the profile asks for (cmd/chip-serve, or the independent vsmartcard
chip for "peer": "vsmartcard"), lets it connect back, and relays vpcd messages in both
directions until either side closes. It then writes <out>/<run_id>.chip.json with the chip's
delivered-fault report, which the host-side collector merges into the run artifact.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_msg(sock: socket.socket) -> bytes | None:
    hdr = recv_exact(sock, 2)
    if hdr is None:
        return None
    (n,) = struct.unpack("!H", hdr)
    return recv_exact(sock, n) if n else b""


def recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")


def check_header(header: dict) -> tuple[str, str]:
    """The run id and profile path of a reader's header. The run id names a file in the output directory and the
    profile must be a JSON file under profiles/, so a header cannot write or read outside them."""
    run_id, profile_path = header.get("run_id"), header.get("profile")
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        raise ValueError(f"run_id {run_id!r}: letters, digits, '.', '_' and '-' only")
    if not isinstance(profile_path, str):
        raise ValueError("profile: not a path")
    resolved = (ROOT / profile_path).resolve()
    if resolved.suffix != ".json" or not resolved.is_relative_to((ROOT / "profiles").resolve()):
        raise ValueError(f"profile {profile_path!r}: not a JSON file under profiles/")
    return run_id, profile_path


def serve_one(reader: socket.socket, chip_serve: str, out: Path) -> None:
    header = json.loads((read_msg(reader) or b"{}").decode("utf-8"))
    try:
        run_id, profile_path = check_header(header)
    except ValueError as exc:
        print(f"chip broker: refused: {exc}", file=sys.stderr, flush=True)
        reader.close()
        return
    profile = json.loads((ROOT / profile_path).read_text(encoding="utf-8"))
    report = out / f"{run_id}.chip.json"

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    if profile.get("peer") == "vsmartcard":
        cmd = [sys.executable, str(ROOT / "tools/vsmartcard/emrtd_card.py"), "--port", str(port),
               "--profile", str(ROOT / profile_path), "--report", str(report)]
    else:
        cmd = [chip_serve, "-profile", str(ROOT / profile_path), "-port", str(port), "-report", str(report)]
        if profile.get("trusted_chain"):
            cmd.append("-trusted-chain")
    chip_proc = subprocess.Popen(cmd, cwd=ROOT)
    listener.settimeout(30)
    chip, _ = listener.accept()
    listener.close()

    def reader_to_chip() -> None:
        try:
            while True:
                msg = read_msg(reader)
                if msg is None:
                    break
                chip.sendall(struct.pack("!H", len(msg)) + msg)
        except OSError:
            pass
        finally:
            for s in (reader, chip):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    t1 = threading.Thread(target=reader_to_chip)
    t2 = threading.Thread(target=pump, args=(chip, reader))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    try:
        chip_proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        chip_proc.kill()
    reader.close()
    chip.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=35963)
    ap.add_argument("--chip-serve", default=str(ROOT / "bin/chip-serve"))
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(1)
    print(f"chip broker listening on 127.0.0.1:{args.port}", flush=True)
    while True:
        reader, _ = srv.accept()
        serve_one(reader, args.chip_serve, args.out)


if __name__ == "__main__":
    main()
