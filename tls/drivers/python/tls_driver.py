"""Python ssl client driver. Arms: default (create_default_context with the test root),
nohost (check_hostname False), none (check_hostname False, CERT_NONE).

Python exposes no verification result after a completed handshake, so no field is counted.
"""
import json
import socket
import ssl
import sys


def main() -> None:
    if len(sys.argv) != 5 or sys.argv[1] not in ("default", "nohost", "none"):
        print("usage: tls_driver.py default|nohost|none PORT NAME CAFILE", file=sys.stderr)
        sys.exit(2)
    arm, port, name, cafile = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    ctx = ssl.create_default_context(cafile=cafile)
    if arm in ("nohost", "none"):
        ctx.check_hostname = False
    if arm == "none":
        ctx.verify_mode = ssl.CERT_NONE
    out = {"arm": arm, "lib_version": f"python {sys.version.split()[0]} {ssl.OPENSSL_VERSION}",
           "returned_error": False, "error": "", "handshake_done": False, "status_signal": False,
           "status": {}, "app_ok": False, "version": "",
           "context": {"verify_flags": int(ctx.verify_flags), "check_hostname": ctx.check_hostname,
                       "verify_mode": int(ctx.verify_mode)}}
    raw = socket.create_connection(("127.0.0.1", port), timeout=30)
    try:
        s = ctx.wrap_socket(raw, server_hostname=name)
    except (ssl.SSLError, OSError) as e:
        out["returned_error"] = True
        out["error"] = f"{type(e).__name__}: {e}"
        raw.close()
    else:
        out["handshake_done"] = True
        out["version"] = s.version() or ""
        try:
            s.sendall(b"ping\n")
            out["app_ok"] = s.recv(16).strip() == b"pong"
        except OSError:
            pass
        s.close()
    print(json.dumps(out))


if __name__ == "__main__":
    main()
