"""Verfy's signer (0.75.0): holds the signing key under an administrator's account, so the person's own account, and an
agent running as it, can have receipts signed but cannot read the key.

``sudo verfy protect on --signer`` (Linux, macOS) copies this file and ed25519.py into a folder only an administrator
can change, moves the secret key into the administrator's copy of Verfy's folder (syslock.py), and runs it as a system
service (systemd on Linux, launchd on macOS) with the system's own Python in isolated mode (``-I -S``): the code the
service runs is not the copy of Verfy in the person's home, which their account could change.

It listens on one Unix socket per person (``/run/verfy/UID.sock``, ``/var/run/verfy/UID.sock`` on macOS), owned by that
person and readable by no one else. A request is one byte and a length-prefixed message:

    S <len:4, big-endian> <message>   -> 0x00 <signature:64>       (sign; at most 1 MiB)
    P                                 -> 0x00 <public key:32>
    anything else                     -> 0x01 <reason>

What it does not stop: a program running as the person can still ask it to sign while it runs (as with a hardware key
that needs no touch); it stops the key being read or copied off the computer.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import struct
import sys
import threading

try:  # inside the verfy package, and as a file of its own next to ed25519.py in the signer's folder
    from . import ed25519
except ImportError:  # pragma: no cover - the copy the service runs
    # `python -I` leaves the script's folder off the import path; this one is root's, so it is put back by hand
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import ed25519  # type: ignore[no-redef]

MAX = 1 << 20


def _b64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _recv(c: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        part = c.recv(n - len(buf))
        if not part:
            raise ConnectionError("closed")
        buf += part
    return buf


def handle(c: socket.socket, seed: bytes, public: bytes) -> None:
    try:
        c.settimeout(5)
        op = _recv(c, 1)
        if op == b"S":
            (n,) = struct.unpack(">I", _recv(c, 4))
            if n > MAX:
                c.sendall(b"\x01too large")
                return
            c.sendall(b"\x00" + ed25519.sign(seed, _recv(c, n)))
        elif op == b"P":
            c.sendall(b"\x00" + public)
        else:
            c.sendall(b"\x01unknown request")
    except (OSError, ConnectionError, struct.error):
        pass
    finally:
        try:
            c.close()
        except OSError:
            pass


def serve(uid: int, system_dir: str, run_dir: str) -> None:
    folder = os.path.join(system_dir, "users", str(uid))
    with open(os.path.join(folder, "secret", "key.json"), encoding="utf-8") as f:
        key = json.load(f)
    seed = _b64(key["secret"])
    public = ed25519.public_key(seed)
    os.makedirs(run_dir, mode=0o755, exist_ok=True)
    os.chmod(run_dir, 0o755)
    path = os.path.join(run_dir, f"{uid}.sock")
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        s.bind(path)
    finally:
        os.umask(old)
    os.chown(path, uid, -1)
    os.chmod(path, 0o600)  # the person it signs for, and no one else
    with open(os.path.join(folder, "signer.pid"), "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))
    s.listen(32)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c, seed, public), daemon=True).start()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="verfy-signer", description="Verfy's signer: signs for one person, keeps the key from them.")
    ap.add_argument("--uid", required=True, type=int)
    ap.add_argument("--system-dir", required=True)
    ap.add_argument("--run-dir", required=True)
    args = ap.parse_args(argv)
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("verfy-signer runs as an administrator (it is started by `sudo verfy protect on --signer`)", file=sys.stderr)
        return 2
    serve(args.uid, args.system_dir, args.run_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
