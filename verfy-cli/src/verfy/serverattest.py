"""MCP server attestation (0.63.0): what a server is, signed, and refused when it changes.

verfy.lock pins what a server says (its tools and their descriptions). That does not say what runs: the same tool
list can come from a program that was replaced on disk, a package that took a new version at its next start (``npx
pkg`` with no version), or a container image moved to another digest. This pins the program itself:

* ``identity`` reads how the server starts and hashes what will run: the program file, the script it is given
  (``node server.js``, ``python server.py``), the package and version a launcher fetches (npx, bunx, pnpm dlx, uvx,
  pipx), the container image and its digest. It says when a part is not pinned (a package with no exact version, an
  image with no digest), since then a new version can arrive at any start; for a remote server, its URL and the
  SHA-256 of the TLS certificate it shows;
* ``statement`` signs that with this computer's Verfy key, with the sandbox the server runs in (contain, watch or
  none), as ``verfy.server-attestation/1``, which anyone can check with the public key (``verfy attest verify``);
* ``verfy attest server NAME --pin -- CMD`` writes the identity's digest to ``verfy.attest.json`` in the project;
  ``verfy proxy --attest`` then refuses to start the server when what would run is not what was pinned, before it
  runs. A person pins again after checking an update.

It reads files and asks nothing of the network, except for a remote server's certificate. It cannot see inside a
remote server: what runs there is the operator's word, which the certificate only ties to a name.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import ssl
import socket
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import ed25519
from .canonical import canonical_bytes
from .receipts import Key, b64u, key_id, unb64u

KIND = "verfy.server-attestation/1"
PIN_FILE = "verfy.attest.json"
PIN_FORMAT = "verfy-attest/1"
MAX_HASH = 512 * 1024 * 1024
LAUNCHERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi", "dlx": "npm"}
SCRIPTS = {"node", "nodejs", "bun", "deno", "python", "python3", "py", "ruby", "php", "perl", "tsx", "ts-node"}


def sha256_file(path: Path) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > MAX_HASH:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _exact(spec: str, eco: str) -> bool:
    if eco == "npm":
        name, _, ver = spec.rpartition("@") if spec.count("@") > (1 if spec.startswith("@") else 0) else (spec, "", "")
        return bool(name) and bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.]+)?", ver))
    return bool(re.search(r"==\d", spec))


def _first_operand(args: list[str]) -> str | None:
    skip_value = {"-p", "--package", "--from", "--with", "-c", "--call", "--python"}
    i = 0
    while i < len(args):
        a = args[i]
        if a in skip_value:
            if a in ("--from", "-p", "--package"):
                return args[i + 1] if i + 1 < len(args) else None
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def _tlv(b: bytes, i: int) -> tuple[int, int, int]:
    """One DER element at ``i``: (tag, where its content starts, where it ends)."""
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        if not 0 < n <= 4:
            raise ValueError("a DER length this parser does not read")
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    if i + ln > len(b):
        raise ValueError("a DER element longer than the certificate")
    return tag, i, i + ln


def spki(der: bytes) -> bytes:
    """The certificate's SubjectPublicKeyInfo, as DER (0.64.0). Pinning it pins the server's key: a renewed certificate
    for the same key still matches, a certificate for another key (another server, or a stolen name) does not."""
    tag, s, _ = _tlv(der, 0)  # Certificate
    tag2, i, _ = _tlv(der, s)  # tbsCertificate
    if tag != 0x30 or tag2 != 0x30:
        raise ValueError("not an X.509 certificate")
    t, _, end = _tlv(der, i)
    if t == 0xA0:  # [0] version
        i = end
    for _ in range(5):  # serialNumber, signature, issuer, validity, subject
        _, _, i = _tlv(der, i)
    t, _, end = _tlv(der, i)
    if t != 0x30:
        raise ValueError("no SubjectPublicKeyInfo where it belongs")
    return der[i:end]


def tls_fingerprint(url: str, timeout: float = 5.0) -> dict | None:
    """The SHA-256 of the certificate a remote server shows, with its subject and issuer; None when it cannot be read."""
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        return None
    try:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((u.hostname, u.port or 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=u.hostname) as s:
                der = s.getpeercert(binary_form=True)
                info = s.getpeercert() or {}
                version = s.version()
    except (OSError, ssl.SSLError, ValueError):
        return None

    def name(field: str) -> str:
        return ", ".join(f"{k}={v}" for rdn in info.get(field, ()) for k, v in rdn)[:200]
    try:
        key = hashlib.sha256(spki(der)).hexdigest()
    except (ValueError, IndexError):
        key = None
    return {"sha256": hashlib.sha256(der).hexdigest(), "spki_sha256": key, "subject": name("subject"), "issuer": name("issuer"),
            "not_after": info.get("notAfter"), "tls": version}


def identity(command: list[str] | None = None, url: str | None = None, cwd: str | None = None, fetch_tls: bool = True) -> dict:
    """What would run (or, for ``url``, what answers), and a digest over the parts that decide it."""
    parts: dict[str, Any] = {}
    unpinned: list[str] = []
    if url:
        parts["url"] = url
        tls = tls_fingerprint(url) if fetch_tls else None
        if tls:
            parts["tls"] = tls
        unpinned.append("a remote server: what runs there is its operator's; the certificate ties only the name")
        # 0.64.0: the server's key, not its certificate, so a renewal for the same key does not break the pin
        digest_of = {"url": url, "key": (tls or {}).get("spki_sha256") or (tls or {}).get("sha256")}
    else:
        if not command:
            raise ValueError("no command to attest")
        here = Path(cwd or os.getcwd())
        exe = shutil.which(command[0]) or command[0]
        prog = Path(exe)
        parts["program"] = {"name": command[0], "path": str(prog), "sha256": sha256_file(prog)}
        base = prog.name.lower().removesuffix(".exe").removesuffix(".cmd")
        args = command[1:]
        if base in ("pnpm", "yarn") and args[:1] == ["dlx"]:
            base, args = "dlx", args[1:]
        if base == "pipx" and args[:1] == ["run"]:
            args = args[1:]
        if base in LAUNCHERS:
            spec = _first_operand(args)
            if spec:
                eco = LAUNCHERS[base]
                parts["package"] = {"ecosystem": eco, "spec": spec, "exact": _exact(spec, eco)}
                if not parts["package"]["exact"]:
                    unpinned.append(f"{spec}: no exact version, so a new one can arrive at any start")
        if base in ("docker", "podman") and "run" in args:
            image = next((a for a in args[args.index("run") + 1:] if not a.startswith("-") and ("/" in a or ":" in a or "@" in a)), None)
            if image:
                parts["image"] = {"ref": image, "digest": image.split("@", 1)[1] if "@sha256:" in image else None}
                if "@sha256:" not in image:
                    unpinned.append(f"{image}: no digest, so the tag can point at another image")
        if base in SCRIPTS:
            script = next((a for a in args if not a.startswith("-")), None)
            if script and (here / script).is_file():
                p = (here / script).resolve()
                parts["script"] = {"path": str(p), "sha256": sha256_file(p)}
        if parts["program"]["sha256"] is None:
            unpinned.append(f"{command[0]}: the program file could not be read")
        digest_of = {"program": parts["program"]["sha256"], "package": (parts.get("package") or {}).get("spec"),
                     "image": (parts.get("image") or {}).get("ref"), "script": (parts.get("script") or {}).get("sha256"),
                     "args": args}
    return {"parts": parts, "unpinned": unpinned, "digest": "sha256:" + hashlib.sha256(canonical_bytes(digest_of)).hexdigest()}


def statement(server: str, ident: dict, key: Key, sandbox: str = "none", at: str | None = None) -> dict:
    body = {"type": KIND, "server": server, "identity": ident, "sandbox": sandbox,
            "at": at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kid": key.kid, "public": b64u(key.public)}
    return {**body, "sig": b64u(ed25519.sign(key.secret, canonical_bytes(body)))}


def verify(doc: Any, public: bytes | None = None) -> dict:
    """{"ok": bool, "why": str}; with ``public``, the statement must be signed by that key."""
    if not isinstance(doc, dict) or doc.get("type") != KIND or not isinstance(doc.get("sig"), str):
        return {"ok": False, "why": f"not a {KIND} statement"}
    body = {k: v for k, v in doc.items() if k != "sig"}
    try:
        pub = public or unb64u(str(doc.get("public")))
        sig = unb64u(doc["sig"])
    except Exception:  # noqa: BLE001 - a malformed statement is not valid
        return {"ok": False, "why": "the key or the signature is not readable"}
    if body.get("kid") != key_id(pub):
        return {"ok": False, "why": "signed by another key"}
    if not ed25519.verify(pub, canonical_bytes(body), sig):
        return {"ok": False, "why": "the signature does not match"}
    return {"ok": True, "why": f"signed by {body['kid']}" + ("" if public else " (the key in the statement; pass --key to require yours)")}


def load_pins(folder: Path) -> dict:
    p = folder / PIN_FILE
    if not p.is_file():
        return {"format": PIN_FORMAT, "servers": {}}
    data = json.loads(p.read_text("utf-8"))
    if not isinstance(data, dict) or data.get("format") != PIN_FORMAT or not isinstance(data.get("servers"), dict):
        raise ValueError(f"{p} is not a {PIN_FORMAT} file")
    return data


def pin(folder: Path, server: str, ident: dict) -> Path:
    data = load_pins(folder)
    data["servers"][server] = {"digest": ident["digest"], "parts": ident["parts"], "unpinned": ident["unpinned"],
                               "pinned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    p = folder / PIN_FILE
    p.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", "utf-8")
    return p


def check_pin(folder: Path, server: str, ident: dict) -> str | None:
    """None when the server is pinned and matches, or not pinned; otherwise why it does not match."""
    entry = load_pins(folder)["servers"].get(server)
    if not isinstance(entry, dict):
        return None
    if entry.get("digest") == ident["digest"]:
        return None
    old, new = entry.get("parts") or {}, ident["parts"]
    changed = [k for k in sorted(set(old) | set(new)) if json.dumps(old.get(k), sort_keys=True) != json.dumps(new.get(k), sort_keys=True)]
    return f"{server} is not what was pinned on {entry.get('pinned_at')}: " + (", ".join(changed) or "its arguments") + " changed"
