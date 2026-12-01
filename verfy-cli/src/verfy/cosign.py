"""Be an independent witness of Verfy's transparency log: ``verfy log cosign`` (C2SP tlog-cosignature/v1).

``verfy log watch`` already checks, with consistency proofs, that each new head of the log only adds to the heads this
machine saw before. ``cosign`` goes one step further: after that check it fetches the log's C2SP checkpoint, checks
Verfy's own signature on it (the ``vkey`` in /.well-known/verfy-witness.json), and signs it as a witness with this
computer's Ed25519 key, in the format other transparency-log witnesses use (c2sp.org/tlog-cosignature):

    — <witness name> base64(key ID || timestamp || Ed25519 signature)

where the signature covers ``cosignature/v1``, ``time <unix seconds>`` and the checkpoint body, and the key ID is the
first four bytes of SHA-256(name || 0x0A || 0x04 || public key). A cosignature says "this is the largest tree I have
seen, and it is consistent with every earlier one": so a witness never cosigns a smaller tree than before.

Anyone who trusts a witness's verifier key can then check, offline and without trusting Verfy, that the log showed
that witness this exact tree. Several witnesses that compare cosigned checkpoints catch a log that shows different
histories to different people.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any, Callable

from . import ed25519
from .fileio import FileLock, atomic_write
from .receipts import Key

ED25519, COSIGNATURE = 0x01, 0x04
DASH = "—"
_NAME = re.compile(r"^[^\s+]{1,200}$")


class CosignError(RuntimeError):
    """The checkpoint, a signature or a key does not check out."""


# ---------------------------------------------------------------- signed notes (c2sp.org/signed-note)

def key_id(name: str, sig_type: int, public: bytes) -> bytes:
    return hashlib.sha256(name.encode("utf-8") + b"\n" + bytes([sig_type]) + public).digest()[:4]


def vkey(name: str, public: bytes, sig_type: int = COSIGNATURE) -> str:
    """A verifier key: ``name+hex(key ID)+base64(type || public key)``."""
    return f"{name}+{key_id(name, sig_type, public).hex()}+{base64.b64encode(bytes([sig_type]) + public).decode()}"


def parse_vkey(text: str) -> tuple[str, bytes, int, bytes]:
    parts = text.strip().split("+", 2)  # base64 may hold "+" too
    if len(parts) != 3 or not _NAME.match(parts[0]) or not re.fullmatch(r"[0-9a-f]{8}", parts[1]):
        raise CosignError("a verifier key is name+hex key ID+base64 key")
    try:
        raw = base64.b64decode(parts[2], validate=True)
    except ValueError:
        raise CosignError("the verifier key is not base64") from None
    if len(raw) != 33 or raw[0] not in (ED25519, COSIGNATURE):
        raise CosignError("only Ed25519 and Ed25519 cosignature verifier keys are known")
    name, kid, sig_type, public = parts[0], bytes.fromhex(parts[1]), raw[0], raw[1:]
    if key_id(name, sig_type, public) != kid:
        raise CosignError("the verifier key's id does not match its name and key")
    return name, kid, sig_type, public


def split_note(note: str) -> tuple[str, list[tuple[str, bytes]]]:
    """The body (up to and including its last newline) and the signature lines, as (name, raw bytes)."""
    if "\n\n" not in note:
        raise CosignError("not a signed note: no blank line before the signatures")
    body, _, rest = note.partition("\n\n")
    body += "\n"
    sigs = []
    for line in rest.splitlines():
        if not line:
            continue
        m = re.fullmatch(DASH + r" (\S+) (\S+)", line)
        if not m:
            raise CosignError("a signature line is not '— name base64'")
        try:
            sigs.append((m.group(1), base64.b64decode(m.group(2), validate=True)))
        except ValueError:
            raise CosignError("a signature is not base64") from None
    return body, sigs


def parse_checkpoint(body: str) -> tuple[str, int, bytes, list[str]]:
    lines = body.split("\n")[:-1]
    if len(lines) < 3 or not re.fullmatch(r"0|[1-9][0-9]{0,19}", lines[1]):
        raise CosignError("not a checkpoint: origin, tree size and root hash come first")
    try:
        root = base64.b64decode(lines[2], validate=True)
    except ValueError:
        raise CosignError("the checkpoint's root hash is not base64") from None
    if len(root) != 32:
        raise CosignError("the checkpoint's root hash is not 32 bytes")
    return lines[0], int(lines[1]), root, lines[3:]


def verify_log_signature(note: str, log_vkey: str) -> str:
    """The checkpoint body, once the log's own Ed25519 signature on it checks out."""
    name, kid, sig_type, public = parse_vkey(log_vkey)
    if sig_type != ED25519:
        raise CosignError("the log's verifier key is not an Ed25519 note key")
    body, sigs = split_note(note)
    for n, raw in sigs:
        if n == name and raw[:4] == kid and len(raw) == 68 and ed25519.verify(public, body.encode("utf-8"), raw[4:]):
            return body
    raise CosignError("the log's signature on the checkpoint does not check out")


# ---------------------------------------------------------------- cosignatures (c2sp.org/tlog-cosignature)

def _signed_message(body: str, timestamp: int) -> bytes:
    return f"cosignature/v1\ntime {timestamp}\n".encode("ascii") + body.encode("utf-8")


def cosign_line(body: str, name: str, key: Key, timestamp: int | None = None) -> str:
    parse_checkpoint(body)
    if not _NAME.match(name):
        raise CosignError("a witness name has no spaces or + signs")
    ts = int(time.time()) if timestamp is None else timestamp
    sig = ed25519.sign(key.secret, _signed_message(body, ts))
    raw = key_id(name, COSIGNATURE, key.public) + ts.to_bytes(8, "big") + sig
    return f"{DASH} {name} {base64.b64encode(raw).decode()}"


def check_cosignature(note: str, witness_vkey: str, now: int | None = None) -> dict:
    """Whether the note carries a valid cosignature by this witness; its time and the tree it covers."""
    name, kid, sig_type, public = parse_vkey(witness_vkey)
    if sig_type != COSIGNATURE:
        raise CosignError("the witness's verifier key is not a cosignature key (type 0x04)")
    body, sigs = split_note(note)
    origin, size, root, _ = parse_checkpoint(body)
    for n, raw in sigs:
        if n != name or raw[:4] != kid or len(raw) != 76:
            continue
        ts = int.from_bytes(raw[4:12], "big")
        if ed25519.verify(public, _signed_message(body, ts), raw[12:]):
            future = ts > (now if now is not None else int(time.time())) + 300
            return {"ok": not future, "witness": name, "time": ts, "origin": origin, "tree_size": size,
                    "root_hash": root.hex(), "problems": ["the cosignature is dated in the future"] if future else []}
    return {"ok": False, "witness": name, "origin": origin, "tree_size": size, "root_hash": root.hex(),
            "problems": [f"no valid cosignature by {name}"]}


# ---------------------------------------------------------------- the witness on this computer

def witness_name(key: Key) -> str:
    return f"verfy-witness/{key.kid}"


def cosign_log(*, home: Path, key: Key, log_vkey: str, checkpoint_note: str, head: dict, name: str | None = None,
               timestamp: int | None = None) -> dict:
    """Cosign ``checkpoint_note`` after ``verfy log watch`` checked ``head`` (``tree_size``, ``root_hash`` hex). Refuses a
    checkpoint the log did not sign, one that is not the head that was checked, and a tree smaller than one this
    witness cosigned before. Keeps the cosigned note in ``~/.verfy/cosigned/``."""
    body = verify_log_signature(checkpoint_note, log_vkey)
    origin, size, root, _ = parse_checkpoint(body)
    if size != head.get("tree_size") or root.hex() != str(head.get("root_hash", "")).removeprefix("sha256:"):
        raise CosignError(f"the checkpoint ({size}) is not the head that was just checked ({head.get('tree_size')}); run it again")
    who = name or witness_name(key)
    state_path = home / "cosigned.json"
    home.mkdir(parents=True, exist_ok=True)
    with FileLock(state_path, timeout=30.0):
        try:
            state = json.loads(state_path.read_text("utf-8"))
        except (OSError, ValueError):
            state = {}
        last = (state.get(origin) or {}) if isinstance(state, dict) else {}
        if isinstance(last.get("tree_size"), int) and size < last["tree_size"]:
            raise CosignError(f"this witness already cosigned a larger tree ({last['tree_size']}) of {origin}")
        if last.get("tree_size") == size and last.get("root_hash") not in (None, root.hex()):
            raise CosignError(f"two different trees of size {size}: the log forked")
        ts = int(time.time()) if timestamp is None else timestamp
        line = cosign_line(body, who, key, ts)
        note = checkpoint_note.rstrip("\n") + "\n" + line + "\n"
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", origin)
        out = home / "cosigned" / f"{safe}-{size}.txt"
        atomic_write(out, note)
        state = state if isinstance(state, dict) else {}
        state[origin] = {"tree_size": size, "root_hash": root.hex(), "time": ts}
        atomic_write(state_path, json.dumps(state, indent=2) + "\n")
    return {"origin": origin, "tree_size": size, "witness": who, "vkey": vkey(who, key.public), "note": note, "file": str(out)}


def fetch_text(url: str, timeout: float = 20.0, opener: Callable[..., Any] | None = None, limit: int = 64 * 1024) -> str:
    import urllib.request
    req = urllib.request.Request(url, headers={"Accept": "text/plain", "User-Agent": "verfy-cli"})
    with (opener or urllib.request.urlopen)(req, timeout=timeout) as resp:  # noqa: S310 - the log's https URL
        return resp.read(limit).decode("utf-8")
