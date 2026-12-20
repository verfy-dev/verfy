"""Signed, hash-chained receipts of what an agent did (format ``verfy.receipt/1``).

Every receipt is signed with Ed25519 over its canonical JSON and carries the
hash of the receipt before it, so a ledger cannot be edited, reordered or
trimmed in the middle without ``verify_ledger`` noticing.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import ed25519
from ._util import redact_value
from .canonical import canonical_bytes, digest, sha256_hex
from .fileio import FileLock, atomic_write

VERSION = "verfy.receipt/1"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def key_id(public: bytes) -> str:
    return "atl_" + sha256_hex(public)[:16]


class Key:
    """An Ed25519 signing key, and the secret salt that goes into the hashes of arguments and results."""

    def __init__(self, secret: bytes, salt: bytes | None = None, path: Path | None = None):
        self.secret = secret
        self.salt = salt
        self.path = path
        self.public = ed25519.public_key(secret)
        self.kid = key_id(self.public)

    @classmethod
    def generate(cls) -> "Key":
        return cls(ed25519.generate_secret(), secrets.token_bytes(32))

    def sign(self, msg: bytes) -> bytes:
        """An Ed25519 signature of ``msg`` (0.75.0: a key held by the signer signs there, see RemoteKey)."""
        return ed25519.sign(self.secret, msg)

    def to_json(self, include_secret: bool = True) -> dict:
        d = {"kty": "Ed25519", "kid": self.kid, "public": b64u(self.public)}
        if include_secret:
            d["secret"] = b64u(self.secret)
            if self.salt:
                d["hash_salt"] = b64u(self.salt)
        return d

    @classmethod
    def from_json(cls, d: dict) -> "Key":
        if "secret" not in d and isinstance(d.get("signer"), dict):
            return RemoteKey(d)  # 0.75.0: `sudo verfy protect on --signer` moved the secret out of this file
        k = cls(unb64u(d["secret"]), unb64u(d["hash_salt"]) if d.get("hash_salt") else None)
        if d.get("public") and d["public"] != b64u(k.public):
            raise ValueError("key file is corrupt: public key does not match the secret")
        return k

    def save(self, path: str | os.PathLike) -> None:
        atomic_write(path, json.dumps(self.to_json(), indent=2) + "\n", mode=0o600)

    @classmethod
    def load(cls, path: str | os.PathLike) -> "Key":
        k = cls.from_json(json.loads(Path(path).read_text("utf-8")))
        k.path = Path(path)
        return k

    def hash_salt(self) -> bytes | None:
        """The salt for this key. A key file from before 0.9.0 gets one the first time it signs a receipt, under a lock,
        because a hook and a gateway can get there together. None only for a key that is not kept in a file."""
        if self.salt is None and self.path is not None:
            with FileLock(self.path):
                saved = Key.load(self.path)
                self.salt = saved.salt or secrets.token_bytes(32)
                if saved.salt is None:
                    self.save(self.path)
        return self.salt



class SignerError(OSError):
    """Verfy's signer did not sign: it is not running, or it holds another key."""


class RemoteKey(Key):
    """0.75.0: a key whose secret is kept by Verfy's signer, a small program an administrator runs under another account
    (``sudo verfy protect on --signer``, signerd.py). The file in Verfy's folder holds only the public key, the salt for
    hashes and where the signer listens; the person's account, and an agent running as it, can ask the signer to sign
    but cannot read the secret. Each signature is checked against the public key before it is used."""

    def __init__(self, d: dict):  # noqa: D107 - no secret here on purpose
        self.secret = b""
        self.salt = unb64u(d["hash_salt"]) if d.get("hash_salt") else None
        self.path = None
        self.public = unb64u(d["public"])
        self.kid = key_id(self.public)
        self.signer = dict(d["signer"])

    def to_json(self, include_secret: bool = True) -> dict:
        d = {"kty": "Ed25519", "kid": self.kid, "public": b64u(self.public), "signer": self.signer}
        if self.salt:
            d["hash_salt"] = b64u(self.salt)
        return d

    def sign(self, msg: bytes) -> bytes:
        import socket
        import struct
        path = str(self.signer.get("socket") or "")
        if not path or not hasattr(socket, "AF_UNIX"):
            raise SignerError("this key is held by Verfy's signer, which this system cannot reach")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(path)
                s.sendall(b"S" + struct.pack(">I", len(msg)) + msg)
                head = _recv(s, 1)
                if head != b"\x00":
                    raise SignerError(f"Verfy's signer refused: {_recv_rest(s)[:200]!r}")
                sig = _recv(s, 64)
        except OSError as e:
            if isinstance(e, SignerError):
                raise
            raise SignerError(f"Verfy's signer at {path} did not answer ({e}): an administrator runs `sudo verfy protect on --signer`") from e
        if not ed25519.verify(self.public, msg, sig):
            raise SignerError("Verfy's signer holds another key than the one in key.json")
        return sig

    def hash_salt(self) -> bytes | None:
        return self.salt


def _recv(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        part = s.recv(n - len(buf))
        if not part:
            raise SignerError("Verfy's signer closed the connection")
        buf += part
    return buf


def _recv_rest(s) -> bytes:
    try:
        return s.recv(512)
    except OSError:
        return b""

def public_from(value: str | bytes | dict) -> bytes:
    """Accept raw bytes, base64url text, a key JSON dict or a path to one."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, dict):
        return unb64u(value["public"])
    if os.path.exists(value):
        return unb64u(json.loads(Path(value).read_text("utf-8"))["public"])
    return unb64u(value.strip())


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def receipt_hash(receipt: dict) -> str:
    return digest(receipt)


def salted_digest(value: Any, salt: bytes | None) -> str:
    """The hash of arguments or a result in a receipt: SHA-256 of the value together with the key's secret salt.

    Receipts go to Verfy Cloud, and a plain hash of a short value such as {"command": "ls"} can be guessed by hashing
    likely values. The salt never leaves this machine, so the hash says nothing to anyone without it."""
    return digest(value) if salt is None else digest({"salt": b64u(salt), "value": value})


def field_salt(salt: bytes, rid: str, name: str) -> bytes:
    """The salt of one argument's hash: derived from the key's secret salt, the receipt id and the argument name, so
    showing one argument (with its salt) says nothing about the others or about other receipts."""
    import hashlib
    import hmac
    return hmac.new(salt, (rid + "\x00" + name).encode("utf-8"), hashlib.sha256).digest()


def field_digest(fsalt: bytes, name: str, value: Any) -> str:
    return digest({"field": name, "salt": b64u(fsalt), "value": value})


#: at most this many arguments get their own hash; a receipt stays small
MAX_FIELDS = 32


def sign_receipt(body: dict, key: Key) -> dict:
    body = dict(body)
    body.pop("sig", None)
    body["v"] = VERSION
    body["kid"] = key.kid
    sig = key.sign(canonical_bytes(body))
    return {**body, "sig": b64u(sig)}


def verify_receipt(receipt: dict, public: bytes) -> bool:
    if not isinstance(receipt, dict) or receipt.get("v") != VERSION or not isinstance(receipt.get("sig"), str):
        return False
    body = {k: v for k, v in receipt.items() if k != "sig"}
    if body.get("kid") != key_id(public):
        return False
    try:
        sig = unb64u(receipt["sig"])
    except Exception:
        return False
    return ed25519.verify(public, canonical_bytes(body), sig)


def build_receipt(*, seq: int, prev: str | None, agent: str, session: str, action: dict, decision: dict,
                  outcome: dict, policy_sha256: str, tool_sha256: str | None = None, include_args: bool = False,
                  issued_at: str | None = None, rid: str | None = None, salt: bytes | None = None, sandbox: str | None = None,
                  fields: bool = False, delegation: str | None = None) -> dict:
    args = action.get("arguments", {})
    rid = rid or "rcpt_" + secrets.token_hex(8)
    act = {
        "server": action.get("server", ""),
        "tool": action.get("tool", ""),
        "kind": decision.get("kind", "other"),
        "args_sha256": salted_digest(args, salt),
    }
    if include_args:
        act["args"] = redact_value(args)
    if fields and salt is not None and isinstance(args, dict) and args:
        # one hash per argument, so one of them can be shown later without the rest (verfy disclose)
        names = sorted(args)[:MAX_FIELDS]
        act["args_fields"] = {n: field_digest(field_salt(salt, rid, n), n, args[n]) for n in names}
    return {
        "v": VERSION,
        "id": rid,
        "seq": seq,
        "prev": prev,
        "issued_at": issued_at or now_iso(),
        "agent": agent,
        "session": session,
        "action": act,
        "decision": {
            "verdict": decision["verdict"],
            "rules": [f["rule"] for f in decision.get("findings", [])],
            "policy_sha256": policy_sha256,
            **({"approved_by": decision["approved_by"]} if decision.get("approved_by") else {}),
            # 0.31.0: a team approval, with the approvers' passkey signatures over this call (passkeys.py)
            **({"approval": decision["approval"]} if isinstance(decision.get("approval"), dict) else {}),
            # observe mode: what would have happened; emergency access: the window that let it through (control.py)
            **({"would": decision["would"]} if decision.get("would") in ("ask", "deny") else {}),
            **({"breakglass": str(decision["breakglass"])[:100]} if decision.get("breakglass") else {}),
            # 0.48.0: the just-in-time grant (verfy grant) a person gave this agent that let it through
            **({"grant": str(decision["grant"])[:100]} if decision.get("grant") else {}),
        },
        "outcome": outcome,
        "tool_sha256": tool_sha256,
        **({"sandbox": sandbox} if sandbox else {}),
        **({"delegation": delegation} if delegation else {}),  # the hand-over this agent acted under (identity.py)
    }


class Ledger:
    """Append-only JSONL file of signed receipts.

    ``append`` takes a file lock and re-reads the last receipt first, so
    parallel sessions (a gateway and a hook, two terminals) never fork the
    chain or reuse a sequence number.
    """

    def __init__(self, path: str | os.PathLike, key: Key):
        self.path = Path(path)
        self.key = key
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.seq, self.prev = self._tail()

    def _tail(self) -> tuple[int, str | None]:
        last = last_receipt(self.path)
        if last is None:
            return 0, None
        return int(last.get("seq", -1)) + 1, receipt_hash(last)

    def hash(self, value: Any) -> str:
        """The hash this ledger records for arguments or a result."""
        return salted_digest(value, self.key.hash_salt())

    def append(self, **kw: Any) -> dict:
        # 0.80.0: 30 s, as recorder.py waits; the lock is polled, so on a busy computer one writer could wait past 5 s
        with FileLock(self.path, timeout=30.0):
            self.seq, self.prev = self._tail()
            body = build_receipt(seq=self.seq, prev=self.prev, salt=self.key.hash_salt(), **kw)
            r = sign_receipt(body, self.key)
            with open(self.path, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self.seq, self.prev = self.seq + 1, receipt_hash(r)
        return r


def last_receipt(path: str | os.PathLike) -> dict | None:
    """The last receipt in a ledger, read from the end of the file."""
    p = Path(path)
    if not p.exists():
        return None
    with open(p, "rb") as f:
        f.seek(0, os.SEEK_END)
        end = f.tell()
        block, data = 4096, b""
        while end > 0:
            step = min(block, end)
            end -= step
            f.seek(end)
            data = f.read(step) + data
            lines = [ln for ln in data.split(b"\n") if ln.strip()]
            if len(lines) >= 2 or (end == 0 and lines):
                try:
                    return json.loads(lines[-1].decode("utf-8"))
                except json.JSONDecodeError as e:
                    raise ValueError(f"the last line of {p} is not valid JSON: {e}") from None
    return None


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    seen: dict = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError(f"the member name {k!r} appears twice, which JSON readers resolve differently")
        seen[k] = v
    return seen


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def _lone_surrogate(v: Any) -> bool:
    if isinstance(v, str):
        return any("\ud800" <= ch <= "\udfff" for ch in v)
    if isinstance(v, dict):
        return any(_lone_surrogate(k) or _lone_surrogate(x) for k, x in v.items())
    if isinstance(v, list):
        return any(_lone_surrogate(x) for x in v)
    return False


def strict_loads(text: str) -> Any:
    """JSON that every reader reads the same way (0.40.0): no member name twice, no NaN or Infinity, and no lone
    surrogate (a string that is not text). Python's json takes all three; another checker can read them differently."""
    value = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    if _lone_surrogate(value):
        raise ValueError("a string holds a lone surrogate, which is not text")
    return value


def read_ledger(path: str | os.PathLike) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for i, line in enumerate(p.read_text("utf-8").splitlines(), 1):
        if line.strip():
            try:
                out.append(strict_loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"line {i} is not valid JSON: {e}") from None
            except ValueError as e:
                raise ValueError(f"line {i}: {e}") from None
    return out


_HASH = re.compile(r"sha256:[0-9a-f]{64}")
_RID = re.compile(r"rcpt_[A-Za-z0-9]{1,64}")
_TIME = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|[+-](\d{2}):(\d{2}))")
STATUSES = ("ok", "error", "blocked", "declined", "pending", "asked")


def _short(v: Any, limit: int = 200) -> bool:
    return isinstance(v, str) and len(v.encode("utf-16-le")) // 2 <= limit


def _time_ok(v: Any) -> bool:
    m = _TIME.fullmatch(v) if isinstance(v, str) else None
    if not m:
        return False
    try:
        datetime(*(int(m.group(n)) for n in range(1, 7)))  # Feb 30, Feb 29 of 2026 and 23:59:60 do not exist
    except ValueError:
        return False
    return m.group(7) == "Z" or (int(m.group(8)) <= 23 and int(m.group(9)) <= 59)


def record_problems(r: Any) -> list[str]:
    """What makes a receipt unreadable as ``verfy.receipt/1`` (docs/spec/receipt.md), signature or not. A signer
    holding the key can sign anything; these are records a checker must not read as a valid receipt (0.40.0)."""
    if not isinstance(r, dict):
        return ["not a JSON object"]
    out = []
    if r.get("v") != VERSION:
        out.append(f"v is not {VERSION}")
    if not (isinstance(r.get("id"), str) and _RID.fullmatch(r["id"])):
        out.append("id is not rcpt_ and 1 to 64 letters or digits")
    if not isinstance(r.get("seq"), int) or isinstance(r.get("seq"), bool) or r["seq"] < 0:
        out.append("seq is not a whole number")
    if not (r.get("prev") is None or (isinstance(r.get("prev"), str) and _HASH.fullmatch(r["prev"]))):
        out.append("prev is neither null nor a sha256: hash")
    if not _time_ok(r.get("issued_at")):
        out.append("issued_at is not a real RFC 3339 time with a time zone")
    for name in ("agent", "session"):
        if not _short(r.get(name)):
            out.append(f"{name} is not text of at most 200 characters")
    act, dec, res = r.get("action"), r.get("decision"), r.get("outcome")
    if not isinstance(act, dict):
        out.append("action is not an object")
    else:
        if not (_short(act.get("server")) and _short(act.get("tool"))):
            out.append("action.server or action.tool is not text of at most 200 characters")
        if not (isinstance(act.get("kind"), str) and re.fullmatch(r"[a-z][a-z0-9_]{0,39}", act["kind"])):
            out.append("action.kind is not one lowercase word")
        if not (isinstance(act.get("args_sha256"), str) and _HASH.fullmatch(act["args_sha256"])):
            out.append("action.args_sha256 is not a sha256: hash")
    if not isinstance(dec, dict):
        out.append("decision is not an object")
    else:
        if dec.get("verdict") not in ("allow", "ask", "deny"):
            out.append("decision.verdict is not allow, ask or deny")
        if not (isinstance(dec.get("rules"), list) and all(isinstance(x, str) for x in dec["rules"])):
            out.append("decision.rules is not a list of rule ids")
        if not _short(dec.get("policy_sha256")):  # what the writer passed; Verfy's own writers put a sha256: hash or none
            out.append("decision.policy_sha256 is not text")
    if not isinstance(res, dict):
        out.append("outcome is not an object")
    else:
        if res.get("status") not in STATUSES:
            out.append("outcome.status is not one of " + ", ".join(STATUSES))
        if not (res.get("result_sha256") is None or _short(res.get("result_sha256"))):
            out.append("outcome.result_sha256 is neither null nor text")
        if "of" in res and not (isinstance(res["of"], str) and _RID.fullmatch(res["of"])):
            out.append("outcome.of is not a receipt id")
        dm = res.get("duration_ms")
        if "duration_ms" in res and not (isinstance(dm, int) and not isinstance(dm, bool) and 0 <= dm <= 86_400_000):
            out.append("outcome.duration_ms is not a whole number of milliseconds up to a day")
    if not (r.get("tool_sha256") is None or _short(r.get("tool_sha256"))):
        out.append("tool_sha256 is neither null nor text")
    return out


def verify_ledger(receipts: Iterable[dict], public: bytes, start_prev: str | None = None, start_seq: int = 0) -> dict:
    """Check every signature, every link and the form of every record. Returns ``{"ok", "count", "errors"}``; an
    error about a record's form starts with "unresolvable record" (AER-1's "rejected: unresolvable record").

    ``start_prev``/``start_seq`` verify a slice that begins mid-chain (for
    example an evidence export for a date range): the first receipt must have
    ``seq == start_seq`` and ``prev == start_prev``."""
    errors: list[dict] = []
    prev = start_prev
    count = 0
    for i, r in enumerate(receipts):
        count += 1
        if not verify_receipt(r, public):
            errors.append({"index": i, "seq": r.get("seq") if isinstance(r, dict) else None, "error": "bad signature"})
        for why in record_problems(r):
            errors.append({"index": i, "seq": r.get("seq") if isinstance(r, dict) else None, "error": "unresolvable record: " + why})
        if isinstance(r, dict):
            if r.get("seq") != start_seq + i or isinstance(r.get("seq"), bool):
                errors.append({"index": i, "seq": r.get("seq"), "error": f"expected seq {start_seq + i}"})
            if r.get("prev") != prev:
                errors.append({"index": i, "seq": r.get("seq"), "error": "broken chain: prev does not match the receipt before it"})
            prev = receipt_hash(r)
    return {"ok": not errors, "count": count, "head": prev, "errors": errors}
