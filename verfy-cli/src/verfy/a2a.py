"""Signed messages between agents (0.53.0): ``verfy.a2a/1``, ``Recorder.send_to`` and ``Recorder.receive``.

When one agent hands work or an answer to another (over A2A, a queue, an MCP tool, a file), the receiving agent has no
way to tell who wrote it, whether it was changed on the way, whether it is an old message played again, or whether
the sender may ask for this at all. A sealed message answers each:

* **who:** it is signed with the sender's agent key (``verfy agent create``) and carries the sender's key; the
  receiver says which senders it accepts (key ids, did:keys, or passports) and anything else is refused;
* **to whom and until when:** it names the one receiving key and an end (at most an hour), so it cannot be redirected
  to another agent or used later;
* **once:** each message has a random nonce, and a receiver refuses a nonce it has already seen;
* **under what authority:** it may carry the hand-over or task mandate the sender works under; the receiver checks it
  names the sender's key and has not ended;
* **what it says:** the body is read for text written as instructions (the injection reader); when it holds some,
  the receiving ``Recorder`` treats its session as one that read instructions, and risky actions after it need a
  person (VFY-SESSION-002), as in a hooked agent's session.

Both sending and receiving are receipts. A message that fails a check raises ``A2AError`` with every reason.
"""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .canonical import digest
from .identity import _sign, _verify, public_from_did
from .receipts import Key, b64u, key_id, unb64u

VERSION = "verfy.a2a/1"
MAX_SECONDS = 3600


class A2AError(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _kid_of(sender: Any) -> str:
    """A key id from a key id, a did:key, a passport (its subject) or raw public key bytes."""
    if isinstance(sender, bytes):
        return key_id(sender)
    if isinstance(sender, dict):
        subject = (sender.get("credentialSubject") or {}).get("id")
        return key_id(public_from_did(str(subject)))
    s = str(sender)
    if s.startswith("did:key:"):
        return key_id(public_from_did(s))
    return s


def seal(key: Key, *, to: Any, body: Any, delegation: dict | None = None, seconds: int = 300) -> dict:
    """A message from ``key`` to the agent ``to`` (key id, did:key, passport or public key bytes)."""
    if not 1 <= seconds <= MAX_SECONDS:
        raise ValueError(f"a message lasts from 1 to {MAX_SECONDS} seconds")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    msg = {"v": VERSION, "id": "msg_" + secrets.token_hex(8), "nonce": secrets.token_hex(16), "from_kid": key.kid,
           "from_public": b64u(key.public), "to_kid": _kid_of(to), "issued_at": _iso(now), "expires_at": _iso(now + timedelta(seconds=seconds)),
           "body": body, "body_sha256": digest(body)}
    if delegation is not None:
        msg["delegation"] = delegation
    return _sign(msg, key)


class Nonces:
    """The nonces a receiver has seen, until their messages end (``a2a-nonces.json`` in Verfy's folder)."""

    def __init__(self, path: Path | None):
        self.path = path
        self.mem: dict[str, float] = {}

    def seen(self, nonce: str, until: float, now: float) -> bool:
        from .fileio import FileLock, atomic_write
        if self.path is None:
            self.mem = {n: t for n, t in self.mem.items() if t > now}
            if nonce in self.mem:
                return True
            self.mem[nonce] = until
            return False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with FileLock(self.path, timeout=10.0):
            try:
                data = json.loads(self.path.read_text("utf-8"))
            except (OSError, ValueError):
                data = {}
            data = {n: t for n, t in data.items() if isinstance(t, (int, float)) and t > now}
            if nonce in data:
                return True
            data[nonce] = until
            atomic_write(self.path, json.dumps(data) + "\n", durable=False)
            return False


def open_(msg: Any, *, me: Key, accept: list[Any], nonces: Nonces, now: float | None = None) -> dict:
    """Check a message for ``me`` from one of ``accept``; ``{"body", "from_kid", "findings"}`` or ``A2AError``."""
    from .identity import allows
    now = time.time() if now is None else now
    problems: list[str] = []
    if not isinstance(msg, dict) or msg.get("v") != VERSION:
        raise A2AError(["not a Verfy agent message"])
    try:
        pub = unb64u(str(msg.get("from_public")))
        if key_id(pub) != msg.get("from_kid") or not _verify(msg, pub):
            problems.append("the sender's signature does not check out")
    except ValueError:
        problems.append("the sender's key is missing")
    if msg.get("body_sha256") != digest(msg.get("body")):
        problems.append("the body does not match its hash")
    if msg.get("to_kid") != me.kid:
        problems.append(f"it is addressed to {msg.get('to_kid')}, not to this agent ({me.kid})")
    try:
        accepted = {_kid_of(a) for a in accept}
    except ValueError:
        accepted = set()
    if msg.get("from_kid") not in accepted:
        problems.append(f"the sender {msg.get('from_kid')} is not one this agent accepts messages from")
    try:
        start = datetime.fromisoformat(str(msg["issued_at"]).replace("Z", "+00:00")).timestamp()
        end = datetime.fromisoformat(str(msg["expires_at"]).replace("Z", "+00:00")).timestamp()
    except (KeyError, ValueError):
        start = end = 0.0
    if not start or end - start > MAX_SECONDS or now > end or now + 120 < start:
        problems.append("it has ended, or its times are not valid")
    d = msg.get("delegation")
    if d is not None:
        if not isinstance(d, dict) or d.get("to_kid") != msg.get("from_kid"):
            problems.append("the hand-over it carries is not for its sender")
        else:
            why = allows(d, "send_message", at=_iso(datetime.fromtimestamp(now, timezone.utc)))
            if why and "ended" in why:
                problems.append(why)
    if problems:
        raise A2AError(problems)
    if nonces.seen(str(msg.get("nonce")), end, now):
        raise A2AError(["this message was received before (a replay)"])
    from .injection import scan
    return {"body": msg.get("body"), "from_kid": msg["from_kid"], "id": msg.get("id"), "findings": scan(msg.get("body"), True)}
