"""``verfy key rotate`` (0.58.0): a new signing key, with an unbroken, checkable line from the old one.

A signing key should not live forever: a key that may have leaked, a machine that changes hands, or a schedule. Rotating
must not break the evidence already signed, nor leave a gap someone could use. So:

1. a ``verfy.keyrotation/1`` statement names the old key, the new key, the time, and the head (hash and sequence) of the
   old ledger, and is signed by **both** keys: the old key says "this is my successor", the new key says "I take over
   from this ledger head";
2. the old ledger is closed and kept (``~/.verfy/ledgers/``), so every receipt in it still verifies with the old public
   key, which is kept too (``~/.verfy/keys/``); the old secret is deleted;
3. the new ledger's first receipt, signed by the new key, names the statement's digest.

``verfy key verify-rotation STATEMENT --old-ledger A --new-ledger B`` checks the three ties. Verifiers need nothing new:
each ledger is checked with its own key, as before. The salt that hashes arguments is kept, so hashes stay comparable.

A machine enrolled in Verfy Cloud is known there by its key; rotating it means enrolling it again, so ``rotate`` asks
for ``--force`` there.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import ed25519
from .canonical import canonical_bytes, digest
from .receipts import Key, Ledger, b64u, key_id, last_receipt, receipt_hash, unb64u

VERSION = "verfy.keyrotation/1"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def statement(old: Key, new: Key, head: str | None, seq: int, reason: str = "") -> dict:
    body = {"v": VERSION, "old_kid": old.kid, "old_public": b64u(old.public), "new_kid": new.kid, "new_public": b64u(new.public),
            "at": _now(), "old_ledger_head": head, "old_ledger_last_seq": seq, **({"reason": reason[:200]} if reason else {})}
    msg = canonical_bytes(body)
    return {**body, "sig_old": b64u(ed25519.sign(old.secret, msg)), "sig_new": b64u(ed25519.sign(new.secret, msg))}


def check_statement(st: Any) -> list[str]:
    problems = []
    if not isinstance(st, dict) or st.get("v") != VERSION:
        return ["not a Verfy key rotation statement"]
    body = {k: v for k, v in st.items() if k not in ("sig_old", "sig_new")}
    msg = canonical_bytes(body)
    for side in ("old", "new"):
        try:
            pub = unb64u(str(st.get(f"{side}_public")))
            if key_id(pub) != st.get(f"{side}_kid"):
                problems.append(f"the {side} key id does not match its public key")
            elif not ed25519.verify(pub, msg, unb64u(str(st.get(f"sig_{side}")))):
                problems.append(f"the {side} key's signature does not check out")
        except (TypeError, ValueError):
            problems.append(f"the {side} key or its signature is missing")
    if st.get("old_kid") == st.get("new_kid"):
        problems.append("the new key is the old key")
    return problems


def rotate(home: Path, reason: str = "", *, force: bool = False) -> dict:
    """Rotate this machine's key. Returns ``{"statement", "old_ledger", "new_kid"}``."""
    from .fileio import FileLock, atomic_write
    key_path, ledger_path = home / "key.json", home / "ledger.jsonl"
    if not key_path.exists():
        raise ValueError("no signing key yet: run `verfy init`")
    if (home / "team.json").exists() and not force:
        raise ValueError("this machine is enrolled in Verfy Cloud with its key; after rotating, enroll it again "
                         "(`verfy team join`). Run with --force to rotate anyway")
    with FileLock(ledger_path):
        old = Key.load(key_path)
        last = last_receipt(ledger_path)
        head, seq = (receipt_hash(last), int(last.get("seq", -1))) if last else (None, -1)
        new = Key(ed25519.generate_secret(), old.hash_salt())
        st = statement(old, new, head, seq, reason)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        (home / "keys").mkdir(parents=True, exist_ok=True)
        (home / "ledgers").mkdir(parents=True, exist_ok=True)
        st_path = home / "keys" / f"rotation-{old.kid}-{new.kid}.json"
        old_ledger = home / "ledgers" / f"ledger-{old.kid}-{stamp}.jsonl"
        # the new ledger and its first receipt are written aside first: if anything fails, nothing has changed
        fresh = home / "ledgers" / f".new-{new.kid}.jsonl"
        try:
            Ledger(fresh, new).append(
                agent="verfy", session="key-rotation",
                action={"server": "verfy", "tool": "key_rotate", "arguments": {"statement_sha256": digest(st), "old_kid": old.kid,
                                                                                 "old_ledger_head": head}},
                decision={"verdict": "allow", "findings": [], "kind": "other"},
                outcome={"status": "ok", "result_sha256": None}, include_args=True, policy_sha256=digest({}))
            atomic_write(st_path, json.dumps(st, indent=2) + "\n")
            atomic_write(home / "keys" / f"{old.kid}.public.json", json.dumps(old.to_json(False), indent=2) + "\n")
        except BaseException:
            fresh.unlink(missing_ok=True)
            st_path.unlink(missing_ok=True)
            raise
        if ledger_path.exists():
            shutil.move(str(ledger_path), str(old_ledger))
        os.replace(fresh, ledger_path)
        new.save(key_path)  # the old secret is overwritten here: it no longer exists on this machine
    return {"statement": str(st_path), "old_ledger": str(old_ledger) if last else None, "old_kid": old.kid, "new_kid": new.kid}


def verify_rotation(st: dict, old_ledger: Path | None = None, new_ledger: Path | None = None) -> list[str]:
    """Every problem with the statement and the two ledgers it ties; [] when they hold together."""
    from .receipts import read_ledger
    problems = check_statement(st)
    if old_ledger is not None:
        last = last_receipt(old_ledger)
        if last is None:
            if st.get("old_ledger_head") is not None:
                problems.append("the old ledger is empty, but the statement names a head")
        else:
            if receipt_hash(last) != st.get("old_ledger_head"):
                problems.append("the old ledger does not end at the head the statement names (receipts were added or cut after it)")
            if last.get("kid") != st.get("old_kid"):
                problems.append("the old ledger was not signed by the old key")
    if new_ledger is not None:
        rs = read_ledger(new_ledger)
        first = rs[0] if rs else None
        args = ((first or {}).get("action") or {}).get("args") or {}
        if not first or (first.get("action") or {}).get("tool") != "key_rotate":
            problems.append("the new ledger does not start with the key rotation")
        elif args.get("statement_sha256") != digest(st):
            problems.append("the new ledger's first receipt names another statement")
        elif first.get("kid") != st.get("new_kid"):
            problems.append("the new ledger was not signed by the new key")
    return problems
