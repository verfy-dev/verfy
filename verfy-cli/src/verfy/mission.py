"""A mission: what one task may do, for a set time (``verfy mission``, ``verfy.mission/1``).

A person gives an agent a task, such as "fix the failing tests in this repository and open a pull request; no
deploys, nothing sent out". ``verfy mission start`` writes that down as a scope the hook, the gateway and the ACS
Guardian enforce on top of the policy, until the mission ends or runs out:

* ``tools`` and ``kinds`` with ``allow`` (only these), ``deny`` and ``ask`` lists. Kinds are what Verfy reads a call
  as: shell, sql, payment, file_read, file_write, file_delete, network, message, other.
* ``hosts``: when set, network calls to any other host get ``outside`` (ask by default).
* ``agent``: the agents it covers, by name or ``*`` pattern (all of them by default).
* ``until``: at most a day; ``on_expiry`` ``normal`` lets the policy alone apply again, ``stop`` stops the agents
  until a person runs ``verfy resume``.

The mission is signed with this computer's key and its start and end are receipts, so the ledger shows which task
every action was taken under. Only a person at a terminal starts or ends one (VFY-SELF-003). It only adds limits:
nothing a mission says can let through what the policy blocks.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import ed25519
from .canonical import canonical_bytes, digest
from .policy import KINDS
from .receipts import Key, b64u, key_id, unb64u

VERSION = "verfy.mission/1"
FILE = "mission.json"
MAX_HOURS = 24


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(t: datetime) -> str:
    return t.isoformat(timespec="seconds").replace("+00:00", "Z")


def _time(v: Any) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def _lists(scope: Any, part: str, verdicts: tuple[str, ...], allowed: tuple[str, ...] | None = None) -> dict:
    src = scope.get(part, {}) if isinstance(scope, dict) else {}
    if not isinstance(src, dict) or set(src) - set(verdicts):
        raise ValueError(f"scope.{part} takes {', '.join(verdicts)}")
    out = {}
    for v in verdicts:
        vals = src.get(v, [])
        if not isinstance(vals, list) or not all(isinstance(x, str) and x for x in vals):
            raise ValueError(f"scope.{part}.{v} must be a list of names")
        if allowed is not None and set(vals) - set(allowed):
            raise ValueError(f"scope.{part}.{v}: kinds are {', '.join(allowed)}")
        if vals:
            out[v] = list(dict.fromkeys(vals))
    return out


def check_scope(scope: Any) -> dict:
    if not isinstance(scope, dict) or set(scope) - {"tools", "kinds", "hosts"}:
        raise ValueError('a mission scope takes "tools", "kinds" and "hosts"')
    hosts = scope.get("hosts", [])
    if not isinstance(hosts, list) or not all(isinstance(h, str) and h and " " not in h for h in hosts):
        raise ValueError("scope.hosts must be a list of host names or * patterns")
    out: dict[str, Any] = {}
    for part, allowed in (("tools", None), ("kinds", KINDS)):
        lists = _lists(scope, part, ("allow", "deny", "ask"), allowed)
        if lists:
            out[part] = lists
    if hosts:
        out["hosts"] = list(dict.fromkeys(hosts))
    if not out:
        raise ValueError("a mission needs at least one limit: tools, kinds or hosts")
    return out


def new(key: Key, *, purpose: str, scope: dict, hours: float = 2, agent: str = "*", outside: str = "ask",
        on_expiry: str = "normal", now: datetime | None = None) -> dict:
    purpose = (purpose or "").strip()
    if len(purpose) < 5:
        raise ValueError("say what the task is in a few words (--purpose); it is recorded")
    if isinstance(hours, bool) or not isinstance(hours, (int, float)) or not 0 < hours <= MAX_HOURS:
        raise ValueError(f"a mission lasts more than 0 and at most {MAX_HOURS} hours")
    if outside not in ("ask", "deny") or on_expiry not in ("normal", "stop"):
        raise ValueError("outside is ask or deny; on_expiry is normal or stop")
    if not isinstance(agent, str) or not agent or len(agent) > 200:
        raise ValueError("agent is a name or a * pattern")
    start = now or _now()
    body = {"v": VERSION, "id": "msn_" + secrets.token_hex(6), "purpose": purpose[:300], "agent": agent,
            "started_at": _iso(start), "until": _iso(start + timedelta(seconds=round(hours * 3600))),
            "scope": check_scope(scope), "outside": outside, "on_expiry": on_expiry, "kid": key.kid, "public": b64u(key.public)}
    return {**body, "sig": b64u(ed25519.sign(key.secret, canonical_bytes(body)))}


def verify(doc: Any, public: bytes | None = None) -> dict:
    """Check a mission's signature and shape offline; ``public`` pins the key (else the one inside is used)."""
    if not isinstance(doc, dict) or doc.get("v") != VERSION:
        return {"ok": False, "problems": ["not a Verfy mission"]}
    problems = []
    try:
        pub = public if public is not None else unb64u(doc["public"])
        if key_id(pub) != doc.get("kid"):
            problems.append("signed by another key")
        elif not ed25519.verify(pub, canonical_bytes({k: v for k, v in doc.items() if k != "sig"}), unb64u(doc["sig"])):
            problems.append("the signature does not check out")
    except (KeyError, ValueError):
        problems.append("the mission has no key or signature")
    try:
        check_scope(doc.get("scope"))
    except ValueError as e:
        problems.append(str(e))
    if _time(doc.get("started_at")) is None or _time(doc.get("until")) is None:
        problems.append("the mission has no start or end time")
    return {"ok": not problems, "problems": problems}


def active(doc: Any, now: datetime | None = None) -> bool:
    end = _time(doc.get("until")) if isinstance(doc, dict) else None
    return end is not None and (now or _now()) < end


# ---------------------------------------------------------------- this computer's mission

def read(home: Path) -> dict | None:
    try:
        data = json.loads((home / FILE).read_text("utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def start(home: Path, key: Key, **kw: Any) -> dict:
    from .control import _record, _write
    doc = new(key, **kw)
    _write(home / FILE, doc)
    _record(home, "mission_start", {"id": doc["id"], "purpose": doc["purpose"], "until": doc["until"], "mission_sha256": digest(doc)})
    return doc


def end(home: Path) -> dict | None:
    from .control import _record, _write
    doc = read(home)
    _write(home / FILE, None)
    if doc:
        _record(home, "mission_end", {"id": str(doc.get("id", ""))})
    return doc


def inject(pol: dict, home: Path, now: datetime | None = None) -> dict:
    """``pol`` with this computer's mission: while it runs, as ``pol["mission"]``; once it ran out with ``on_expiry``
    ``stop``, as a stop of the agents it covered. A mission only ever comes from this computer's file."""
    pol.pop("mission", None)
    doc = read(home)
    if not doc or not verify(doc)["ok"]:
        return pol
    if active(doc, now):
        pol["mission"] = {k: doc[k] for k in ("id", "purpose", "agent", "until", "scope", "outside")}
    elif doc.get("on_expiry") == "stop":
        stop = pol.get("stop") if isinstance(pol.get("stop"), dict) else {}
        entry = {"at": doc.get("until"), "reason": f"mission {doc.get('id')} ran out"}
        if doc.get("agent", "*") == "*":
            stop = {**stop, "all": stop.get("all") or entry}
        else:
            stop = {**stop, "agents": {**(stop.get("agents") if isinstance(stop.get("agents"), dict) else {}), doc["agent"]: entry}}
        pol["stop"] = stop
    return pol
