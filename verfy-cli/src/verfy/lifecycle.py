"""``verfy agent register | approve | suspend | resume | retire | transfer``: each agent's life, from first seen to retired.

An agent is easy to start and easy to forget: the person who set it up leaves, its token keeps working, nobody owns
it. This keeps a registry of the agents on this computer (``~/.verfy/agents.json``, which agents cannot write):

    discovered -> registered -> approved -> (active) -> suspended <-> approved -> retired

* ``discovered``: seen in the ledger or installed here, not registered yet.
* ``registered``: has an owner (a person's name or address) and, optionally, a date it expires.
* ``approved``: a person approved it at a terminal; ``active`` is shown once it has receipts.
* ``suspended``: every action is blocked (VFY-STOP-001) until its owner resumes it.
* ``retired``: blocked for good, and its key (``verfy agent create``) is revoked.

An agent past its expiry date is blocked like a suspended one. With ``"lifecycle": {"require_approved": true}`` in the
policy, an agent that is not approved is blocked too. ``verfy agent list --orphaned`` names agents nobody looks after:
no owner, past expiry, or no receipt for a month. Every change is a receipt.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .fileio import atomic_write

FILE = "agents.json"
STATES = ("registered", "approved", "suspended", "retired")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")  # with : for the gateway's mcp:<server> and the ACS Guardian's acs:<id>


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


def load(home: Path) -> dict:
    try:
        data = json.loads((home / FILE).read_text("utf-8"))
    except (OSError, ValueError):
        return {"agents": {}}
    return data if isinstance(data, dict) and isinstance(data.get("agents"), dict) else {"agents": {}}


def _save(home: Path, data: dict) -> None:
    atomic_write(home / FILE, json.dumps(data, indent=2, ensure_ascii=False) + "\n", mode=0o600)


def _record(home: Path, action: str, name: str, extra: dict | None = None) -> None:
    from .control import _record as record
    record(home, f"agent_{action}", {"agent": name, **(extra or {})})


def _change(home: Path, name: str, state: str, action: str, **fields: Any) -> dict:
    if not NAME.fullmatch(name):
        raise ValueError("an agent's name is letters, digits, dots, dashes, underscores and colons, at most 64")
    data = load(home)
    entry = data["agents"].get(name)
    if entry is None and action != "register":
        raise ValueError(f"{name} is not registered; run verfy agent register {name} --owner WHO first")
    if entry is not None and entry.get("state") == "retired":
        raise ValueError(f"{name} is retired; a retired agent does not come back (register it under a new name)")
    entry = entry or {"created": _iso(_now()), "history": []}
    if action in ("approve", "resume"):
        entry.pop("reason", None)  # the reason it was suspended no longer holds
    entry.update({k: v for k, v in fields.items() if v is not None and k != "note"})
    entry["state"] = state
    note = fields.get("reason") or fields.get("note")
    entry["history"] = (entry.get("history") or [])[-49:] + [{"at": _iso(_now()), "action": action, "state": state, **({"reason": note} if note else {})}]
    data["agents"][name] = entry
    _save(home, data)
    _record(home, action, name, {k: v for k, v in fields.items() if v is not None})
    return entry


def register(home: Path, name: str, owner: str, days: int | None = None) -> dict:
    owner = owner.strip()
    if not owner or len(owner) > 200:
        raise ValueError("--owner is the person who answers for this agent (a name or an address, at most 200 characters)")
    if days is not None and not 1 <= days <= 3650:
        raise ValueError("--days is from 1 to 3650")
    current = load(home)["agents"].get(name)
    if current and current.get("state") != "retired":
        raise ValueError(f"{name} is already registered ({current.get('state')}); use transfer to change its owner")
    expires = _iso(_now() + timedelta(days=days)) if days else None
    return _change(home, name, "registered", "register", owner=owner, expires=expires)


def approve(home: Path, name: str) -> dict:
    entry = load(home)["agents"].get(name) or {}
    if entry.get("state") == "suspended":
        raise ValueError(f"{name} is suspended; its owner resumes it with verfy agent resume")
    return _change(home, name, "approved", "approve")


def suspend(home: Path, name: str, reason: str = "") -> dict:
    return _change(home, name, "suspended", "suspend", reason=reason[:200] or None)


def resume(home: Path, name: str) -> dict:
    entry = load(home)["agents"].get(name) or {}
    if entry.get("state") != "suspended":
        raise ValueError(f"{name} is not suspended")
    return _change(home, name, "approved", "resume")


def retire(home: Path, name: str, reason: str = "") -> dict:
    return _change(home, name, "retired", "retire", reason=reason[:200] or None)


def transfer(home: Path, name: str, owner: str) -> dict:
    owner = owner.strip()
    if not owner or len(owner) > 200:
        raise ValueError("--owner is the new owner (a name or an address)")
    entry = load(home)["agents"].get(name)
    if not entry:
        raise ValueError(f"{name} is not registered")
    return _change(home, name, entry["state"], "transfer", owner=owner, note=f"owner {entry.get('owner', '?')} -> {owner}")


def why_blocked(entry: dict | None, require_approved: bool = False, now: datetime | None = None) -> str | None:
    """Why an agent may not act, or None."""
    now = now or _now()
    if entry is None:
        return "not in the agent registry, and the policy requires approved agents" if require_approved else None
    state = entry.get("state")
    reason = f": {entry['reason']}" if entry.get("reason") and state in ("suspended", "retired") else ""
    if state == "suspended":
        return f"suspended in the agent registry{reason}; its owner resumes it with verfy agent resume"
    if state == "retired":
        return f"retired in the agent registry{reason}"
    exp = _time(entry.get("expires"))
    if exp and exp <= now:
        return f"past its expiry date ({entry['expires'][:10]}); its owner registers it again with verfy agent register"
    if require_approved and state != "approved":
        return f"{state} but not approved, and the policy requires approved agents"
    return None


def inject(pol: dict, home: Path) -> dict:
    """``pol`` with every blocked agent added to its stop list, marked as the registry's (precheck.stopped)."""
    agents = load(home)["agents"]
    require = (pol.get("lifecycle") or {}).get("require_approved") is True if isinstance(pol.get("lifecycle"), dict) else False
    blocked = {n: why for n, e in agents.items() if (why := why_blocked(e))}
    me = str(pol.get("agent") or "")
    if require and me and me not in blocked:
        why = why_blocked(agents.get(me), require_approved=True)
        if why:
            blocked[me] = why
    if blocked:
        stop = pol.get("stop") if isinstance(pol.get("stop"), dict) else {}
        listed = dict(stop.get("agents") or {}) if isinstance(stop.get("agents"), dict) else {}
        for n, why in blocked.items():
            listed.setdefault(n, {"by": "lifecycle", "reason": why})
        pol["stop"] = {**stop, "agents": listed}
    return pol


def overview(home: Path, receipts: list[dict], installed: list[str] | None = None, days: int = 30, now: datetime | None = None) -> list[dict]:
    """Every agent known here: the registry, the agents in the ledger and the ones installed, with what to look at."""
    now = now or _now()
    agents = load(home)["agents"]
    last: dict[str, str] = {}
    calls: dict[str, int] = {}
    for r in receipts:
        if isinstance(r, dict) and isinstance(r.get("agent"), str):
            last[r["agent"]] = max(last.get(r["agent"], ""), str(r.get("issued_at") or ""))
            calls[r["agent"]] = calls.get(r["agent"], 0) + 1
    names = sorted(set(agents) | set(last) | set(installed or []))
    out = []
    for n in names:
        e = agents.get(n)
        state = (e or {}).get("state", "discovered")
        if state == "approved" and n in last:
            state = "active"
        seen = _time(last.get(n))
        problems = []
        if e is None:
            problems.append("not registered: nobody is named as its owner")
        elif not e.get("owner"):
            problems.append("no owner")
        why = why_blocked(e)
        if why and e and e.get("state") not in ("suspended", "retired"):
            problems.append(why)
        busy = max((t for t in (seen, _time((e or {}).get("created"))) if t), default=None)  # a new registration is not idle yet
        if e and e.get("state") in ("approved", "registered") and (busy is None or busy < now - timedelta(days=days)):
            problems.append(f"no receipt in {days} days: still needed?")
        out.append({"agent": n, "state": state, "owner": (e or {}).get("owner"), "expires": (e or {}).get("expires"),
                    "last_seen": last.get(n), "calls": calls.get(n, 0), "orphaned": bool(problems) and state not in ("retired", "suspended"),
                    "problems": problems})
    return out
