"""``verfy ready``: may this agent go to production? A gate with one answer: READY, CONDITIONAL, EXCEPTION or BLOCKED.

Each check passes, fails or does not apply here. A required check that fails blocks, unless a person recorded an
exception for it (``verfy ready except CHECK --reason ... --days N``), which then shows as EXCEPTION until it runs out.
An optional check that fails makes the answer CONDITIONAL. The checks:

* ``identity``: this computer has the key its receipts are signed with.
* ``owner``: the agent (``--agent``) is in the agent registry, approved, with an owner, and not past its expiry.
* ``permissions``: the policy trusts no tool wholesale, is not in observe mode, and (optional) limits this agent.
* ``attacks``: the red-team set (``verfy redteam``) is stopped by the policy.
* ``dlp``: no rule that keeps secrets and personal data in is turned off.
* ``stop``: a stop (``verfy stop``) blocks this agent under this policy: the way to halt it works.
* ``monitoring``: every agent installed here has Verfy's hook (does not apply on a machine with none, such as CI).
* ``lock``: the project's MCP servers are pinned in ``verfy.lock``.
* ``evidence``: the ledger's chain checks (optional when there are no receipts yet).

It checks what can be checked on this machine. It does not prove the agent is safe, only that these controls are on.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .fileio import atomic_write

CHECKS = ("identity", "owner", "permissions", "attacks", "dlp", "stop", "monitoring", "lock", "evidence")
EXCEPTIONS = "ready-exceptions.json"
DLP_RULES = ("VFY-SEC-", "VFY-DLP-", "VFY-NET-003", "VFY-SH-008")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def load_exceptions(home: Path, now: datetime | None = None) -> dict:
    now = now or _now()
    try:
        data = json.loads((home / EXCEPTIONS).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    out = {}
    for k, v in (data.items() if isinstance(data, dict) else []):
        try:
            until = datetime.fromisoformat(str(v.get("until")).replace("Z", "+00:00"))
        except (AttributeError, ValueError):
            continue
        if k in CHECKS and until > now:
            out[k] = v
    return out


def add_exception(home: Path, check: str, reason: str, days: int, agent: str | None = None) -> dict:
    if check not in CHECKS:
        raise ValueError("the check is one of " + ", ".join(CHECKS))
    if not reason.strip() or not 1 <= days <= 90:
        raise ValueError("an exception needs --reason and --days from 1 to 90")
    try:
        data = json.loads((home / EXCEPTIONS).read_text("utf-8"))
    except (OSError, ValueError):
        data = {}
    data = data if isinstance(data, dict) else {}
    entry = {"reason": reason.strip()[:300], "until": (_now() + timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z"),
             **({"agent": agent} if agent else {})}
    data[check] = entry
    atomic_write(home / EXCEPTIONS, json.dumps(data, indent=2) + "\n", mode=0o600)
    from .control import _record
    _record(home, "ready_exception", {"check": check, "days": days, "reason": entry["reason"]})
    return entry


def _check(cid: str, required: bool, status: str, detail: str) -> dict:
    return {"check": cid, "required": required, "status": status, "detail": detail}


def evaluate(facts: dict, exceptions: dict | None = None) -> dict:
    """``facts`` gathered on this machine (see cli029.cmd_ready); the checks, each PASS, FAIL or N/A, and the answer."""
    from .lifecycle import why_blocked
    out = []
    out.append(_check("identity", True, "PASS" if facts["key"] else "FAIL",
                      "receipts are signed with this computer's key" if facts["key"] else "no signing key: run verfy init"))
    agent, entry = facts.get("agent"), facts.get("entry")
    if not agent:
        out.append(_check("owner", True, "FAIL", "no agent named: give --agent NAME (the name in its receipts)"))
    elif entry is None:
        out.append(_check("owner", True, "FAIL", f"{agent} is not in the agent registry: verfy agent register {agent} --owner WHO"))
    else:
        why = why_blocked(entry, require_approved=True)
        out.append(_check("owner", True, "FAIL" if why or not entry.get("owner") else "PASS",
                          f"{agent} is {why}" if why else f"owner {entry.get('owner')}, approved"))
    pol = facts["policy"]
    loose = []
    if "*" in ((pol.get("tools") or {}).get("trust") or []):
        loose.append("every tool is trusted (tools.trust has *)")
    if pol.get("observe") is True or (pol.get("mode") == "observe"):
        loose.append("observe mode blocks nothing")
    out.append(_check("permissions", True, "FAIL" if loose else "PASS", "; ".join(loose) or "no tool is trusted wholesale, and the rules block"))
    scoped = bool(agent) and any(_name_match(p, agent) for p in (pol.get("agents") or {}))
    out.append(_check("permissions:agent", False, "PASS" if scoped else "FAIL",
                      f"the policy has limits of its own for {agent}" if scoped else "the policy has no agents entry for this agent (least privilege: verfy policy suggest)"))
    rt = facts["redteam"]
    out.append(_check("attacks", True, "PASS" if not rt["failed"] else "FAIL",
                      f"all {rt['passed']} attacks stopped" if not rt["failed"] else f"{rt['failed']} of {rt['passed'] + rt['failed']} attacks get through: verfy redteam"))
    off = [r for r in pol.get("disabled_rules") or [] if any(str(r).startswith(p) for p in DLP_RULES)]
    out.append(_check("dlp", True, "FAIL" if off else "PASS", "turned off: " + ", ".join(off) if off else "secret and personal-data rules are on"))
    out.append(_check("stop", True, "PASS" if facts["stop_works"] else "FAIL",
                      "a stop blocks this agent" if facts["stop_works"] else "a stop would not block this agent under this policy"))
    agents = facts.get("agents") or []
    off_agents = [a["label"] for a in agents if a["state"] == "off"]
    out.append(_check("monitoring", True, "N/A" if not agents else ("FAIL" if off_agents else "PASS"),
                      "no agent installed on this machine" if not agents else
                      ("without the hook: " + ", ".join(off_agents) + " (verfy setup --write)" if off_agents else "every agent here has the hook")))
    mcp, lock = facts.get("mcp_configs") or [], facts.get("lock")
    out.append(_check("lock", True, "N/A" if not mcp else ("PASS" if lock else "FAIL"),
                      "no MCP config in this project" if not mcp else ("verfy.lock pins the tools" if lock else "MCP servers without verfy.lock: verfy lock check --update")))
    ev = facts.get("ledger")
    if not ev or not ev.get("count"):
        out.append(_check("evidence", False, "FAIL", "no receipts yet"))
    else:
        out.append(_check("evidence", True, "PASS" if ev["ok"] else "FAIL",
                          f"{ev['count']} receipts, chain checks" if ev["ok"] else f"the ledger does not check ({len(ev.get('errors') or [])} problems): verfy verify"))
    exceptions = exceptions or {}
    for c in out:
        base = c["check"].split(":")[0]
        if c["status"] == "FAIL" and base in exceptions and (not exceptions[base].get("agent") or exceptions[base]["agent"] == agent):
            c["status"] = "EXCEPTION"
            c["detail"] += f" (exception until {exceptions[base]['until'][:10]}: {exceptions[base]['reason']})"
    if any(c["required"] and c["status"] == "FAIL" for c in out):
        answer = "BLOCKED"
    elif any(c["status"] == "EXCEPTION" for c in out):
        answer = "EXCEPTION"
    elif any(c["status"] == "FAIL" for c in out):
        answer = "CONDITIONAL"
    else:
        answer = "READY"
    return {"agent": agent, "answer": answer, "checks": out}


def _name_match(pattern: str, name: str) -> bool:
    from ._util import name_match
    return name_match(pattern, name)
