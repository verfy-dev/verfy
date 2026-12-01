"""``verfy policy suggest``: least privilege from what the agents here actually did.

It reads the ledger only, writes nothing and changes no policy. For each agent with enough receipts in the period,
the risky kinds of call it never made (payment, message, network, file_delete, sql, shell) are suggested as "ask a
person first" in the policy's ``agents`` section: if the agent starts doing one of those, a person sees it. It also
lists the rules that asked and blocked most, so a rule that only gets in the way can be looked at. A person reads the
suggestion, tries it on past actions with ``verfy policy simulate``, and applies it if it fits.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Iterable

RISKY = ("payment", "message", "network", "file_delete", "sql", "shell")
MIN_RECEIPTS = 20


def _ts(v: object) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def suggest(receipts: Iterable[dict], days: int = 30, now: datetime | None = None, min_receipts: int = MIN_RECEIPTS) -> dict:
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=days)
    agents: dict[str, dict] = {}
    asked: Counter = Counter()
    denied: Counter = Counter()
    for r in receipts:
        if not isinstance(r, dict) or r.get("agent") in (None, "person"):
            continue  # stops, resumes, emergency access and missions are a person's, not an agent's
        t = _ts(r.get("issued_at"))
        if t is None or t < cutoff:
            continue
        if (r.get("outcome") or {}).get("of"):
            continue  # a result receipt repeats its call (0.36.0); count each call once
        a = agents.setdefault(str(r["agent"]), {"receipts": 0, "kinds": Counter(), "asked": 0, "denied": 0})
        a["receipts"] += 1
        a["kinds"][str((r.get("action") or {}).get("kind") or "other")] += 1
        verdict = (r.get("decision") or {}).get("verdict")
        rules = [x for x in (r.get("decision") or {}).get("rules") or [] if isinstance(x, str)]
        if verdict == "ask":
            a["asked"] += 1
            asked.update(rules)
        elif verdict == "deny":
            a["denied"] += 1
            denied.update(rules)
    policy: dict[str, dict] = {}
    report = {}
    for name, a in sorted(agents.items()):
        unused = [k for k in RISKY if a["kinds"].get(k, 0) == 0]
        enough = a["receipts"] >= min_receipts
        if enough and unused:
            policy[name] = {"kinds": {"ask": unused}}
        report[name] = {"receipts": a["receipts"], "kinds": dict(a["kinds"].most_common()), "asked": a["asked"], "denied": a["denied"],
                        "never": unused, "enough_data": enough}
    return {"days": days, "agents": report, "policy": {"agents": policy} if policy else {},
            "asked_most": asked.most_common(5), "blocked_most": denied.most_common(5), "min_receipts": min_receipts}
