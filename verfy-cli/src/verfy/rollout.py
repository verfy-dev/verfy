"""``verfy policy rollout``: try a new policy on real calls before it decides anything, then promote it or roll back.

``start NEW.json`` keeps the policy in force and also checks every call against the new one in the shadow, for every
agent or only the ones named (``--agent``, a canary). Nothing is blocked by the new policy. ``status`` shows what it
would have changed: calls it would block or ask about that the current policy lets through (new blocks), and calls it
would let through that the current one stops (new allows), with the rules behind them. When the share of new blocks
goes above ``--max-new-blocks`` after ``--min-calls`` calls, the rollout rolls itself back. ``promote`` makes the new
policy the one in force (a person, at a terminal); ``rollback`` ends it. If the policy in force changes during the
rollout, ``status`` says so (drift). Counts are kept in ``~/.verfy/rollout.json``, not in receipts.
"""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from typing import Any

from .fileio import FileLock, atomic_write

STATE = "rollout.json"
CANDIDATE = "rollout-policy.json"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def load(home: Path) -> dict | None:
    try:
        data = json.loads((home / STATE).read_text("utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def start(home: Path, candidate: Path, base_sha: str, agents: list[str], max_new_blocks: float, min_calls: int) -> dict:
    from .policy import load_policy
    text = candidate.read_text("utf-8")
    load_policy(json.loads(text))  # refuses a policy that does not load
    if not 0 <= max_new_blocks <= 1 or not 1 <= min_calls <= 100_000:
        raise ValueError("--max-new-blocks is a share from 0 to 1, --min-calls from 1 to 100000")
    atomic_write(home / CANDIDATE, text if text.endswith("\n") else text + "\n", mode=0o600)
    state = {"state": "running", "started": _now(), "source": str(candidate), "base_sha": base_sha, "agents": agents,
             "max_new_blocks": max_new_blocks, "min_calls": min_calls,
             "calls": 0, "new_blocks": 0, "new_allows": 0, "rules": {}, "tools": {}}
    atomic_write(home / STATE, json.dumps(state, indent=2) + "\n", mode=0o600)
    from .control import _record
    _record(home, "rollout_start", {"source": candidate.name, "agents": agents or ["*"], "max_new_blocks": max_new_blocks})
    return state


def _covers(state: dict, agent: str) -> bool:
    from ._util import name_match
    return not state.get("agents") or any(name_match(p, agent) for p in state["agents"])


def shadow(home: Path, checked: list[tuple[dict, dict]], policy: dict, agent: str, context: dict | None = None) -> None:
    """Check these calls against the candidate too and count what would differ. Never raises, never decides."""
    try:
        state = load(home)
        if not state or state.get("state") != "running" or not _covers(state, agent):
            return
        from .policy import load_policy
        from .precheck import check
        cand = load_policy(json.loads((home / CANDIDATE).read_text("utf-8")), workspace=policy.get("workspace"))
        for key in ("stop", "breakglass", "home"):
            if key in policy:
                cand[key] = policy[key]
        diffs = []
        for action, decision in checked:
            new = check(action, cand, {**(context or {}), "agent": agent})
            old_v, new_v = decision.get("verdict"), new.get("verdict")
            tool = f"{action.get('server', '')}/{action.get('tool', '')}".strip("/")
            if old_v == "allow" and new_v in ("ask", "deny"):
                diffs.append(("new_blocks", [f["rule"] for f in new["findings"] if f["verdict"] != "allow"], tool))
            elif old_v in ("ask", "deny") and new_v == "allow":
                diffs.append(("new_allows", [f["rule"] for f in decision.get("findings") or []], tool))
            else:
                diffs.append((None, [], tool))
        with FileLock(home / STATE):
            state = load(home) or state
            if state.get("state") != "running":
                return
            for kind, rules, tool in diffs:
                state["calls"] += 1
                if kind:
                    state[kind] += 1
                    for r in rules[:5]:
                        state["rules"][r] = state["rules"].get(r, 0) + 1
                    state["tools"][tool] = state["tools"].get(tool, 0) + 1
            if state["calls"] >= state["min_calls"] and state["new_blocks"] / state["calls"] > state["max_new_blocks"]:
                state.update(state="rolled back", ended=_now(),
                             reason=f"{state['new_blocks']} of {state['calls']} calls would have been newly blocked, above {state['max_new_blocks']:.1%}")
            atomic_write(home / STATE, json.dumps(state, indent=2) + "\n", mode=0o600)
    except Exception:  # noqa: BLE001 - the shadow never gets in the way of the decision already made
        return


def status(home: Path, current_sha: str) -> dict | None:
    state = load(home)
    if not state:
        return None
    calls = state.get("calls") or 0
    top = sorted((state.get("rules") or {}).items(), key=lambda kv: -kv[1])[:8]
    return {**state, "drift": state.get("base_sha") != current_sha,
            "new_block_share": round(state["new_blocks"] / calls, 4) if calls else None, "top_rules": top}


def promote(home: Path, policy_file: Path) -> Path | None:
    state = load(home)
    if not state or state.get("state") != "running":
        raise ValueError("no rollout is running (a rolled-back one cannot be promoted: start it again)")
    backup = None
    if policy_file.exists():
        backup = policy_file.with_name(f"{policy_file.name}.{time.strftime('%Y%m%d-%H%M%S')}.bak")
        shutil.copy2(policy_file, backup)
    atomic_write(policy_file, (home / CANDIDATE).read_text("utf-8"), mode=0o600)
    state.update(state="promoted", ended=_now())
    atomic_write(home / STATE, json.dumps(state, indent=2) + "\n", mode=0o600)
    from .control import _record
    _record(home, "rollout_promote", {"calls": state["calls"], "new_blocks": state["new_blocks"], "new_allows": state["new_allows"]})
    return backup


def rollback(home: Path, reason: str = "") -> dict | None:
    state = load(home)
    if not state or state.get("state") != "running":
        return state
    state.update(state="rolled back", ended=_now(), reason=reason[:200] or "ended by a person")
    atomic_write(home / STATE, json.dumps(state, indent=2) + "\n", mode=0o600)
    from .control import _record
    _record(home, "rollout_rollback", {"calls": state["calls"], "reason": state["reason"]})
    return state


def summary_line(st: dict[str, Any]) -> str:
    share = st.get("new_block_share")
    return (f"{st['state']}: {st['calls']} calls checked in the shadow, {st['new_blocks']} newly blocked"
            + (f" ({share:.1%})" if share is not None else "") + f", {st['new_allows']} newly allowed")
