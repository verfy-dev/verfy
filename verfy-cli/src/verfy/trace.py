"""``verfy trace`` and ``verfy timeline``: the agents in one or more ledgers, who handed work to whom, and what
happened in order.

**Trace** reads ledgers (this computer's, and those of agents with their own keys) and draws the hand-overs: a
``delegate`` receipt names the agent and the key it handed work to, and that agent's receipts are signed with that key,
so the chain runs from the first agent to the last across ledgers. Each agent shows how many calls it made, how many
needed a person and how many were blocked. Output as text, JSON or Graphviz DOT.

**Timeline** writes one self-contained HTML page with every receipt in a window, in order: when, which agent and
session, the tool, the decision and its rules, the outcome, a person's approval, and the stops, emergency access and
missions a person opened. It says at the top whether the chain checked out. It is for people looking into an incident;
the signed evidence stays the ledger (or ``verfy incident export``).
"""

from __future__ import annotations

import html
import json
from collections import Counter
from typing import Iterable

CONTROL_TOOLS = {"stop", "resume", "breakglass_open", "breakglass_close", "mission_start", "mission_end"}


def build(ledgers: Iterable[list[dict]]) -> dict:
    agents: dict[str, dict] = {}
    edges: list[dict] = []
    kid_to_agent: dict[str, str] = {}
    events: list[dict] = []
    for receipts in ledgers:
        for r in receipts:
            if not isinstance(r, dict):
                continue
            name = str(r.get("agent") or "?")
            kid = str(r.get("kid") or "")
            act = r.get("action") or {}
            dec = r.get("decision") or {}
            if name == "person" or (act.get("server") == "verfy" and act.get("tool") in CONTROL_TOOLS):
                events.append({"at": r.get("issued_at"), "what": act.get("tool"), "id": r.get("id")})
                continue
            key = f"{name} ({kid})" if kid else name
            kid_to_agent.setdefault(kid, key)
            a = agents.setdefault(key, {"agent": name, "kid": kid, "calls": 0, "asked": 0, "blocked": 0, "sessions": set(), "tools": Counter()})
            if (r.get("outcome") or {}).get("of"):
                continue  # a result receipt completes a call already counted
            a["calls"] += 1
            a["asked"] += dec.get("verdict") == "ask"
            a["blocked"] += dec.get("verdict") == "deny"
            a["sessions"].add(str(r.get("session") or ""))
            a["tools"][str(act.get("tool") or "")] += 1
            if act.get("server") == "verfy" and act.get("tool") == "delegate":
                args = act.get("args") if isinstance(act.get("args"), dict) else {}
                edges.append({"from": key, "to_agent": args.get("to_agent"), "to_kid": args.get("to_kid"), "at": r.get("issued_at"), "receipt": r.get("id")})
    for e in edges:
        e["to"] = kid_to_agent.get(str(e.get("to_kid") or ""), f"{e.get('to_agent')} ({e.get('to_kid')})")
    out_agents = {k: {**v, "sessions": len(v["sessions"]), "tools": dict(v["tools"].most_common(5))} for k, v in agents.items()}
    return {"agents": out_agents, "handovers": edges, "events": sorted(events, key=lambda e: str(e["at"]))}


def dot(graph: dict) -> str:
    def q(s: object) -> str:
        return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'

    lines = ["digraph verfy {", "  rankdir=LR;", "  node [shape=box, fontname=Helvetica];"]
    for key, a in graph["agents"].items():
        label = f"{a['agent']}\n{a['calls']} calls, {a['asked']} asked, {a['blocked']} blocked"
        lines.append(f"  {q(key)} [label={q(label)}];")
    for e in graph["handovers"]:
        lines.append(f"  {q(e['from'])} -> {q(e['to'])} [label={q(str(e.get('at', ''))[:16])}];")
    lines.append("}")
    return "\n".join(lines) + "\n"


def timeline_html(receipts: list[dict], verification: dict, title: str = "Verfy timeline") -> str:
    e = html.escape
    rows = []
    for r in receipts:
        act, dec, out = r.get("action") or {}, r.get("decision") or {}, r.get("outcome") or {}
        verdict = str(dec.get("verdict", ""))
        control = act.get("server") == "verfy" and act.get("tool") in CONTROL_TOOLS
        extra = []
        if dec.get("approved_by"):
            extra.append("approved by " + str(dec["approved_by"]))
        if isinstance(dec.get("approval"), dict) and dec["approval"].get("proofs"):
            extra.append(f"{len(dec['approval']['proofs'])} passkey proof(s)")
        if dec.get("breakglass"):
            extra.append("emergency access " + str(dec["breakglass"]))
        if dec.get("would"):
            extra.append("observe mode: would " + str(dec["would"]))
        if out.get("of"):
            extra.append(f"result of {out['of']}" + (f", {out['duration_ms']} ms" if isinstance(out.get("duration_ms"), int) else ""))
        cls = "control" if control else {"deny": "deny", "ask": "ask"}.get(verdict, "allow")
        rows.append(
            f"<tr class=\"{cls}\"><td>{e(str(r.get('seq', '')))}</td><td>{e(str(r.get('issued_at', '')))}</td><td>{e(str(r.get('agent', '')))}</td>"
            f"<td>{e(str(r.get('session', ''))[:24])}</td><td>{e(str(act.get('server') or ''))}/{e(str(act.get('tool', '')))}</td>"
            f"<td>{e(str(act.get('kind', '')))}</td><td>{e(verdict)}</td><td>{e(', '.join(dec.get('rules') or []))}</td>"
            f"<td>{e(str(out.get('status', '')))}</td><td>{e('; '.join(extra))}</td></tr>")
    counts = Counter(str((r.get("decision") or {}).get("verdict", "")) for r in receipts)
    ok = verification.get("ok")
    status = "The chain checks out: every signature and link." if ok else "The chain does NOT check out: " + "; ".join(
        str(x.get("error", x)) for x in (verification.get("errors") or [])[:5])
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>
:root {{ --bg: #fff; --fg: #111; --muted: #666; --line: #ddd; --deny: #fde8e8; --ask: #fff4d6; --control: #e8f0fe; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg: #111; --fg: #eee; --muted: #aaa; --line: #333; --deny: #3a1717; --ask: #3a3014; --control: #172338; }} }}
body {{ background: var(--bg); color: var(--fg); font: 14px/1.45 system-ui, sans-serif; margin: 16px; }}
table {{ border-collapse: collapse; width: 100%; }} th, td {{ border-bottom: 1px solid var(--line); padding: 4px 6px; text-align: left; vertical-align: top; }}
tr.deny {{ background: var(--deny); }} tr.ask {{ background: var(--ask); }} tr.control {{ background: var(--control); }}
.muted {{ color: var(--muted); }} .wrap {{ overflow-x: auto; }}
</style></head><body>
<h1>{e(title)}</h1>
<p><strong>{e(status)}</strong></p>
<p class="muted">{len(receipts)} receipts: {counts.get('allow', 0)} allowed, {counts.get('ask', 0)} needed a person, {counts.get('deny', 0)} blocked.
Blue rows are a person's stops, emergency access and missions. Arguments are hashes unless the receipts kept them.</p>
<div class="wrap"><table><thead><tr><th>#</th><th>When</th><th>Agent</th><th>Session</th><th>Tool</th><th>Kind</th><th>Decision</th><th>Rules</th><th>Outcome</th><th>Notes</th></tr></thead>
<tbody>
{chr(10).join(rows)}
</tbody></table></div>
</body></html>
"""


def as_json(graph: dict) -> str:
    return json.dumps(graph, indent=2)
