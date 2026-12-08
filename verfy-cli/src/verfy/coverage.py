"""``verfy coverage``: the tool calls agents on this computer made that Verfy never saw.

Verfy only judges what goes through its hooks or its gateway (SECURITY_LIMITATIONS.md). A hook that was switched off,
removed, or never installed for a project leaves no trace in the ledger, so nothing in the ledger can show the gap.
The agent's own transcript can: Claude Code keeps one per session (``~/.claude/projects/*/*.jsonl``) with every tool
call it made. ``report`` counts those calls per session and the receipts Verfy wrote for the same session, from the day
of the first receipt on this computer on:

* ``unguarded``: calls and no receipt at all: the hook did not run for that session;
* ``partial``: fewer receipts than calls: some calls did not reach Verfy;
* ``guarded``: at least one receipt per call (a patch to several files writes one receipt per file).

It reads files and writes nothing. It shows a gap after the fact; it does not stop anything.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

MAX_LINE = 32 * 1024 * 1024


def _tool_lines(path: Path) -> Iterable[str]:
    """The lines of a transcript that can hold a tool call, read one at a time (a transcript can be gigabytes)."""
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if '"tool_use"' in line and len(line) <= MAX_LINE:
                yield line


def _ts(v: Any) -> float | None:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def claude_sessions(root: Path | None = None, days: int = 7, now: float | None = None) -> dict[str, dict]:
    """Tool calls per Claude Code session in transcripts changed in the last ``days`` days."""
    root = root or Path.home() / ".claude" / "projects"
    if not root.is_dir():
        return {}
    cutoff = (now or time.time()) - days * 86400
    out: dict[str, dict] = {}
    for p in root.rglob("*.jsonl"):
        try:
            if p.stat().st_mtime < cutoff:
                continue
            lines = list(_tool_lines(p))
        except OSError:
            continue
        for line in lines:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict) or entry.get("type") != "assistant":
                continue
            content = (entry.get("message") or {}).get("content") if isinstance(entry.get("message"), dict) else None
            if not isinstance(content, list):
                continue
            calls = [b for b in content if isinstance(b, dict) and b.get("type") == "tool_use" and isinstance(b.get("name"), str)]
            sid, t = entry.get("sessionId"), _ts(entry.get("timestamp"))
            if not calls or not isinstance(sid, str) or t is None or t < cutoff:
                continue
            s = out.setdefault(sid, {"session": sid, "calls": 0, "first": t, "last": t, "cwd": None, "tools": Counter()})
            s["calls"] += len(calls)
            s["first"], s["last"] = min(s["first"], t), max(s["last"], t)
            s["cwd"] = s["cwd"] or (entry.get("cwd") if isinstance(entry.get("cwd"), str) else None)
            s["tools"].update(b["name"] for b in calls)
    return out


def report(sessions: dict[str, dict], receipts: Iterable[dict]) -> dict:
    per_session: Counter = Counter()
    first_receipt = None
    for r in receipts:
        if not isinstance(r, dict):
            continue
        per_session[str(r.get("session", ""))] += 1
        t = _ts(r.get("issued_at"))
        if t is not None and (first_receipt is None or t < first_receipt):
            first_receipt = t
    rows = []
    before = 0
    for s in sessions.values():
        if first_receipt is None or s["last"] < first_receipt:
            before += 1
            continue  # the session ended before Verfy wrote anything here
        got = per_session.get(s["session"], 0)
        state = "unguarded" if got == 0 else "partial" if got < s["calls"] else "guarded"
        rows.append({"session": s["session"], "state": state, "calls": s["calls"], "receipts": got, "cwd": s["cwd"],
                     "first": datetime.fromtimestamp(s["first"]).astimezone().isoformat(timespec="minutes"),
                     "tools": dict(s["tools"].most_common(5))})
    rows.sort(key=lambda x: ({"unguarded": 0, "partial": 1, "guarded": 2}[x["state"]], -x["calls"]))
    calls = sum(x["calls"] for x in rows)
    missed = sum(x["calls"] - min(x["receipts"], x["calls"]) for x in rows)
    return {"sessions": rows, "calls": calls, "missed": missed, "before_verfy": before,
            "states": dict(Counter(x["state"] for x in rows)), "receipts_seen": first_receipt is not None}


# ---------------------------------------------------------------- the coverage matrix (0.54.0)

ACTIONS = ("shell", "file", "network", "browser", "mcp", "process", "payment", "delegation", "a2a", "memory")
LEVELS = ("prevent", "detect-stop", "record", "none")
_MARK = {"prevent": "stops", "detect-stop": "after", "record": "record", "none": "-"}


def load() -> dict:
    """What Verfy sees and stops, per agent, framework and runtime (data/coverage_matrix.json, made by
    tests/make_coverage_matrix.py from what the hooks and integrations do)."""
    from importlib import resources
    return json.loads(resources.files("verfy").joinpath("data/coverage_matrix.json").read_text("utf-8"))


def matrix_text(m: dict) -> str:
    width = max(len(r["name"]) for r in m["rows"]) if m["rows"] else 10
    width = min(width, 44)
    head = "".join(f"{a[:8]:>9}" for a in ACTIONS)
    out = ["What Verfy sees and stops. stops: checked before it happens. tool: the same, when it is one of the agent's tools.",
           "after: seen once started, then stopped. record: a receipt only. -: not seen.", "",
           f"{'':{width}} {head}"]
    for group in ("agent", "framework", "runtime"):
        out.append(f"{group}s:")
        for r in (r for r in m["rows"] if r["group"] == group):
            name = r["name"] if len(r["name"]) <= width else r["name"][: width - 3] + "..."
            cells = [r["actions"][a] for a in ACTIONS]
            out.append(f"{name:{width}} " + "".join(f"{('tool' if c.get('scope') == 'tool' else _MARK[c['level']]):>9}" for c in cells))
    out += ["", "Each cell says how in `verfy coverage --matrix --json`; the same table is at https://verfy.dev/coverage."]
    return "\n".join(out)
