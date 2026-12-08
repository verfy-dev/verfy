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
import os
import re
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


# ---------------------------------------------------------------- Codex CLI and Gemini CLI (0.59.0)

CODEX_CALLS = ("function_call", "local_shell_call", "custom_tool_call", "web_search_call")


def _session(out: dict, sid: str, agent: str, t: float, cwd: Any, names: list[str]) -> None:
    s = out.setdefault(sid, {"session": sid, "agent": agent, "calls": 0, "first": t, "last": t, "cwd": None, "tools": Counter()})
    s["calls"] += len(names)
    s["first"], s["last"] = min(s["first"], t), max(s["last"], t)
    s["cwd"] = s["cwd"] or (cwd if isinstance(cwd, str) else None)
    s["tools"].update(names)


def codex_sessions(root: Path | None = None, days: int = 7, now: float | None = None) -> dict[str, dict]:
    """Tool calls per Codex CLI session, from its rollout files (``~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl``):
    function calls, shell calls, custom tool calls and web searches."""
    root = root or Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "sessions"
    if not root.is_dir():
        return {}
    cutoff = (now or time.time()) - days * 86400
    out: dict[str, dict] = {}
    for p in root.rglob("rollout-*.jsonl"):
        try:
            if p.stat().st_mtime < cutoff:
                continue
            f = p.open("r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", p.name)
        sid, cwd = (m.group(1) if m else p.stem), None
        with f:
            for line in f:
                if len(line) > MAX_LINE:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue
                item = entry.get("payload") if isinstance(entry.get("payload"), dict) else entry
                if entry.get("type") == "session_meta":
                    sid = str(item.get("session_id") or item.get("id") or sid)
                    cwd = item.get("cwd")
                    continue
                kind = item.get("type")
                t = _ts(entry.get("timestamp"))
                if kind in CODEX_CALLS and t is not None and t >= cutoff:
                    name = item.get("name") or ("shell" if kind == "local_shell_call" else "web_search" if kind == "web_search_call" else kind)
                    _session(out, sid, "codex", t, cwd, [str(name)])
    return out


def gemini_sessions(root: Path | None = None, days: int = 7, now: float | None = None) -> dict[str, dict]:
    """Tool calls per Gemini CLI session, from its chat records (``~/.gemini/tmp/*/chats/session-*.jsonl``, and the
    older ``.json`` files): the ``toolCalls`` of its own messages, each id once."""
    root = root or Path.home() / ".gemini" / "tmp"
    if not root.is_dir():
        return {}
    cutoff = (now or time.time()) - days * 86400
    out: dict[str, dict] = {}
    for p in list(root.rglob("chats/*.jsonl")) + list(root.rglob("chats/*.json")):
        try:
            if p.stat().st_mtime < cutoff:
                continue
            text = p.read_text("utf-8", errors="replace") if p.stat().st_size <= MAX_LINE else ""
        except OSError:
            continue
        records: list[Any] = []
        if p.suffix == ".json":
            try:
                whole = json.loads(text)
            except ValueError:
                continue
            records = [whole, *(whole.get("messages") or [])] if isinstance(whole, dict) else []
        else:
            for line in text.splitlines():
                try:
                    records.append(json.loads(line))
                except ValueError:
                    continue
        sid, seen = None, set()
        for r in records:
            if not isinstance(r, dict):
                continue
            if isinstance(r.get("sessionId"), str):
                sid = r["sessionId"]
            if r.get("type") != "gemini" or not isinstance(r.get("toolCalls"), list) or not sid:
                continue
            for c in r["toolCalls"]:
                if not isinstance(c, dict) or c.get("id") in seen:
                    continue
                seen.add(c.get("id"))
                t = _ts(c.get("timestamp") or r.get("timestamp"))
                if t is not None and t >= cutoff:
                    _session(out, sid, "gemini", t, None, [str(c.get("name") or "tool")])
    return out


def report(sessions: dict[str, dict], receipts: Iterable[dict]) -> dict:
    per_session: Counter = Counter()
    by_agent: dict[str, list[float]] = {}
    first_receipt = None
    for r in receipts:
        if not isinstance(r, dict):
            continue
        per_session[str(r.get("session", ""))] += 1
        t = _ts(r.get("issued_at"))
        if t is not None:
            by_agent.setdefault(str(r.get("agent") or ""), []).append(t)
        if t is not None and (first_receipt is None or t < first_receipt):
            first_receipt = t
    rows = []
    before = 0
    for s in sessions.values():
        if first_receipt is None or s["last"] < first_receipt:
            before += 1
            continue  # the session ended before Verfy wrote anything here
        got = per_session.get(s["session"], 0)
        agent = s.get("agent") or "claude-code"
        if got == 0 and agent != "claude-code":  # an agent whose hook names the session another way: its receipts in the session's time
            got = sum(1 for t in by_agent.get(agent, []) if s["first"] - 5 <= t <= s["last"] + 60)
        state = "unguarded" if got == 0 else "partial" if got < s["calls"] else "guarded"
        rows.append({"session": s["session"], "agent": agent, "state": state, "calls": s["calls"], "receipts": got, "cwd": s["cwd"],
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
