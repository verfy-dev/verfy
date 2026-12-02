"""Which agent sessions have read outside text.

A web page or a tool's answer can carry instructions for the agent (prompt injection). No rule can tell whether the
agent obeyed them, but it can notice the order of events: once a session has read text from outside, what it does next
may come from that text. With ``session.after_outside_text`` on, the actions that can do harm from then on (the network,
messages, payments, deletes) need a person. It is a fact about the session, so no model has to judge the text.

The hook runs as a new process for every tool call, so the state is a file in ``~/.verfy/sessions``, named by a hash of
the session id. Only the tool's name is kept, never its arguments; from 0.42.0, when a result held text written as
instructions to the agent (injection.py), also which check it matched, never the text.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from ._util import host_match, name_match
from .fileio import atomic_write

KEEP_SECONDS = 7 * 86400


def _file(home: Path, session: str) -> Path:
    return home / "sessions" / (hashlib.sha256(session.encode("utf-8")).hexdigest()[:32] + ".json")


def source_of(home: Path, session: str) -> str | None:
    """What first brought outside text into this session, or None."""
    try:
        return str(json.loads(_file(home, session).read_text("utf-8"))["source"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def mark(home: Path, session: str, source: str, now: float | None = None) -> None:
    now = time.time() if now is None else now
    path = _file(home, session)
    if not path.exists():
        atomic_write(path, json.dumps({"source": source, "at": now}) + "\n", mode=0o600)
    for old in path.parent.glob("*.json"):
        try:
            if now - old.stat().st_mtime > KEEP_SECONDS:
                old.unlink()
        except OSError:
            pass


def _state(home: Path, session: str) -> dict:
    try:
        data = json.loads(_file(home, session).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def mark_instructions(home: Path, session: str, tool: str, what: str, now: float | None = None) -> None:
    """This session read a result whose text tells the agent what to do (injection.py, 0.42.0). The first one is kept;
    the file says which tool brought it and what the text did, never the text."""
    now = time.time() if now is None else now
    data = _state(home, session)
    if isinstance(data.get("instructions"), dict):
        return
    # its own mark, apart from "source" (outside text, VFY-SESSION-001): a file in the project is not outside text, and
    # clearing this one leaves that fact alone
    data["instructions"] = {"tool": tool[:120], "what": what[:200], "at": now}
    atomic_write(_file(home, session), json.dumps(data) + "\n", mode=0o600)


def instructions_of(home: Path, session: str) -> str | None:
    """What the instructions this session read did and where they came from, as a person would read it; or None."""
    found = _state(home, session).get("instructions")
    if not isinstance(found, dict):
        return None
    from .injection import described
    return described(str(found.get("tool") or "a tool"), str(found.get("what") or ""))


def marked(home: Path) -> list[dict]:
    """The sessions on this computer that read instructions, newest first (``verfy session list``)."""
    out = []
    for f in (home / "sessions").glob("*.json"):
        try:
            data = json.loads(f.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        found = data.get("instructions") if isinstance(data, dict) else None
        if isinstance(found, dict):
            out.append({"file": f.stem, "tool": found.get("tool"), "what": found.get("what"), "at": found.get("at")})
    return sorted(out, key=lambda x: -(x["at"] or 0))


def clear(home: Path, session: str | None = None) -> int:
    """Forget the instructions mark of one session (by its id or the start of its file name), or of all; how many."""
    n = 0
    for f in (home / "sessions").glob("*.json"):
        if session and f.stem != _file(home, session).stem and not f.stem.startswith(session):
            continue
        try:
            data = json.loads(f.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and "instructions" in data:
            data.pop("instructions")
            atomic_write(f, json.dumps(data) + "\n", mode=0o600)
            n += 1
    return n


def trusted(policy: dict, full: str, tool: str) -> bool:
    return any(name_match(p, full) or name_match(p, tool) for p in (policy.get("tools") or {}).get("trust", []))


def _hosts(value: object, out: list[str]) -> None:
    if isinstance(value, str):
        for m in re.finditer(r"[A-Za-z][A-Za-z0-9+.-]*://([^/\s'\"<>`?#]+)", value):
            out.append(m.group(1).rsplit("@", 1)[-1].split(":")[0].lower())
    elif isinstance(value, dict):
        for v in value.values():
            _hosts(v, out)
    elif isinstance(value, list):
        for v in value:
            _hosts(v, out)


def trusted_source(policy: dict, action: dict) -> bool:
    """Every address this call reads from is on ``session.trusted_hosts``: your own docs site, your own API. A call
    without an address, or with one address off the list, is not trusted."""
    patterns = (policy.get("session") or {}).get("trusted_hosts") or []
    if not patterns:
        return False
    hosts: list[str] = []
    _hosts(action.get("arguments"), hosts)
    return bool(hosts) and all(any(host_match(p, h) for p in patterns) for h in hosts)


def outside_text(action: dict, decision: dict, policy: dict) -> str | None:
    """The tool's name if this call brings text from outside into the session, otherwise None."""
    tool = str(action.get("tool") or "")
    server = str(action.get("server") or "")
    full = f"{server}/{tool}" if server else tool
    if trusted(policy, full, tool):
        return None
    if decision.get("reaches_network") and server in ("", "claude-code") and trusted_source(policy, action):
        return None  # a fetch from a host the policy names as one of its own
    if decision.get("reaches_network") or server not in ("", "claude-code"):  # what an MCP server answers is outside text
        return full
    sources = (policy.get("session") or {}).get("sources", [])
    return tool if any(name_match(p, tool) for p in sources) else None
