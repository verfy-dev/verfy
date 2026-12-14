"""``verfy completeness`` (0.65.0): every tool call an agent made, matched to its receipt, and the ledger checked
against what it said before.

``verfy coverage`` counts calls and receipts per session. This matches them one by one. A receipt keeps the hash of
the call's arguments salted with this computer's secret (receipts.salted_digest), so the same hash can be made again
from the agent's own transcript: Claude Code keeps every tool call it made, with its input, in
``~/.claude/projects/*/*.jsonl``. A call whose hash is not among the receipts of its session is one Verfy never saw:
the hook was off, removed, or skipped for it. Nothing an agent does through its tools can then go unrecorded without
this showing it.

The ledger itself is a hash chain, so a receipt changed or removed in the middle breaks it (``verfy verify``). Removing
the newest receipts, or writing a new chain in place of the old one, does not. So each run of this command records
the ledger's head (its last ``seq`` and that receipt's hash) in ``~/.verfy/heads.jsonl``, and checks that every head
recorded before is still in the ledger, with the same hash: a ledger cut short or rewritten since is named.
``--sign`` writes the whole result signed with this computer's key (``verfy.completeness/1``), to keep or hand over.

It reads files and writes only heads.jsonl (and the signed result when asked). Codex and Gemini transcripts are
counted by ``verfy coverage``; their receipts name calls another way, so they are not matched one by one here.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Iterable

from .canonical import canonical_bytes, digest
from .receipts import salted_digest

KIND = "verfy.completeness/1"
HEADS = "heads.jsonl"
MAX_LINE = 32 * 1024 * 1024


def transcript_calls(root: Path | None = None, days: int = 7, now: float | None = None) -> list[dict]:
    """Every tool call in Claude Code transcripts changed in the last ``days`` days: session, time, tool, input."""
    from .coverage import _ts
    root = root or Path.home() / ".claude" / "projects"
    if not root.is_dir():
        return []
    cutoff = (now or time.time()) - days * 86400
    out = []
    for p in root.rglob("*.jsonl"):
        try:
            if p.stat().st_mtime < cutoff:
                continue
            f = p.open("r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        with f:
            for line in f:
                if '"tool_use"' not in line or len(line) > MAX_LINE:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict) or entry.get("type") != "assistant" or not isinstance(entry.get("message"), dict):
                    continue
                t = _ts(entry.get("timestamp"))
                sid = entry.get("sessionId")
                if t is None or t < cutoff or not isinstance(sid, str):
                    continue
                for b in entry["message"].get("content") or []:
                    if isinstance(b, dict) and b.get("type") == "tool_use" and isinstance(b.get("name"), str):
                        out.append({"session": sid, "at": t, "tool": b["name"], "input": b.get("input"), "id": b.get("id"),
                                    "cwd": entry.get("cwd") if isinstance(entry.get("cwd"), str) else None, "agent": "claude-code"})
    return out


def codex_calls(root: Path | None = None, days: int = 7, now: float | None = None) -> list[dict]:
    """0.67.0: each tool call in Codex CLI's rollout files, with its call_id (matched by the call index)."""
    import os
    import re as _re
    from .coverage import CODEX_CALLS, _ts
    root = root or Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "sessions"
    if not root.is_dir():
        return []
    cutoff = (now or time.time()) - days * 86400
    out = []
    for p in root.rglob("rollout-*.jsonl"):
        try:
            if p.stat().st_mtime < cutoff:
                continue
            f = p.open("r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = _re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", p.name)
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
                    sid, cwd = str(item.get("session_id") or item.get("id") or sid), item.get("cwd")
                    continue
                t = _ts(entry.get("timestamp"))
                if item.get("type") in CODEX_CALLS and t is not None and t >= cutoff:
                    out.append({"session": sid, "at": t, "tool": str(item.get("name") or item.get("type")), "input": item.get("arguments"),
                                "id": item.get("call_id") or item.get("id"), "cwd": cwd, "agent": "codex"})
    return out


def gemini_calls(root: Path | None = None, days: int = 7, now: float | None = None) -> list[dict]:
    """0.67.0: each tool call in Gemini CLI's chat records, with its id (matched by the call index)."""
    from .coverage import _ts
    root = root or Path.home() / ".gemini" / "tmp"
    if not root.is_dir():
        return []
    cutoff = (now or time.time()) - days * 86400
    out, seen = [], set()
    for p in list(root.rglob("chats/*.jsonl")) + list(root.rglob("chats/*.json")):
        try:
            if p.stat().st_mtime < cutoff or p.stat().st_size > MAX_LINE:
                continue
            text = p.read_text("utf-8", errors="replace")
        except OSError:
            continue
        if p.suffix == ".json":
            try:
                whole = json.loads(text)
            except ValueError:
                continue
            records = [whole, *(whole.get("messages") or [])] if isinstance(whole, dict) else []
        else:
            records = []
            for ln in text.splitlines():
                try:
                    records.append(json.loads(ln))
                except ValueError:
                    continue
        sid = None
        for r in records:
            if not isinstance(r, dict):
                continue
            sid = r["sessionId"] if isinstance(r.get("sessionId"), str) else sid
            if r.get("type") != "gemini" or not isinstance(r.get("toolCalls"), list) or not sid:
                continue
            for c in r["toolCalls"]:
                if not isinstance(c, dict) or c.get("id") in seen:
                    continue
                seen.add(c.get("id"))
                t = _ts(c.get("timestamp") or r.get("timestamp"))
                if t is not None and t >= cutoff:
                    out.append({"session": sid, "at": t, "tool": str(c.get("name") or "tool"), "input": c.get("args"), "id": c.get("id"),
                                "cwd": None, "agent": "gemini"})
    return out


def load_index(home: Path) -> tuple[set[str], dict[str, float]]:
    """The call ids the hooks saw (hashed), and when each agent's first one was written."""
    from .hook import CALL_INDEX
    ids, first = set(), {}
    try:
        lines = (home / CALL_INDEX).read_text("utf-8").splitlines()
    except OSError:
        return ids, first
    for ln in lines:
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if isinstance(e, dict) and isinstance(e.get("call"), str):
            ids.add(e["call"])
            a, t = str(e.get("agent") or ""), float(e.get("at") or 0)
            first[a] = min(first.get(a, t), t)
    return ids, first


def call_hashes(call: dict, salt: bytes | None) -> set[str]:
    """The argument hashes the hook would have written for this call (a call can make several receipts)."""
    from .hook import action_from_payload
    acts = action_from_payload({"tool_name": call["tool"], "tool_input": call["input"]})
    acts = acts if isinstance(acts, list) else [acts]
    return {salted_digest(a.get("arguments", {}), salt) for a in acts}


def match(calls: list[dict], receipts: Iterable[dict], salt: bytes | None,
          index: tuple[set[str], dict[str, float]] | None = None) -> dict[str, Any]:
    from .coverage import _ts
    from .hook import call_id_hash
    ids, index_first = index or (set(), {})
    not_matched: dict[str, int] = {}
    seen: dict[str, set[str]] = {}
    first = None
    for r in receipts:
        if not isinstance(r, dict):
            continue
        h = (r.get("action") or {}).get("args_sha256") if isinstance(r.get("action"), dict) else None
        if isinstance(h, str):
            seen.setdefault(str(r.get("session", "")), set()).add(h)
        t = _ts(r.get("issued_at"))
        if t is not None and (first is None or t < first):
            first = t
    unobserved, observed, before = [], 0, 0
    for c in calls:
        agent = c.get("agent") or "claude-code"
        if first is None or c["at"] < first:
            before += 1  # made before Verfy wrote anything on this computer
            continue
        by_id = isinstance(c.get("id"), str) and call_id_hash(c["id"]) in ids
        if agent != "claude-code":
            # Codex and Gemini are matched by the call's id only, from the first one their hook indexed; an agent whose
            # hook sends no id is counted per session by `verfy coverage` instead, not reported as unseen here
            if agent not in index_first or c["at"] < index_first[agent]:
                not_matched[agent] = not_matched.get(agent, 0) + 1
                continue
            if by_id:
                observed += 1
            else:
                unobserved.append({"session": c["session"], "tool": c["tool"], "agent": agent, "cwd": c["cwd"], "args_sha256": None,
                                   "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(c["at"]))})
            continue
        hashes = call_hashes(c, salt)
        if by_id or hashes & seen.get(c["session"], set()):
            observed += 1
        else:
            unobserved.append({"session": c["session"], "tool": c["tool"], "agent": agent, "cwd": c["cwd"],
                               "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(c["at"])), "args_sha256": min(hashes) if hashes else None})
    return {"calls": observed + len(unobserved), "observed": observed, "unobserved": unobserved, "before_verfy": before,
            "not_matched": not_matched}


# ---------------------------------------------------------------- the ledger's heads

def head(receipts: list[dict]) -> dict | None:
    if not receipts:
        return None
    last = receipts[-1]
    return {"seq": last.get("seq"), "hash": digest(last), "id": last.get("id")}


def check_heads(receipts: list[dict], home: Path) -> list[str]:
    """Each head recorded before must still be in the ledger as it was. What is wrong, if anything."""
    by_seq = {r.get("seq"): r for r in receipts if isinstance(r, dict)}
    problems = []
    try:
        lines = (home / HEADS).read_text("utf-8").splitlines()
    except OSError:
        return []
    for line in lines:
        try:
            h = json.loads(line)
        except ValueError:
            continue
        r = by_seq.get(h.get("seq"))
        if r is None:
            problems.append(f"receipt #{h.get('seq')} (head on {h.get('at')}) is no longer in the ledger: it was cut short")
        elif digest(r) != h.get("hash"):
            problems.append(f"receipt #{h.get('seq')} differs from the one recorded on {h.get('at')}: the ledger was rewritten")
    return list(dict.fromkeys(problems))


def record_head(receipts: list[dict], home: Path) -> dict | None:
    h = head(receipts)
    if h is None:
        return None
    h = {**h, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    home.mkdir(parents=True, exist_ok=True)
    with (home / HEADS).open("a", encoding="utf-8") as f:
        f.write(json.dumps(h, sort_keys=True) + "\n")
    return h


def run(receipts: list[dict], key, home: Path, calls: list[dict], public: bytes | None = None) -> dict[str, Any]:
    from .receipts import verify_ledger
    chain = verify_ledger(receipts, public or key.public) if receipts else {"ok": True, "errors": []}
    heads = check_heads(receipts, home)
    res = match(calls, receipts, key.hash_salt(), load_index(home))
    h = record_head(receipts, home)
    ok = bool(chain.get("ok", not chain.get("errors"))) and not heads and not res["unobserved"]
    return {"type": KIND, "ok": ok, "receipts": len(receipts), "chain_ok": bool(chain.get("ok", not chain.get("errors"))),
            "chain_errors": (chain.get("errors") or [])[:10], "heads": heads, "head": h, **res}


def sign(res: dict, key) -> dict:
    from . import ed25519
    from .receipts import b64u
    body = {**res, "unobserved": res["unobserved"][:200], "kid": key.kid, "public": b64u(key.public),
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    return {**body, "sig": b64u(ed25519.sign(key.secret, canonical_bytes(body)))}


def report(res: dict) -> str:
    lines = [f"Verfy completeness: {res['calls']} tool calls since Verfy's first receipt, {res['observed']} with a receipt, "
             f"{len(res['unobserved'])} never seen by Verfy",
             f"  ledger: {res['receipts']} receipts, chain {'intact' if res['chain_ok'] else 'BROKEN'}"
             + (f", head #{res['head']['seq']} recorded" if res.get("head") else "")]
    for p in res["heads"]:
        lines.append(f"  LEDGER  {p}")
    for e in res["chain_errors"]:
        lines.append(f"  CHAIN   #{e.get('seq')}: {e.get('error')}")
    for u in res["unobserved"][:25]:
        lines.append(f"  UNSEEN  {u['at']}  {u.get('agent', 'claude-code'):<11} {u['tool']:<14} session {u['session'][:12]}  {u['cwd'] or ''}")
    for agent, n in sorted((res.get("not_matched") or {}).items()):
        lines.append(f"  {agent}: {n} call(s) not matched one by one (its hook sent no call id yet); `verfy coverage` counts them per session")
    if len(res["unobserved"]) > 25:
        lines.append(f"  ... and {len(res['unobserved']) - 25} more (--json for all)")
    lines.append("  every call matched and the ledger as it was" if res["ok"] else "  something was not seen or changed: see above")
    return "\n".join(lines)
