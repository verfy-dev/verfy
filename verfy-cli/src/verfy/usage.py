"""``verfy usage``: what the agents here used, from Claude Code's own transcripts, next to what Verfy decided.

Claude Code writes the tokens of every model response into its transcript (``~/.claude/projects``): input, output, and
the input read from or written to the prompt cache. This adds them up by day, project, model or session, each response
counted once, and puts the calls Verfy saw, asked about and blocked next to them from the ledger. Prices change and
differ by plan, so Verfy has none built in: give your own per million tokens (``--price MODEL=INPUT,OUTPUT``) and it
estimates the cost. It reads only.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Iterable

FIELDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")


def _ts(v: object) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def responses(root: Path | None = None, days: int = 7, now: float | None = None) -> Iterable[dict]:
    """One record per model response in transcripts changed in the last ``days`` days."""
    root = root or Path.home() / ".claude" / "projects"
    if not root.is_dir():
        return
    cutoff = (now or time.time()) - days * 86400
    seen: set[str] = set()
    for p in root.rglob("*.jsonl"):
        try:
            if p.stat().st_mtime < cutoff:
                continue
            fh = p.open("r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for line in fh:
                if '"usage"' not in line:
                    continue
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                msg = e.get("message") if isinstance(e, dict) else None
                usage = msg.get("usage") if isinstance(msg, dict) else None
                t = _ts(e.get("timestamp"))
                if not isinstance(usage, dict) or t is None or t.timestamp() < cutoff:
                    continue
                key = str(msg.get("id") or e.get("requestId") or e.get("uuid"))
                if key in seen:
                    continue  # one response is written as several lines, each with the same usage
                seen.add(key)
                yield {"at": t, "session": str(e.get("sessionId") or ""), "project": str(e.get("cwd") or ""), "model": str(msg.get("model") or "?"),
                       **{f: int(usage.get(f) or 0) for f in FIELDS}}


def parse_prices(items: list[str]) -> dict[str, tuple[float, ...]]:
    """``MODEL=INPUT,OUTPUT[,CACHE_WRITE,CACHE_READ]`` in money per million tokens; ``*`` for any model. Without the
    cache prices, cache writes and reads are priced as input, which is an upper bound."""
    out = {}
    for item in items:
        model, _, pair = item.partition("=")
        parts = [x for x in pair.split(",") if x.strip()]
        if not model or len(parts) not in (2, 4):
            raise ValueError(f"a price is MODEL=INPUT,OUTPUT or MODEL=INPUT,OUTPUT,CACHE_WRITE,CACHE_READ per million tokens, not {item!r}")
        nums = tuple(float(x) for x in parts)
        out[model.strip()] = nums if len(nums) == 4 else (nums[0], nums[1], nums[0], nums[0])
    return out


def report(rows: Iterable[dict], receipts: Iterable[dict], by: str = "day", prices: dict[str, tuple[float, ...]] | None = None) -> dict:
    groups: dict[str, dict] = defaultdict(lambda: {**{f: 0 for f in FIELDS}, "responses": 0, "cost": 0.0, "priced": True, "sessions": set()})
    for r in rows:
        key = {"day": r["at"].strftime("%Y-%m-%d"), "project": r["project"], "model": r["model"], "session": r["session"]}[by]
        g = groups[key]
        g["responses"] += 1
        g["sessions"].add(r["session"])
        for f in FIELDS:
            g[f] += r[f]
        price = (prices or {}).get(r["model"]) or (prices or {}).get("*")
        if price:
            g["cost"] += (r["input_tokens"] * price[0] + r["output_tokens"] * price[1] + r["cache_creation_input_tokens"] * price[2]
                          + r["cache_read_input_tokens"] * price[3]) / 1e6
        else:
            g["priced"] = False
    by_session: dict[str, dict] = defaultdict(lambda: {"calls": 0, "asked": 0, "blocked": 0})
    by_day: dict[str, dict] = defaultdict(lambda: {"calls": 0, "asked": 0, "blocked": 0})
    for rc in receipts:
        if not isinstance(rc, dict) or (rc.get("outcome") or {}).get("of"):
            continue
        verdict = (rc.get("decision") or {}).get("verdict")
        t = _ts(rc.get("issued_at"))
        for bucket in (by_session[str(rc.get("session") or "")], by_day[t.strftime("%Y-%m-%d")] if t else None):
            if bucket is None:
                continue
            bucket["calls"] += 1
            bucket["asked"] += verdict == "ask"
            bucket["blocked"] += verdict == "deny"
    out = {}
    for key, g in sorted(groups.items()):
        if by == "day":  # the receipts of that day, whatever session they belong to
            verfy = dict(by_day.get(key, {"calls": 0, "asked": 0, "blocked": 0}))
        else:  # the receipts of the sessions in the group, over their whole life
            verfy = {"calls": 0, "asked": 0, "blocked": 0}
            for sid in g["sessions"]:
                for k in verfy:
                    verfy[k] += by_session.get(sid, {}).get(k, 0)
        out[key] = {**{f: g[f] for f in FIELDS}, "responses": g["responses"], "sessions": len(g["sessions"]), "verfy": verfy,
                    "cost": round(g["cost"], 6) if prices and g["priced"] else None}
    total = {f: sum(v[f] for v in out.values()) for f in FIELDS}
    return {"by": by, "groups": out, "total": total, "priced": bool(prices)}
