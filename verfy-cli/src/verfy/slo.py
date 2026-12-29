"""``verfy slo``: how reliably the agents here work, from their receipts, against the targets you set.

Since 0.36.0 a call that runs gets a result receipt (``outcome.of``) with whether it failed and how long it took; a
receipt that ``Recorder`` writes when the action ended says so itself (its own status, ``ok`` or ``error``). A result
receipt that comes later wins over it (0.84.0). This adds them up by agent or by tool: calls, the share that succeeded, the time a call took (median and 95th percentile),
and the share Verfy blocked or asked about. With targets (``--success 0.95 --p95-ms 5000 --max-blocked 0.05``) each
group with enough calls passes or misses, and the exit code says whether any missed, for a cron job or a CI step.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Iterable


def _pct(values: list[int], q: float) -> int | None:
    if not values:
        return None
    v = sorted(values)
    return v[min(len(v) - 1, max(0, int(round(q * (len(v) - 1)))))]


def _time(v: object) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def _ms(outcome: dict) -> int | None:
    v = outcome.get("duration_ms")
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def report(receipts: Iterable[dict], by: str = "agent", days: int = 7, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    keep = [r for r in receipts if isinstance(r, dict) and (t := _time(r.get("issued_at"))) and t >= since]
    calls: dict[str, dict] = {}
    key_of: dict[str, str] = {}
    ended: dict[str, tuple[str, int | None]] = {}  # receipt id -> how the call ended, and how long it took
    groups: dict[str, dict] = defaultdict(lambda: {"calls": 0, "blocked": 0, "asked": 0, "ok": 0, "error": 0, "ms": []})
    for r in keep:
        if (r.get("outcome") or {}).get("of"):
            continue
        a = r.get("action") or {}
        key = str(r.get("agent") or "?") if by == "agent" else f"{a.get('server', '')}/{a.get('tool', '')}".strip("/")
        calls[str(r.get("id"))] = r
        key_of[str(r.get("id"))] = key
        g = groups[key]
        g["calls"] += 1
        verdict = (r.get("decision") or {}).get("verdict")
        g["blocked"] += verdict == "deny"
        g["asked"] += verdict == "ask"
        o = r.get("outcome") or {}
        if o.get("status") in ("ok", "error"):  # written when the action had ended (Recorder), so it is a result too
            ended[str(r.get("id"))] = (o["status"], _ms(o))
    for r in sorted((r for r in keep if (r.get("outcome") or {}).get("of")), key=lambda r: _time(r.get("issued_at")) or now):
        o = r["outcome"]
        if o["of"] in key_of and o.get("status") in ("ok", "error"):  # "pending": not finished yet
            ended[o["of"]] = (o["status"], _ms(o) if _ms(o) is not None else ended.get(o["of"], ("", None))[1])
    for rid, (status, ms) in ended.items():
        g = groups[key_of[rid]]
        g[status] += 1
        if ms is not None:
            g["ms"].append(ms)
    out = {}
    for key, g in sorted(groups.items()):
        finished = g["ok"] + g["error"]
        out[key] = {"calls": g["calls"], "finished": finished,
                    "success": round(g["ok"] / finished, 4) if finished else None,
                    "p50_ms": _pct(g["ms"], 0.5), "p95_ms": _pct(g["ms"], 0.95),
                    "blocked": round(g["blocked"] / g["calls"], 4) if g["calls"] else None,
                    "asked": round(g["asked"] / g["calls"], 4) if g["calls"] else None}
    return {"by": by, "days": days, "groups": out}


def judge(rep: dict, success: float | None = None, p95_ms: int | None = None, max_blocked: float | None = None, minimum: int = 20) -> dict:
    """Each group with at least ``minimum`` calls against the targets given: ``met``, ``missed`` or ``too few``."""
    verdicts = {}
    for key, g in rep["groups"].items():
        if g["calls"] < minimum or ((success is not None or p95_ms is not None) and not g["finished"]):
            verdicts[key] = {"status": "too few", "missed": []}  # no result receipts to judge success or time by
            continue
        missed = []
        if success is not None and g["success"] is not None and g["success"] < success:
            missed.append(f"success {g['success']:.1%} < {success:.1%}")
        if p95_ms is not None and g["p95_ms"] is not None and g["p95_ms"] > p95_ms:
            missed.append(f"p95 {g['p95_ms']} ms > {p95_ms} ms")
        if max_blocked is not None and g["blocked"] is not None and g["blocked"] > max_blocked:
            missed.append(f"blocked {g['blocked']:.1%} > {max_blocked:.1%}")
        verdicts[key] = {"status": "missed" if missed else "met", "missed": missed}
    return verdicts
