"""``verfy models``: which AI models the agents here used, whether the policy approves them, and what changed.

Claude Code writes the model of every response into its transcripts. This lists the models used in the last days, by
project, against the policy's ``models.allow`` (names or ``*`` patterns, such as ``claude-opus-*``), and remembers
what it saw, so a model that appears for the first time, or a project that switched models, is named the next time.
The other half is VFY-NET-005: with ``models.providers`` set, a tool call that reaches an AI provider's API not on the
list asks first. Exit code 1 when a model in use is not approved, for a scheduled check.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from ._util import name_match
from .fileio import atomic_write

SEEN = "models-seen.json"


def report(rows, allow: list[str] | None, seen: dict | None = None) -> dict:
    models: dict[str, dict] = defaultdict(lambda: {"responses": 0, "projects": set(), "first": None, "last": None})
    by_project: dict[str, set] = defaultdict(set)
    for r in rows:
        m = r["model"]
        if not m or m.startswith("<"):  # "<synthetic>": messages Claude Code writes itself, no model answered
            continue
        g = models[m]
        g["responses"] += 1
        g["projects"].add(r["project"])
        at = r["at"].isoformat()
        g["first"] = min(g["first"] or at, at)
        g["last"] = max(g["last"] or at, at)
        by_project[r["project"]].add(m)
    seen = seen or {}
    known = set(seen.get("models") or [])
    before = {p: set(v) for p, v in (seen.get("projects") or {}).items() if isinstance(v, list)}
    out = []
    for m, g in sorted(models.items(), key=lambda kv: -kv[1]["responses"]):
        approved = None if allow is None else any(name_match(p, m) for p in allow)
        out.append({"model": m, "responses": g["responses"], "projects": len(g["projects"]), "first": g["first"], "last": g["last"],
                    "approved": approved, "new": bool(seen) and m not in known})
    switched = sorted(p for p, ms in by_project.items() if p in before and ms - before[p])
    return {"models": out, "unapproved": [x["model"] for x in out if x["approved"] is False],
            "new": [x["model"] for x in out if x["new"]], "switched": switched,
            "state": {"models": sorted(known | set(models)), "projects": {p: sorted(before.get(p, set()) | ms) for p, ms in by_project.items()}}}


def load_seen(home: Path) -> dict:
    try:
        data = json.loads((home / SEEN).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_seen(home: Path, state: dict) -> None:
    atomic_write(home / SEEN, json.dumps(state, indent=2) + "\n")
