"""Verfy Exchange from the terminal (0.51.0): ``verfy exchange search`` and ``verfy exchange show``.

Verfy Exchange (verfy.dev/exchange, part of Verfy Cloud) is where organizations list agents others can hire for a task.
Each listing carries the agent's Verfy Passport. These commands read the public listings API (no account needed) and
check each passport here, offline, with the same code as ``verfy passport verify``: what the server says about a
passport is not taken on trust. ``--check-domain`` also fetches the issuer list the passport's owner published on its
domain (https://DOMAIN/.well-known/verfy-issuers.json).

Asking for a task, answering one and delivering happen on the Exchange page in Verfy Cloud, signed in as a member of
an organization.
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any

from . import passport

DEFAULT_URL = "https://verfy.dev"
SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$")
CAP = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]$")
MAX_BYTES = 6 * 1024 * 1024


def _get(url: str, timeout: float = 15.0) -> Any:
    if not url.startswith("https://") and not url.startswith("http://127.0.0.1") and not url.startswith("http://localhost"):
        raise ValueError("the Exchange address must be https://")
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "verfy-cli"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme checked above
        raw = resp.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("the answer is larger than 6 MB")
    return json.loads(raw.decode("utf-8"))


def search(base: str = DEFAULT_URL, capability: str | None = None) -> list[dict]:
    """The published listings, each with ``check``: what checking its passport here found."""
    if capability is not None and not CAP.match(capability):
        raise ValueError("a capability is 2 to 32 lowercase letters, digits or dashes")
    q = f"?capability={urllib.parse.quote(capability)}" if capability else ""
    data = _get(base.rstrip("/") + "/api/v1/exchange/listings" + q)
    out = []
    for l in data.get("listings") or []:
        if isinstance(l, dict):
            out.append({**l, "check": passport.check(l.get("passport"))})
    return out


def show(slug: str, base: str = DEFAULT_URL, check_domain: bool = False) -> dict:
    """One listing, its passport checked here, and (with ``check_domain``) the owner's domain."""
    if not SLUG.match(slug):
        raise ValueError("a listing's address is 3 to 48 lowercase letters, digits or dashes")
    data = _get(base.rstrip("/") + "/api/v1/exchange/listings/" + slug)
    l = data.get("listing") if isinstance(data, dict) else None
    if not isinstance(l, dict):
        raise ValueError("no such listing")
    res = {**l, "check": passport.check(l.get("passport"))}
    if l.get("work_record") is not None:
        from . import workrecord
        w = workrecord.check(l["work_record"])
        if w["subject"] != res["check"]["subject"] or w["issuer"] != res["check"]["issuer"]:
            w["problems"].append("it is the record of another agent")
            w["ok"] = False
        res["work_check"] = w
    if check_domain:
        res["domain_check"] = passport.check_domain(l.get("passport") or {})
    return res


def price(p: Any) -> str:
    if not isinstance(p, dict) or p.get("model") == "quote" or p.get("amount") is None:
        return "price on request"
    return f"{p['amount']:g} {p.get('currency') or ''} {'per hour' if p.get('model') == 'per_hour' else 'per task'}".replace("  ", " ")


def record_text(r: Any) -> str:
    if not isinstance(r, dict) or not r.get("requests"):
        return "no tasks taken yet"
    rating = f", rated {float(r['rating_avg']):.1f}/5 by {r['ratings']}" if r.get("ratings") else ""
    return f"{r.get('completed', 0)} of {r['requests']} completed, {r.get('disputed', 0)} disputed{rating}"
