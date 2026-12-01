"""``verfy advisories``: which MCP servers configured on this computer a Verfy Advisory covers.

Verfy publishes its advisories as OSV records (https://verfy.dev/advisories/all.json). This reads the MCP configs
``verfy scan --discover`` reads, finds each server started through a package runner (npx, bunx, uvx, pipx), takes the
version written in the config (or, when none is written, the version the registry serves as latest today, since that
is what the runner fetches), and checks it against every advisory's affected ranges, the way Verfy Cloud's registry
does (``introduced <= version < fixed``, or ``<= last_affected``). It changes nothing.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Iterable

FEED = "https://verfy.dev/advisories/all.json"
ECOSYSTEM = {"npm": "npm", "pypi": "PyPI"}


def _parse(v: str) -> tuple[list[int], str]:
    m = re.match(r"^v?(\d+(?:\.\d+)*)(.*)$", v.strip())
    if not m:
        return [], v
    return [int(x) for x in m.group(1).split(".")], re.sub(r"^\+.*$", "", m.group(2))


def compare(a: str, b: str) -> int:
    """-1, 0 or 1, as Verfy Cloud compares versions: numbers first, and a release after its pre-releases."""
    (xa, ta), (xb, tb) = _parse(a), _parse(b)
    for i in range(max(len(xa), len(xb))):
        d = (xa[i] if i < len(xa) else 0) - (xb[i] if i < len(xb) else 0)
        if d:
            return 1 if d > 0 else -1
    if ta == tb:
        return 0
    if not ta:
        return 1
    if not tb:
        return -1
    return -1 if ta < tb else 1


def _name(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def affects(entry: dict, ecosystem: str, package: str, version: str) -> bool:
    pkg = entry.get("package") if isinstance(entry.get("package"), dict) else {}
    if pkg.get("ecosystem") != ecosystem or _name(str(pkg.get("name", "")), ecosystem) != _name(package, ecosystem):
        return False
    if version in (entry.get("versions") or []):
        return True
    for rng in entry.get("ranges") or []:
        if not isinstance(rng, dict) or rng.get("type") == "GIT":
            continue
        at = lambda e: e.get("introduced") or e.get("fixed") or e.get("last_affected") or e.get("limit") or "0"  # noqa: E731
        events = [e for e in rng.get("events") or [] if isinstance(e, dict)]
        events.sort(key=lambda e: (0, [], "") if at(e) == "0" else (1, *_parse(at(e))))
        inside = False
        for e in events:
            if "introduced" in e and (e["introduced"] == "0" or compare(version, e["introduced"]) >= 0):
                inside = True
            if "fixed" in e and compare(version, e["fixed"]) >= 0:
                inside = False
            if "last_affected" in e and compare(version, e["last_affected"]) > 0:
                inside = False
        if inside:
            return True
    return False


def fixed_versions(advisory: dict, ecosystem: str, package: str) -> list[str]:
    out = []
    for entry in advisory.get("affected") or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") == ecosystem and _name(str(pkg.get("name", "")), ecosystem) == _name(package, ecosystem):
            out += [e["fixed"] for r in entry.get("ranges") or [] for e in r.get("events") or [] if isinstance(e, dict) and "fixed" in e]
    return sorted(set(out), key=lambda v: _parse(v))


def check(found: Iterable[dict], feed: list[dict], latest: Callable[[str, str], str] | None = None) -> dict:
    """``found`` is what ``discover.discover`` returns; ``latest(pkg, ecosystem)`` looks up an unpinned package."""
    from .discover import package_in, written_version
    from .packages import package_name
    servers, hits = [], []
    for cfg in found:
        for name, spec in (cfg.get("servers") or {}).items():
            where = package_in(spec) if isinstance(spec, dict) else None
            if not where:
                continue
            _, eco, pkg = where
            ecosystem = ECOSYSTEM.get(eco, eco)
            pname = package_name(pkg, eco)
            version, how = written_version(pkg, eco), "pinned"
            if version is None:
                how = "latest"
                try:
                    version = latest(pkg, eco) if latest else None
                except Exception:  # noqa: BLE001 - a registry that does not answer leaves the version unknown
                    version = None
            row = {"server": name, "config": cfg.get("path"), "package": pname, "ecosystem": ecosystem, "version": version, "how": how}
            servers.append(row)
            if version is None:
                continue
            for adv in feed:
                if not isinstance(adv, dict) or adv.get("withdrawn"):
                    continue
                if any(affects(e, ecosystem, pname, version) for e in adv.get("affected") or [] if isinstance(e, dict)):
                    hits.append({**row, "id": adv.get("id"), "summary": adv.get("summary"), "aliases": adv.get("aliases") or [],
                                 "fixed": fixed_versions(adv, ecosystem, pname)})
    return {"servers": servers, "hits": hits, "advisories": len(feed)}


def load_feed(url: str = FEED, fetch: Callable[[str], str] | None = None) -> list[dict]:
    from .cosign import fetch_text
    data: Any = json.loads(fetch(url) if fetch else fetch_text(url, limit=8 * 1024 * 1024))
    if isinstance(data, dict):
        data = data.get("vulns") or data.get("advisories") or []
    return [a for a in data if isinstance(a, dict)] if isinstance(data, list) else []
