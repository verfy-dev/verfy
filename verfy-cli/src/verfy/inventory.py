"""The AI on this computer, as a bill of materials (0.70.0): ``verfy inventory``.

Every coding agent found here (Claude Code, Cursor, Codex CLI, Gemini CLI, Copilot, Windsurf, Devin, Claude Desktop),
whether Verfy's hook guards it, and every MCP server in their configs: how it is started (the program and its
package, never its arguments or environment, which may hold secrets), whether it runs behind Verfy's gateway, and what
``verfy scan`` finds in how it is launched. Also the receipt ledger and the signing keys.

``--cyclonedx`` writes it as a CycloneDX 1.6 BOM (agents as applications, MCP servers as services, which agent uses
which server as dependencies, Verfy's findings as properties), the format security teams already collect SBOMs in,
so the AI on each developer's computer lands next to the rest of their inventory. ``--fail-unguarded`` exits 1 when an
agent found here runs without Verfy's hook: for a fleet check, or a login script that notices a guard switched off.

It reads files only, never starts a server, and writes paths under the home folder as ``~``.
"""

from __future__ import annotations

import os
import time
import uuid
from pathlib import Path
from typing import Any

FORMAT = "verfy.inventory/1"


def _short(p: Path | str, home: Path) -> str:
    s = str(p)
    h = str(home)
    return "~" + s[len(h):].replace("\\", "/") if s.lower().startswith(h.lower()) else s.replace("\\", "/")


def _guard(agent_key: str, home: Path) -> tuple[str, str]:
    """("on" | "off" | "unreadable" | "no hooks", where): Verfy's hook for this agent at user level, or machine-wide."""
    from . import agents as agentlib
    from . import hook as hooks
    from .cli import _hook_state
    if agent_key not in hooks.INSTALL:
        return "no hooks", ""
    sysfile = agentlib.system_hooked(agent_key)
    if sysfile:
        return "on", str(sysfile)
    path = hooks.INSTALL[agent_key][1](False)
    return _hook_state(path, agent_key), _short(path, home)


def _launch(spec: dict) -> dict:
    """How a server is started, without its arguments: the program, and the package a runner fetches."""
    from . import discover
    out: dict[str, Any] = {}
    url = discover.server_url(spec)
    remote = discover.behind_gateway(spec)
    if remote:
        out.update({"transport": "remote", "url": remote["url"], "gateway": True})
    elif url:
        out.update({"transport": "remote", "url": url, "gateway": False})
    else:
        out.update({"transport": "stdio", "program": Path(str(spec.get("command") or "")).name, "gateway": out.get("gateway", False)})
        args = [str(a) for a in spec.get("args") or []]
        if out["program"].lower().removesuffix(".exe") == "verfy" and "proxy" in args:
            out["gateway"] = True
        try:
            pkg = discover.package_in(spec)
        except Exception:  # noqa: BLE001 - a config this reader does not know stays without a package
            pkg = None
        if pkg:
            out["package"] = pkg[2]
            out["ecosystem"] = pkg[1]
    if out.get("url"):
        out["url"] = out["url"].split("?", 1)[0]  # a token in the query string is not written down
    return out


def collect(home: Path | None = None, cwd: Path | None = None) -> dict:
    from . import __version__, discover
    from . import agents as agentlib
    home = home or Path.home()
    cwd = cwd or Path.cwd()
    agents = []
    for a in agentlib.found(home):
        state, where = _guard(a.hook or a.key, home) if a.hook else ("no hooks", "")
        agents.append({"key": a.key, "name": a.label, "guard": state, "hook_file": where})
    servers = []
    for cfg in discover.discover(home, cwd):
        owner = cfg["source"].split(" ")[0]
        for name, spec in (cfg.get("servers") or {}).items():
            if not isinstance(spec, dict):
                continue
            launch = _launch(spec)
            try:
                findings = sorted({f["rule"] for f in discover.check_server(name, spec) if f.get("rule") != "VFY-CFG-006"})
            except Exception:  # noqa: BLE001
                findings = []
            servers.append({"name": name, "agent": owner, "scope": cfg["source"].split(" ")[-1] if " " in cfg["source"] else "user",
                            "config": _short(cfg["path"], home), **launch, "findings": findings})
    vhome = Path(os.environ.get("VERFY_HOME") or home / ".verfy")
    ledger = vhome / "ledger.jsonl"
    try:
        receipts = sum(1 for line in ledger.open("rb") if line.strip()) if ledger.is_file() else 0
    except OSError:
        receipts = 0
    from . import hwkey
    hw = hwkey.load_key(vhome)
    return {"format": FORMAT, "verfy": __version__, "made": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "agents": agents, "servers": servers, "receipts": receipts,
            "hardware_key": {"kind": hw["kind"], "thumbprint": hw["thumbprint"]} if hw else None}


def unguarded(inv: dict) -> list[str]:
    return [a["name"] for a in inv["agents"] if a["guard"] not in ("on", "no hooks")]


def cyclonedx(inv: dict) -> dict:
    """CycloneDX 1.6 JSON."""
    def props(d: dict) -> list[dict]:
        return [{"name": f"verfy:{k}", "value": str(v) if not isinstance(v, list) else ",".join(v)} for k, v in d.items() if v not in (None, "", [])]
    components = []
    for a in inv["agents"]:
        components.append({"type": "application", "bom-ref": f"agent:{a['key']}", "name": a["name"], "group": "ai-agent",
                           "properties": props({"guard": a["guard"], "hook-file": a["hook_file"]})})
    services, deps = [], {}
    for i, s in enumerate(inv["servers"]):
        ref = f"mcp:{s['agent']}:{s['scope']}:{s['name']}:{i}"
        svc: dict[str, Any] = {"bom-ref": ref, "name": s["name"], "group": "mcp-server",
                               "properties": props({"agent": s["agent"], "scope": s["scope"], "config": s["config"], "transport": s["transport"],
                                                    "program": s.get("program"), "package": s.get("package"), "ecosystem": s.get("ecosystem"),
                                                    "behind-gateway": "yes" if s.get("gateway") else "no", "findings": s["findings"]})}
        if s.get("url"):
            svc["endpoints"] = [s["url"]]
            svc["x-trust-boundary"] = True
        services.append(svc)
        owner = next((a for a in inv["agents"] if a["key"] == s["agent"] or a["key"].startswith(s["agent"])), None)
        if owner:
            deps.setdefault(f"agent:{owner['key']}", []).append(ref)
    meta_props = props({"receipts": inv["receipts"], "hardware-key": (inv["hardware_key"] or {}).get("kind"),
                        "unguarded-agents": unguarded(inv)})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": inv["made"],
                         "tools": {"components": [{"type": "application", "name": "verfy", "version": inv["verfy"]}]},
                         "properties": meta_props},
            "components": components, "services": services,
            "dependencies": [{"ref": k, "dependsOn": v} for k, v in deps.items()]}
