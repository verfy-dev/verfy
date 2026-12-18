"""One enforcement model on every system (0.64.0): ``verfy run --isolate``, ``verfy enforce status``, the parity table.

Verfy acts on an agent in four steps, the same for a shell command, a file, a web page, the screen or an MCP tool:

1. **intercept**: the call reaches Verfy before it runs: the agent's hook (each tool call), the MCP gateway (each
   server tool call), the egress proxy (each connection), the watch (each program start);
2. **decide**: one engine with one set of rules (``precheck.py``, and ``verfy-engine.mjs`` held to the same answers)
   gives allow, ask or deny, whatever the call came through;
3. **hold**: what cannot be decided before it runs is held by the operating system's own sandbox, so the answer does
   not depend on the code behaving;
4. **record**: every decision is a signed receipt in a hash chain.

Steps 1, 2 and 4 are the same on Linux, macOS and Windows. Step 3 is each system's own kernel, and ``--isolate`` asks
each for the same four limits: writes only in the project, no reading of the credential folders, connections only
where the policy allows them (through the proxy, where the kernel can hold that) or none, and every program it starts
checked. ``PARITY`` says where a system falls short of that, so nobody has to guess.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

LIMITS = ("writes", "reads", "network", "programs")

# what --isolate gives on each system, and how it is held
PARITY: dict[str, dict[str, dict[str, str]]] = {
    "linux": {
        "writes": {"level": "kernel", "how": "Landlock: only the project, the temporary folders and --allow-write paths"},
        "reads": {"level": "kernel", "how": "Landlock (0.64.0): everything but the credential folders (~/.ssh, ~/.aws, ~/.verfy and the rest)"},
        "network": {"level": "kernel", "how": "Landlock ABI 4 (Linux 6.7+): TCP only to Verfy's proxy, which checks each host; UDP closed by seccomp. Older kernels: through the proxy, not held"},
        "programs": {"level": "before", "how": "seccomp user notification: each program start checked before it runs; Landlock refuses any program in the temporary folders or Downloads (0.65.0), and the watch any program whose file was written during the run (0.66.0)"},
    },
    "darwin": {
        "writes": {"level": "kernel", "how": "Seatbelt: only the project and the temporary folders"},
        "reads": {"level": "kernel", "how": "Seatbelt (0.64.0): the credential folders refused"},
        "network": {"level": "kernel", "how": "Seatbelt: connections only to Verfy's proxy, which checks each host"},
        "programs": {"level": "after", "how": "Seatbelt refuses, before it runs, any program in the temporary folders or Downloads (0.65.0) and any program in the project that was not there when the run started (0.67.0); others the watch checks within about 50 ms"},
    },
    "win32": {
        "writes": {"level": "kernel", "how": "AppContainer: only the project and --allow-write paths"},
        "reads": {"level": "kernel", "how": "AppContainer: none of the user's own folders at all, which is more than the credential folders"},
        "network": {"level": "kernel", "how": "AppContainer: none (Windows refuses each connection); after an administrator's one-time `verfy enforce windows network-setup`, only through Verfy's proxy, the rest refused by Windows' firewall (0.65.0)"},
        "programs": {"level": "after", "how": "the container may start no program from its temporary folder (0.65.0) and no program written during the run (0.66.0), refused by Windows before it runs; others the watch checks within about 50 ms, or before they run with an App Control policy an administrator deploys"},
    },
}


def system() -> str:
    return "win32" if os.name == "nt" else "darwin" if sys.platform == "darwin" else "linux" if sys.platform.startswith("linux") else sys.platform


def secret_paths(home: Path | None = None, policy: dict | None = None) -> list[Path]:
    """The credential folders and files on this computer (sandbox.CREDENTIALS, the policy's sensitive files)."""
    from .sandbox import CREDENTIALS
    home = home or Path.home()
    names = list(CREDENTIALS) + [p for p in ((policy or {}).get("files") or {}).get("sensitive", [])
                                 if isinstance(p, str) and not any(c in p for c in "*?[")]
    out: list[Path] = []
    for name in names:
        p = (home / name[2:]) if name.startswith("~/") else Path(os.path.expanduser(name))
        if p.exists() and p not in out:
            out.append(p)
    return out


def temp_paths() -> list[Path]:
    """The folders no program may be started from under --isolate: the temporary folders and Downloads, where a
    program the agent fetched or wrote to run once lands (0.65.0)."""
    import tempfile
    names = ["/tmp", "/var/tmp", "/dev/shm", "/private/tmp", "/private/var/tmp", tempfile.gettempdir(), os.environ.get("TMPDIR") or "",
             str(Path.home() / "Downloads")]
    out: list[Path] = []
    for n in names:
        if n and os.path.isdir(n):
            p = Path(os.path.realpath(n))
            if p not in out and p != Path("/"):
                out.append(p)
    return out


def isolate_flags(sysname: str | None = None, abi: int | None = None) -> dict[str, Any]:
    """The flags --isolate stands for on this system."""
    sysname = sysname or system()
    if sysname == "win32":
        return {"appcontainer": True}
    if sysname == "darwin":
        return {"native_sandbox": True, "proxy": True, "hide_secrets": True, "no_exec_temp": True, "no_exec_new": True}
    if abi is None:
        from . import landlock
        abi = landlock.abi()
    if abi < 1:
        raise OSError("this Linux has no Landlock, so --isolate cannot hold the command; use --container")
    from . import landlock
    return {"landlock": True, "proxy": abi >= landlock.NET_ABI, "watch": True, "hide_secrets": True, "no_exec_temp": True, "no_exec_new": True}


# ------------------------------------------------------------------ what is in force on this computer

HOOK_FILES = {
    "Claude Code": "~/.claude/settings.json", "Cursor": "~/.cursor/hooks.json", "GitHub Copilot": "~/.copilot/hooks/verfy.json",
    "Codex": "~/.codex/config.toml", "Gemini CLI": "~/.gemini/settings.json",
}
MCP_FILES = ["~/.claude.json", "~/.cursor/mcp.json", "~/.gemini/settings.json", "~/.codex/config.toml", "./.mcp.json", "./.cursor/mcp.json"]


def _read(path: str) -> str:
    try:
        return Path(os.path.expanduser(path)).read_text("utf-8", "replace")
    except OSError:
        return ""


def _servers(text: str) -> tuple[int, int]:
    """(servers, servers behind Verfy's gateway) in an agent's MCP settings."""
    try:
        data = json.loads(text)
    except ValueError:
        total = text.count("[mcp_servers.")
        return total, text.count('"proxy"') if total else 0
    found: list[dict] = []

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                if k in ("mcpServers", "servers", "mcp_servers") and isinstance(v, dict):
                    found.extend(s for s in v.values() if isinstance(s, dict))
                else:
                    walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(data)
    behind = sum(1 for s in found if "verfy" in str(s.get("command", "")) and "proxy" in json.dumps(s.get("args", [])))
    return len(found), behind


def status(policy: dict | None = None, home: Path | None = None) -> dict[str, Any]:
    """Every layer of the model and whether it is on here."""
    sysname = system()
    hooks = {agent: re.search(r"verfy(?:\.[eE][xX][eE])?[\"'\\]*\s+hook\b", _read(f)) is not None for agent, f in HOOK_FILES.items()
             if Path(os.path.expanduser(f)).exists()}
    total = behind = 0
    for f in MCP_FILES:
        t = _read(f)
        if t:
            a, b = _servers(t)
            total, behind = total + a, behind + b
    scripts = (policy or {}).get("scripts") if isinstance((policy or {}).get("scripts"), dict) else {}
    hold: dict[str, Any] = {"system": sysname}
    if sysname == "linux":
        from . import landlock
        hold["landlock_abi"] = landlock.abi()
        hold["isolate"] = hold["landlock_abi"] >= 1
    elif sysname == "darwin":
        hold["isolate"] = bool(shutil.which("sandbox-exec") or Path("/usr/bin/sandbox-exec").exists())
    elif sysname == "win32":
        from . import appcontainer
        hold["isolate"] = appcontainer.available()
    app_control = None
    if sysname == "win32":
        from . import appctl
        app_control = appctl.status(home)
    layers = [
        {"step": "intercept", "layer": "agent hooks", "on": any(hooks.values()),
         "detail": ", ".join(f"{a}: {'on' if v else 'off'}" for a, v in hooks.items()) or "no agent settings found"},
        {"step": "intercept", "layer": "MCP gateway", "on": behind > 0 and behind == total,
         "detail": f"{behind} of {total} MCP servers behind `verfy proxy`" if total else "no MCP servers found"},
        {"step": "intercept", "layer": "browser and screen", "on": any(hooks.values()),
         "detail": "page code, browser pages, state, clicks and typing are checked as tool calls when a hook is on"},
        {"step": "decide", "layer": "rules", "on": True, "detail": "one engine, the same rules for every way in"},
        {"step": "hold", "layer": "held commands", "on": scripts.get("contain") == "on",
         "detail": "unreadable commands run in the sandbox (scripts.contain)" if scripts.get("contain") == "on" else "off: unreadable commands ask (scripts.contain)"},
        {"step": "hold", "layer": "OS sandbox (--isolate)", "on": bool(hold.get("isolate")),
         "detail": "; ".join(f"{k}: {v['level']}" for k, v in PARITY.get(sysname, {}).items()) or "not offered on this system"},
    ]
    if app_control is not None:
        layers.append({"step": "hold", "layer": "App Control policy", "on": app_control.get("deployed") is True,
                       "detail": app_control.get("summary", "")})
    layers.append({"step": "record", "layer": "receipts", "on": True, "detail": "every decision signed and chained"})
    return {"system": sysname, "layers": layers, "parity": PARITY.get(sysname, {}), "hold": hold}


def report(res: dict) -> str:
    lines = [f"Verfy enforcement on this computer ({res['system']})"]
    for l in res["layers"]:
        lines.append(f"  {'ON ' if l['on'] else 'off'}  {l['step']:<9} {l['layer']:<24} {l['detail']}")
    lines.append("  `verfy run --isolate -- CMD` here:")
    for k, v in res["parity"].items():
        lines.append(f"    {k:<9} {v['level']:<7} {v['how']}")
    return "\n".join(lines)


# ------------------------------------------------------------------ one record for every surface (0.65.0)

SURFACES = ("shell", "file", "network", "browser", "mcp", "subprocess", "dynamic code")
LAYERS = ("agent hook", "MCP gateway", "egress proxy", "watch")
DYNAMIC = {"VFY-SCRIPT-002", "VFY-SCRIPT-003", "VFY-SCRIPT-004", "VFY-SCRIPT-006", "VFY-SH-021", "VFY-SH-024", "VFY-SH-041", "VFY-WEB-004"}
AGENT_SERVERS = {"claude-code", "cursor", "codex", "gemini", "copilot", "windsurf", "cline", "devin", ""}


def classify_receipt(r: dict) -> tuple[str, str]:
    """(surface, layer) of one receipt: what the action was, and which way into Verfy it came."""
    act = r.get("action") if isinstance(r.get("action"), dict) else {}
    server, kind = str(act.get("server") or ""), str(act.get("kind") or "other")
    rules = set((r.get("decision") or {}).get("rules") or []) if isinstance(r.get("decision"), dict) else set()
    if server == "verfy-watch":
        return "subprocess", "watch"
    if server == "verfy-proxy":
        return "network", "egress proxy"
    # the hooks name their agent (claude-code, cursor, ...); the gateway names the policy's agent ("agent" by default)
    hooked = server in AGENT_SERVERS or str(r.get("agent") or "") in AGENT_SERVERS - {""}
    layer = "agent hook" if hooked else "MCP gateway"
    if rules & DYNAMIC:
        return "dynamic code", layer
    if kind == "browser":
        return "browser", layer
    if kind == "shell":
        return "shell", layer
    if kind.startswith("file_"):
        return "file", layer
    if kind in ("network", "message"):
        return "network", layer
    return ("mcp" if server not in AGENT_SERVERS else "other"), layer


def ledger_report(receipts: list[dict]) -> dict[str, Any]:
    """Every surface by the way it reached Verfy, with what was decided and what was held, from the receipts."""
    table: dict[str, dict[str, dict[str, int]]] = {}
    for r in receipts:
        if not isinstance(r, dict):
            continue
        s, l = classify_receipt(r)
        cell = table.setdefault(s, {}).setdefault(l, {"allow": 0, "ask": 0, "deny": 0, "held": 0})
        v = str((r.get("decision") or {}).get("verdict") or "") if isinstance(r.get("decision"), dict) else ""
        if v in cell:
            cell[v] += 1
        if r.get("sandbox"):
            cell["held"] += 1
    missing = [s for s in SURFACES if s not in table]
    return {"surfaces": table, "receipts": len(receipts), "never_seen": missing}


def ledger_text(res: dict) -> str:
    lines = [f"What reached Verfy, by surface and the way in ({res['receipts']} receipts)"]
    for s in [*SURFACES, *sorted(set(res["surfaces"]) - set(SURFACES))]:
        for l, c in sorted((res["surfaces"].get(s) or {}).items()):
            lines.append(f"  {s:<13} {l:<13} allow {c['allow']:>6}  ask {c['ask']:>5}  deny {c['deny']:>5}  held {c['held']:>5}")
    if res["never_seen"]:
        lines.append("  no receipts for: " + ", ".join(res["never_seen"]) + " (not used, or not reaching Verfy: `verfy enforce status`)")
    return "\n".join(lines)


def parity_report() -> str:
    lines = ["What `verfy run --isolate` holds on each system (kernel: refused by the kernel; before: checked before it runs; after: stopped once seen)"]
    for limit in LIMITS:
        lines.append(f"  {limit}")
        for s, label in (("linux", "Linux"), ("darwin", "macOS"), ("win32", "Windows")):
            v = PARITY[s][limit]
            lines.append(f"    {label:<8} {v['level']:<7} {v['how']}")
    return "\n".join(lines)
