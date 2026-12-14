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
        "programs": {"level": "before", "how": "seccomp user notification: each program start checked before it runs"},
    },
    "darwin": {
        "writes": {"level": "kernel", "how": "Seatbelt: only the project and the temporary folders"},
        "reads": {"level": "kernel", "how": "Seatbelt (0.64.0): the credential folders refused"},
        "network": {"level": "kernel", "how": "Seatbelt: connections only to Verfy's proxy, which checks each host"},
        "programs": {"level": "after", "how": "the watch reads the process tree every 50 ms and stops a refused program (before it runs only with --exec-allow, which needs the list)"},
    },
    "win32": {
        "writes": {"level": "kernel", "how": "AppContainer: only the project and --allow-write paths"},
        "reads": {"level": "kernel", "how": "AppContainer: none of the user's own folders at all, which is more than the credential folders"},
        "network": {"level": "kernel", "how": "AppContainer: none (Windows refuses each connection); --allow-net opens all of it, since a container cannot reach the proxy without an administrator"},
        "programs": {"level": "after", "how": "the watch stops a refused program within about 50 ms; before it runs only with an App Control policy an administrator deploys (verfy enforce windows)"},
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


def isolate_flags(sysname: str | None = None, abi: int | None = None) -> dict[str, Any]:
    """The flags --isolate stands for on this system."""
    sysname = sysname or system()
    if sysname == "win32":
        return {"appcontainer": True}
    if sysname == "darwin":
        return {"native_sandbox": True, "proxy": True, "hide_secrets": True}
    if abi is None:
        from . import landlock
        abi = landlock.abi()
    if abi < 1:
        raise OSError("this Linux has no Landlock, so --isolate cannot hold the command; use --container")
    from . import landlock
    return {"landlock": True, "proxy": abi >= landlock.NET_ABI, "watch": True, "hide_secrets": True}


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
    hooks = {agent: "verfy hook" in _read(f) for agent, f in HOOK_FILES.items() if Path(os.path.expanduser(f)).exists()}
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


def parity_report() -> str:
    lines = ["What `verfy run --isolate` holds on each system (kernel: refused by the kernel; before: checked before it runs; after: stopped once seen)"]
    for limit in LIMITS:
        lines.append(f"  {limit}")
        for s, label in (("linux", "Linux"), ("darwin", "macOS"), ("win32", "Windows")):
            v = PARITY[s][limit]
            lines.append(f"    {label:<8} {v['level']:<7} {v['how']}")
    return "\n".join(lines)
