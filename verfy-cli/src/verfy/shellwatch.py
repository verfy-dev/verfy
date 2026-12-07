"""``verfy shell-watch on|off|status`` (0.52.0): every shell command Claude Code runs, run under ``verfy run --watch``.

The hook sees the command an agent asks for (``npm install``), not what that command starts afterwards (a package's
install script running ``rm -rf ~``). Claude Code passes every shell command it spawns (Bash tool calls, hook
commands, status line commands, stdio MCP server start-up) to the program named by ``CLAUDE_CODE_SHELL_PREFIX``, as one
shell-quoted argument. ``on`` writes a small prefix script to ``~/.verfy/bin/claude-shell-prefix.sh`` and names it in
``~/.claude/settings.json`` (``env``). The script runs each command as ``verfy run --watch --on-ask allow -- bash -c
"$1"``: on Linux every program the command starts is checked before it runs (seccomp), on Windows and macOS it is seen
within 50 ms and stopped when the policy denies it (procwatch.py). What the rules would only ask about runs and is
recorded, because the hook already asked about the command itself. Verfy's own hook commands skip the watch, so they
stay fast. Agents cannot change any of it: ``~/.claude/settings.json`` and Verfy's folder are protected, and ``verfy
shell-watch off`` is for a person (VFY-SELF-003).
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

VAR = "CLAUDE_CODE_SHELL_PREFIX"
SCRIPT = "claude-shell-prefix.sh"


def _verfy_command() -> str:
    found = shutil.which("verfy")
    if found:
        return json.dumps(Path(found).as_posix())
    return json.dumps(Path(sys.executable).as_posix()) + " -m verfy"


def script_text(verfy: str | None = None) -> str:
    v = verfy or _verfy_command()
    return f"""#!/bin/sh
# Verfy (verfy shell-watch): every shell command Claude Code runs, under `verfy run --watch`.
# Claude Code passes the whole command as one argument ($1). Verfy's own hooks skip the watch.
case "$1" in
  *"verfy hook "*|*"-m verfy hook "*) exec bash -c "$1" ;;
esac
VERFY_WATCH_QUIET=1 exec {v} run --watch --on-ask allow -- bash -c "$1"
"""


def _settings(home_dir: Path) -> Path:
    return home_dir / ".claude" / "settings.json"


def status(verfy_home: Path, home_dir: Path | None = None) -> dict:
    home_dir = home_dir or Path.home()
    try:
        data = json.loads(_settings(home_dir).read_text("utf-8"))
    except (OSError, ValueError):
        data = {}
    value = ((data.get("env") or {}) if isinstance(data, dict) else {}).get(VAR)
    script = verfy_home / "bin" / SCRIPT
    return {"on": bool(value) and Path(str(value)) == script and script.exists(), "prefix": value, "script": str(script)}


def turn_on(verfy_home: Path, home_dir: Path | None = None) -> dict:
    from .fileio import atomic_write
    home_dir = home_dir or Path.home()
    script = verfy_home / "bin" / SCRIPT
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_bytes(script_text().encode("utf-8"))
    try:
        script.chmod(0o755)
    except OSError:
        pass
    path = _settings(home_dir)
    try:
        data = json.loads(path.read_text("utf-8"))
    except FileNotFoundError:
        data = {}
    except ValueError as e:
        raise ValueError(f"{path} is not valid JSON; fix it first") from e
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    other = (data.get("env") or {}).get(VAR)
    if other and Path(str(other)) != script:
        raise ValueError(f"{path} already names another {VAR} ({other}); remove it first")
    data.setdefault("env", {})[VAR] = script.as_posix()
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps(data, indent=2) + "\n")
    return status(verfy_home, home_dir)


def turn_off(verfy_home: Path, home_dir: Path | None = None) -> dict:
    from .fileio import atomic_write
    home_dir = home_dir or Path.home()
    path = _settings(home_dir)
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return status(verfy_home, home_dir)
    env = data.get("env") if isinstance(data, dict) else None
    if isinstance(env, dict) and env.pop(VAR, None) is not None:
        if not env:
            data.pop("env")
        atomic_write(path, json.dumps(data, indent=2) + "\n")
    return status(verfy_home, home_dir)
