"""Every coding agent on this machine, and what ``verfy setup`` does for each in one go.

For each agent it finds, setup adds Verfy's hook (every tool call is checked and gets a signed receipt) and puts the
MCP servers in that agent's own config behind the gateway (scan, lock, pre-check, receipts, secrets taken out of
answers). It reads first and prints what it would change; with ``write`` it changes it, keeping a backup of every
file. A remote server that signs in with OAuth is left alone, because the gateway cannot sign in yet.

An agent is "found" when its folder is in the home folder or its command is on PATH. Paths come from the home folder
only, never from environment variables, so a test with another home folder cannot touch the real configs.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Callable

from . import hook as hooks
from . import wrapcfg
from .sandbox import RUNTIME_INSTALL

VSCODE_USER = (("AppData", "Roaming", "Code", "User"), ("Library", "Application Support", "Code", "User"), (".config", "Code", "User"))
DESKTOP = (("AppData", "Roaming", "Claude"), ("Library", "Application Support", "Claude"), (".config", "Claude"))


@dataclass(frozen=True)
class Agent:
    key: str
    label: str
    hook: str | None  # key in hook.INSTALL; None when the agent has no hooks
    marks: tuple[tuple[str, ...], ...]  # paths under home that show it is installed
    commands: tuple[str, ...]  # or one of these on PATH
    user_mcp: tuple[tuple[str, ...], ...]
    project_mcp: tuple[tuple[str, ...], ...]


AGENTS = (
    Agent("claude-code", "Claude Code", "claude-code", ((".claude",), (".claude.json",)), ("claude",), ((".claude.json",),), ((".mcp.json",),)),
    Agent("cursor", "Cursor", "cursor", ((".cursor",),), ("cursor", "cursor-agent"), ((".cursor", "mcp.json"),), ((".cursor", "mcp.json"),)),
    Agent("codex", "Codex CLI", "codex", ((".codex",),), ("codex",), ((".codex", "config.toml"),), ((".codex", "config.toml"),)),
    Agent("gemini", "Gemini CLI", "gemini", ((".gemini",),), ("gemini",), ((".gemini", "settings.json"),), ((".gemini", "settings.json"),)),
    Agent("copilot", "GitHub Copilot", "copilot", ((".copilot",), *VSCODE_USER), ("copilot", "code"),
          ((".copilot", "mcp-config.json"), *(d + ("mcp.json",) for d in VSCODE_USER)), ((".vscode", "mcp.json"),)),
    Agent("devin", "Devin Desktop", "devin", ((".devin",), (".config", "devin"), ("AppData", "Roaming", "devin"), (".codeium", "windsurf")),
          ("devin",), (), ()),
    Agent("windsurf", "Windsurf", "windsurf", ((".codeium", "windsurf"),), ("windsurf",), ((".codeium", "windsurf", "mcp_config.json"),), ()),
    Agent("qwen", "Qwen Code", "qwen", ((".qwen",),), ("qwen",), ((".qwen", "settings.json"),), ((".qwen", "settings.json"),)),
    Agent("droid", "Factory Droid", "droid", ((".factory",),), ("droid",), ((".factory", "mcp.json"),), ()),
    Agent("augment", "Augment", "augment", ((".augment",),), ("auggie",), ((".augment", "settings.json"),), ()),
    Agent("kiro", "Kiro", "kiro", ((".kiro",),), ("kiro-cli", "kiro"), ((".kiro", "settings", "mcp.json"),), ((".kiro", "settings", "mcp.json"),)),
    Agent("claude-desktop", "Claude Desktop", None, DESKTOP, (), tuple(d + ("claude_desktop_config.json",) for d in DESKTOP), ()),
)
BY_KEY = {a.key: a for a in AGENTS}


def found(home: Path, which: Callable[[str], str | None] | None = None) -> list[Agent]:
    which = which or shutil.which
    return [a for a in AGENTS if any(home.joinpath(*m).exists() for m in a.marks) or any(which(c) for c in a.commands)]


def system_hooked(agent: str, platform: str | None = None) -> Path | None:
    """The machine-wide file that already runs Verfy's hook for this agent, if there is one."""
    paths = SYSTEM_FILES.get(agent)
    if not paths:
        return None
    path = Path(paths[_platform(platform or sys.platform)])
    try:
        return path if path.is_file() and "verfy" in path.read_text("utf-8-sig") and " hook " in path.read_text("utf-8-sig") else None
    except OSError:
        return None


def system_current(agent: str) -> bool:
    """True when the machine-wide file for this agent already holds every hook this Verfy adds, and runs the
    administrator's copy of this version (0.78.0)."""
    from . import syscopy
    copy = syscopy.plan(sys.platform)
    if copy["state"] != "on":
        return False
    item = next((i for i in system_plan(sys.platform, shutil.which("verfy"), copy=copy) if i["agent"].key == agent), None)
    return item is not None and item["state"] == "on"


def plan(agents: list[Agent], home: Path, cwd: Path, project: bool, exe: str, watch_servers: bool = False, contain_servers: bool = False,
         launch: str | None = None) -> list[dict]:
    """What setup would change, one entry per file: {"agent", "kind": "hook"|"mcp", "path", "state", "text", ...}."""
    out = []
    pending: dict[Path, str] = {}  # Gemini keeps its hook and its MCP servers in one file: the second change builds on the first

    def read(path: Path) -> str:
        return pending[path] if path in pending else path.read_text("utf-8-sig")

    for a in agents:
        machine = None if project else system_hooked(a.key)
        if a.hook and machine:
            # no second, user-level copy; an older machine-wide file is reported, since only an administrator can update it
            current = system_current(a.key)
            out.append({"agent": a, "kind": "system", "path": machine, "state": "on"} if current else
                       {"agent": a, "kind": "system", "path": machine, "state": "error",
                        "error": "the machine-wide hook is from an older Verfy: run `verfy setup --system --write` as administrator"})
        elif a.hook:
            _label, where, add, _dirs = hooks.INSTALL[a.hook]
            path = where(project, cwd) if project else _home_path(where, home)
            item = {"agent": a, "kind": "hook", "path": path}
            try:
                current = json.loads(read(path)) if path in pending or path.exists() else {}
                if not isinstance(current, dict):
                    raise ValueError("not a JSON object")
                updated, changed = add(current)
                # 0.77.0: the person's own files name Verfy by its full path; a project's stay portable (`verfy` from
                # PATH). 0.78.0: both end Claude Code's PreToolUse hook in `|| exit 2`
                updated = pinned(updated, "verfy" if project else (launch or quoted(exe) or "verfy"))
                changed = changed or updated != current
                item.update(state="add" if changed else "on", text=json.dumps(updated, indent=2, ensure_ascii=False) + "\n")
                if changed:
                    pending[path] = item["text"]
            except (OSError, ValueError) as e:
                item.update(state="error", error=f"cannot read it: {e}")
            out.append(item)
        for parts in (a.project_mcp if project else a.user_mcp):
            path = (cwd if project else home).joinpath(*parts)
            if path not in pending and not path.is_file():
                continue
            item = {"agent": a, "kind": "mcp", "path": path}
            try:
                flags = ["--contain"] if contain_servers else ["--watch"] if watch_servers else None
                text, cfg, wrapped, left = wrapcfg.wrap_text(path, read(path), "verfy" if project else exe, flags, skip_signin=True)
                item.update(state="wrap" if wrapped else "on", text=text, wrapped=wrapped, left=left)
                if wrapped:
                    pending[path] = text
            except (OSError, ValueError) as e:
                item.update(state="error", error=f"cannot read it: {e}")
            out.append(item)
    return out


def _home_path(where: Callable[..., Path], home: Path) -> Path:
    """The user-level file under this home folder (hook.INSTALL works from Path.home())."""
    real = where(False)
    try:
        return home / real.relative_to(Path.home())
    except ValueError:
        return real


def same_newlines(text: str, like: str | None) -> str:
    """`text` with the line endings of `like`, the file it replaces: a Windows file keeps its CRLF, a Unix one its LF."""
    if like is not None and "\r\n" in like and "\r\n" not in text:
        return text.replace("\n", "\r\n")
    return text


def _prune_empty(folder: Path, stop: set[Path]) -> None:
    """Remove `folder` and its parents while they are empty, up to (not including) a folder in `stop`."""
    while folder not in stop and folder.parent != folder:
        try:
            folder.rmdir()  # only an empty folder can be removed
        except OSError:
            return
        folder = folder.parent


def apply(items: list[dict]) -> list[dict]:
    """Write every change in the plan, keeping a backup. One file that fails does not stop the others. A file is written
    exactly as planned, with the line endings it had."""
    backed_up: set[Path] = set()
    for item in items:
        if item["state"] not in ("add", "wrap", "remove", "unwrap"):
            continue
        path: Path = item["path"]
        try:
            before = path.read_bytes().decode("utf-8", "replace") if path.exists() else None
            if path.exists() and path not in backed_up:  # the backup is the file as it was before this run
                backed_up.add(path)
                shutil.copyfile(path, path.with_suffix(path.suffix + ".verfy-backup"))
            if item.get("delete"):
                path.unlink()
                if item.get("prune"):
                    _prune_empty(path.parent, item["prune"])
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                text = item["text"] if item.get("exact") else same_newlines(item["text"], before)
                path.write_text(text, "utf-8", newline="")
            item["done"] = True
        except OSError as e:
            admin = item["kind"] == "system" and isinstance(e, PermissionError)
            item.update(state="error", error=ADMIN_NOTE if admin else f"cannot write it: {e}")
    return items


# ---------------------------------------------------------------- IDE terminal inside the sandbox

# The IDE itself is a desktop app and cannot run inside the sandbox runtime, but its AI agent runs commands in the
# IDE's terminal. Making that terminal start inside `verfy run --sandbox` closes what those commands can write and
# reach. Opt in with `verfy setup --sandbox-terminal on`: a sandboxed terminal also stops installs that need a host
# your policy does not allow.
IDES = (("Code", "VS Code"), ("Cursor", "Cursor"), ("Windsurf", "Windsurf"))
APP_DIRS = (("AppData", "Roaming"), ("Library", "Application Support"), (".config",))
PROFILE = "Verfy sandbox"


class IDE:
    def __init__(self, label: str):
        self.key, self.label = "ide-" + label.lower().replace(" ", ""), label


def ide_settings(home: Path) -> list[tuple[IDE, Path]]:
    """Each installed IDE's user settings file (VS Code, Cursor, Windsurf), found by its settings folder."""
    out = []
    for folder, label in IDES:
        for base in APP_DIRS:
            user = home.joinpath(*base, folder, "User")
            if user.is_dir():
                out.append((IDE(label), user / "settings.json"))
                break
    return out


def platform_key(platform: str) -> str:
    return "windows" if platform.startswith("win") else ("osx" if platform == "darwin" else "linux")


def terminal_profile(platform: str, exe: str, wsl: str | None) -> dict | None:
    """The terminal profile that opens a shell inside the sandbox. On Windows the sandbox runs inside WSL2."""
    key = platform_key(platform)
    if key == "windows":
        if not wsl:
            return None
        return {"path": wsl, "args": ["--exec", "bash", "-lc", "exec verfy run --sandbox -- bash -l"]}
    shell = "zsh" if key == "osx" else "bash"
    return {"path": exe, "args": ["run", "--sandbox", "--", shell, "-l"]}


def sandbox_missing(platform: str, wsl: str | None, which=shutil.which, run=subprocess.run) -> str | None:
    """Why the sandboxed terminal could not start here, or None. Checked before the profile is written: a profile whose
    sandbox is missing leaves the editor with a terminal that does not open, so the agent could run nothing at all."""
    if platform_key(platform) == "windows":
        if not wsl:
            return "WSL2 is not installed, and on Windows the sandbox runs inside it"
        try:
            found = run([wsl, "--exec", "bash", "-lc", "command -v verfy && command -v srt"], stdin=subprocess.DEVNULL,
                        capture_output=True, timeout=60).returncode == 0
        except (OSError, subprocess.SubprocessError):
            found = False
        return None if found else f"verfy and srt are not both installed inside WSL2 (pip install verfy, then {RUNTIME_INSTALL})"
    return None if which("srt") else f"srt, the sandbox runtime, is not installed ({RUNTIME_INSTALL})"


def with_sandbox_terminal(settings: dict, on: bool, platform: str, profile: dict | None) -> tuple[dict, bool]:
    key = platform_key(platform)
    out = json.loads(json.dumps(settings))
    profiles_key, default_key = f"terminal.integrated.profiles.{key}", f"terminal.integrated.defaultProfile.{key}"
    profiles = out.get(profiles_key) if isinstance(out.get(profiles_key), dict) else {}
    if on:
        if profile is None:
            raise ValueError("no sandbox here: on Windows it needs WSL2 with verfy and srt inside it")
        if profiles.get(PROFILE) == profile and out.get(default_key) == PROFILE:
            return out, False
        out[profiles_key] = {**profiles, PROFILE: profile}
        out[default_key] = PROFILE
        return out, True
    changed = False
    if PROFILE in profiles:
        profiles = {k: v for k, v in profiles.items() if k != PROFILE}
        if profiles:
            out[profiles_key] = profiles
        else:
            out.pop(profiles_key, None)
        changed = True
    if out.get(default_key) == PROFILE:
        out.pop(default_key)
        changed = True
    return out, changed


def terminal_plan(home: Path, on: bool, platform: str, exe: str, wsl: str | None, missing: str | None = None) -> list[dict]:
    """One item per IDE settings file. A settings file with comments is not rewritten: the comments would be lost.
    `missing` is what `sandbox_missing` found: then nothing is turned on, and turning it off still works."""
    profile = terminal_profile(platform, exe, wsl)
    out = []
    for ide, path in ide_settings(home):
        item = {"agent": ide, "kind": "terminal", "path": path}
        try:
            if on and missing:
                raise ValueError(f"{missing}, so its terminal would not open. Nothing was changed")
            text = path.read_text("utf-8-sig") if path.exists() else "{}"
            try:
                current = json.loads(text) if text.strip() else {}
            except ValueError:
                raise ValueError("it has comments or trailing commas; add the profile by hand from `verfy setup --sandbox-terminal on`") from None
            if not isinstance(current, dict):
                raise ValueError("not a JSON object")
            updated, changed = with_sandbox_terminal(current, on, platform, profile)
            item.update(state="add" if changed else "on", text=json.dumps(updated, indent=4, ensure_ascii=False) + "\n", on=on)
        except (OSError, ValueError) as e:
            item.update(state="error", error=f"cannot change it: {e}")
        out.append(item)
    return out


# ---------------------------------------------------------------- machine-wide hooks (verfy setup --system)

# Where Claude Code and Cursor read settings an administrator deploys. A user, and so an agent running as that user,
# cannot change these files, and Claude Code does not let user or project settings override a managed value. Verfy
# writes a drop-in file of its own for Claude Code, so an organisation's managed-settings.json is left as it is.
# https://code.claude.com/docs/en/managed-settings, https://cursor.com/docs/agent/hooks
SYSTEM_FILES = {
    "claude-code": {
        "darwin": "/Library/Application Support/ClaudeCode/managed-settings.d/50-verfy.json",
        "linux": "/etc/claude-code/managed-settings.d/50-verfy.json",
        "win32": r"C:\Program Files\ClaudeCode\managed-settings.d\50-verfy.json",
    },
    "cursor": {
        "darwin": "/Library/Application Support/Cursor/hooks.json",
        "linux": "/etc/cursor/hooks.json",
        "win32": r"C:\ProgramData\Cursor\hooks.json",
    },
}
ADMIN_NOTE = ("it needs administrator rights: run it again in an administrator terminal (Windows) "
              "or with sudo (macOS, Linux)")


def _platform(platform: str) -> str:
    return "win32" if platform.startswith("win") else ("darwin" if platform == "darwin" else "linux")


def system_command(exe: str | None) -> str:
    """The verfy a machine-wide hook runs: the full path when it has no space (a hook command is run by a shell), else
    `verfy` from PATH."""
    return exe if exe and " " not in exe else "verfy"


def claude_system_settings(verfy: str, platform: str | None = None) -> dict:
    return {"hooks": {
        "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": f"{verfy} hook pre-tool-use{hooks.fail_closed(platform)}",
                                                    "timeout": 10, **hooks.ON_FAILURE}]}],
        "UserPromptSubmit": [{"hooks": [{"type": "command", "command": f"{verfy} hook prompt", "timeout": 10}]}],
    }}


def system_path(agent: str, platform: str, root: Path | None = None) -> Path:
    """Where the machine-wide file of an agent is. `root` moves it under a test folder."""
    plat = _platform(platform)
    # read the path by the rules of the system it belongs to, so a Windows path is split right on Linux too (tests)
    pure = (PureWindowsPath if plat == "win32" else PurePosixPath)(SYSTEM_FILES[agent][plat])
    return root.joinpath(*pure.parts[1:]) if root else Path(pure)


def system_plan(platform: str, exe: str | None, root: Path | None = None, copy: dict | None = None) -> list[dict]:
    """The machine-wide hook files for Claude Code and Cursor. `root` moves them under a test folder. With `copy`
    (syscopy.plan, 0.78.0) the hooks run the administrator's copy of Verfy's code; without it, `exe`."""
    verfy = copy["launcher"] if copy and copy.get("launcher") else system_command(exe)
    out = []

    def place(agent: str) -> Path:
        return system_path(agent, platform, root)

    path = place("claude-code")
    item = {"agent": BY_KEY["claude-code"], "kind": "system", "path": path}
    want = json.dumps(claude_system_settings(verfy, platform), indent=2) + "\n"
    try:
        same = path.exists() and json.loads(path.read_text("utf-8-sig")) == claude_system_settings(verfy, platform)
        item.update(state="on" if same else "add", text=want)
    except (OSError, ValueError) as e:
        item.update(state="error", error=f"cannot read it: {e}")
    out.append(item)

    path = place("cursor")
    item = {"agent": BY_KEY["cursor"], "kind": "system", "path": path}
    try:
        current = json.loads(path.read_text("utf-8-sig")) if path.exists() else {}
        if not isinstance(current, dict):
            raise ValueError("not a JSON object")
        updated, changed = hooks.with_cursor_hook(current, command=f"{verfy} hook cursor")
        item.update(state="add" if changed else "on", text=json.dumps(updated, indent=2) + "\n")
    except (OSError, ValueError) as e:
        item.update(state="error", error=f"cannot read it: {e}")
    out.append(item)
    return out


def is_verfy_hook(command: object) -> bool:
    """True for a hook command that runs Verfy: `verfy hook ...`, also with a full path or `.exe`."""
    return isinstance(command, str) and (re.search(r"""(?:^|[\\/\s"'])verfy(?:\.[eE][xX][eE])?["']?\s+hook(?:\s|$)""", command) is not None
                                         or hooks.is_verfy_command(command))


def _short(path: str) -> str | None:
    """Windows' 8.3 name for ``path`` (C:\\PROGRA~1\\...), for the part of it that exists; None elsewhere or when the
    volume keeps no short names."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        head, tail = path, []
        while head and not os.path.exists(head):
            head, last = os.path.split(head)
            if not last:
                return None
            tail.insert(0, last)
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetShortPathNameW(head, buf, len(buf))
        return os.path.join(buf.value, *tail) if 0 < n < len(buf) else None
    except (OSError, AttributeError, ValueError):
        return None


def quoted(path: str | None) -> str | None:
    """``path`` written so the shell an agent runs its hook in takes it, or None when it cannot be written safely.
    0.78.0: a Windows path is written with forward slashes and without quotes (8.3 names where it has a space), which
    Git Bash, PowerShell and cmd.exe all run as it is; a quoted path is a string, not a command, to PowerShell, and
    Claude Code runs its hooks in PowerShell when Git Bash is not installed."""
    if not path or not (path.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", path)) or re.search(r"""["$`\n%!]""", path):
        return None
    if re.match(r"^[A-Za-z]:[\\/]", path):
        p = path.replace("\\", "/")
        if re.search(r"""[\s'&()^;|<>,]""", p):
            short = _short(path)
            p = short.replace("\\", "/") if short else ""
            if not p or re.search(r"""[\s'&()^;|<>,]""", p):
                return None
        return p
    # in double quotes sh keeps a backslash that is not before $ ` " \ or a new line
    return f'"{path}"' if re.search(r"""[\s\\'&()^;|<>]""", path) else path


# 0.80.0: the files the hook runs before it can check anything else, and the list of every other file (pip's RECORD):
# their SHA-256 is written into the hook command itself, which lives in the agent's settings, not next to the code.
# Before 0.80.0 the check was in entry.py, so an agent that rewrote entry.py took the check away with it.
ANCHORED = ("verfy/__init__.py", "verfy/entry.py", "verfy/integrity.py", "verfy/sysroot.py")


def anchors() -> list[tuple[str, str]] | None:
    """(path under the install folder, first 32 hex digits of its SHA-256) for this ordinary install, or None (a source
    checkout, the standalone build, or anything that cannot be read)."""
    import hashlib
    import os
    try:
        from . import integrity
        found = integrity.where()
        if not found or found[0] != "record":
            return None
        _, root, listing = found
        rel = [*ANCHORED, os.path.relpath(listing, root).replace("\\", "/")]
        out = []
        for r in rel:
            if not re.fullmatch(r"[\w.+/-]+", r):
                return None
            with open(os.path.join(root, *r.split("/")), "rb") as f:
                out.append((r, hashlib.sha256(f.read()).hexdigest()[:32]))
        return out
    except (OSError, ValueError, ImportError):
        return None


def _anchor_code(pins: list[tuple[str, str]]) -> str:
    """The Python that checks `pins` before Verfy is imported; on a difference the call is refused (exit 2)."""
    h = "from _sha2 import sha256 as H" if sys.version_info >= (3, 12) else "from hashlib import sha256 as H"
    listed = ",".join(f"('{r}','{d}')" for r, d in pins)
    return (f"import os;{h};b=[n for n,d in ({listed},) if not os.path.isfile(os.path.join(p,n)) or "
            f"H(open(os.path.join(p,n),'rb').read()).hexdigest()[:32]!=d];"
            f"b and (sys.stderr.write('Verfy refused this call: its file '+b[0]+' is not as it was when verfy setup --write ran. "
            f"If you updated Verfy, run verfy setup --write yourself.\\n'),sys.exit(2));")


def python_launcher(python: str | None, folder: str | None, pins: list[tuple[str, str]] | None = None) -> str | None:
    """0.78.0: Verfy started by ``python -I -S`` with the folder that holds the ``verfy`` package put first: Python
    then reads no PYTHONPATH or other PYTHON* variable, no user site folder, no ``.pth`` file and not the current
    folder, so nothing in the environment or the project can load another ``verfy`` in its place (an outside test of
    0.77.0 did that with PYTHONPATH). Verfy needs no other package."""
    py, where = quoted(python), folder
    if where and re.match(r"^[A-Za-z]:[\\/]", where):
        where = quoted(where)  # forward slashes; an 8.3 name for a space
    if not py or not where or re.search(r"""["'$`%!\n]""", where) or where.endswith("\\"):
        return None
    check = ""
    if pins and all(re.fullmatch(r"[\w.+/-]+", r) and re.fullmatch(r"[0-9a-f]{32}", d) for r, d in pins):
        check = _anchor_code(pins)
    return f'{py} -I -S -c "import sys;p=r\'{where}\';sys.path.insert(0,p);{check}from verfy.entry import main;sys.exit(main())"'


def launcher(exe: str | None = None, setup: str | None = None) -> str:
    """How a hook in the person's own settings starts Verfy. 0.77.0: by its full path, so another `verfy` earlier on
    PATH cannot stand in for it. 0.78.0: the standalone build by its own path (it reads no PYTHONPATH), Verfy installed
    with pip, pipx or uv through ``python -I -S`` (python_launcher); `exe` (the `verfy` found on PATH) or `verfy` when
    neither can be written. 0.85.0: `setup` is "write" when setup is about to write the hooks (the client without Python
    that comes in the package is put in Verfy's folder first), "plan" when it only shows what it would do."""
    if getattr(sys, "frozen", False):
        own = quoted(sys.executable)
        if own:
            return with_native(own, setup)
    else:
        import os
        folder = os.path.dirname(os.path.dirname(os.path.abspath(hooks.__file__)))
        py = python_launcher(sys.executable, folder, anchors())
        if py:
            return with_native(py, setup)
    return with_native(quoted(exe) or "verfy", setup)


def with_native(launch: str, setup: str | None = None) -> str:
    """0.83.0: with `verfy hookd native` installed (and the daemon on), the hook starts the client without Python, which
    asks the daemon and runs `launch` itself whenever the daemon does not answer (verfy-hook, native/verfy-hook)."""
    from . import __version__
    from . import hookd
    from ._util import verfy_home
    try:
        if setup == "write":
            path = hookd.adopt(verfy_home())
        elif setup == "plan" and hookd.why_python(verfy_home()) is None:
            path = hookd.native_path(verfy_home())
        else:
            path = hookd.native_prefix()
    except OSError:
        path = None
    q = quoted(path) if path else None
    if not q or not re.fullmatch(r"[\w.+-]+", __version__):
        return launch
    return f"{q} --verfy-version {__version__} --fallback {launch}"


def stage(args) -> str | None:
    """launcher's `setup` for a command with --write and --no-daemon."""
    if getattr(args, "no_daemon", False):
        return None
    return "write" if getattr(args, "write", False) else "plan"


GATE_COMMANDS = {"verfy hook pre-tool-use", "verfy hook cursor", "verfy hook codex", "verfy hook gemini", "verfy hook copilot",
                 "verfy hook windsurf", "verfy hook devin", "verfy hook qwen", "verfy hook droid", "verfy hook augment",
                 "verfy hook kiro"}


def pinned(config: object, prefix: str, platform: str | None = None) -> object:
    """``config`` with each of Verfy's hook commands starting Verfy as ``prefix`` (see launcher). 0.78.0: a hook that
    cannot run refuses the call: Claude Code's PreToolUse entry gets ``"onFailure": "block"``, and on Linux and macOS
    its command ends in ``|| exit 2`` (hook.fail_closed)."""
    if isinstance(config, dict):
        out = {}
        gate = False
        for k, v in config.items():
            if k in ("command", "bash", "powershell") and isinstance(v, str) and hooks.is_verfy_command(v):
                bare = hooks.bare_command(v)
                gate = gate or (bare == hooks.PRE_TOOL_COMMAND and k == "command")
                # 0.83.0: every agent's gate fails closed, not only Claude Code's (an outside re-test saw Codex and
                # Gemini CLI run `rm -rf ~` when Verfy's hook exited with an error)
                closes = k in ("command", "bash") and bare in GATE_COMMANDS
                out[k] = prefix + bare[len("verfy"):] + (hooks.fail_closed(platform) if closes else "")
            else:
                out[k] = pinned(v, prefix, platform)
        if gate and out.get("type") == "command":
            out.update(hooks.ON_FAILURE)
        return out
    if isinstance(config, list):
        return [pinned(x, prefix, platform) for x in config]
    return config


def without_user_hooks(config: dict, prune: bool = False) -> tuple[dict, bool]:
    """A settings or hooks file with Verfy's own hook entries taken out, everything else kept. Used once the same hooks
    are machine-wide, so each call is not checked and recorded twice, and by `verfy setup --undo`. With `prune`, an
    event that held only Verfy's hook is removed too, and then `hooks` itself when nothing is left in it."""
    out = json.loads(json.dumps(config))
    hooks_ = out.get("hooks")
    if not isinstance(hooks_, dict):
        return out, False
    changed = False
    for event, entries in list(hooks_.items()):
        if not isinstance(entries, list):
            continue
        kept = []
        for e in entries:
            if isinstance(e, dict) and any(is_verfy_hook(e.get(k)) for k in ("command", "bash", "powershell")):
                changed = True  # Cursor, Windsurf, Copilot: {"command": ...}
                continue
            if isinstance(e, dict) and isinstance(e.get("hooks"), list):
                inner = [h for h in e["hooks"] if not (isinstance(h, dict) and is_verfy_hook(h.get("command")))]
                if len(inner) != len(e["hooks"]):
                    changed = True
                    if not inner:
                        continue  # Claude Code, Codex, Gemini, Devin: a group with only Verfy's hook
                    e = {**e, "hooks": inner}
            kept.append(e)
        if prune and not kept and len(kept) != len(entries):
            del hooks_[event]
        else:
            hooks_[event] = kept
    if prune and changed and not hooks_:
        del out["hooks"]
    return out, changed


def user_hook_cleanup(home: Path) -> list[dict]:
    """Verfy's entries in the user's own Claude Code and Cursor files, to remove after the machine-wide ones are in."""
    out = []
    for key, path in (("claude-code", home / ".claude" / "settings.json"), ("cursor", home / ".cursor" / "hooks.json")):
        if not path.is_file():
            continue
        item = {"agent": BY_KEY[key], "kind": "unhook", "path": path}
        try:
            current = json.loads(path.read_text("utf-8-sig"))
            if not isinstance(current, dict):
                raise ValueError("not a JSON object")
            updated, changed = without_user_hooks(current)
            item.update(state="add" if changed else "on", text=json.dumps(updated, indent=2, ensure_ascii=False) + "\n")
        except (OSError, ValueError) as e:
            item.update(state="error", error=f"cannot read it: {e}")
        out.append(item)
    return out


def apply_system(items: list[dict], cleanup: list[dict], copy: dict | None = None) -> list[dict]:
    """Make the administrator's copy of Verfy's code (0.78.0), then write the machine-wide files; only when every one
    is in place, take Verfy's hooks out of the user's files."""
    if copy is not None and copy.get("state") == "add":
        from . import syscopy
        try:
            syscopy.install(copy)
        except OSError as e:
            copy.update(state="error", error=ADMIN_NOTE if isinstance(e, PermissionError) else f"cannot make the copy: {e}")
            for item in items:
                item.update(state="error", error="not written, because the administrator's copy of Verfy's code could not be made")
            return [*items, *[{**c, "state": "skipped", "error": "kept, because the machine-wide files were not written"}
                              for c in cleanup if c["state"] == "add"]]
    for item in items:
        if item["state"] != "add":
            continue
        path: Path = item["path"]
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                shutil.copyfile(path, path.with_suffix(path.suffix + ".verfy-backup"))
            path.write_text(item["text"], "utf-8")
            item["done"] = True
        except OSError as e:
            item.update(state="error", error=ADMIN_NOTE if isinstance(e, PermissionError) else f"cannot write it: {e}")
    if all(i["state"] in ("on", "add") for i in items):
        return items + apply(cleanup)
    for c in cleanup:
        if c["state"] == "add":
            c.update(state="skipped", error="kept, because a machine-wide file was not written")
    return items + cleanup


# ---------------------------------------------------------------- verfy setup --undo

# A file that held nothing but Verfy's hook is removed, not left behind empty: `{}`, or a hooks file with only its
# version number.
HOOK_FILES = ("hooks.json", "verfy.json", "50-verfy.json")


def _backup_text(path: Path) -> str | None:
    backup = path.with_suffix(path.suffix + ".verfy-backup")
    try:
        return backup.read_bytes().decode("utf-8") if backup.is_file() else None
    except (OSError, UnicodeDecodeError):
        return None


def _as_before(item: dict, path: Path, same) -> None:
    """When the change leaves the file saying just what its backup says, write the backup's own text instead, so the
    file comes back as it was, spacing and line endings included. `same(backup_text)` compares the content."""
    backup = _backup_text(path)
    if backup is None or item.get("delete"):
        return
    try:
        if same(backup.removeprefix("\ufeff")):
            item.update(text=backup, exact=True)
    except ValueError:
        pass


def _unhook(item: dict, path: Path, text: str, stop: set[Path]) -> str | None:
    """Fill in an undo item for one hooks file. Returns the new text when the file stays and changes."""
    current = json.loads(text)
    if not isinstance(current, dict):
        raise ValueError("not a JSON object")
    updated, changed = without_user_hooks(current, prune=True)
    if not changed:
        item.update(state="off")
        return None
    if updated == {} or (updated == {"version": 1} and path.name in HOOK_FILES):
        item.update(state="remove", delete=True, prune=stop)
        return None
    item.update(state="remove", text=json.dumps(updated, indent=2, ensure_ascii=False) + "\n")
    _as_before(item, path, lambda b: json.loads(b) == updated)
    return item["text"]


def undo_plan(agents: list[Agent], home: Path, cwd: Path, project: bool, hooks_only: bool = False) -> list[dict]:
    """What `verfy setup --undo` would change: Verfy's hook taken out of each agent's file and each MCP server taken
    out from behind the gateway, everything else in those files kept. Only files that exist are looked at."""
    out = []
    pending: dict[Path, str] = {}  # Gemini keeps its hook and its MCP servers in one file
    stop = {home, cwd}  # an emptied hooks file's empty folders are removed, never these

    def read(path: Path) -> str:
        return pending[path] if path in pending else path.read_text("utf-8-sig")

    for a in agents:
        if a.hook:
            _label, where, _add, _dirs = hooks.INSTALL[a.hook]
            path = where(project, cwd) if project else _home_path(where, home)
            if path.is_file():
                item = {"agent": a, "kind": "hook", "path": path}
                try:
                    text = _unhook(item, path, read(path), stop)
                    if text is not None:
                        pending[path] = text
                except (OSError, ValueError) as e:
                    item.update(state="error", error=f"cannot read it: {e}")
                out.append(item)
            machine = None if project else system_hooked(a.key)
            if machine:
                out.append({"agent": a, "kind": "system", "path": machine, "state": "note"})
        if hooks_only:
            continue
        for parts in (a.project_mcp if project else a.user_mcp):
            path = (cwd if project else home).joinpath(*parts)
            if not path.is_file() or any(i["path"] == path and i.get("delete") for i in out):
                continue
            item = {"agent": a, "kind": "mcp", "path": path}
            try:
                backup = _backup_text(path)
                text, names, left = wrapcfg.unwrap_text(path, read(path), backup)
                item.update(state="unwrap" if names else "off", text=text, unwrapped=names, left=left)
                if names:
                    pending[path] = text
                    _as_before(item, path, lambda b: wrapcfg.same_config(path, b, text))
            except (OSError, ValueError) as e:
                item.update(state="error", error=f"cannot read it: {e}")
            out.append(item)
    return out


def system_undo_plan(platform: str, root: Path | None = None) -> list[dict]:
    """Verfy's hooks taken out of the machine-wide files of Claude Code and Cursor (needs administrator rights)."""
    out = []
    for key in SYSTEM_FILES:
        path = system_path(key, platform, root)
        if not path.is_file():
            continue
        item = {"agent": BY_KEY[key], "kind": "system", "path": path}
        try:
            _unhook(item, path, path.read_text("utf-8-sig"), set())
        except (OSError, ValueError) as e:
            item.update(state="error", error=f"cannot read it: {e}")
        out.append(item)
    return out
