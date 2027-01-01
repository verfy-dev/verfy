"""Which window has focus, for computer use (0.62.0).

A computer-use tool types into whatever window has focus, and the tool call does not say which. When the agent runs
on this computer, the hook can ask the system: on Windows the foreground window's program (``GetForegroundWindow``),
on macOS the frontmost application (``lsappinfo``, which needs no permission), on Linux with X11 the active window
(``xdotool``, when installed). When that program is a terminal, text typed into it is checked as a command even
without Enter (VFY-WEB-005), since the next keystroke can be Enter.

It only ever adds a finding: when the answer is unknown (no display, Wayland, a computer-use agent working in a
virtual machine, a timeout) the check is the same as before. The answer is what this computer reports at the moment
of the check, not a proof of where the keystrokes will land.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

TERMINALS = {
    "windowsterminal", "openconsole", "conhost", "cmd", "powershell", "pwsh", "mintty", "wezterm", "wezterm-gui", "alacritty",
    "kitty", "hyper", "tabby", "terminus", "conemu", "conemu64", "cmder", "putty", "kitty.exe", "wsl", "bash", "git-bash",
    "terminal", "iterm2", "iterm", "warp", "ghostty", "gnome-terminal", "gnome-terminal-server", "konsole", "xterm", "urxvt",
    "rxvt", "tilix", "terminator", "xfce4-terminal", "lxterminal", "mate-terminal", "qterminal", "st", "foot", "sakura",
    "guake", "yakuake", "terminology", "cool-retro-term", "deepin-terminal", "kgx", "ptyxis", "blackbox",
}


def is_terminal(app: str) -> bool:
    name = re.split(r"[\\/]", app.strip().strip('"'))[-1].lower()  # a Windows path read on any system
    for suffix in (".exe", ".app"):
        name = name.removesuffix(suffix)
    return name in TERMINALS or name.replace(" ", "") in TERMINALS


def _windows() -> str | None:
    import ctypes
    from ctypes import wintypes
    user32, kernel32 = ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32")
    user32.GetForegroundWindow.restype = wintypes.HWND
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return None
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    kernel32.OpenProcess.restype = wintypes.HANDLE
    handle = kernel32.OpenProcess(0x1000, False, pid.value)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(len(buf))
        if not kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return None
        return Path(buf.value).stem
    finally:
        kernel32.CloseHandle(handle)


def _run(cmd: list[str]) -> str | None:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=0.5, stdin=subprocess.DEVNULL)  # noqa: S603 - fixed tools
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None


def _macos() -> str | None:
    tool = shutil.which("lsappinfo") or "/usr/bin/lsappinfo"
    front = _run([tool, "front"])
    if not front:
        return None
    out = _run([tool, "info", "-only", "name", front])  # "LSDisplayName"="Terminal"
    if not out or "=" not in out:
        return None
    return out.split("=", 1)[1].strip().strip('"') or None


def _linux() -> str | None:
    if not os.environ.get("DISPLAY") or not shutil.which("xdotool"):
        return None
    pid = _run(["xdotool", "getactivewindow", "getwindowpid"])
    if not pid or not pid.isdigit():
        return None
    try:
        return Path(f"/proc/{pid}/comm").read_text("utf-8").strip() or None
    except OSError:
        return None


def current() -> dict | None:
    """``{"app": NAME, "terminal": bool}`` for the window that has focus now, or None when this computer cannot say."""
    if os.environ.get("VERFY_FOCUS") == "off":
        return None
    try:
        app = _windows() if os.name == "nt" else _macos() if sys.platform == "darwin" else _linux() if sys.platform.startswith("linux") else None
    except Exception:  # noqa: BLE001 - asking the desktop must never break a check
        return None
    return {"app": app[:60], "terminal": is_terminal(app)} if app else None
