"""Where the administrator's copy is, read from the system and never from the environment (0.76.0).

An outside review of 0.75.0: the hook took the folder of the administrator's copy from ``VERFY_SYSTEM_DIR``, Verfy's
folder from ``VERFY_HOME``, and on Windows the person from ``USERNAME`` and the folder from ``ProgramData``. Those come
from the environment the agent's tool starts the hook with, and an agent can set that environment (``env`` in a
``.claude/settings.local.json``, for one), so it could point the hook at a folder of its own and the lock was not read.

Now where the lock is comes from the system: ``/etc/verfy/users/<uid from getuid()>``, or on Windows the common
application data folder (SHGetFolderPathW) and the account name (GetUserNameW). While that folder is there, none of
those variables is read by the hook: not the folder, not Verfy's home (which the lock's mark names), not the person.
Only when there is no lock do ``VERFY_SYSTEM_DIR`` (tests) and ``VERFY_HOME`` count, as before.

This module imports only ``os`` and ``sys`` (and ``ctypes`` on Windows), so the hook's daemon client can ask it too.
"""

from __future__ import annotations

import os
import sys

_win: dict[str, str] = {}


def _windows(what: str) -> str:
    if what in _win:
        return _win[what]
    out = ""
    if sys.platform == "win32":
        # 0.79.0: without ctypes, which costs the hook about 11 ms a call on Windows: the folder from the machine's own
        # registry (HKLM, which only an administrator can change), the account from GetUserNameW through os.getlogin
        try:
            if what == "data":
                import winreg
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders") as k:
                    value, kind = winreg.QueryValueEx(k, "Common AppData")
                out = value if kind == winreg.REG_SZ and isinstance(value, str) and os.path.isabs(value) else ""
            else:
                out = os.getlogin()
        except (OSError, ImportError, ValueError):
            out = ""
    if out:
        _win[what] = out
        return out
    try:
        import ctypes
        if what == "data":
            buf = ctypes.create_unicode_buffer(520)
            if ctypes.windll.shell32.SHGetFolderPathW(None, 0x23, None, 0, buf) == 0:  # CSIDL_COMMON_APPDATA
                out = buf.value
        else:
            buf = ctypes.create_unicode_buffer(257)
            size = ctypes.c_ulong(257)
            if ctypes.windll.advapi32.GetUserNameW(buf, ctypes.byref(size)):
                out = buf.value
    except (OSError, AttributeError, ValueError):
        out = ""
    if not out:  # not on Windows (a test that says it is), or the call failed
        out = r"C:\ProgramData" if what == "data" else (os.environ.get("USERNAME") or "user")
    _win[what] = out
    return out


def os_root() -> str:
    """The administrator's folder where the system keeps it."""
    if sys.platform == "win32":
        return os.path.join(_windows("data"), "Verfy")
    return "/etc/verfy"


def os_user() -> str:
    """Whose lock: the account that runs this (the one who ran sudo, under sudo), from the system."""
    if sys.platform == "win32" or not hasattr(os, "geteuid"):
        return _windows("user").lower()
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
        return os.environ["SUDO_UID"]  # only root's own environment: sudo sets it
    return str(os.getuid())


def locked_folder() -> str | None:
    """This person's administrator's folder when the system has one, else None. A folder that cannot be looked at counts
    as there: the lock is then read from it (and found broken), not from the environment."""
    d = os.path.join(os_root(), "users", os_user())
    try:
        return d if os.path.isdir(d) else None
    except OSError:
        return d


def locked_home() -> str | None:
    """Verfy's folder as the lock's mark names it, while there is a lock; None otherwise or when the mark has none."""
    d = locked_folder()
    if d is None:
        return None
    import json
    try:
        with open(os.path.join(d, "protect.json"), encoding="utf-8") as f:
            home = json.load(f).get("home")
    except (OSError, ValueError, AttributeError):
        return None
    return home if isinstance(home, str) and home else None
