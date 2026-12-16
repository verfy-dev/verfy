"""Verfy's own files locked by the operating system (0.73.0): ``verfy protect on``.

The rules refuse a call that writes Verfy's policy or reads its key, by name and, from 0.73.0, by where the name
leads. ``verfy protect on`` adds a lock the operating system holds, so a write that gets past the rules still fails:

- macOS: the user-immutable flag (``chflags uchg``): the file cannot be written, replaced, renamed or deleted;
- Windows: the read-only attribute and an access rule that denies this user writing, deleting or changing its
  attributes: a write, a replace and a delete fail;
- Linux: the file is made read-only (0400). Without an administrator this stops a write to the file but not a rename
  over it from Verfy's folder; ``sudo chattr +i FILE`` (which needs an administrator) stops that too.

Locked: the policy (policy.json), the signing key (key.json), the trusted project policies, the team token and the
ACS secret, when they are there. The receipt ledger is not: the hook appends to it on every call.

Verfy's own changes (``verfy policy use``, ``verfy key rotate``...) open the lock for the moment of the write and close
it again (fileio.atomic_write). To undo it, the person runs ``verfy protect off``; an agent's attempt to (that
command, or ``chmod``, ``chflags``, ``attrib``, ``icacls`` on Verfy's folder) is refused by the rules.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

GUARDED = ("policy.json", "key.json", "trusted-policies.json", "team.json", "acs.json")
STATE = "protect.json"
_IMMUTABLE = getattr(stat, "UF_IMMUTABLE", 0x2)


def _home() -> Path:
    from ._util import verfy_home
    return verfy_home()


def is_on(home: Path | None = None) -> bool:
    try:
        return bool(json.loads(((home or _home()) / STATE).read_text("utf-8")).get("on"))
    except (OSError, ValueError, AttributeError):
        return False


def guarded(path: str | os.PathLike, home: Path | None = None) -> bool:
    p = Path(path)
    if p.name not in GUARDED:
        return False
    try:
        return os.path.normcase(str(p.resolve().parent)) == os.path.normcase(str((home or _home()).resolve()))
    except OSError:
        return False


def _user() -> str:
    return os.environ.get("USERNAME") or os.environ.get("USER") or ""


def _icacls(path: Path, *args: str) -> bool:
    try:
        return subprocess.run(["icacls", str(path), *args], capture_output=True, timeout=30).returncode == 0  # noqa: S603, S607
    except (OSError, subprocess.TimeoutExpired):
        return False


def lock(path: Path) -> bool:
    if not path.is_file():
        return False
    if sys.platform == "darwin":
        os.chmod(path, 0o400)
        os.chflags(path, os.stat(path).st_flags | _IMMUTABLE)
        return True
    if sys.platform == "win32":
        os.chmod(path, stat.S_IREAD)  # the read-only attribute
        # deny this user writing, appending, deleting and changing attributes or extended attributes
        # the specific rights, not W or D: those also deny SYNCHRONIZE, and then the file cannot even be opened to read
        return _icacls(path, "/deny", f"{_user()}:(WD,AD,WEA,WA,DE)") or True
    os.chmod(path, 0o400)
    return True


def unlock(path: Path) -> None:
    if not path.exists():
        return
    if sys.platform == "darwin":
        try:
            os.chflags(path, os.stat(path).st_flags & ~_IMMUTABLE)
        except OSError:
            pass
    elif sys.platform == "win32":
        _icacls(path, "/remove:d", _user())
    os.chmod(path, 0o600 if path.name in ("key.json", "team.json", "acs.json") else 0o644)


def locked(path: Path) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    if sys.platform == "darwin":
        return bool(st.st_flags & _IMMUTABLE)
    return not (st.st_mode & stat.S_IWUSR)


@contextlib.contextmanager
def opened(path: str | os.PathLike):
    """For Verfy's own write of a locked file: the lock off for the moment of the write, then on again."""
    p = Path(path)
    home = _home()
    on = guarded(p, home) and is_on(home)
    if on:
        unlock(p)
    try:
        yield
    finally:
        if on:
            lock(p)


def turn(on: bool, home: Path | None = None) -> list[dict]:
    from .fileio import atomic_write
    home = home or _home()
    out = []
    if sys.platform == "win32":
        # a folder that lets its files be deleted (FILE_DELETE_CHILD) lets a locked file be renamed away and replaced,
        # whatever the file's own rules say: that is denied on Verfy's folder; files there that are not locked keep the
        # DELETE right they have of their own, so Verfy's other writes go on as before
        if on:
            _icacls(home, "/deny", f"{_user()}:(DC)")
        else:
            _icacls(home, "/remove:d", _user())
    for name in GUARDED:
        p = home / name
        if not p.is_file():
            continue
        if on:
            lock(p)
        else:
            unlock(p)
        out.append({"file": str(p), "locked": locked(p)})
    atomic_write(home / STATE, json.dumps({"on": on}))
    return out


def elevated() -> bool:
    """This process runs as an administrator (Windows) or root: the lock is a rule such an account can step over."""
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (OSError, AttributeError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def status(home: Path | None = None) -> dict:
    home = home or _home()
    return {"on": is_on(home), "files": [{"file": str(home / n), "locked": locked(home / n)} for n in GUARDED if (home / n).is_file()],
            "platform": sys.platform, "elevated": elevated()}
