"""Verfy's own files locked by the operating system (0.73.0): ``verfy protect on``.

The rules refuse a call that writes Verfy's policy or reads its key, by name and, from 0.73.0, by where the name
leads. ``verfy protect on`` adds a lock the operating system holds, so a write that gets past the rules still fails:

- macOS: the user-immutable flag (``chflags uchg``): the file cannot be written, replaced, renamed or deleted;
- Windows: the read-only attribute and an access rule that denies this user writing, deleting or changing its
  attributes: a write, a replace and a delete fail;
- Linux: the file is made read-only (0400). Without an administrator this stops a write to the file but not a rename
  over it from Verfy's folder.

0.74.0: ``sudo verfy protect on`` adds the lock only an administrator can take off: the immutable flag (Linux, what
``chattr +i`` sets) or the system-immutable flag (macOS, ``chflags schg``). Then the person's own account, and an agent
running as it, cannot write, replace, rename or delete the files, nor clear the flag; Verfy's own changes to them
(``verfy policy use``, ``verfy key rotate``) need ``sudo verfy protect off`` first, and say so.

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
_SF_IMMUTABLE = getattr(stat, "SF_IMMUTABLE", 0x20000)  # macOS: only the superuser sets or clears it
# Linux: FS_IOC_GETFLAGS / FS_IOC_SETFLAGS (_IOR/_IOW('f', 1|2, long) on 64-bit) and FS_IMMUTABLE_FL; setting or clearing
# the flag needs CAP_LINUX_IMMUTABLE, which is an administrator's
_FS_IOC_GETFLAGS, _FS_IOC_SETFLAGS, _FS_IMMUTABLE_FL = 0x80086601, 0x40086602, 0x10
ADMIN_HINT = "locked by an administrator (sudo verfy protect on): run sudo verfy protect off first"


def _linux_flags(path: Path, value: int | None = None) -> int:
    """The inode flags of ``path`` (what lsattr shows); with ``value``, set them first. Raises OSError."""
    import array
    import fcntl
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        buf = array.array("i", [0])
        fcntl.ioctl(fd, _FS_IOC_GETFLAGS, buf, True)
        if value is not None:
            fcntl.ioctl(fd, _FS_IOC_SETFLAGS, array.array("i", [value]), False)
            fcntl.ioctl(fd, _FS_IOC_GETFLAGS, buf, True)
        return buf[0]
    finally:
        os.close(fd)


def admin_locked(path: Path) -> bool:
    """The lock only an administrator can take off is on ``path`` (0.74.0)."""
    try:
        if sys.platform == "darwin":
            return bool(os.stat(path).st_flags & _SF_IMMUTABLE)
        if sys.platform.startswith("linux"):
            return bool(_linux_flags(path) & _FS_IMMUTABLE_FL)
    except (OSError, ImportError, OverflowError):
        return False
    return False


def _admin_lock(path: Path, on: bool) -> bool:
    """Set or clear the administrator's lock; True when it is now as asked. Needs an administrator."""
    try:
        if sys.platform == "darwin":
            flags = os.stat(path).st_flags
            os.chflags(path, (flags | _SF_IMMUTABLE) if on else (flags & ~_SF_IMMUTABLE))
        elif sys.platform.startswith("linux"):
            flags = _linux_flags(path)
            _linux_flags(path, (flags | _FS_IMMUTABLE_FL) if on else (flags & ~_FS_IMMUTABLE_FL))
        else:
            return False
    except (OSError, ImportError, OverflowError):
        return False  # a file system without the flag (tmpfs on older kernels, some network file systems)
    return admin_locked(path) == on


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
        if not admin_locked(path):
            os.chmod(path, 0o400)
            os.chflags(path, os.stat(path).st_flags | _IMMUTABLE)
        if elevated():
            _admin_lock(path, True)
        return True
    if sys.platform == "win32":
        os.chmod(path, stat.S_IREAD)  # the read-only attribute
        # deny this user writing, appending, deleting and changing attributes or extended attributes
        # the specific rights, not W or D: those also deny SYNCHRONIZE, and then the file cannot even be opened to read
        return _icacls(path, "/deny", f"{_user()}:(WD,AD,WEA,WA,DE)") or True
    if not admin_locked(path):
        os.chmod(path, 0o400)
    if elevated():
        _admin_lock(path, True)
    return True


def unlock(path: Path) -> None:
    if not path.exists():
        return
    if admin_locked(path) and not (elevated() and _admin_lock(path, False)):
        raise PermissionError(f"{path} is {ADMIN_HINT}")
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
        return bool(st.st_flags & (_IMMUTABLE | _SF_IMMUTABLE))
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


def turn(on: bool, home: Path | None = None, system: bool = False, signer: bool = False) -> list[dict]:
    """Lock or unlock Verfy's files. ``system`` (``verfy protect on`` run as an administrator, 0.75.0): also the
    administrator's copy of the policy outside the home (syslock.py), and with ``signer`` the key moved to Verfy's
    signer. Turning off removes that copy too, which only an administrator can."""
    from . import syslock
    from .fileio import atomic_write
    home = home or sudo_home() or _home()
    out = []
    if not on and syslock.state():
        if not elevated():
            raise PermissionError(f"the policy is {ADMIN_HINT}")
    if on and system:
        if not elevated():
            raise PermissionError("the administrator's lock needs an administrator: sudo verfy protect on")
        syslock.install(home, signer=signer)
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
        out.append({"file": str(p), "locked": locked(p), "admin": admin_locked(p)})
    if not on and syslock.state():
        syslock.remove(home)
    atomic_write(home / STATE, json.dumps({"on": on}))
    owner = _sudo_owner()
    if owner:
        with contextlib.suppress(OSError):
            os.chown(home / STATE, *owner)  # written by root for the person who ran sudo: theirs, as before
    return out


def _sudo_owner() -> tuple[int, int] | None:
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        return None
    try:
        return int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    except (KeyError, ValueError):
        return None


def sudo_home() -> Path | None:
    """Under ``sudo``, the Verfy folder of the person who ran it, not root's: sudo sets HOME to root's on most systems.
    None when this is not sudo, or VERFY_HOME names the folder."""
    if os.environ.get("VERFY_HOME") or not (hasattr(os, "geteuid") and os.geteuid() == 0):
        return None
    user = os.environ.get("SUDO_USER")
    if not user or user == "root":
        return None
    try:
        import pwd
        return Path(pwd.getpwnam(user).pw_dir) / ".verfy"
    except (ImportError, KeyError):
        return None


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
    home = home or sudo_home() or _home()
    return {"on": is_on(home), "files": [{"file": str(home / n), "locked": locked(home / n), "admin": admin_locked(home / n)}
                                         for n in GUARDED if (home / n).is_file()],
            "platform": sys.platform, "elevated": elevated(), "system": _system_status()}


def _system_status() -> dict | None:
    from . import syslock
    st = syslock.state()
    if not st:
        return None
    return {"folder": str(syslock.folder()), "broken": bool(st.get("broken")), "signer": syslock.signer_status()}
