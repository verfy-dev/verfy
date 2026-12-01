"""``verfy run --landlock``: run a command so the Linux kernel itself stops it writing outside the project.

Landlock (Linux 5.13 and later) lets an unprivileged process give up rights for good: once a ruleset is applied, the
process and everything it starts can only do what the ruleset allows, and nothing inside can lift it, whatever it runs
or however it builds its commands. This applies one before the command starts: writing, creating, removing, renaming
and truncating files are allowed only beneath the project folder, the temporary folders and the folders given with
``--allow-write``, plus writing to /dev (for /dev/null and terminals). Reading is not limited: Landlock rules only
allow, so hiding one folder (such as ~/.ssh) while allowing the rest of the home folder cannot be written as a ruleset.

It needs a kernel with Landlock enabled (most current distributions); where it is missing, ``verfy run --landlock``
refuses to run the command rather than running it unconfined. Linux only; macOS and Windows keep ``--sandbox``.
"""

from __future__ import annotations

import ctypes
import os
import platform
import sys
from pathlib import Path
from typing import Iterable

SYSCALLS = {"x86_64": (444, 445, 446), "aarch64": (444, 445, 446), "riscv64": (444, 445, 446)}
CREATE_RULESET_VERSION = 1
RULE_PATH_BENEATH = 1
PR_SET_NO_NEW_PRIVS = 38

EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
REMOVE_DIR, REMOVE_FILE, MAKE_CHAR, MAKE_DIR, MAKE_REG, MAKE_SOCK, MAKE_FIFO, MAKE_BLOCK, MAKE_SYM = (1 << n for n in range(4, 13))
REFER, TRUNCATE = 1 << 13, 1 << 14  # ABI 2 and ABI 3


class LandlockError(OSError):
    pass


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def abi() -> int:
    """The Landlock ABI this kernel offers, 0 when there is none (or this is not Linux on a known machine)."""
    if not sys.platform.startswith("linux") or platform.machine() not in SYSCALLS:
        return 0
    libc = _libc()
    v = libc.syscall(SYSCALLS[platform.machine()][0], None, ctypes.c_size_t(0), ctypes.c_uint32(CREATE_RULESET_VERSION))
    return v if v > 0 else 0


def write_access(version: int) -> int:
    mask = WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_CHAR | MAKE_DIR | MAKE_REG | MAKE_SOCK | MAKE_FIFO | MAKE_BLOCK | MAKE_SYM
    if version >= 2:
        mask |= REFER
    if version >= 3:
        mask |= TRUNCATE
    return mask


def writable_roots(workspace: Path, extra: Iterable[str] = ()) -> list[Path]:
    roots = [workspace, Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")]
    if os.environ.get("TMPDIR"):
        roots.append(Path(os.environ["TMPDIR"]))
    roots += [Path(os.path.expanduser(p)) for p in extra]
    out = []
    for r in roots:
        try:
            r = r.resolve()
        except OSError:
            continue
        if r.is_dir() and r not in out:
            out.append(r)
    return out


def restrict_writes(roots: list[Path]) -> None:
    """Apply the ruleset to this process (call it in the child, just before exec). Raises when it cannot."""
    version = abi()
    if version < 1:
        raise LandlockError("this kernel has no Landlock")
    create, add, restrict = SYSCALLS[platform.machine()]
    libc = _libc()
    handled = write_access(version)
    attr = _RulesetAttr(handled)
    fd = libc.syscall(create, ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0))
    if fd < 0:
        raise LandlockError(ctypes.get_errno(), "landlock_create_ruleset failed")
    try:
        for root in roots:
            pfd = os.open(str(root), os.O_PATH | os.O_CLOEXEC)
            try:
                rule = _PathBeneath(handled, pfd)
                if libc.syscall(add, ctypes.c_int(fd), ctypes.c_int(RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                    raise LandlockError(ctypes.get_errno(), f"landlock_add_rule failed for {root}")
            finally:
                os.close(pfd)
        dev = os.open("/dev", os.O_PATH | os.O_CLOEXEC)
        try:
            rule = _PathBeneath(WRITE_FILE | (TRUNCATE if version >= 3 else 0), dev)
            libc.syscall(add, ctypes.c_int(fd), ctypes.c_int(RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_uint32(0))
        finally:
            os.close(dev)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise LandlockError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
        if libc.syscall(restrict, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
            raise LandlockError(ctypes.get_errno(), "landlock_restrict_self failed")
    finally:
        os.close(fd)


def run(command: list[str], workspace: Path, extra: Iterable[str] = (), env: dict | None = None) -> int:
    """Run ``command`` with writes confined to the writable roots; its exit code."""
    import subprocess
    if abi() < 1:
        raise LandlockError("this kernel has no Landlock, so the command was not run")
    roots = writable_roots(workspace, extra)
    return subprocess.call(command, cwd=str(workspace), env=env, preexec_fn=lambda: restrict_writes(roots))  # noqa: PLW1509 - applied in the child before exec
