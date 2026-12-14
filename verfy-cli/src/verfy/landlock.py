"""``verfy run --landlock``: run a command so the Linux kernel itself stops it writing outside the project.

Landlock (Linux 5.13 and later) lets an unprivileged process give up rights for good: once a ruleset is applied, the
process and everything it starts can only do what the ruleset allows, and nothing inside can lift it, whatever it runs
or however it builds its commands. This applies one before the command starts: writing, creating, removing, renaming
and truncating files are allowed only beneath the project folder, the temporary folders and the folders given with
``--allow-write``, plus writing to /dev (for /dev/null and terminals). Reading is not limited: Landlock rules only
allow, so hiding one folder (such as ~/.ssh) while allowing the rest of the home folder cannot be written as a ruleset.

It needs a kernel with Landlock enabled (most current distributions); where it is missing, ``verfy run --landlock``
refuses to run the command rather than running it unconfined. Linux only; macOS and Windows keep ``--sandbox``.

From 0.42.0, with ``--proxy`` (egress.py), the ruleset also holds TCP connections (Landlock ABI 4, Linux 6.7): the
command may connect only to the proxy's port and the ports given with ``--allow-port``.
"""

from __future__ import annotations

import ctypes
import functools
import os
import platform
import sys
from pathlib import Path
from typing import Iterable

SYSCALLS = {"x86_64": (444, 445, 446), "aarch64": (444, 445, 446), "riscv64": (444, 445, 446)}
CREATE_RULESET_VERSION = 1
RULE_PATH_BENEATH, RULE_NET_PORT = 1, 2
PR_SET_NO_NEW_PRIVS = 38

EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
REMOVE_DIR, REMOVE_FILE, MAKE_CHAR, MAKE_DIR, MAKE_REG, MAKE_SOCK, MAKE_FIFO, MAKE_BLOCK, MAKE_SYM = (1 << n for n in range(4, 13))
REFER, TRUNCATE = 1 << 13, 1 << 14  # ABI 2 and ABI 3
NET_BIND_TCP, NET_CONNECT_TCP = 1 << 0, 1 << 1  # ABI 4
NET_ABI = 4


class LandlockError(OSError):
    pass


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _RulesetAttrNet(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]


class _PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class _NetPort(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


@functools.lru_cache(maxsize=1)
def _libc():
    # loaded once, in the parent: the child that applies the ruleset (restrict_self) then only makes system calls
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


# 0.64.0 (`verfy run --hide-secrets`, `--isolate`): paths the command may not read. Set by the command line before a
# run; empty means reading is not limited (as before).
HIDDEN: list[Path] = []
# 0.65.0 (`--no-exec-temp`, `--isolate`): folders no program may be started from (the temporary folders, Downloads),
# refused by the kernel before it runs. Landlock's EXECUTE right is granted everywhere else.
NOEXEC: list[Path] = []


def readable(hidden: Iterable[Path], root: Path = Path("/")) -> list[Path]:
    """Every path on this computer except the hidden ones, as few paths as cover it: the entries of each folder on the
    way to a hidden path, without the hidden one itself. Landlock only grants, so to refuse reading ~/.ssh it grants
    reading everything beside it."""
    hide = []
    for h in hidden:
        try:
            hide.append(Path(os.path.realpath(h)))
        except OSError:
            continue
    out: list[Path] = []

    def under(p: Path, root: Path) -> bool:
        return p == root or root in p.parents

    def walk(d: Path) -> None:
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            return
        for e in entries:
            p = Path(e.path)
            real = Path(os.path.realpath(p))
            if any(under(real, h) for h in hide):
                continue  # a hidden path, or a link to one
            if any(h != real and under(h, real) for h in hide) and e.is_dir(follow_symlinks=False):
                walk(p)  # a folder on the way to a hidden path: its other entries are granted one by one
            else:
                out.append(p)
    if hide:
        walk(root)
    return out


def ruleset(roots: list[Path], connect_ports: Iterable[int] | None = None) -> int:
    """Build the ruleset and return its file descriptor; nothing is restricted yet (restrict_self does that). With
    ``connect_ports`` (a list, maybe empty), TCP connections are held too: only those ports may be connected to."""
    version = abi()
    if version < 1:
        raise LandlockError("this kernel has no Landlock")
    ports = None if connect_ports is None else sorted({int(p) for p in connect_ports})
    if ports is not None and version < NET_ABI:
        raise LandlockError(f"this kernel's Landlock (ABI {version}) cannot hold network connections; that needs ABI {NET_ABI} (Linux 6.7 or later)")
    if ports is not None and not all(0 < p < 65536 for p in ports):
        raise LandlockError("a port is a number from 1 to 65535")
    create, add, _restrict = SYSCALLS[platform.machine()]
    libc = _libc()
    _ = libc.prctl  # looked up here, not in the child
    writes = write_access(version)
    reads = readable(HIDDEN) if HIDDEN else []
    execs = readable(NOEXEC) if NOEXEC else []
    handled = writes | (READ_FILE if HIDDEN else 0) | (EXECUTE if NOEXEC else 0)
    attr = _RulesetAttr(handled) if ports is None else _RulesetAttrNet(handled, NET_CONNECT_TCP)
    fd = libc.syscall(create, ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0))
    if fd < 0:
        raise LandlockError(ctypes.get_errno(), "landlock_create_ruleset failed")
    try:
        for root in roots:
            pfd = os.open(str(root), os.O_PATH | os.O_CLOEXEC)
            try:
                # a writable root is readable too, unless it holds a hidden path (then its entries were granted one by one)
                hid = [Path(os.path.realpath(h)) for h in HIDDEN]
                own = writes | (READ_FILE if HIDDEN and not any(h == root or root in h.parents for h in hid) else 0)
                rule = _PathBeneath(own, pfd)
                if libc.syscall(add, ctypes.c_int(fd), ctypes.c_int(RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                    raise LandlockError(ctypes.get_errno(), f"landlock_add_rule failed for {root}")
            finally:
                os.close(pfd)
        # 0.64.0: reading everywhere but the hidden paths; 0.65.0: starting programs everywhere but the temporary folders
        for access, paths in ((READ_FILE, reads), (EXECUTE, execs)):
            for p in paths:
                try:
                    pfd = os.open(str(p), os.O_PATH | os.O_CLOEXEC)
                except OSError:
                    continue  # gone since it was listed
                try:
                    rule = _PathBeneath(access, pfd)
                    libc.syscall(add, ctypes.c_int(fd), ctypes.c_int(RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_uint32(0))
                finally:
                    os.close(pfd)
        dev = os.open("/dev", os.O_PATH | os.O_CLOEXEC)
        try:
            rule = _PathBeneath(WRITE_FILE | (TRUNCATE if version >= 3 else 0), dev)
            libc.syscall(add, ctypes.c_int(fd), ctypes.c_int(RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_uint32(0))
        finally:
            os.close(dev)
        for port in ports or []:
            rule = _NetPort(NET_CONNECT_TCP, port)
            if libc.syscall(add, ctypes.c_int(fd), ctypes.c_int(RULE_NET_PORT), ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                raise LandlockError(ctypes.get_errno(), f"landlock_add_rule failed for port {port}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def restrict_self(fd: int) -> None:
    """Apply a ruleset built by ``ruleset`` to this process and all it starts: no new privileges, then the ruleset.
    Two system calls and nothing else, so the child of a process with threads (the proxy) can make them before exec."""
    libc = _libc()
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise LandlockError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
    if libc.syscall(SYSCALLS[platform.machine()][2], ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
        raise LandlockError(ctypes.get_errno(), "landlock_restrict_self failed")


def restrict_writes(roots: list[Path], connect_ports: Iterable[int] | None = None) -> None:
    """Build and apply the ruleset to this process. Raises when it cannot."""
    fd = ruleset(roots, connect_ports)
    try:
        restrict_self(fd)
    finally:
        os.close(fd)


def run(command: list[str], workspace: Path, extra: Iterable[str] = (), env: dict | None = None,
        connect_ports: Iterable[int] | None = None, datagrams: bool = True) -> int:
    """Run ``command`` with writes confined to the writable roots (and, with ``connect_ports``, TCP connections to
    those ports); its exit code. Without ``datagrams``, seccomp.py lets it open TCP, Unix and netlink sockets only
    (0.44.0). The ruleset and the filter are built here and applied in the child just before exec."""
    import subprocess
    confine, close = prepare(workspace, extra, connect_ports, datagrams)
    try:
        return subprocess.call(command, cwd=str(workspace), env=env, preexec_fn=confine)  # noqa: PLW1509 - applied in the child before exec
    finally:
        close()


def prepare(workspace: Path, extra: Iterable[str] = (), connect_ports: Iterable[int] | None = None, datagrams: bool = True):
    """The ruleset (and the socket filter) built here, and (what the child calls before exec, what closes the ruleset
    here). For run(), and for ``verfy run --watch`` (watch.py), which adds its own filter after these."""
    if abi() < 1:
        raise LandlockError("this kernel has no Landlock, so the command was not run")
    prog = None
    if not datagrams:
        from . import seccomp
        prog = seccomp.prepare()
    fd = ruleset(writable_roots(workspace, extra), connect_ports)

    def confine() -> None:
        restrict_self(fd)
        if prog is not None:
            from . import seccomp
            seccomp.install(prog)

    return confine, lambda: os.close(fd)
