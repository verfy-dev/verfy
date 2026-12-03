"""The sockets a command under ``verfy run --landlock --proxy`` may open (0.44.0).

Landlock holds TCP connections by port (landlock.py), and nothing else: until 0.43.0 a command could still send UDP
anywhere, so DNS lookups (which can carry data out in the names they ask for) and QUIC went out, and so did raw
sockets, SCTP and the other families. This seccomp filter, applied in the command's process before it starts and kept
by everything it starts, lets it open only:

- TCP sockets for IPv4 and IPv6 (protocol 0 or TCP), which Landlock keeps to the proxy and the ``--allow-port`` ports;
- Unix sockets, for talking to programs on this computer;
- netlink sockets, which some C libraries use to list network interfaces.

Any other socket (UDP, raw, packet, SCTP, MPTCP, vsock, Bluetooth ...) fails with "permission denied". A send with
MSG_FASTOPEN, which opens a TCP connection without connect() and so without Landlock's check, fails the same way.
io_uring, which can open sockets without these system calls, says it is not there (ENOSYS), and programs fall back.
A program built for another architecture (32-bit) is stopped, because its system calls have other numbers.

The proxy resolves names for the command, so a program that uses it needs no DNS of its own. A lookup through a
resolver on this computer reached over a Unix socket (systemd-resolved's varlink socket, nscd) still goes out through
that resolver.
"""

from __future__ import annotations

import ctypes
import platform
import struct

# struct seccomp_data: nr (int), arch (u32), instruction_pointer (u64), args[6] (u64); the low half of an argument
# comes first on these little-endian machines
NR, ARCH = 0, 4


def ARG(i: int) -> int:  # noqa: N802 - the offset of argument i
    return 16 + 8 * i


LD_W_ABS, JEQ_K, JGE_K, JSET_K, AND_K, RET_K = 0x20, 0x15, 0x35, 0x45, 0x54, 0x06
ALLOW, KILL_PROCESS = 0x7FFF0000, 0x80000000
EACCES, ENOSYS = 13, 38


def ERRNO(e: int) -> int:  # noqa: N802
    return 0x00050000 | e


AF_UNIX, AF_INET, AF_NETLINK, AF_INET6 = 1, 2, 16, 10
SOCK_STREAM, SOCK_TYPE_MASK = 1, 0xF
IPPROTO_TCP = 6
MSG_FASTOPEN = 0x20000000
X32_BIT = 0x40000000
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2

# (audit arch, socket, sendto, sendmsg, sendmmsg, io_uring_setup)
ARCHES = {
    "x86_64": (0xC000003E, 41, 44, 46, 307, 425),
    "aarch64": (0xC00000B7, 198, 206, 211, 269, 425),
    "riscv64": (0xC00000F3, 198, 206, 211, 269, 425),
}


class SeccompError(OSError):
    pass


class _Filter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]


class _Prog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_Filter))]


def program(machine: str | None = None) -> list[tuple[int, int, int, int]]:
    """The filter as (code, jump if true, jump if false, k) instructions, for ``machine`` (this one by default)."""
    arch, socket_nr, sendto, sendmsg, sendmmsg, uring = ARCHES[machine or platform.machine()]
    # labels are resolved into relative jumps below
    code: list = [
        ("ld", ARCH),
        ("jeq", arch, None, "deny_arch"),
        ("ld", NR),
        ("jge", X32_BIT, "deny_arch", None),
        ("jeq", socket_nr, "socket", None),
        ("jeq", sendto, "flags3", None),
        ("jeq", sendmsg, "flags2", None),
        ("jeq", sendmmsg, "flags3", None),
        ("jeq", uring, "deny_uring", None),
        ("ret", ALLOW),
        "socket",
        ("ld", ARG(0)),
        ("jeq", AF_UNIX, "allow", None),
        ("jeq", AF_NETLINK, "allow", None),
        ("jeq", AF_INET, "inet", None),
        ("jeq", AF_INET6, "inet", None),
        ("ret", ERRNO(EACCES)),
        "inet",
        ("ld", ARG(1)),
        ("and", SOCK_TYPE_MASK),
        ("jeq", SOCK_STREAM, None, "deny"),
        ("ld", ARG(2)),
        ("jeq", 0, "allow", None),
        ("jeq", IPPROTO_TCP, "allow", "deny"),
        "flags3",
        ("ld", ARG(3)),
        ("jset", MSG_FASTOPEN, "deny", "allow"),
        "flags2",
        ("ld", ARG(2)),
        ("jset", MSG_FASTOPEN, "deny", "allow"),
        "allow",
        ("ret", ALLOW),
        "deny",
        ("ret", ERRNO(EACCES)),
        "deny_uring",
        ("ret", ERRNO(ENOSYS)),
        "deny_arch",
        ("ret", KILL_PROCESS),
    ]
    where, n = {}, 0
    for item in code:
        if isinstance(item, str):
            where[item] = n
        else:
            n += 1
    out, pc = [], 0
    for item in code:
        if isinstance(item, str):
            continue
        op = item[0]
        if op == "ld":
            out.append((LD_W_ABS, 0, 0, item[1]))
        elif op == "and":
            out.append((AND_K, 0, 0, item[1]))
        elif op == "ret":
            out.append((RET_K, 0, 0, item[1]))
        else:
            jt = 0 if item[2] is None else where[item[2]] - pc - 1
            jf = 0 if item[3] is None else where[item[3]] - pc - 1
            if not (0 <= jt < 256 and 0 <= jf < 256):
                raise SeccompError(0, "filter jump out of range")
            out.append(({"jeq": JEQ_K, "jge": JGE_K, "jset": JSET_K}[op], jt, jf, item[1]))
        pc += 1
    return out


def supported() -> bool:
    return platform.system() == "Linux" and platform.machine() in ARCHES


def prepare() -> _Prog:
    """The filter in memory, built before the fork so the child only has to install it."""
    if not supported():
        raise SeccompError(0, f"no socket filter for {platform.system()} {platform.machine()}")
    ins = program()
    arr = (_Filter * len(ins))(*[_Filter(*i) for i in ins])
    prog = _Prog(len(ins), ctypes.cast(arr, ctypes.POINTER(_Filter)))
    prog._keep = arr  # type: ignore[attr-defined]
    return prog


def install(prog: _Prog) -> None:
    """Apply the filter to this process for good (called in the child, after Landlock, before exec)."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 or libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) != 0:
        raise SeccompError(ctypes.get_errno(), "cannot apply the socket filter")


def as_bytes(ins: list[tuple[int, int, int, int]]) -> bytes:
    return b"".join(struct.pack("<HBBI", *i) for i in ins)
