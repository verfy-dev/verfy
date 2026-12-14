"""``verfy run --watch -- COMMAND`` (Linux, 0.46.0): every program the command starts is checked before it runs.

The hooks see the command an agent asks to run, not what that command then starts: ``npm install`` running a package's
``sh -c "curl ... | sh"``, a test that runs ``rm -rf`` on a path it built, a script that calls ``git push --force``.
Here a seccomp filter is applied to the command before it starts and is kept by everything it starts. It hands each
``execve`` and ``execveat`` to Verfy before the kernel runs it (seccomp's user notification, Linux 5.5 and later, no
administrator). Verfy reads the program's path, its arguments and its working folder from /proc, checks them with the
policy's rules and the scripts they start (as ``verfy check`` does), and lets the program start or fails the call with
"operation not permitted". A program the policy would ask about is refused, because nobody can answer from here, or
let through and recorded with ``--on-ask allow``. The first program, the command itself, was started by a person and
is let through. Each program's first start and each refusal are receipts, and a summary is printed at the end.

What it does not hold: what a program does without starting another one (its own file writes, connections and code
it loads; ``--landlock`` and ``--proxy`` hold those), and a program that changes its arguments from another of its
threads between the check and the start, which the kernel cannot rule out for a check made outside it. If Verfy stops,
every program the command tries to start after that fails.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import select
import shlex
import socket
import struct
import threading
from pathlib import Path
from typing import Any, Callable

from . import seccomp

SECCOMP_SET_MODE_FILTER = 1
FLAG_NEW_LISTENER = 1 << 3
RET_USER_NOTIF = 0x7FC00000
FLAG_CONTINUE = 1
IOCTL_RECV, IOCTL_SEND, IOCTL_ID_VALID = 0xC0502100, 0xC0182101, 0x40082102
NOTIF_SIZE, RESP_FORMAT = 80, "<QqiI"
# (audit arch, execve, execveat, the seccomp system call)
EXEC = {"x86_64": (0xC000003E, 59, 322, 317), "aarch64": (0xC00000B7, 221, 281, 277), "riscv64": (0xC00000F3, 221, 281, 277)}
MAX_ARGS, MAX_ARG = 4096, 65536


# 0.66.0: set by the command line (--no-exec-new, --isolate): refuse a program whose file was written during the run
NO_EXEC_NEW = False
# 0.67.0 (--no-run-new): also a script written during the run that an interpreter is asked to run (python new.py)
NO_RUN_NEW = False


def written_since(path: str, argv: list[str], cwd: str, since: float, scripts_too: bool) -> str | None:
    """The program, or with ``scripts_too`` the script an interpreter is given, when its file was made or changed at or
    after ``since``; None when neither was."""
    candidates = [path]
    if scripts_too:
        from .scripts import _base, _target, interpreter
        name = os.path.basename(path or (argv[0] if argv else ""))
        lang = interpreter(name)
        if lang:
            t = _target(lang, _base(name), list(argv[1:]))
            if t and t[0] == "file":
                candidates.append(t[1])
    for c in candidates:
        if not c:
            continue
        full = c if os.path.isabs(c) else os.path.join(cwd, c)
        try:
            st = os.stat(full)
        except OSError:
            continue
        if max(st.st_mtime, st.st_ctime) >= since:
            return c
    return None


class WatchError(OSError):
    pass


def supported() -> bool:
    return platform.system() == "Linux" and platform.machine() in EXEC


def program(machine: str | None = None) -> list[tuple[int, int, int, int]]:
    """The filter: execve and execveat go to Verfy, every other call runs, and a call of another architecture stops
    the process."""
    arch, execve, execveat, _ = EXEC[machine or platform.machine()]
    S = seccomp
    return [
        (S.LD_W_ABS, 0, 0, S.ARCH),
        (S.JEQ_K, 1, 0, arch),
        (S.RET_K, 0, 0, S.KILL_PROCESS),
        (S.LD_W_ABS, 0, 0, S.NR),
        (S.JGE_K, 3, 0, S.X32_BIT),
        (S.JEQ_K, 3, 0, execve),
        (S.JEQ_K, 2, 0, execveat),
        (S.RET_K, 0, 0, S.ALLOW),
        (S.RET_K, 0, 0, S.KILL_PROCESS),
        (S.RET_K, 0, 0, RET_USER_NOTIF),
    ]


def _prog() -> Any:
    ins = program()
    arr = (seccomp._Filter * len(ins))(*[seccomp._Filter(*i) for i in ins])
    prog = seccomp._Prog(len(ins), ctypes.cast(arr, ctypes.POINTER(seccomp._Filter)))
    prog._keep = arr  # type: ignore[attr-defined]
    return prog


# ---------------------------------------------------------------------- reading the process that asked

def _read(pid: int, addr: int, size: int) -> bytes:
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as f:
        f.seek(addr)
        return f.read(size)


def _string(pid: int, addr: int) -> str:
    out = b""
    while addr and len(out) < MAX_ARG:
        chunk = _read(pid, addr + len(out), 4096)
        if not chunk:
            break
        cut = chunk.find(b"\0")
        if cut >= 0:
            out += chunk[:cut]
            break
        out += chunk
    return out.decode("utf-8", "surrogateescape")


def _strings(pid: int, addr: int) -> list[str]:
    out: list[str] = []
    while addr and len(out) < MAX_ARGS:
        raw = _read(pid, addr + 8 * len(out), 8)
        if len(raw) < 8:
            break
        ptr = struct.unpack("<Q", raw)[0]
        if not ptr:
            break
        out.append(_string(pid, ptr))
    return out


def command_line(path: str, argv: list[str], cwd: str | None, workspace: str) -> str:
    """The program as a shell command the rules can read: its real path (argv[0] can be anything) and its arguments,
    after a ``cd`` to its working folder when that is not the project."""
    line = shlex.join([path or (argv[0] if argv else ""), *argv[1:]])
    if cwd and os.path.normpath(cwd) != os.path.normpath(workspace):
        line = f"cd {shlex.quote(cwd)} && {line}"
    return line


def judge(line: str, policy: dict, agent: str) -> dict:
    """The policy's decision on one program start, with what the scripts it starts would do (as ``verfy check``)."""
    from . import scripts
    from .precheck import check
    action = {"server": "verfy-watch", "tool": "exec", "arguments": {"command": line}}
    decision = check(action, policy, {"agent": agent})
    try:
        scripts.apply(None, "watch", [(action, decision)], policy, policy.get("workspace"), full=True)
    except Exception:  # noqa: BLE001 - reading a script must not open the gate; the rules' own decision stands
        pass
    return decision


# ---------------------------------------------------------------------- the supervisor

class Supervisor:
    """Started before the command: the child applies the filter and sends its listener here, and a thread answers
    each program start until the command and everything it started has ended."""

    def __init__(self, policy: dict, on_ask: str = "deny", record: Callable[..., Any] | None = None, agent: str = "watch",
                 out: Any = None, no_exec_new: bool = False):
        if not supported():
            raise WatchError(0, f"--watch needs Linux on x86_64, aarch64 or riscv64, not {platform.system()} {platform.machine()}")
        if on_ask not in ("deny", "allow"):
            raise ValueError("on_ask is deny or allow")
        self.policy, self.on_ask, self.record, self.agent = policy, on_ask, record, agent
        import sys
        self.out = out or sys.stderr
        self.prog = _prog()
        self.parent, self.child_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.stop_r, self.stop_w = os.pipe()
        self.own_exe = os.path.realpath(os.readlink("/proc/self/exe"))
        self.started: dict[str, int] = {}
        self.decided: dict[tuple, dict] = {}
        self.refused: list[tuple[str, str]] = []
        self.session = "ses_watch_" + os.urandom(6).hex()
        self.thread = threading.Thread(target=self._serve, name="verfy-watch", daemon=True)
        self.error: BaseException | None = None
        # 0.66.0 (--no-exec-new): a program file made or changed after this moment is refused before it runs
        import time
        self.no_exec_new, self.since = no_exec_new, time.time() - 1.0

    # in the child, after fork and before exec
    def child(self) -> None:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(seccomp.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise WatchError(ctypes.get_errno(), "cannot set no_new_privs")
        nr = EXEC[platform.machine()][3]
        fd = libc.syscall(nr, SECCOMP_SET_MODE_FILTER, FLAG_NEW_LISTENER, ctypes.byref(self.prog))
        if fd < 0:
            raise WatchError(ctypes.get_errno(), "cannot apply the exec filter (seccomp user notification needs Linux 5.5)")
        socket.send_fds(self.child_end, [b"L"], [fd])
        os.close(fd)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        os.write(self.stop_w, b"x")
        self.thread.join(timeout=5)
        for f in (self.parent, self.child_end):
            f.close()
        for f in (self.stop_r, self.stop_w):
            try:
                os.close(f)
            except OSError:
                pass

    def _serve(self) -> None:
        try:
            ready, _, _ = select.select([self.parent, self.stop_r], [], [])
            if self.stop_r in ready and self.parent not in ready:
                return
            _, fds, _, _ = socket.recv_fds(self.parent, 16, 1)
            if not fds:
                return
            listener = fds[0]
            try:
                self._loop(listener)
            finally:
                os.close(listener)  # anything still asking now gets "function not implemented": nothing starts unchecked
        except BaseException as e:  # noqa: BLE001 - reported by run()
            self.error = e

    def _loop(self, fd: int) -> None:
        import fcntl
        while True:
            ready, _, _ = select.select([fd, self.stop_r], [], [])
            if self.stop_r in ready:
                return
            buf = bytearray(NOTIF_SIZE)
            try:
                fcntl.ioctl(fd, IOCTL_RECV, buf)
            except OSError as e:
                if e.errno in (errno.EINTR, errno.ENOENT):
                    continue
                return
            nid, pid, _flags, nr, _arch, _ip = struct.unpack_from("<QIIiIQ", buf, 0)
            args = struct.unpack_from("<6Q", buf, 32)
            allow, err = self._decide(fd, nid, pid, nr, args)
            resp = struct.pack(RESP_FORMAT, nid, 0, 0 if allow else -err, FLAG_CONTINUE if allow else 0)
            try:
                fcntl.ioctl(fd, IOCTL_SEND, resp)
            except OSError:
                pass  # the process is gone

    def _valid(self, fd: int, nid: int) -> bool:
        import fcntl
        try:
            fcntl.ioctl(fd, IOCTL_ID_VALID, struct.pack("<Q", nid))
            return True
        except OSError:
            return False

    def _ours(self, pid: int) -> bool:
        """``pid`` is the child Verfy forked, still running Verfy's own program: its exec is the command itself, which a
        person started (it may try several places on PATH). Once it runs the command, what it starts is checked."""
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                ppid = int(f.read().rsplit(b")", 1)[1].split()[1])
            return ppid == os.getpid() and os.path.realpath(os.readlink(f"/proc/{pid}/exe")) == self.own_exe
        except (OSError, ValueError, IndexError):
            return False

    def _decide(self, fd: int, nid: int, pid: int, nr: int, args: tuple) -> tuple[bool, int]:
        if self._ours(pid):
            return True, 0
        execveat = nr == EXEC[platform.machine()][2]
        try:
            path = _string(pid, args[1] if execveat else args[0])
            argv = _strings(pid, args[2] if execveat else args[1])
            cwd = os.readlink(f"/proc/{pid}/cwd")
            if execveat and not path.startswith("/"):
                path = os.path.join(os.readlink(f"/proc/{pid}/fd/{args[0] & 0xFFFFFFFF}") if args[0] & 0xFFFFFFFF != 0xFFFFFF9C else cwd, path)
        except OSError:
            return False, errno.EPERM  # cannot read what it asks to run: not run
        if not self._valid(fd, nid):  # the process changed while being read
            return False, errno.EPERM
        line = command_line(path, argv, cwd, str(self.policy.get("workspace") or ""))
        name = Path(path).name or path
        fresh = written_since(path, argv, cwd, self.since, NO_RUN_NEW) if (self.no_exec_new or NO_RUN_NEW) else None
        if fresh and (self.no_exec_new or fresh != path):
            why = (f"[VFY-SCRIPT-006] `{_short(fresh)}` was written or changed while this command ran, so nobody has read it; "
                   + ("a program made during the run is not started (--no-exec-new)" if fresh == path else
                      "a script made during the run is not run (--no-run-new)"))
            if (name, "new") not in self.decided:
                self.decided[(name, "new")] = {}
                self.refused.append((line, why))
                print(f"verfy watch: refused `{_short(line)}`: {why}", file=self.out)
                if self.record is not None:
                    try:
                        self.record(action={"server": "verfy-watch", "tool": "exec", "arguments": {"command": line}},
                                    decision={"verdict": "deny", "kind": "shell", "findings": [{"rule": "VFY-SCRIPT-006", "verdict": "deny", "message": why}]},
                                    session=self.session, outcome={"status": "blocked", "result_sha256": None})
                    except Exception:  # noqa: BLE001
                        pass
            return False, errno.EACCES
        # a shell tries each folder on PATH in turn after a refusal: one decision, one message, one receipt for them all
        key = (name, tuple(argv[1:]), cwd)
        seen = key in self.decided
        if not seen:
            self.decided[key] = judge(line, self.policy, self.agent)
        decision = self.decided[key]
        allowed = decision["verdict"] == "allow" or (decision["verdict"] == "ask" and self.on_ask == "allow")
        first = name not in self.started
        self.started[name] = self.started.get(name, 0) + (0 if seen else 1)
        if seen:
            return allowed, errno.EPERM
        if not allowed:
            why = "; ".join(f"[{f['rule']}] {f['message']}" for f in decision["findings"] if f.get("verdict") != "allow")
            self.refused.append((line, why))
            print(f"verfy watch: refused `{_short(line)}`: {why}" + (" (nobody can answer a question from here; --on-ask allow lets it through)"
                                                                       if decision["verdict"] == "ask" else ""), file=self.out)
        if self.record is not None and (first or not allowed):
            try:
                self.record(action={"server": "verfy-watch", "tool": "exec", "arguments": {"command": line}}, decision=decision,
                            session=self.session, outcome={"status": "pending" if allowed else "blocked", "result_sha256": None})
            except Exception:  # noqa: BLE001 - a receipt that cannot be written does not start or stop a program
                pass
        return allowed, errno.EPERM

    def _new(self, path: str, cwd: str) -> bool:
        """The program's file, and the script a #! line names first, was made or changed during the run."""
        full = path if path.startswith("/") else os.path.join(cwd, path)
        try:
            st = os.stat(full)
        except OSError:
            return False  # the kernel will say it does not exist
        return max(st.st_mtime, st.st_ctime) >= self.since

    def summary(self) -> list[str]:
        total = sum(self.started.values())
        out = [f"verfy watch: {total} program start{'s' if total != 1 else ''} checked, {len(self.refused)} refused"]
        for line, why in self.refused[:20]:
            out.append(f"  refused  {_short(line)}  {why[:160]}")
        return out


def _short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= 120 else text[:117] + "..."


def run(command: list[str], policy: dict, *, on_ask: str = "deny", record: Callable[..., Any] | None = None, agent: str = "watch",
        env: dict | None = None, out: Any = None, preexec: Callable[[], None] | None = None, no_exec_new: bool | None = None) -> int:
    """Run ``command`` with every program it starts checked first; its exit code. ``preexec`` runs in the child before
    the filter (Landlock and the socket filter of --landlock --proxy)."""
    import subprocess
    import sys
    out = out or sys.stderr
    sup = Supervisor(policy, on_ask=on_ask, record=record, agent=agent, out=out,
                     no_exec_new=NO_EXEC_NEW if no_exec_new is None else no_exec_new)
    sup.start()

    def confine() -> None:
        if preexec is not None:
            preexec()
        sup.child()

    import shutil
    found = shutil.which(command[0], path=(env if env is not None else os.environ).get("PATH"))
    if found is None:
        sup.stop()
        raise WatchError(errno.ENOENT, f"{command[0]}: no such program")
    try:
        code = subprocess.call(command, executable=found, env=env, preexec_fn=confine, pass_fds=(sup.child_end.fileno(),))  # noqa: PLW1509
    finally:
        sup.stop()
    if sup.error is not None:
        print(f"verfy watch: the supervisor stopped: {sup.error}", file=out)
    if sup.refused or not os.environ.get("VERFY_WATCH_QUIET"):  # inside an agent's shell, only what was refused is said
        for line in sup.summary():
            print(line, file=out)
    return code
