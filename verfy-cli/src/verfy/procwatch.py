"""``verfy run --watch`` on Windows and macOS (0.52.0): every program a command starts, seen and stopped when the policy
refuses it.

On Linux ``--watch`` (watch.py) checks each program before it runs, with a seccomp filter. Windows and macOS give no
such hook to a program without administrator rights or an entitlement only Apple grants, so here the command's process
tree is read every 50 ms instead: each new descendant's command line is checked with the same rules, recorded as a
receipt, and a program the policy denies is killed with everything it started. What it is and is not:

* it sees what the hooks cannot: the programs an allowed command starts later (a package's install script, a test
  that shells out, a build step), at any depth, and records each one;
* it does not prevent: a program lives up to about 50 ms before it is seen, and a fast one (a small ``rm``) can finish
  first. Seen, recorded and stopped when it runs longer; not undone. On Linux use the seccomp ``--watch``.

Windows: the process list from the Toolhelp snapshot, each command line from NtQueryInformationProcess (Windows 8.1 and
later), split with CommandLineToArgvW. macOS: ``ps -axo pid=,ppid=,args=``.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
import time
from typing import Any, Callable

POLL = 0.05


# ---------------------------------------------------------------------- reading the process table

def _windows_table() -> dict[int, tuple[int, str]]:
    """pid -> (parent pid, command line) for every process this user may read."""
    import ctypes
    from ctypes import wintypes as w

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")

    class PE32(ctypes.Structure):
        _fields_ = [("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ProcessID", w.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", w.DWORD), ("cntThreads", w.DWORD), ("th32ParentProcessID", w.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", w.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

    k32.CreateToolhelp32Snapshot.restype = w.HANDLE
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    out: dict[int, tuple[int, str]] = {}
    if snap in (None, w.HANDLE(-1).value):
        return out
    try:
        pe = PE32()
        pe.dwSize = ctypes.sizeof(PE32)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            out[int(pe.th32ProcessID)] = (int(pe.th32ParentProcessID), pe.szExeFile)
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    return {pid: (ppid, name) for pid, (ppid, name) in out.items()}


def _windows_command_line(pid: int) -> str | None:
    import ctypes
    from ctypes import wintypes as w
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    k32.OpenProcess.restype = w.HANDLE
    h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        size = w.ULONG(0)
        ntdll.NtQueryInformationProcess(h, 60, None, 0, ctypes.byref(size))  # ProcessCommandLineInformation
        if not size.value or size.value > 1 << 20:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if ntdll.NtQueryInformationProcess(h, 60, buf, size, ctypes.byref(size)) != 0:
            return None

        class US(ctypes.Structure):
            _fields_ = [("Length", w.USHORT), ("MaximumLength", w.USHORT), ("Buffer", ctypes.c_void_p)]
        us = US.from_buffer(buf)
        return ctypes.wstring_at(us.Buffer, us.Length // 2) if us.Buffer and us.Length else ""
    finally:
        k32.CloseHandle(h)


def _windows_argv(line: str) -> list[str]:
    import ctypes
    from ctypes import wintypes as w
    shell32 = ctypes.WinDLL("shell32")
    k32 = ctypes.WinDLL("kernel32")
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(w.LPWSTR)
    n = ctypes.c_int(0)
    arr = shell32.CommandLineToArgvW(line, ctypes.byref(n))
    if not arr:
        return line.split()
    try:
        return [arr[i] for i in range(n.value)]
    finally:
        k32.LocalFree(arr)


def _windows_suspend(pid: int) -> None:
    """Freeze a process (all its threads), so it cannot start another before it is stopped (0.62.0)."""
    import ctypes
    from ctypes import wintypes as w
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    k32.OpenProcess.restype = w.HANDLE
    h = k32.OpenProcess(0x0800, False, pid)  # PROCESS_SUSPEND_RESUME
    if h:
        try:
            ntdll.NtSuspendProcess(h)
        finally:
            k32.CloseHandle(h)


def _posix_suspend(pid: int) -> None:
    import signal
    os.kill(pid, signal.SIGSTOP)


def _windows_kill(pid: int) -> None:
    import ctypes
    from ctypes import wintypes as w
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = w.HANDLE
    h = k32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
    if h:
        try:
            k32.TerminateProcess(h, 1)
        finally:
            k32.CloseHandle(h)


def _mac_table() -> dict[int, tuple[int, str]]:
    res = subprocess.run(["ps", "-axo", "pid=,ppid=,args="], capture_output=True, text=True, errors="replace", timeout=5)
    out: dict[int, tuple[int, str]] = {}
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            out[int(parts[0])] = (int(parts[1]), parts[2] if len(parts) > 2 else "")
    return out


def supported() -> bool:
    return os.name == "nt" or sys.platform == "darwin"


def descendants(table: dict[int, tuple[int, str]], root: int, also: set[int] | None = None) -> list[int]:
    """Every process whose chain of parents reaches ``root``, nearest first. With ``also`` (processes seen under it
    before), a process whose parent was one of them counts too, though that parent has ended: on Windows a process
    keeps its parent's id when the parent ends, so a program cannot leave the watch by ending the one that started it."""
    children: dict[int, list[int]] = {}
    for pid, (ppid, _) in table.items():
        if pid != ppid:
            children.setdefault(ppid, []).append(pid)
    starts = [root, *sorted((also or set()) - {root})]
    out, todo, seen = [], list(starts), set(starts)
    while todo:
        for c in children.get(todo.pop(0), []):
            if c not in seen:
                seen.add(c)
                out.append(c)
                todo.append(c)
    return out


def shell_line(argv: list[str]) -> str:
    """A program's arguments as a command the rules read: the program by its base name (``rm.exe`` as ``rm``)."""
    if not argv:
        return ""
    prog = argv[0].replace("\\", "/").rsplit("/", 1)[-1]
    if prog.lower().endswith(".exe"):
        prog = prog[:-4]
    return shlex.join([prog, *argv[1:]])


# ---------------------------------------------------------------------- the watcher

class Watcher:
    def __init__(self, policy: dict, *, on_ask: str = "deny", record: Callable[..., Any] | None = None, agent: str = "watch",
                 out: Any = None, table: Callable[[], dict[int, tuple[int, str]]] | None = None,
                 command_line: Callable[[int, str], str | None] | None = None, kill: Callable[[int], None] | None = None,
                 windows: bool | None = None):
        self.policy, self.on_ask, self.record, self.agent = policy, on_ask, record, agent
        self.out = out or sys.stderr
        win = self.windows = (os.name == "nt") if windows is None else windows
        self.table = table or (_windows_table if win else _mac_table)
        self.command_line = command_line or ((lambda pid, name: _windows_command_line(pid)) if win else (lambda pid, args: args))
        self.kill = kill or (_windows_kill if win else (lambda pid: os.kill(pid, 9)))
        # 0.62.0: freeze a refused program first, so nothing it starts in the meantime gets away (only with the real kill)
        self.suspend = (_windows_suspend if win else _posix_suspend) if kill is None else (lambda pid: None)
        self.seen: set[int] = set()
        import time
        self.since = time.time() - 1.0  # 0.67.0 (--no-run-new): what is written after this was written during the run
        self.checked = 0
        self.stopped: list[tuple[str, str]] = []

    def _line(self, pid: int, info: str) -> str:
        raw = self.command_line(pid, info)
        if raw is None:
            return ""
        if self.windows:
            return shell_line(_windows_argv(raw)) if raw else info
        try:
            return shell_line(shlex.split(raw))
        except ValueError:
            return raw

    def poll(self, root: int) -> None:
        from .watch import judge
        table = self.table()
        for pid in descendants(table, root, self.seen if self.windows else None):
            if pid in self.seen or pid not in table:
                continue
            self.seen.add(pid)
            line = self._line(pid, table[pid][1])
            if not line:
                continue
            self.checked += 1
            d = judge(line, self.policy, self.agent)
            from . import watch as watchmod
            if watchmod.NO_RUN_NEW or watchmod.NO_EXEC_NEW:
                # 0.67.0: a program or script written during the run is stopped once seen (before it runs only on Linux)
                raw = self.command_line(pid, table[pid][1]) or ""
                try:
                    argv = _windows_argv(raw) if self.windows else shlex.split(raw)
                except ValueError:
                    argv = []
                fresh = watchmod.written_since(argv[0] if argv else "", argv, str(self.policy.get("workspace") or os.getcwd()), self.since,
                                               watchmod.NO_RUN_NEW) if argv else None
                if fresh:
                    d = {**d, "verdict": "deny", "findings": [{"rule": "VFY-SCRIPT-006", "verdict": "deny",
                                                               "message": f"`{fresh[:80]}` was written while this command ran; nobody has read it"},
                                                              *d.get("findings", [])]}
            refuse = d["verdict"] == "deny" or (d["verdict"] == "ask" and self.on_ask == "deny")
            if refuse:
                self._stop(pid, table)
                why = "; ".join(f["message"] for f in d["findings"] if f["verdict"] in ("deny", "ask"))[:300]
                self.stopped.append((line, why))
                print(f"verfy watch: stopped `{line[:120]}`: {why}", file=self.out)
            if self.record is not None:
                try:
                    self.record(action={"server": "verfy-watch", "tool": "exec", "arguments": {"command": line}}, decision=d,
                                session=f"watch-{root}", outcome={"status": "blocked" if refuse else "ok", "result_sha256": None})
                except Exception:  # noqa: BLE001 - a receipt that cannot be written does not stop the watch
                    pass

    def _stop(self, pid: int, table: dict[int, tuple[int, str]]) -> None:
        """Freeze the program and what it started, read the table again (it may have started more before it froze),
        then stop all of it, the youngest first."""
        frozen: set[int] = set()
        victims = [pid, *descendants(table, pid)]
        for _ in range(3):
            for p in victims:
                if p not in frozen:
                    frozen.add(p)
                    try:
                        self.suspend(p)
                    except (OSError, AttributeError):
                        pass
            try:
                fresh = self.table()
            except Exception:  # noqa: BLE001 - stop what is known
                break
            more = [p for p in descendants(fresh, pid, frozen if self.windows else None) if p not in frozen]
            if not more:
                break
            victims += more
        for p in reversed(victims):
            try:
                self.kill(p)
            except OSError:
                pass
            self.seen.add(p)

    def summary(self) -> list[str]:
        out = [f"verfy watch: {self.checked} program start{'s' if self.checked != 1 else ''} seen (every {int(POLL * 1000)} ms), {len(self.stopped)} stopped"]
        out += [f"  stopped  {line[:100]}  {why[:140]}" for line, why in self.stopped[:20]]
        return out


def run(command: list[str], policy: dict, *, on_ask: str = "deny", record: Callable[..., Any] | None = None, agent: str = "watch",
        out: Any = None, interval: float = POLL) -> int:
    """Run ``command``; read its process tree every ``interval`` seconds until it ends; its exit code."""
    w = Watcher(policy, on_ask=on_ask, record=record, agent=agent, out=out)
    proc = subprocess.Popen(command)  # noqa: S603 - the person's own command
    try:
        while proc.poll() is None:
            try:
                w.poll(proc.pid)
            except Exception as e:  # noqa: BLE001 - a table that cannot be read once is read again next time
                print(f"verfy watch: could not read the processes ({type(e).__name__})", file=w.out)
            time.sleep(interval)
    except KeyboardInterrupt:
        proc.terminate()
    if w.stopped or not os.environ.get("VERFY_WATCH_QUIET"):  # inside an agent's shell, only what was stopped is said
        for line in w.summary():
            print(line, file=w.out)
    return proc.returncode if proc.returncode is not None else proc.wait()
