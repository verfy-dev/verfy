"""``verfy run --native-sandbox`` on Windows (0.44.0): the command runs at low integrity, in a job object.

Windows gives every process and every file an integrity level. A process at Low may not write to anything marked
higher, which is everything a user owns unless it is marked otherwise. It may not send window messages or keystrokes
to the user's programs, which run at Medium, nor open their processes to change them, and it may not write to the
registry outside one key. Internet Explorer's protected mode and Chromium's sandbox are built on this, and it needs no
administrator.

For as long as the command runs, Verfy marks the project folder, the ``--allow-write`` paths and a temporary folder of
its own as Low. It keeps the files that decide what runs later at Medium, so the command cannot change or create them:
verfy.lock, the policy, .mcp.json, the agents' folders, .git/hooks and .git/config. A missing one is held by an empty
placeholder, as on Linux. It marks the credential folders (~/.ssh, ~/.aws, ~/.verfy and the others in sandbox.py)
Medium with no-read-up, so the command cannot read them either. It then starts the command with its token lowered to
Low, inside a job object: everything the command starts stays in the job, is stopped when Verfy stops, and cannot use
the clipboard or other programs' windows. When the command ends, each mark is put back as it was. A journal in Verfy's
folder lists them first, so a run that is killed is put back by the next one.

Not held: reading the rest of the disk (only the credential folders are closed) and the network. A low process connects
like any other. ``--proxy`` sets the proxy variables, but a program that ignores them is not held, because holding
connections on Windows needs an administrator (the firewall). Programs built on MSYS2 or Cygwin (Git Bash's bash and
sh, and the Unix tools that come with it) stop when they start, because they create a named object Windows keeps from
a low process. git.exe, Python, Node, npm and PowerShell run.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Iterable

LOW = "S:(ML;OICI;NW;;;LW)"  # low, inherited by files and folders: a low process may write here
KEEP = "S:(ML;OICI;NW;;;ME)"  # medium, so a low process may not write here
NO_READ = "S:(ML;OICI;NWNR;;;ME)"  # medium, and a low process may not read here either
LOW_SID = "S-1-16-4096"
SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION = 1, 0x4, 0x10
TOKEN_QUERY, TOKEN_ADJUST_DEFAULT, TOKEN_INTEGRITY_LEVEL, SE_GROUP_INTEGRITY = 0x8, 0x80, 25, 0x20
CREATE_SUSPENDED = 0x4
JOB_EXTENDED_LIMITS, JOB_UI_LIMITS = 9, 4
KILL_ON_JOB_CLOSE, DIE_ON_UNHANDLED_EXCEPTION = 0x2000, 0x400
ACTIVE_PROCESS = 0x8  # JOB_OBJECT_LIMIT_ACTIVE_PROCESS (0.57.0)
# no other programs' windows, clipboard, desktop, display or system settings, global atoms, or logging off
UI_LIMITS = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80
# Windows places of the credentials sandbox.CREDENTIALS names for Linux and macOS
WINDOWS_CREDENTIALS = ["~/AppData/Roaming/gcloud", "~/AppData/Roaming/GitHub CLI", "~/AppData/Roaming/Docker/config.json"]


class SandboxError(OSError):
    pass


def available() -> bool:
    return os.name == "nt"


# ---------------------------------------------------------------------- Windows calls

def _api():
    from ctypes import wintypes as W
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    vp = ctypes.c_void_p
    adv.GetNamedSecurityInfoW.argtypes = [W.LPCWSTR, ctypes.c_int, W.DWORD, vp, vp, vp, ctypes.POINTER(vp), ctypes.POINTER(vp)]
    adv.SetNamedSecurityInfoW.argtypes = [W.LPWSTR, ctypes.c_int, W.DWORD, vp, vp, vp, vp]
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [vp, W.DWORD, W.DWORD, ctypes.POINTER(W.LPWSTR), ctypes.POINTER(W.DWORD)]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [W.LPCWSTR, W.DWORD, ctypes.POINTER(vp), ctypes.POINTER(W.DWORD)]
    adv.GetSecurityDescriptorSacl.argtypes = [vp, ctypes.POINTER(W.BOOL), ctypes.POINTER(vp), ctypes.POINTER(W.BOOL)]
    adv.OpenProcessToken.argtypes = [W.HANDLE, W.DWORD, ctypes.POINTER(W.HANDLE)]
    adv.ConvertStringSidToSidW.argtypes = [W.LPCWSTR, ctypes.POINTER(vp)]
    adv.GetLengthSid.argtypes = [vp]
    adv.SetTokenInformation.argtypes = [W.HANDLE, ctypes.c_int, vp, W.DWORD]
    k32.LocalFree.argtypes = [vp]
    k32.CreateJobObjectW.argtypes = [vp, W.LPCWSTR]
    k32.CreateJobObjectW.restype = W.HANDLE
    k32.SetInformationJobObject.argtypes = [W.HANDLE, ctypes.c_int, vp, W.DWORD]
    k32.AssignProcessToJobObject.argtypes = [W.HANDLE, W.HANDLE]
    k32.CloseHandle.argtypes = [W.HANDLE]
    k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    k32.OpenProcess.restype = W.HANDLE
    k32.GetExitCodeProcess.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
    ntdll.NtResumeProcess.argtypes = [W.HANDLE]
    return adv, k32, ntdll


def get_label(path: Path) -> str:
    """The integrity label of ``path`` in SDDL, "" when it has none."""
    adv, k32, _ = _api()
    sacl, sd = ctypes.c_void_p(), ctypes.c_void_p()
    rc = adv.GetNamedSecurityInfoW(str(path), SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, None, None, None, ctypes.byref(sacl), ctypes.byref(sd))
    if rc:
        raise SandboxError(rc, f"cannot read the integrity label of {path}")
    from ctypes import wintypes as W
    text = W.LPWSTR()
    try:
        if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, LABEL_SECURITY_INFORMATION, ctypes.byref(text), None):
            raise SandboxError(ctypes.get_last_error(), f"cannot read the integrity label of {path}")
        value = text.value or ""
        k32.LocalFree(text)
    finally:
        k32.LocalFree(sd)
    return "" if "(ML;" not in value or "ID;" in value.split("(ML;", 1)[1].split(")")[0] else value


def packages(path: Path) -> tuple[bool, list[str]]:
    """Who of the app containers the access list of ``path`` lets in: (all of them, the SIDs of single ones). Read from the
    list itself, not from what ``icacls`` prints: that is in the language of the person's Windows (0.85.0)."""
    adv, k32, _ = _api()
    from ctypes import wintypes as W
    dacl, sd, text = ctypes.c_void_p(), ctypes.c_void_p(), W.LPWSTR()
    if adv.GetNamedSecurityInfoW(str(path), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, ctypes.byref(dacl), None, ctypes.byref(sd)):
        return False, []
    try:
        if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, DACL_SECURITY_INFORMATION, ctypes.byref(text), None):
            return False, []
        value = text.value or ""
        k32.LocalFree(text)
    finally:
        k32.LocalFree(sd)
    here = [who for flags, who in re.findall(r"\(A;([A-Z]*);[^;]*;[^;]*;[^;]*;(AC|S-1-15-2-[0-9-]+)\)", value)
            if "IO" not in [flags[i:i + 2] for i in range(0, len(flags), 2)]]
    return any(w in ("AC", "S-1-15-2-1") for w in here), [w for w in dict.fromkeys(here) if w.count("-") > 4]


def set_label(path: Path, sddl: str) -> None:
    """Give ``path`` the label in ``sddl`` ("" takes an explicit label away). Windows passes an inherited one on to what
    is inside a folder."""
    adv, k32, _ = _api()
    from ctypes import wintypes as W
    sd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl or "S:", 1, ctypes.byref(sd), None):
        raise SandboxError(ctypes.get_last_error(), f"bad label {sddl!r}")
    try:
        present, sacl, default = W.BOOL(), ctypes.c_void_p(), W.BOOL()
        adv.GetSecurityDescriptorSacl(sd, ctypes.byref(present), ctypes.byref(sacl), ctypes.byref(default))
        rc = adv.SetNamedSecurityInfoW(str(path), SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, None, None, None, sacl)
        if rc:
            raise SandboxError(rc, f"cannot set the integrity label of {path} ({ctypes.FormatError(rc).strip()})")
    finally:
        k32.LocalFree(sd)


def _lower(process_handle: int) -> None:
    """Lower the token of a process that has not run yet to Low integrity. A process may always go lower."""
    adv, k32, _ = _api()
    from ctypes import wintypes as W
    token = W.HANDLE()
    if not adv.OpenProcessToken(process_handle, TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, ctypes.byref(token)):
        raise SandboxError(ctypes.get_last_error(), "cannot open the command's token")
    sid = ctypes.c_void_p()
    try:
        if not adv.ConvertStringSidToSidW(LOW_SID, ctypes.byref(sid)):
            raise SandboxError(ctypes.get_last_error(), "cannot make the low integrity SID")

        class Label(ctypes.Structure):
            _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", W.DWORD)]

        label = Label(sid, SE_GROUP_INTEGRITY)
        if not adv.SetTokenInformation(token, TOKEN_INTEGRITY_LEVEL, ctypes.byref(label), ctypes.sizeof(label) + adv.GetLengthSid(sid)):
            raise SandboxError(ctypes.get_last_error(), "cannot lower the command's integrity level")
    finally:
        if sid:
            k32.LocalFree(sid)
        k32.CloseHandle(token)


def _job(active: int | None = None) -> int:
    """A job that stops every process in it when its handle closes, lets none leave, and keeps them off the user's
    windows and clipboard. With ``active``, Windows refuses to create a process in it beyond that many at once
    (0.57.0): a program the command tries to start fails to start, before it runs."""
    _, k32, _ = _api()
    from ctypes import wintypes as W

    class Basic(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", W.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", W.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", W.DWORD), ("SchedulingClass", W.DWORD)]

    class Io(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint64) for n in ("r", "w", "o", "rb", "wb", "ob")]

    class Extended(ctypes.Structure):
        _fields_ = [("Basic", Basic), ("Io", Io), ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    job = k32.CreateJobObjectW(None, None)
    if not job:
        raise SandboxError(ctypes.get_last_error(), "cannot create a job object")
    limits = Extended()
    limits.Basic.LimitFlags = KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION
    if active is not None:
        limits.Basic.LimitFlags |= ACTIVE_PROCESS
        limits.Basic.ActiveProcessLimit = active
    ui = W.DWORD(UI_LIMITS)
    if not k32.SetInformationJobObject(job, JOB_EXTENDED_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits)) or \
            not k32.SetInformationJobObject(job, JOB_UI_LIMITS, ctypes.byref(ui), ctypes.sizeof(ui)):
        error = ctypes.get_last_error()
        k32.CloseHandle(job)
        raise SandboxError(error, "cannot set the job's limits")
    return job


def _started(pid: int, access: int = 0x1000, keep: bool = False):
    """When the running process ``pid`` started (a FILETIME), or None when no such process runs. With ``keep``, also
    the open handle (PROCESS_QUERY_LIMITED_INFORMATION plus ``access``)."""
    _, k32, _ = _api()
    from ctypes import wintypes as W
    k32.GetProcessTimes.argtypes = [W.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
    handle = k32.OpenProcess(0x1000 | access, False, pid)
    if not handle:
        return (None, None) if keep else None
    code, times = W.DWORD(), [ctypes.c_uint64() for _ in range(4)]
    running = bool(k32.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259  # STILL_ACTIVE
    started = times[0].value if running and k32.GetProcessTimes(handle, *[ctypes.byref(t) for t in times]) else None
    if keep:
        return started, handle
    k32.CloseHandle(handle)
    return started


def _alive(pid: int, started: int | None = None) -> bool:
    """``pid`` runs, and is the same process as when ``started`` was read: Windows hands a finished process's number on."""
    now = _started(pid)
    return now is not None and (started is None or now == started)


def _terminate(pid: int, started: int | None) -> None:
    """Stop ``pid`` if it is still the process that started at ``started``."""
    _, k32, _ = _api()
    from ctypes import wintypes as W
    now, handle = _started(pid, 0x1, keep=True)  # PROCESS_TERMINATE
    if handle:
        try:
            if now is not None and started is not None and now == started:
                k32.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
                k32.TerminateProcess(handle, 1)
        finally:
            k32.CloseHandle(handle)


# ---------------------------------------------------------------------- the plan

def credential_paths(home: Path, policy: dict | None = None) -> list[Path]:
    """The credential folders and files on this computer that the command may not read."""
    from .sandbox import CREDENTIALS
    names = [p for p in CREDENTIALS if not p.startswith(("~/Library", "~/.config/google-chrome", "~/.config/chromium", "~/.config/Brave",
                                                           "~/.config/microsoft-edge", "~/.mozilla"))]
    names += WINDOWS_CREDENTIALS
    names += [p for p in ((policy or {}).get("files") or {}).get("sensitive", []) if isinstance(p, str) and not any(c in p for c in "*?[")]
    out = []
    for name in names:
        p = (home / name[2:]) if name.startswith("~/") else Path(name)
        if p.exists() and p not in out:
            out.append(p)
    return out


def control_paths(workspace: Path) -> list[tuple[Path, bool]]:
    """The files and folders in the project that decide what runs later: (path, is a folder). What is inside one of
    them is left out: the folder's label holds it."""
    from .sandbox import PROJECT_CONTROL
    out: list[tuple[Path, bool]] = []
    for rel in PROJECT_CONTROL:
        p = workspace / rel[2:]
        if any(folder and is_relative(p, q) for q, folder in out):
            continue
        folder = p.is_dir() if p.exists() else not Path(rel).suffix and rel != "./.git/config"
        out.append((p, folder))
    return out


def journal_dir(home: Path) -> Path:
    return home / "sandbox"


def _read_journals(home: Path) -> list[tuple[Path, dict]]:
    out = []
    for f in sorted(journal_dir(home).glob("windows-*.json")):
        try:
            out.append((f, json.loads(f.read_text("utf-8"))))
        except (OSError, ValueError):
            continue
    return out


def restore(journal: dict) -> list[str]:
    """Put back what a run changed, from its journal; the paths that could not be put back."""
    failed = []
    for item in reversed(journal.get("labels", [])):
        p = Path(item["path"])
        if p.exists():
            try:
                set_label(p, item["label"])
            except OSError:
                failed.append(str(p))
    for item in reversed(journal.get("created", [])):
        p = Path(item)
        try:
            if p.is_dir():
                p.rmdir()  # only when still empty: anything put in it is not ours to delete
            elif p.exists() and p.stat().st_size == 0:
                p.unlink()
        except OSError:
            pass
    temp = journal.get("temp")
    if temp:
        shutil.rmtree(temp, ignore_errors=True)
    return failed


def recover(home: Path) -> list[str]:
    """Put back what an earlier run left when it was killed. The paths that still could not be put back."""
    failed = []
    for f, journal in _read_journals(home):
        if _alive(int(journal.get("pid", 0)), journal.get("started")):
            continue
        launcher = journal.get("launcher") or {}
        if launcher.get("pid"):
            _terminate(int(launcher["pid"]), launcher.get("started"))
        left = restore(journal)
        failed += left
        if not left:
            f.unlink(missing_ok=True)
    return failed


def run(command: list[str], workspace: Path, state: Path, allow_write: Iterable[str] = (), env: dict | None = None,
        policy: dict | None = None, home: Path | None = None, out=None, max_processes: int | None = None) -> int:
    """Run ``command`` at low integrity in a job; its exit code. ``state`` is Verfy's folder, where the journal goes, and
    ``home`` the user's. Raises SandboxError rather than run the command without the sandbox."""
    import sys
    out = out or sys.stderr
    if not available():
        raise SandboxError(0, "this is for Windows; on Linux use --landlock, on macOS --sandbox")
    workspace = workspace.resolve()
    home = home or Path.home()
    left = recover(state)
    if left:
        raise SandboxError(0, "an earlier sandboxed run left integrity labels that could not be put back, so the command was not run: " + ", ".join(left[:5]))
    for _, other in _read_journals(state):
        if any(Path(r) == workspace for r in other.get("roots", [])):
            raise SandboxError(0, f"another `verfy run --native-sandbox` (process {other.get('pid')}) is running in {workspace}; wait for it to end")
    exe = shutil.which(command[0]) or command[0]
    allowed = [Path(p).expanduser().resolve() for p in allow_write if Path(p).expanduser().exists()]
    _not_in_a_container(state, [workspace, *allowed], exe)
    temp = Path(tempfile.mkdtemp(prefix="verfy-run-"))
    roots = [workspace, temp] + allowed
    keep = control_paths(workspace)
    closed = credential_paths(home, policy)
    journal = {"pid": os.getpid(), "started": _started(os.getpid()), "roots": [str(r) for r in roots], "temp": str(temp), "labels": [], "created": []}
    jfile = journal_dir(state) / f"windows-{os.getpid()}-{uuid.uuid4().hex[:8]}.json"
    jfile.parent.mkdir(parents=True, exist_ok=True)

    def save() -> None:
        jfile.write_text(json.dumps(journal, indent=1), "utf-8")

    def mark(path: Path, sddl: str) -> None:
        journal["labels"].append({"path": str(path), "label": get_label(path)})
        save()
        set_label(path, sddl)

    save()
    process = None
    job = None
    try:
        for path, folder in keep:  # first, so the project's low label does not reach them
            if not path.exists():
                for parent in reversed([p for p in path.parents if is_relative(p, workspace) and p != workspace]):
                    if not parent.exists():
                        parent.mkdir()
                        journal["created"].append(str(parent))
                if folder:
                    path.mkdir()
                else:
                    path.touch()
                journal["created"].append(str(path))
                save()
            mark(path, KEEP)
        for path in closed:
            mark(path, NO_READ)
        for root in roots:
            mark(root, LOW)
        env = dict(env if env is not None else os.environ)
        env.update({"TEMP": str(temp), "TMP": str(temp), "VERFY_SANDBOX": "windows-low"})
        # the launcher counts as one: --max-processes 1 lets the command run and start nothing
        job = _job(None if max_processes is None else max_processes + 1)
        _, k32, ntdll = _api()
        # A launcher is created suspended and its token lowered before it runs; the command it then starts is created
        # with that low token, so its own process and thread objects are low too, which .NET programs such as
        # PowerShell need in order to start.
        process = subprocess.Popen([*_self(), LAUNCH, exe, *command[1:]], cwd=str(workspace), env=env, creationflags=CREATE_SUSPENDED)
        try:
            # into the job at once, so Verfy stopping from here on stops it; and in the journal, so that a launcher left
            # suspended by a Verfy killed in the moment before is stopped by the next run
            if not k32.AssignProcessToJobObject(job, int(process._handle)):  # type: ignore[attr-defined]
                raise SandboxError(ctypes.get_last_error(), "cannot put the command in its job")
            journal["launcher"] = {"pid": process.pid, "started": _started(process.pid)}
            save()
            _lower(int(process._handle))  # type: ignore[attr-defined]
        except BaseException:
            process.kill()
            process.wait()
            raise
        print(f"verfy run: {Path(exe).name} runs at low integrity; it may write in {workspace}"
              + "".join(f", {r}" for r in roots[2:]) + f" and its own temporary folder; {len(closed)} credential places are closed", file=out)
        ntdll.NtResumeProcess(int(process._handle))  # type: ignore[attr-defined]
        while True:
            try:
                return process.wait()
            except KeyboardInterrupt:
                continue  # Ctrl+C reached the command too; wait for it to stop
    finally:
        if job:
            _api()[1].CloseHandle(job)  # whatever the command left running stops here
        if process is not None and process.poll() is None:
            process.kill()
        failed = restore(journal)
        if failed:
            print("verfy run: could not put back the integrity labels of " + ", ".join(failed[:5])
                  + "; the next `verfy run --native-sandbox` tries again", file=out)
        else:
            jfile.unlink(missing_ok=True)


def _not_in_a_container(state: Path, roots: list[Path], exe: str) -> None:
    """0.85.0. Windows keeps a low process out of a folder whose access list lets in one app container and not all of
    them: every file there is refused, and a Python in it stops with "a DLL was not found" before its first line. ``verfy
    run --appcontainer`` lets its container into the program's folder while it runs, and a run that was killed left that
    behind. What such a run left is taken back here; a folder that is still closed is named, with the way to open it."""
    from . import appcontainer
    appcontainer.recover(state)
    for d in dict.fromkeys([*roots, Path(_self()[0]).parent, Path(__file__).resolve().parent, *(appcontainer.program_dirs(exe) if Path(exe).is_file() else [])]):
        every, single = packages(d)
        if single and not every:
            raise SandboxError(0, f"Windows keeps a low-integrity program out of {d}, because one app container is let into it ({single[0]}). If a "
                               "`verfy run --appcontainer` is running, wait for it to end; if none is, one that was stopped left this, and "
                               "this takes it away: " + " & ".join(f'icacls "{d}" /remove:g "*{s}"' for s in single))


LAUNCH = "__low_launch__"


def _self() -> list[str]:
    """This Verfy again, as the launcher: the standalone build itself, or this Python in isolated mode (-I: nothing from
    the project folder, PYTHONPATH or the user's site-packages is imported) with this package's folder on its path."""
    import sys
    if getattr(sys, "frozen", False):
        return [sys.executable]
    here = str(Path(__file__).resolve().parent.parent)
    # a virtual environment's python.exe only starts the real one, which would take a second place in the job
    # (--max-processes, 0.57.0); Verfy needs nothing from the environment but its own folder, given here
    exe = getattr(sys, "_base_executable", None) or sys.executable
    if not Path(exe).exists():
        exe = sys.executable
    return [exe, "-I", "-c", f"import sys; sys.path.insert(0, {here!r}); from verfy.entry import main; sys.exit(main())"]


def launch(command: list[str]) -> int:
    """``verfy __low_launch__ <command>``: run by run() at low integrity, inside the job; starts the command with that
    token and waits for it."""
    if not command:
        return 2
    try:
        process = subprocess.Popen(command)
    except OSError as e:
        import sys
        print(f"verfy run: cannot start {command[0]}: {e}", file=sys.stderr)
        return 127
    while True:
        try:
            return process.wait()
        except KeyboardInterrupt:
            continue


def is_relative(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
