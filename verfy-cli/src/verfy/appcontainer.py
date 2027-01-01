"""``verfy run --appcontainer`` on Windows (0.63.0): the command runs in an AppContainer, held by the kernel.

An AppContainer is the sandbox Windows gives Store apps and the Edge and Chrome renderers. A process in one carries
a SID of its own, and Windows checks every file, registry key and object it opens against that SID: it may open only
what grants access to it or to all application packages (the Windows and Program Files folders, for reading). The
user's own folders grant neither, so the command cannot read ~/.ssh, the browser's profiles or any other project, and
it cannot write anywhere but where Verfy granted it. It has no network unless it is given the internetClient
capability: without it, Windows' filtering platform refuses every connection it makes, to the internet, to the local
network and to this computer, before a packet leaves. None of this needs an administrator.

For as long as the command runs, Verfy grants the container's SID change access to the project folder and the
``--allow-write`` paths, and read access to the folder of the program it runs (and, for a Python virtual
environment, the Python it was made from) when Windows does not already let containers read it. A journal in
Verfy's folder lists every grant first; when the command ends they are taken back, and a run that was killed is
put back by the next one. The command runs in a job: everything it starts is in the container too and stops with it.

Not held: a program that needs what the container cannot reach stops with "access denied" (a tool that reads its
settings from the home folder, a shell that needs the user's profile). With ``--allow-net`` it may connect anywhere,
as any program; Verfy cannot send a container's connections through its proxy on this computer, because a container
may not connect to this computer without an administrator's exemption.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Iterable

try:
    from ctypes import wintypes as W
except (ImportError, ValueError):  # some Python builds cannot load it off Windows; nothing here runs there
    W = None

ALREADY_EXISTS = -2147024713  # HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS), as a signed 32-bit value
SECURITY_CAPABILITIES = 0x00020009
HANDLE_LIST = 0x00020002
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_SUSPENDED = 0x4
CREATE_UNICODE_ENVIRONMENT = 0x400
STARTF_USESTDHANDLES = 0x100
INTERNET_CLIENT = "S-1-15-3-1"
SE_GROUP_ENABLED = 0x4
WRITE = "(OI)(CI)(M)"
FOLDERS = "(CI)(M)"  # this folder and the folders under it
NEW_FILES = "(OI)(IO)(RD,WD,AD,REA,WEA,RA,WA,D,RC,S)"  # the files in them: no execute
# 0.66.0: set by the command line (--no-exec-new, --isolate)
NO_EXEC_NEW = False
IMAGES = ["*.exe", "*.dll", "*.pyd", "*.node", "*.com", "*.scr"]  # what Windows maps as a program or a library
NOEXEC_RIGHTS = "RD,WD,AD,REA,WEA,RA,WA,D,DC,RC,S"  # read, write, delete, attributes; no execute
READ = "(OI)(CI)(RX)"


class ContainerError(OSError):
    pass


def available() -> bool:
    if os.name != "nt":
        return False
    try:
        return hasattr(ctypes.WinDLL("userenv"), "CreateAppContainerProfile")
    except OSError:
        return False


def name_for(workspace: Path) -> str:
    """One container per project folder, so two projects never share what they were granted."""
    return "verfy.sandbox." + hashlib.sha256(str(workspace).lower().encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------- Windows calls

if W is not None:
    class SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", W.DWORD)]


    class SecurityCapabilities(ctypes.Structure):
        _fields_ = [("AppContainerSid", ctypes.c_void_p), ("Capabilities", ctypes.POINTER(SidAndAttributes)),
                    ("CapabilityCount", W.DWORD), ("Reserved", W.DWORD)]


    class StartupInfo(ctypes.Structure):
        _fields_ = [("cb", W.DWORD), ("lpReserved", W.LPWSTR), ("lpDesktop", W.LPWSTR), ("lpTitle", W.LPWSTR),
                    ("dwX", W.DWORD), ("dwY", W.DWORD), ("dwXSize", W.DWORD), ("dwYSize", W.DWORD),
                    ("dwXCountChars", W.DWORD), ("dwYCountChars", W.DWORD), ("dwFillAttribute", W.DWORD), ("dwFlags", W.DWORD),
                    ("wShowWindow", W.WORD), ("cbReserved2", W.WORD), ("lpReserved2", ctypes.c_void_p),
                    ("hStdInput", W.HANDLE), ("hStdOutput", W.HANDLE), ("hStdError", W.HANDLE)]


    class StartupInfoEx(ctypes.Structure):
        _fields_ = [("StartupInfo", StartupInfo), ("lpAttributeList", ctypes.c_void_p)]


    class ProcessInformation(ctypes.Structure):
        _fields_ = [("hProcess", W.HANDLE), ("hThread", W.HANDLE), ("dwProcessId", W.DWORD), ("dwThreadId", W.DWORD)]


def _dlls():
    vp = ctypes.c_void_p
    ue = ctypes.WinDLL("userenv")
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ole = ctypes.WinDLL("ole32")
    ue.CreateAppContainerProfile.argtypes = [W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, vp, W.DWORD, ctypes.POINTER(vp)]
    ue.CreateAppContainerProfile.restype = ctypes.c_long
    ue.DeriveAppContainerSidFromAppContainerName.argtypes = [W.LPCWSTR, ctypes.POINTER(vp)]
    ue.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    ue.DeleteAppContainerProfile.argtypes = [W.LPCWSTR]
    ue.DeleteAppContainerProfile.restype = ctypes.c_long
    ue.GetAppContainerFolderPath.argtypes = [W.LPCWSTR, ctypes.POINTER(W.LPWSTR)]
    ue.GetAppContainerFolderPath.restype = ctypes.c_long
    adv.ConvertSidToStringSidW.argtypes = [vp, ctypes.POINTER(W.LPWSTR)]
    adv.ConvertStringSidToSidW.argtypes = [W.LPCWSTR, ctypes.POINTER(vp)]
    adv.FreeSid.argtypes = [vp]
    k32.LocalFree.argtypes = [vp]
    k32.InitializeProcThreadAttributeList.argtypes = [vp, W.DWORD, W.DWORD, ctypes.POINTER(ctypes.c_size_t)]
    k32.UpdateProcThreadAttribute.argtypes = [vp, W.DWORD, ctypes.c_size_t, vp, ctypes.c_size_t, vp, vp]
    k32.DeleteProcThreadAttributeList.argtypes = [vp]
    k32.CreateProcessW.argtypes = [W.LPCWSTR, W.LPWSTR, vp, vp, W.BOOL, W.DWORD, vp, W.LPCWSTR, vp, ctypes.POINTER(ProcessInformation)]
    k32.DuplicateHandle.argtypes = [W.HANDLE, W.HANDLE, W.HANDLE, ctypes.POINTER(W.HANDLE), W.DWORD, W.BOOL, W.DWORD]
    k32.GetCurrentProcess.restype = W.HANDLE
    k32.ResumeThread.argtypes = [W.HANDLE]
    k32.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
    k32.GetExitCodeProcess.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
    k32.CloseHandle.argtypes = [W.HANDLE]
    k32.AssignProcessToJobObject.argtypes = [W.HANDLE, W.HANDLE]
    k32.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
    ole.CoTaskMemFree.argtypes = [vp]
    return ue, adv, k32, ole


def profile(name: str) -> str:
    """The container's SID as text, making its profile when there is none yet."""
    ue, adv, k32, _ = _dlls()
    sid = ctypes.c_void_p()
    hr = ue.CreateAppContainerProfile(name, "Verfy sandbox", "A command run by verfy run --appcontainer", None, 0, ctypes.byref(sid))
    if hr == ALREADY_EXISTS:
        hr = ue.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(sid))
    if hr != 0:
        raise ContainerError(hr & 0xFFFFFFFF, f"cannot make the AppContainer profile (HRESULT 0x{hr & 0xFFFFFFFF:08x})")
    text = W.LPWSTR()
    try:
        if not adv.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise ContainerError(ctypes.get_last_error(), "cannot read the container's SID")
        return text.value
    finally:
        if text:
            k32.LocalFree(text)
        adv.FreeSid(sid)


def folder(sid: str) -> Path | None:
    """The container's own folder (under %LOCALAPPDATA%\\Packages), the one place it may write without a grant."""
    ue, _, _, ole = _dlls()
    out = W.LPWSTR()
    if ue.GetAppContainerFolderPath(sid, ctypes.byref(out)) != 0:
        return None
    try:
        return Path(out.value)
    finally:
        ole.CoTaskMemFree(out)


def delete(name: str) -> None:
    _dlls()[0].DeleteAppContainerProfile(name)


def _icacls(path: Path, *args: str) -> bool:
    r = subprocess.run(["icacls", str(path), *args, "/Q"], capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL)  # noqa: S603,S607
    return r.returncode == 0


@contextlib.contextmanager
def _alone():
    """One change of access lists at a time (0.85.0). icacls reads a folder's list, changes it and writes it back: of two
    runs at once in different projects that share a program's folder, the second wrote back what the first had just taken
    away, and it stayed there with no journal naming it."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, W.BOOL, W.LPCWSTR]
    k32.CreateMutexW.restype = W.HANDLE
    k32.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
    k32.ReleaseMutex.argtypes = k32.CloseHandle.argtypes = [W.HANDLE]
    h = k32.CreateMutexW(None, False, "Local\\verfy-container-grants")
    held = bool(h) and k32.WaitForSingleObject(h, 120_000) in (0, 0x80)  # 0x80: the one that held it was killed
    try:
        yield
    finally:
        if held:
            k32.ReleaseMutex(h)
        if h:
            k32.CloseHandle(h)


def grant(path: Path, sid: str, rights: str, tree: bool = False) -> bool:
    with _alone():
        return _icacls(path, "/grant", f"*{sid}:{rights}", *(["/T", "/C"] if tree else []))


def revoke(path: Path, sid: str, tree: bool = False) -> bool:
    with _alone():
        if _icacls(path, "/remove:g", f"*{sid}", *(["/T", "/C"] if tree else [])):
            return True
    # a folder of the system's, which Windows did not let Verfy change: there is nothing to take back (0.85.0)
    from .winsandbox import packages
    return not tree and sid not in packages(path)[1]


def _shared(state: Path, sid: str) -> set[str]:
    """What other runs that are still going were granted for the same container, which two runs in one project folder share
    (0.85.0): the one that ends first leaves it to the other."""
    out: set[str] = set()
    d = journal_dir(state)
    for f in d.glob("appcontainer-*.json") if d.is_dir() else []:
        try:
            j = json.loads(f.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        if j.get("sid") == sid and j.get("pid") != os.getpid() and isinstance(j.get("pid"), int) and _alive(j["pid"]):
            out |= {g["path"] for g in j.get("grants", [])}
    return out


def _there(g: dict) -> bool:
    p = Path(g["path"])
    return (p.parent if g.get("tree") else p).exists()


def readable_by_containers(path: Path) -> bool:
    """Windows already lets every container read it (ALL APPLICATION PACKAGES), as for the system's own folders. 0.85.0:
    asked of the access list, not of icacls' words, which a Windows in another language writes in its own."""
    from .winsandbox import packages
    return packages(path)[0]


def program_dirs(exe: str) -> list[Path]:
    """The folders a program needs to read to start: its own, and for a virtual environment the Python it was made from."""
    p = Path(exe).resolve()
    out = [p.parent]
    for cfg in (p.parent / "pyvenv.cfg", p.parent.parent / "pyvenv.cfg"):
        if cfg.is_file():
            out.append(p.parent.parent)
            for line in cfg.read_text("utf-8", "replace").splitlines():
                k, _, v = line.partition("=")
                if k.strip().lower() == "home" and v.strip():
                    out.append(Path(v.strip()))
            break
    return list(dict.fromkeys(out))


# ---------------------------------------------------------------------- the journal

def journal_dir(state: Path) -> Path:
    return state / "sandbox"


def recover(state: Path) -> list[str]:
    """Take back the grants of a run that did not end; the paths that could not be put back."""
    left = []
    d = journal_dir(state)
    for f in sorted(d.glob("appcontainer-*.json")) if d.is_dir() else []:
        try:
            j = json.loads(f.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        pid = j.get("pid")
        if isinstance(pid, int) and pid != os.getpid() and _alive(pid):
            continue  # that run is still going
        keep = _shared(state, j.get("sid", ""))
        bad = [g["path"] for g in j.get("grants", []) if g["path"] not in keep and _there(g) and not revoke(Path(g["path"]), j["sid"], bool(g.get("tree")))]
        if bad:
            left += bad
        else:
            f.unlink(missing_ok=True)
    return left


def _alive(pid: int) -> bool:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = W.HANDLE
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return False
    code = W.DWORD()
    ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
    k32.CloseHandle(h)
    return bool(ok) and code.value == 259


# ---------------------------------------------------------------------- the run

def _inheritable(k32, fd: int):
    import msvcrt
    try:
        h = msvcrt.get_osfhandle(fd)
    except OSError:
        return None
    dup = W.HANDLE()
    if not k32.DuplicateHandle(k32.GetCurrentProcess(), h, k32.GetCurrentProcess(), ctypes.byref(dup), 0, True, 2):  # SAME_ACCESS
        return None
    return dup


def _env_block(env: dict) -> ctypes.Array:
    items = sorted(env.items(), key=lambda kv: kv[0].upper())
    return ctypes.create_unicode_buffer("".join(f"{k}={v}\0" for k, v in items) + "\0")


def _start(line: str, exe: str, cwd: Path, env: dict, sid: str, network: bool, job) -> ProcessInformation:
    _, adv, k32, _ = _dlls()
    sid_ptr = ctypes.c_void_p()
    if not adv.ConvertStringSidToSidW(sid, ctypes.byref(sid_ptr)):
        raise ContainerError(ctypes.get_last_error(), "cannot read the container's SID")
    caps = (SidAndAttributes * 1)()
    cap_ptr = ctypes.c_void_p()
    if network:
        adv.ConvertStringSidToSidW(INTERNET_CLIENT, ctypes.byref(cap_ptr))
        caps[0].Sid, caps[0].Attributes = cap_ptr, SE_GROUP_ENABLED
    sc = SecurityCapabilities(sid_ptr, caps if network else None, 1 if network else 0, 0)
    handles = [h for h in (_inheritable(k32, fd) for fd in (0, 1, 2))]
    real = [h for h in handles if h]
    size = ctypes.c_size_t()
    k32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
    attrs = ctypes.create_string_buffer(size.value)
    pi = ProcessInformation()
    try:
        if not k32.InitializeProcThreadAttributeList(attrs, 2, 0, ctypes.byref(size)):
            raise ContainerError(ctypes.get_last_error(), "cannot make the attribute list")
        try:
            if not k32.UpdateProcThreadAttribute(attrs, 0, SECURITY_CAPABILITIES, ctypes.byref(sc), ctypes.sizeof(sc), None, None):
                raise ContainerError(ctypes.get_last_error(), "cannot set the container")
            hl = (W.HANDLE * max(1, len(real)))(*[h.value for h in real])
            if real and not k32.UpdateProcThreadAttribute(attrs, 0, HANDLE_LIST, hl, ctypes.sizeof(W.HANDLE) * len(real), None, None):
                raise ContainerError(ctypes.get_last_error(), "cannot hand the command its input and output")
            si = StartupInfoEx()
            si.StartupInfo.cb = ctypes.sizeof(si)
            si.lpAttributeList = ctypes.cast(attrs, ctypes.c_void_p)
            if all(handles):
                si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
                si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput, si.StartupInfo.hStdError = (h.value for h in handles)
            text = ctypes.create_unicode_buffer(line)
            block = _env_block(env)
            flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT
            if not k32.CreateProcessW(exe, text, None, None, bool(real), flags, block, str(cwd), ctypes.byref(si), ctypes.byref(pi)):
                raise ContainerError(ctypes.get_last_error(), f"cannot start {Path(exe).name} in the container")
        finally:
            k32.DeleteProcThreadAttributeList(attrs)
        if job and not k32.AssignProcessToJobObject(job, pi.hProcess):
            err = ctypes.get_last_error()
            k32.TerminateProcess(pi.hProcess, 1)
            raise ContainerError(err, "cannot put the command in its job")
        return pi
    finally:
        for h in real:
            k32.CloseHandle(h)
        k32.LocalFree(sid_ptr)
        if cap_ptr:
            k32.LocalFree(cap_ptr)


def run(command: list[str], workspace: Path, state: Path, allow_write: Iterable[str] = (), env: dict | None = None,
        network: bool = False, out=None, keep_profile: bool = False, noexec_temp: bool = True, name: str | None = None,
        proxied: bool = False, no_exec_new: bool | None = None) -> int:
    """Run ``command`` in an AppContainer; its exit code. Raises ContainerError rather than run it outside one.
    0.65.0: ``noexec_temp``: no program may start from the container's temporary folder (a deny-execute entry, so the
    kernel refuses it before it runs). ``name``: a fixed container (the network one, NET_NAME), kept after the run."""
    out = out or sys.stderr
    no_exec_new = NO_EXEC_NEW if no_exec_new is None else no_exec_new
    if not available():
        raise ContainerError(0, "AppContainers are a Windows feature; on Linux use --landlock, on macOS --native-sandbox")
    if not command:
        raise ContainerError(0, "no command to run")
    workspace = workspace.resolve()
    left = recover(state)
    if left:
        raise ContainerError(0, "an earlier contained run left grants that could not be taken back, so the command was not run: " + ", ".join(left[:5]))
    exe = shutil.which(command[0]) or command[0]
    if not Path(exe).is_file():
        raise ContainerError(2, f"cannot find {command[0]}")
    script = None
    if Path(exe).suffix.lower() in (".cmd", ".bat"):
        comspec = os.environ.get("ComSpec") or r"C:\Windows\System32\cmd.exe"
        # cmd /s /c takes one pair of quotes off and reads the rest as it is; list2cmdline wrote \" for the quotes inside,
        # which cmd does not know, so a script in a folder with a space (C:\Program Files\nodejs\npm.cmd) never started (0.85.0)
        script, line, exe = exe, f'"{comspec}" /d /s /c "{subprocess.list2cmdline([exe, *command[1:]])}"', comspec
    else:
        line = subprocess.list2cmdline([exe, *command[1:]])
    name = name or name_for(workspace)
    sid = profile(name)
    jfile = journal_dir(state) / f"appcontainer-{os.getpid()}-{uuid.uuid4().hex[:8]}.json"
    jfile.parent.mkdir(parents=True, exist_ok=True)
    journal = {"pid": os.getpid(), "sid": sid, "name": name, "grants": []}

    def give(path: Path, rights: str, tree: bool = False) -> None:
        journal["grants"].append({"path": str(path), "rights": rights, **({"tree": True} if tree else {})})
        jfile.write_text(json.dumps(journal, indent=1), "utf-8")
        if not grant(path, sid, rights, tree):
            raise ContainerError(5, f"cannot grant the container access to {path}" + (
                f", which only an administrator may change; once, as an administrator: icacls \"{path}\" /grant \"*S-1-15-2-1:{READ}\" lets every "
                "app container read it, as Windows does for C:\\Program Files" if rights == READ else ""))

    from .winsandbox import _job
    job = None
    pi = None
    _, _, k32, _ = _dlls()
    try:
        writes = [workspace] + [Path(p).expanduser().resolve() for p in allow_write if Path(p).expanduser().exists()]
        for w in writes:
            if no_exec_new:
                # 0.66.0: folders as before; files it makes get every right but execute, so a program written during the
                # run cannot be started (Windows refuses to map it), while the programs already here keep execute
                give(w, FOLDERS)
                give(w, NEW_FILES)
                for pattern in IMAGES:
                    give(w / pattern, "(RX)", tree=True)
            else:
                give(w, WRITE)
        for d in [*program_dirs(exe), *(program_dirs(script) if script else [])]:
            if d.is_dir() and not any(_within(d, w) for w in writes) and not readable_by_containers(d):
                give(d, READ)
        own = folder(sid)
        env = dict(env if env is not None else os.environ)
        if own:
            temp = own / "Temp"
            temp.mkdir(parents=True, exist_ok=True)
            env.update({"TEMP": str(temp), "TMP": str(temp)})
            if noexec_temp:
                # Windows gives a container the intersection of what its user may do and what the container's own SID
                # may do; a deny entry for the container SID is not honoured there, so the container is given every
                # right on its temporary folder but execute: a program written there cannot be started (0.65.0)
                _icacls(temp, "/inheritance:d")
                _icacls(temp, "/remove:g", f"*{sid}")
                _icacls(temp, "/grant", f"*{sid}:(OI)(CI)({NOEXEC_RIGHTS})")
        env["VERFY_SANDBOX"] = "windows-appcontainer"
        job = _job()
        pi = _start(line, exe, workspace, env, sid, network, job)
        print(f"verfy run: {Path(command[0]).name} runs in an AppContainer: it may write only in {workspace}"
              + "".join(f", {w}" for w in writes[1:]) + ", read none of your own folders, and "
              + ("connect only through Verfy's proxy" if proxied else "connect anywhere (--allow-net)" if network else "connect nowhere")
              + (", and start no program from its temporary folder" if noexec_temp else "")
              + (" or any program written while it runs" if no_exec_new else ""), file=out)
        k32.ResumeThread(pi.hThread)
        while True:
            try:
                k32.WaitForSingleObject(pi.hProcess, 0xFFFFFFFF)
                break
            except KeyboardInterrupt:
                continue
        code = W.DWORD()
        k32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
        return code.value
    finally:
        if pi is not None:
            k32.CloseHandle(pi.hThread)
            k32.CloseHandle(pi.hProcess)
        if job:
            k32.CloseHandle(job)  # whatever the command left running stops here
        with _alone():
            others = _shared(state, sid)
        own_temp = folder(sid)
        if noexec_temp and not others and own_temp and (own_temp / "Temp").exists():
            _icacls(own_temp / "Temp", "/reset", "/T")  # back to what the container's folder gives it
        bad = [g["path"] for g in journal["grants"] if g["path"] not in others and _there(g) and not revoke(Path(g["path"]), sid, bool(g.get("tree")))]
        if bad:
            print("verfy run: could not take back the container's access to " + ", ".join(bad[:5])
                  + "; the next `verfy run --appcontainer` tries again", file=out)
        else:
            jfile.unlink(missing_ok=True)
            if not keep_profile and not others:
                delete(name)


def _within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False
