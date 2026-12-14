"""``verfy run --native-sandbox`` on macOS (0.53.0): the operating system refuses writes outside the project.

macOS has no way for a program without Apple's Endpoint Security entitlement to check each program another starts,
but it has the sandbox every app uses (Seatbelt), which ``sandbox-exec`` applies to a command and everything it
starts, with no administrator. The profile here allows everything except writing files: a write is refused by the
kernel unless it is under the project, the temporary folders or a few device files, before it happens. So
``rm -rf ~`` from an install script fails with "Operation not permitted" instead of deleting anything, whatever
started it and however deep.

It does not limit reading or the network (``--proxy`` holds the network). From 0.57.0, ``--exec-allow PROGRAM`` limits
which programs may start: the kernel refuses to start any program but the command itself and the ones named, before it
runs, at any depth (Seatbelt's ``process-exec``). ``sandbox-exec`` is marked deprecated by Apple but still ships and still works; Anthropic's sandbox runtime
uses the same mechanism. Like Linux's Landlock (``--native-sandbox`` there), it only takes rights away.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


def supported() -> bool:
    return os.uname().sysname == "Darwin" if hasattr(os, "uname") else False


# 0.64.0 (`verfy run --hide-secrets`, `--isolate`): paths the command may not read, set by the command line
HIDDEN: list[str] = []
# 0.65.0 (`--no-exec-temp`, `--isolate`): folders no program may be started from, refused before it runs
NOEXEC: list[str] = []


def _q(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def exec_paths(names: list[str]) -> list[str]:
    """Each program as the paths the kernel may see: where PATH finds it and where its links lead."""
    out: list[str] = []
    for n in names:
        found = n if os.path.isabs(n) else shutil.which(n)
        if not found:
            raise OSError(f"{n} is not on PATH")
        for p in (found, os.path.realpath(found)):
            if p not in out:
                out.append(p)
    if "/bin/sh" in out:  # macOS's /bin/sh starts the shell /private/var/select/sh points to (bash, dash or zsh)
        target = os.path.realpath("/private/var/select/sh")
        for p in (target if os.path.exists(target) else "/bin/bash",):
            if p not in out:
                out.append(p)
    return out


def profile(workspace: str, extra: list[str] | None = None, exec_allow: list[str] | None = None, proxy_port: int | None = None,
            hidden: list[str] | None = None, noexec: list[str] | None = None) -> str:
    """The Seatbelt profile: everything allowed, then every write refused, then writes under these folders allowed
    again (in Seatbelt the last rule that matches decides). With ``exec_allow`` (paths), starting any other program is
    refused too."""
    allowed = [os.path.realpath(workspace), "/private/tmp", "/private/var/folders", os.path.realpath(os.environ.get("TMPDIR", "/tmp")),
               *(os.path.realpath(p) for p in (extra or []))]
    subpaths = " ".join(f"(subpath {_q(p)})" for p in dict.fromkeys(allowed))
    return "\n".join([
        "(version 1)",
        "(allow default)",
        "(deny file-write*)",
        f"(allow file-write* {subpaths} (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\")"
        " (regex #\"^/dev/tty\") (regex #\"^/dev/fd/\"))",
        *(["(deny process-exec*)", "(allow process-exec* " + " ".join(f"(literal {_q(p)})" for p in exec_allow) + ")"] if exec_allow else []),
        # 0.62.0: with Verfy's proxy, the only connection out is to the proxy (and local sockets), refused by the kernel otherwise
        *(["(deny network-outbound)", "(allow network-outbound (remote unix-socket))",
           f'(allow network-outbound (remote ip "localhost:{int(proxy_port)}"))'] if proxy_port else []),
        # 0.64.0 (--hide-secrets): the credential folders cannot be read or written, last so no rule above lets them
        *([f"(deny file-read* file-write* (subpath {_q(os.path.realpath(p))}))" for p in dict.fromkeys(hidden)] if hidden else []),
        # 0.65.0: a program in a temporary folder or Downloads (where a download lands) is refused before it runs
        *(["(deny process-exec* " + " ".join(f"(subpath {_q(os.path.realpath(p))})" for p in dict.fromkeys(noexec)) + ")"] if noexec else []),
    ]) + "\n"


def run(command: list[str], workspace: str, extra: list[str] | None = None, exec_allow: list[str] | None = None,
        env: dict | None = None, proxy_port: int | None = None, hidden: list[str] | None = None) -> int:
    exe = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
    if not Path(exe).exists():
        raise OSError("sandbox-exec is not on this Mac")
    allowed = exec_paths([command[0], *exec_allow]) if exec_allow is not None else None
    return subprocess.call([exe, "-p", profile(workspace, extra, allowed, proxy_port, hidden if hidden is not None else HIDDEN, NOEXEC or None), *command], env=env)  # noqa: S603 - the person's own command
