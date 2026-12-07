"""``verfy run --native-sandbox`` on macOS (0.53.0): the operating system refuses writes outside the project.

macOS has no way for a program without Apple's Endpoint Security entitlement to check each program another starts,
but it has the sandbox every app uses (Seatbelt), which ``sandbox-exec`` applies to a command and everything it
starts, with no administrator. The profile here allows everything except writing files: a write is refused by the
kernel unless it is under the project, the temporary folders or a few device files, before it happens. So
``rm -rf ~`` from an install script fails with "Operation not permitted" instead of deleting anything, whatever
started it and however deep.

It does not limit reading, the network or which programs run (``--watch`` sees and stops those, ``--proxy`` holds the
network). ``sandbox-exec`` is marked deprecated by Apple but still ships and still works; Anthropic's sandbox runtime
uses the same mechanism. Like Linux's Landlock (``--native-sandbox`` there), it only takes rights away.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


def supported() -> bool:
    return os.uname().sysname == "Darwin" if hasattr(os, "uname") else False


def _q(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def profile(workspace: str, extra: list[str] | None = None) -> str:
    """The Seatbelt profile: everything allowed, then every write refused, then writes under these folders allowed
    again (in Seatbelt the last rule that matches decides)."""
    allowed = [os.path.realpath(workspace), "/private/tmp", "/private/var/folders", os.path.realpath(os.environ.get("TMPDIR", "/tmp")),
               *(os.path.realpath(p) for p in (extra or []))]
    subpaths = " ".join(f"(subpath {_q(p)})" for p in dict.fromkeys(allowed))
    return "\n".join([
        "(version 1)",
        "(allow default)",
        "(deny file-write*)",
        f"(allow file-write* {subpaths} (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\")"
        " (regex #\"^/dev/tty\") (regex #\"^/dev/fd/\"))",
    ]) + "\n"


def run(command: list[str], workspace: str, extra: list[str] | None = None) -> int:
    exe = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
    if not Path(exe).exists():
        raise OSError("sandbox-exec is not on this Mac")
    return subprocess.call([exe, "-p", profile(workspace, extra), *command])  # noqa: S603 - the person's own command
