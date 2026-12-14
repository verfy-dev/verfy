"""Hold a command on this system instead of asking about it (0.62.0).

Some commands cannot be read before they run: code that decodes, downloads or builds more code and runs it
(VFY-SCRIPT-003), machine code loaded at runtime (VFY-SCRIPT-004), a downloaded script piped into a shell
(VFY-SH-005), inline code Verfy cannot follow (VFY-SH-021, VFY-SH-024), a program run from a temporary folder
(VFY-SH-038). By default Verfy asks a person about them. With ``"scripts": {"contain": "on"}`` in your own policy,
Claude Code runs such a command inside this system's sandbox instead, with every program it starts checked:

* Linux: Landlock keeps its writes to the project and, from Linux 6.7, its connections to Verfy's proxy; the watch
  checks each program before it starts (seccomp);
* macOS: Seatbelt keeps its writes to the project and its connections to the proxy, refused by the kernel otherwise;
* Windows (0.63.0): an AppContainer: the kernel keeps its writes to the project, lets it read none of the user's own
  folders and refuses every connection it makes; the watch stops a refused program within about 50 ms. With
  ``"contain_network": "proxy"`` it runs at low integrity instead, its connections through the proxy, which Windows
  does not hold there (as in 0.62.0). An MCP server (``verfy proxy --contain``) runs that way, since it needs the network.

Only a command whose every finding is one of those asks is held this way; anything blocked stays blocked and anything
else still asks. A project's policy cannot turn it on (it would let through what a person was asked about). The
receipt says ``"sandbox": "verfy-contain"``.
"""

from __future__ import annotations

import shlex
import sys
from pathlib import Path

CONTAINABLE = frozenset({"VFY-SCRIPT-002", "VFY-SCRIPT-003", "VFY-SCRIPT-004", "VFY-SCRIPT-006", "VFY-SH-005", "VFY-SH-021", "VFY-SH-024",
                         "VFY-SH-038", "VFY-SH-041"})
MARK = "verfy-contain"


def self_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "verfy"]


def appcontainer_ok(network: str = "auto") -> bool:
    """Windows holds it in an AppContainer: no network, none of the user's own folders (0.63.0)."""
    if sys.platform != "win32" or network == "proxy":
        return False
    from . import appcontainer
    return appcontainer.available()


def command(cmd: list[str], pol_flag: list[str] | None = None, network: str = "proxy") -> list[str]:
    """``cmd`` held on this system, with every program it starts checked (see the module text). ``network``: proxy
    (connections through Verfy's proxy) or auto/none (on Windows, none at all, in an AppContainer)."""
    me, pol_flag = self_command(), pol_flag or []
    if appcontainer_ok(network):
        return [*me, "run", "--watch", "--on-ask", "allow", *pol_flag, "--", *me, "run", "--appcontainer", "--", *cmd]
    if sys.platform.startswith("linux"):
        from . import landlock
        abi = landlock.abi()
        how = ["--landlock", "--proxy", "--watch"] if abi >= landlock.NET_ABI else ["--landlock", "--watch"] if abi >= 1 else ["--watch"]
        return [*me, "run", *how, "--on-ask", "allow", *pol_flag, "--", *cmd]
    return [*me, "run", "--watch", "--on-ask", "allow", *pol_flag, "--", *me, "run", "--native-sandbox", "--proxy", "--on-ask", "allow",
            *pol_flag, "--", *cmd]


def containable(decisions: list[dict], policy: dict) -> bool:
    """Every finding is an ask Verfy can hold instead, and the person's policy turned this on."""
    s = policy.get("scripts") if isinstance(policy.get("scripts"), dict) else {}
    if s.get("contain") != "on":
        return False
    found = [f for d in decisions for f in d.get("findings", [])]
    return bool(found) and all(f["verdict"] == "ask" and f["rule"] in CONTAINABLE for f in found) \
        and all(d.get("verdict") == "ask" for d in decisions if d.get("verdict") != "allow")


SHELL_SYNTAX = set("|&;<>()$`*?{}[]!~\n\r\\")


def shell_line(original: str, windows: bool | None = None, network: str = "auto") -> str | None:
    """The Bash tool's new command: the old one, held (a POSIX shell line, as Claude Code's Bash tool runs it), or None
    when it cannot be held here. On Windows the Bash tool's shell (Git Bash) cannot start at low integrity, so only a
    plain command (a program and its arguments, no shell syntax) is held, started directly; anything else still asks."""
    windows = (sys.platform == "win32") if windows is None else windows
    if windows:
        if any(c in SHELL_SYNTAX for c in original):
            return None
        try:
            inner = shlex.split(original)
        except ValueError:
            return None
        if not inner:
            return None
    else:
        inner = ["bash", "-c", original]
    argv = [Path(a).as_posix() if len(a) > 2 and a[1] == ":" and a[2] in "\\/" else a for a in command(inner, network=network)]
    return " ".join(shlex.quote(a) for a in argv)
