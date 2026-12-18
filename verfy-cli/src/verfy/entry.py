"""The ``verfy`` command. An agent's hook runs on every tool call, so ``verfy hook <event>`` takes a short path that loads
only the hook (hookenv.py); every other command goes to cli.main."""

from __future__ import annotations

import sys

# 0.78.0: the hooks that decide whether a tool call runs; when Verfy cannot decide, these refuse (exit 2)
GATES = ("pre-tool-use", "cursor", "codex", "gemini", "copilot", "windsurf", "devin")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["__low_launch__"]:  # verfy run --native-sandbox on Windows (winsandbox.py)
        from .winsandbox import launch
        return launch(args[1:])
    if len(args) == 2 and args[0] == "hook" and not args[1].startswith("-"):
        code = _hook(args)
        if code is not None:
            return code
    from .cli import main as cli_main
    return cli_main(args)


def _hook(args: list[str]) -> int | None:
    event = args[1]
    gate = event in GATES
    try:
        copy = False
        if gate:
            # 0.78.0: Verfy's own files, as installed, before anything else reads the call (integrity.py)
            from . import integrity
            found = integrity.where()
            what = integrity.problem(found) if found else None
            if what:
                return integrity.refusal(event, what, found[0])
            copy = bool(found and found[0] == "copy")
        if not copy:
            # 0.72.0: answered from memory when `verfy hookd enable` is on, before anything heavy loads. Not for the
            # administrator's copy: the daemon is the person's own program, with a secret in their own folder
            from . import hookd
            code = hookd.hook(args)
            if code is not None:
                return code
        from . import hookenv
        return hookenv.run(event)
    except BaseException as e:  # noqa: BLE001 - a hook that cannot decide must refuse, never let the call through
        if not gate or isinstance(e, KeyboardInterrupt):
            raise
        try:
            from . import integrity
            return integrity.refusal(event, f"the hook failed: {type(e).__name__}: {str(e)[:160]}", None)
        except BaseException:  # noqa: BLE001
            sys.stderr.write(f"Verfy's hook failed ({type(e).__name__}), so this call is refused.\n")
            return 2
