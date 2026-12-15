"""The ``verfy`` command. An agent's hook runs on every tool call, so ``verfy hook <event>`` takes a short path that loads
only the hook (hookenv.py); every other command goes to cli.main."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["__low_launch__"]:  # verfy run --native-sandbox on Windows (winsandbox.py)
        from .winsandbox import launch
        return launch(args[1:])
    if len(args) == 2 and args[0] == "hook" and not args[1].startswith("-"):
        from . import hookd  # 0.72.0: answered from memory when `verfy hookd enable` is on, before anything heavy loads
        code = hookd.hook(args)
        if code is not None:
            return code
        from . import hookenv
        code = hookenv.run(args[1])
        if code is not None:
            return code
    from .cli import main as cli_main
    return cli_main(args)
