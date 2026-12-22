"""The ``verfy`` command. An agent's hook runs on every tool call, so ``verfy hook <event>`` takes a short path that loads
only the hook (hookenv.py); every other command goes to cli.main."""

from __future__ import annotations

import sys

# 0.78.0: the hooks that decide whether a tool call runs; when Verfy cannot decide, these refuse (exit 2)
GATES = ("pre-tool-use", "cursor", "codex", "gemini", "copilot", "windsurf", "devin", "qwen", "droid", "augment", "opencode",
         "kiro", "cline")
# 0.83.0 (an outside re-test across agents): Codex, Gemini CLI and Copilot run the tool when a hook does not answer in
# time, so Verfy answers first: it refuses when it has not decided after this many seconds (VERFY_HOOK_DEADLINE may only
# make it shorter). A wait for a person's approval moves it (extend_deadline).
DEADLINE = 25.0
_timer = None


def _arm(event: str, seconds: float) -> None:
    import threading
    global _timer
    if _timer is not None:
        _timer.cancel()

    def fire() -> None:
        import os
        try:
            from . import integrity
            integrity.refusal(event, f"Verfy did not decide within {seconds:g} seconds, so this call is refused", None, out=sys.__stdout__)
        except BaseException:  # noqa: BLE001
            pass
        finally:
            try:
                sys.__stdout__.flush()
                sys.__stderr__.flush()
            finally:
                os._exit(2)
    _timer = threading.Timer(seconds, fire)
    _timer.daemon = True
    _timer.start()


def extend_deadline(event: str, seconds: float) -> None:
    """A wait for a person (an approval) needs longer than the usual answer; the agent's own timeout still applies."""
    if _timer is not None:
        _arm(event, seconds)


def _deadline() -> float:
    import os
    try:
        asked = float(os.environ.get("VERFY_HOOK_DEADLINE", DEADLINE))
    except ValueError:
        asked = DEADLINE
    return max(2.0, min(DEADLINE, asked))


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
    if not gate:
        return _decide(args, event, gate)
    # 0.83.0: what the agent reads is always one well-formed answer. The hook's output is held, checked as JSON, and only
    # then passed on; anything else (a stray line, half an object) becomes a refusal (an outside re-test sent malformed
    # answers to five agents and each ran the tool)
    import io
    held = io.StringIO()
    real = sys.stdout
    _arm(event, _deadline())
    sys.stdout = held
    try:
        code = _decide(args, event, gate)
    finally:
        sys.stdout = real
        if _timer is not None:
            _timer.cancel()
    text = held.getvalue()
    if code is None:
        real.write(text)
        return None
    if not _well_formed(text):
        from . import integrity
        return integrity.refusal(event, "the hook's answer was not one JSON object", None)
    real.write(text)
    real.flush()
    return code


def _well_formed(text: str) -> bool:
    import json
    body = text.strip()
    if not body:
        return True  # no output: the agent's own default for "nothing to say" (an allow)
    try:
        return isinstance(json.loads(body), dict)
    except ValueError:
        return False


def _decide(args: list[str], event: str, gate: bool) -> int | None:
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
