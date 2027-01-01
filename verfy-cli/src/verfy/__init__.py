"""Verfy: security, policy and verifiable evidence for coding agents and MCP tools.

Guard every tool call with deterministic rules, scan and lock MCP tool
definitions, and sign a tamper-evident receipt for everything that happened.
Any program can sign receipts for its own actions too: ``verfy.record()``,
``@verfy.track(...)`` and ``verfy.Recorder``.
"""


__version__ = "0.85.0"

import os as _os  # noqa: E402
import sys as _sys  # noqa: E402

# `verfy hook EVENT` asks the hook daemon first (hookd.py) and must not load JSON and the canonical form before it knows
# whether the daemon answers. Only that process skips it; everywhere else `verfy.canonical` is the function, as before.
_HOOK = (len(_sys.argv) > 2 and _sys.argv[1] == "hook"
         # 0.79.0: "-c" too, the hook command `verfy setup` writes since 0.78.0 (python -I -S -c "...") loaded the canonical
         # form, JSON and OpenSSL on every call
         and _os.path.basename(_sys.argv[0]).lower() in ("-m", "-c", "verfy", "verfy.exe", "verfy-script.py", "__main__.py"))
if not _HOOK:
    # `canonical` is also the name of a submodule: bound here, or importing the submodule would put the module in its place
    from .canonical import canonical, digest  # noqa: E402

# loaded when first used, so the hook (entry.py -> hookenv.py) does not pay for the recorder and the scanner
_LAZY = {"canonical": "canonical", "digest": "canonical", "DEFAULT_POLICY": "policy", "load_policy": "policy", "policy_digest": "policy",
         "check": "precheck", "classify": "precheck", "ActionDenied": "recorder", "Recorder": "recorder", "RecordError": "recorder",
         "record": "recorder", "track": "recorder", "scan": "scanner", "tool_pin": "scanner",
         "Money": "money", "MoneyError": "money"}


def __getattr__(name: str):
    if name in _LAZY:
        import importlib
        value = getattr(importlib.import_module(f".{_LAZY[name]}", __name__), name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted([*globals(), *_LAZY])


__all__ = ["canonical", "digest", "DEFAULT_POLICY", "load_policy", "policy_digest", "check", "classify", "scan", "tool_pin",
           "Recorder", "RecordError", "ActionDenied", "record", "track", "Money", "MoneyError", "__version__"]
