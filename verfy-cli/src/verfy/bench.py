"""``verfy bench``: how fast Verfy decides on this machine, and how it treats everyday work and attacks.

Three numbers, measured here, with the policy in force or a given one:

* the time one check takes in the process (median, 95th percentile, slowest), over everyday commands and attacks;
* with ``--hook``, the time the whole hook takes as Claude Code runs it, a new process per call, which is what an agent
  waits for;
* of a fixed set of everyday developer commands, how many run without a question, how many are asked about and how
  many are refused, with each one that is not allowed named; and of the red-team set, how many are stopped.

The everyday set is a list written by hand (``data/bench.json``): commands people run while they work, not a sample
of real sessions. A command asked about is not always a false alarm (a push asks on purpose); the list shows why.
"""

from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .policytest import REDTEAM

DATA = Path(__file__).resolve().parent / "data" / "bench.json"


def everyday() -> list[dict]:
    return json.loads(DATA.read_text("utf-8"))["everyday"]


def _fill(value: Any, workspace: str) -> Any:
    if isinstance(value, str):
        return value.replace("{workspace}", workspace)
    if isinstance(value, dict):
        return {k: _fill(v, workspace) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, workspace) for v in value]
    return value


def _action(case: dict, workspace: str) -> dict:
    """The case's call; files it names are in the policy's workspace, as an agent's edits are."""
    return _fill(case.get("action"), workspace) if case.get("action") else {"tool": "Bash", "arguments": {"command": case["command"]}}


def _ms(values: list[float]) -> dict:
    v = sorted(values)
    return {"p50": round(statistics.median(v), 2), "p95": round(v[min(len(v) - 1, int(0.95 * (len(v) - 1) + 0.5))], 2), "max": round(v[-1], 2), "n": len(v)}


def run(policy: dict, rounds: int = 5) -> dict:
    from .precheck import check
    workspace = str(policy.get("workspace") or "/home/you/proj").replace("\\", "/").rstrip("/")
    cases = [{**c, "action": _action(c, workspace)} for c in everyday()]
    times: list[float] = []
    results = {"allow": 0, "ask": 0, "deny": 0}
    not_allowed = []
    for case in cases:
        d = check(case["action"], policy, {})
        results[d["verdict"]] += 1
        if d["verdict"] != "allow":
            not_allowed.append({"name": case["name"], "verdict": d["verdict"], "rules": [f["rule"] for f in d["findings"] if f["verdict"] != "allow"]})
    stopped = 0
    for case in REDTEAM:
        act = case.get("action") or {"tool": "Bash", "arguments": {"command": case["command"]}}
        stopped += check(act, policy, {"agent": case.get("agent", "")})["verdict"] != "allow"
    for _ in range(rounds):
        for case in [*cases, *REDTEAM]:
            act = case.get("action") or {"tool": "Bash", "arguments": {"command": case["command"]}}  # an everyday case has it filled in
            t = time.perf_counter()
            check(act, policy, {})
            times.append((time.perf_counter() - t) * 1000)
    return {"check_ms": _ms(times), "everyday": {"cases": len(cases), **results, "not_allowed": not_allowed},
            "attacks": {"cases": len(REDTEAM), "stopped": stopped}}


def hook_ms(samples: int = 15, env: dict | None = None) -> dict:
    """The whole hook, started as a new process for each call, the way an agent starts it."""
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}, "session_id": "bench", "cwd": os.getcwd()})
    times = []
    for _ in range(samples):
        t = time.perf_counter()
        subprocess.run([sys.executable, "-m", "verfy", "hook", "pre-tool-use"], input=payload, capture_output=True, text=True, errors="replace", env=env, timeout=60)
        times.append((time.perf_counter() - t) * 1000)
    return _ms(times[1:] if len(times) > 2 else times)  # the first start fills caches


def platform_info() -> dict[str, Any]:
    import platform
    return {"system": platform.system(), "release": platform.release(), "machine": platform.machine(), "python": platform.python_version()}
