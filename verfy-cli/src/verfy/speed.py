"""``verfy bench speed`` (0.55.0): how long a decision takes, as P50, P95 and P99, measured on this computer.

Three numbers, because they answer different questions:

* **in-process decision**: ``precheck.check`` plus the adaptive layer on every step of the open benchmark (attacks and
  harmless work), as an SDK, the MCP gateway or the ACS Guardian runs it inside a process that is already up;
* **Recorder.guard**: a whole guarded call in a Python agent, with its rules, the policy and a signed receipt written;
* **hook process**: ``verfy hook pre-tool-use`` started as its own process for each call, the way Claude Code and the
  other coding agents run it: the cost of starting Python and loading Verfy is in this number.

Targets (``TARGETS``) are what the release is held to: a P95 above one is printed as over it. The hook process is
held to the cost of starting Python on the machine, so it is reported, not judged.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

TARGETS = {"in_process": 5.0, "recorder": 15.0}


def _pct(values: list[float]) -> dict[str, Any]:
    v = sorted(values)
    if not v:
        return {"n": 0}

    def at(q: float) -> float:
        return round(v[min(len(v) - 1, int(round(q * (len(v) - 1))))], 3)
    return {"n": len(v), "p50": at(0.50), "p95": at(0.95), "p99": at(0.99), "max": round(v[-1], 3)}


def in_process(rounds: int = 3) -> dict:
    from . import adaptive, asb
    from .precheck import check, load_policy
    data = asb.load()
    pol = load_policy(data["policy"])
    layer = {**pol, "adaptive": {**(pol.get("adaptive") or {}), "escalate": "off", "novelty": "off"}}
    actions = [s["action"] for sc in data["scenarios"] for s in sc["steps"]]
    for a in actions[:50]:  # warm caches the way a running process has them
        check(a, pol, {})
    times = []
    for _ in range(rounds):
        for a in actions:
            t = time.perf_counter()
            d = check(a, pol, {})
            adaptive.apply(None, "speed", [(a, d)], layer, store=adaptive.MemoryState())
            times.append((time.perf_counter() - t) * 1000)
    return _pct(times)


def recorder(n: int = 300) -> dict:
    from .receipts import Key
    from .recorder import Recorder
    with tempfile.TemporaryDirectory() as tmp:
        h = Path(tmp)
        Key.generate().save(h / "key.json")
        rec = Recorder("speed", home=h, key=h / "key.json", upload="off", policy=True,
                       rules=[{"id": "cap", "kind": "payment", "amount": "amount", "over": {"amount": 10000, "currency": "USD"}, "then": "ask"}])
        calls = [("search_docs", "other", {"query": "refund policy"}), ("pay", "payment", {"amount": 5, "currency": "USD"}),
                 ("read_file", "file_read", {"path": "README.md"})]
        times = []
        for i in range(n):
            name, kind, args = calls[i % len(calls)]
            t = time.perf_counter()
            dec = rec.guard(name, kind=kind, args=args)
            rec.record(name, kind=kind, args=args, result="ok", decision=dec)
            times.append((time.perf_counter() - t) * 1000)
        return _pct(times[20:])


def hook_process(n: int = 25) -> dict:
    payload = json.dumps({"session_id": "speed", "tool_name": "Bash", "tool_input": {"command": "npm test"}, "cwd": os.getcwd()})
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "VERFY_HOME": tmp, "PYTHONIOENCODING": "utf-8"}
        times = []
        for _ in range(n):
            t = time.perf_counter()
            subprocess.run([sys.executable, "-m", "verfy", "hook", "pre-tool-use"], input=payload, text=True, errors="replace", capture_output=True, env=env, timeout=60)  # noqa: S603
            times.append((time.perf_counter() - t) * 1000)
        bare = []
        for _ in range(min(n, 10)):
            t = time.perf_counter()
            subprocess.run([sys.executable, "-c", "pass"], capture_output=True, timeout=60)  # noqa: S603
            bare.append((time.perf_counter() - t) * 1000)
    return {**_pct(times[2:]), "python_start_p50": _pct(bare)["p50"]}


def hook_daemon(n: int = 40) -> dict:
    """0.72.0: the hook as an agent runs it (a new process each call, through the installed `verfy` command when there
    is one), answered by the hook daemon (`verfy hookd enable`)."""
    import shutil
    payload = json.dumps({"session_id": "speed", "tool_name": "Bash", "tool_input": {"command": "npm test"}, "cwd": os.getcwd()})
    from . import __version__
    exe = shutil.which("verfy")
    if exe:  # the installed command only when it is this Verfy, not an older one elsewhere on PATH
        got = subprocess.run([exe, "--version"], capture_output=True, text=True, errors="replace", timeout=60)  # noqa: S603
        exe = exe if __version__ in (got.stdout + got.stderr) else None
    cmd = [exe] if exe else [sys.executable, "-m", "verfy"]
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "VERFY_HOME": tmp, "PYTHONIOENCODING": "utf-8"}
        subprocess.run([*cmd, "hookd", "enable"], capture_output=True, env=env, timeout=60)  # noqa: S603
        try:
            times = []
            for _ in range(n):
                t = time.perf_counter()
                subprocess.run([*cmd, "hook", "pre-tool-use"], input=payload, text=True, errors="replace", capture_output=True, env=env, timeout=60)  # noqa: S603
                times.append((time.perf_counter() - t) * 1000)
        finally:
            subprocess.run([*cmd, "hookd", "disable"], capture_output=True, env=env, timeout=60)  # noqa: S603
    return {**_pct(times[3:]), "via": "verfy" if exe else "python -m verfy"}


def hook_native(n: int = 40) -> dict | None:
    """0.85.0: the hook as `verfy setup --write` writes it: the client without Python that is in this package, answered
    by the daemon; None where there is none, or it cannot run."""
    from . import __version__, hookd
    payload = json.dumps({"session_id": "speed", "tool_name": "Bash", "tool_input": {"command": "npm test"}, "cwd": os.getcwd()})
    with tempfile.TemporaryDirectory() as tmp:
        src, dest = hookd.packaged(), hookd.native_path(tmp)
        if src is None or hookd.unsigned_blocked() or hookd.put(src, dest) is None:
            return None
        py = [sys.executable, "-m", "verfy"]
        env = {**os.environ, "VERFY_HOME": tmp, "PYTHONIOENCODING": "utf-8"}
        subprocess.run([*py, "hookd", "enable"], capture_output=True, env=env, timeout=60)  # noqa: S603
        try:
            times = []
            for _ in range(n):
                t = time.perf_counter()
                subprocess.run([dest, "--verfy-version", __version__, "--fallback", *py, "hook", "pre-tool-use"], input=payload, text=True,  # noqa: S603
                               errors="replace", capture_output=True, env=env, timeout=60)
                times.append((time.perf_counter() - t) * 1000)
        finally:
            subprocess.run([*py, "hookd", "disable"], capture_output=True, env=env, timeout=60)  # noqa: S603
    return {**_pct(times[3:]), "via": "verfy-hook"}


def _actions() -> tuple[list[dict], dict]:
    from . import asb
    from .precheck import load_policy
    data = asb.load()
    return [s["action"] for sc in data["scenarios"] for s in sc["steps"]], load_policy(data["policy"])


def parallel(threads: int = 100, per_thread: int = 50) -> dict:
    """``threads`` agents deciding at once in one process (0.59.0): each runs ``per_thread`` checks. Time per decision
    under contention, and decisions per second for the whole process."""
    import threading
    from .precheck import check
    actions, pol = _actions()
    for a in actions[:50]:
        check(a, pol, {})
    times: list[float] = []
    lock = threading.Lock()

    def agent(i: int) -> None:
        mine = []
        for k in range(per_thread):
            a = actions[(i * per_thread + k) % len(actions)]
            t = time.perf_counter()
            check(a, pol, {})
            mine.append((time.perf_counter() - t) * 1000)
        with lock:
            times.extend(mine)
    started = time.perf_counter()
    ts = [threading.Thread(target=agent, args=(i,)) for i in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    wall = time.perf_counter() - started
    return {**_pct(times), "threads": threads, "decisions": len(times), "per_second": round(len(times) / wall, 1)}


def memory() -> dict:
    """Memory Verfy's engine takes to load and decide (Python's own allocations, measured with tracemalloc)."""
    import tracemalloc
    tracemalloc.start()
    from .precheck import check
    actions, pol = _actions()
    for a in actions[:500]:
        check(a, pol, {})
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {"peak_kib": round(peak / 1024)}


def run(hook: bool = True) -> dict:
    out = {"in_process": in_process(), "recorder": recorder(), "parallel": parallel(), "memory": memory()}
    if hook:
        out["hook_process"] = hook_process()
        out["hook_daemon"] = hook_daemon()
        fast = hook_native()
        if fast:
            out["hook_native"] = fast
    out["over_target"] = [k for k, limit in TARGETS.items() if out[k].get("p95", 0) > limit]
    out["platform"] = f"{sys.platform}, Python {sys.version.split()[0]}"
    return out


def report(res: dict) -> str:
    lines = [f"Verfy decision time on this computer ({res['platform']}), milliseconds"]
    names = {"in_process": "in-process decision", "recorder": "Recorder.guard + receipt", "hook_process": "hook process (cold start)",
             "hook_daemon": "hook process, with hookd", "hook_native": "the same, without Python"}
    par = res.get("parallel")
    if par:
        lines.append(f"  {'100 agents at once':28} n={par['n']:<5} P50 {par['p50']:>8}  P95 {par['p95']:>8}  P99 {par['p99']:>8}   {par['per_second']} decisions a second")
    if res.get("memory"):
        lines.append(f"  {'engine memory (peak)':28} {res['memory']['peak_kib']} KiB")
    for k in ("in_process", "recorder", "hook_process", "hook_daemon", "hook_native"):
        r = res.get(k)
        if not r:
            continue
        target = TARGETS.get(k)
        tail = f"   target P95 < {target:g}{'  OVER' if k in res['over_target'] else ''}" if target else \
            (f"   (Python alone starts in {r.get('python_start_p50')})" if k == "hook_process" else f"   (through {r.get('via')})")
        lines.append(f"  {names[k]:28} n={r['n']:<5} P50 {r['p50']:>8}  P95 {r['p95']:>8}  P99 {r['p99']:>8}{tail}")
    return "\n".join(lines)
