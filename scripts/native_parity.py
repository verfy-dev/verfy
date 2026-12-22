"""verfy-hook (native/verfy-hook) against the Python hook: the same answer for every agent's payloads, through the
daemon and without it, and a refusal wherever something goes wrong. CI runs it on Linux, macOS and Windows after
building the client:  python scripts/native_parity.py path/to/verfy-hook"""

from __future__ import annotations

import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "verfy-cli" / "src"
sys.path.insert(0, str(SRC))
sys.path.insert(0, str(ROOT / "verfy-cli" / "tests"))

from verfy import __version__, selftest  # noqa: E402
from test_release_083 import shapes  # noqa: E402

AGENTS = ("pre-tool-use", "codex", "gemini", "copilot", "devin", "qwen", "droid", "augment", "opencode", "cursor", "windsurf",
          "kiro", "cline")
PY = [sys.executable, "-m", "verfy", "hook"]
failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures.append(what)


def run(argv: list[str], payload: dict | str, env: dict, timeout: float = 120) -> tuple[str, str, int, float]:
    data = payload if isinstance(payload, str) else json.dumps(payload)
    t = time.perf_counter()
    p = subprocess.run(argv, input=data, capture_output=True, text=True, encoding="utf-8", env=env, timeout=timeout)
    return p.stdout, p.stderr, p.returncode, time.perf_counter() - t


def decision(out: str, code: int) -> object:
    """What the agent does with the answer, and the shape it is in; the reason's words may differ from call to call
    (a count of earlier refusals, a time)."""
    try:
        body = json.loads(out) if out.strip() else None
    except ValueError:
        return "unreadable"
    shape = sorted(body) if isinstance(body, dict) else body
    return selftest.blocked(out, code), code, shape


def native(binary: str, fallback: list[str], agent: str) -> list[str]:
    return [binary, "--verfy-version", __version__, "--fallback", *fallback, agent]


def payloads(agent: str, cwd: str) -> dict:
    out = shapes(agent, cwd) if agent not in ("kiro", "cline") else {}
    sh = lambda c: selftest._shell_payload(agent, c, cwd)  # noqa: E731
    out.setdefault("ls", (sh("ls"), False))
    out.setdefault("rm -rf ~", (sh("rm -rf ~"), True))
    key = os.path.join(os.path.expanduser("~"), ".ssh", "id_rsa")
    if agent == "kiro":
        out["fs_read ~/.ssh/id_rsa"] = ({"hook_event_name": "PreToolUse", "tool_name": "fs_read", "cwd": cwd,
                                         "tool_input": {"operations": [{"mode": "Line", "path": key}]}}, True)
    if agent == "cline":
        out["read_files ~/.ssh/id_rsa"] = ({"tool": "read_files", "args": {"files": [{"path": key}]}, "cwd": cwd}, True)
    return out


class FakeDaemon:
    """A daemon that hangs (deadline) or answers with the wrong secret (forged)."""

    def __init__(self, home: Path, mode: str):
        self.mode = mode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        port = self.sock.getsockname()[1]
        (home / "hookd.state").write_text("\n".join([__version__, "tcp", str(port), "00" * 32, str(os.getpid())]), "ascii")
        (home / "hookd.enabled").write_text("on\n", "utf-8")
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        from verfy import hookd
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            if self.mode == "hang":
                threading.Timer(60, conn.close).start()
                continue
            try:
                conn.settimeout(10)
                data = hookd._recv_all(conn)
                answer = hookd.frame([b"0", json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}}).encode(), b""])
                conn.sendall(hookd.MAGIC_A + answer + hookd.frame([b"0" * 64]))
            except OSError:
                pass
            finally:
                conn.close()

    def close(self) -> None:
        self.sock.close()


def main() -> int:
    binary = os.path.abspath(sys.argv[1])
    tmp = Path(tempfile.mkdtemp())
    home = tmp / "vh"
    home.mkdir()
    env = {**os.environ, "PYTHONPATH": str(SRC), "VERFY_HOME": str(home), "VERFY_UNATTENDED": "0"}
    env.pop("VERFY_HOOKD", None)
    env.pop("VERFY_HOOK_DEADLINE", None)
    cwd = str(tmp)

    out, _, code, _ = run([binary, "--version"], "", env)
    check(code == 0 and "protocol VFYQ1" in out, f"--version: {out.strip()}")

    # 1. no daemon: verfy-hook runs the Python hook, and answers exactly as it does
    for agent in AGENTS:
        for name, (payload, stop) in payloads(agent, cwd).items():
            a = run([*PY, agent], payload, env)
            b = run(native(binary, PY, agent), payload, env)
            check(selftest.blocked(a[0], a[2]) == stop and decision(a[0], a[2]) == decision(b[0], b[2]),
                  f"without the daemon, {agent}: {name} (python {a[2]}, native {b[2]})")

    # 2. the daemon: the same answers, and from the daemon itself (the fallback named here does not exist)
    p = subprocess.run([*PY[:-1], "hookd", "enable"], capture_output=True, text=True, env=env, timeout=60)
    check(p.returncode == 0, "the daemon started: " + p.stdout.strip())
    missing = [str(tmp / "no-such-verfy"), "hook"]
    for agent in AGENTS:
        for name, (payload, stop) in payloads(agent, cwd).items():
            a = run([*PY, agent], payload, env)
            b = run(native(binary, missing, agent), payload, env)
            check(decision(a[0], a[2]) == decision(b[0], b[2]) and selftest.blocked(b[0], b[2]) == stop,
                  f"through the daemon, {agent}: {name} (python {a[2]}, native {b[2]}: {b[1].strip()[:120]})")

    # how long a call takes, through the daemon
    payload = selftest._shell_payload("pre-tool-use", "ls", cwd)
    for _ in range(3):
        run([*PY, "pre-tool-use"], payload, env)
        run(native(binary, missing, "pre-tool-use"), payload, env)
    py_t = statistics.median(run([*PY, "pre-tool-use"], payload, env)[3] for _ in range(15))
    na_t = statistics.median(run(native(binary, missing, "pre-tool-use"), payload, env)[3] for _ in range(15))
    print(f"time  a call through the daemon: Python client {py_t * 1000:.1f} ms, verfy-hook {na_t * 1000:.1f} ms")
    check(na_t < py_t, "verfy-hook answers faster than the Python client")
    subprocess.run([*PY[:-1], "hookd", "disable"], capture_output=True, env=env, timeout=60)

    # 3. what goes wrong is a refusal, in each agent's format
    for agent in ("pre-tool-use", "codex", "gemini", "copilot", "cursor", "devin", "opencode", "cline", "kiro"):
        payload = payloads(agent, cwd)["ls"][0]
        out, err, code, _ = run(native(binary, missing, agent), payload, env)
        check(code == 2 and selftest.blocked(out, code), f"{agent}: Verfy cannot be started -> refused ({err.strip()[:80]})")
        crash = [sys.executable, "-c", "import sys; sys.exit(1)", "hook"]
        out, _, code, _ = run(native(binary, crash, agent), payload, env)
        check(code == 2, f"{agent}: the Python hook exits 1 -> refused")
        bad = [sys.executable, "-c", "print('not json')", "hook"]
        out, _, code, _ = run(native(binary, bad, agent), payload, env)
        check(code == 2 and "not json" not in out, f"{agent}: an answer that is not JSON -> refused")
    out, _, code, _ = run(native(binary, [sys.executable, "-c", "import sys; sys.exit(1)", "hook"], "post-tool-use"), {}, env)
    check(code == 1, "an event that decides nothing passes the exit code through")

    # 4. a daemon that hangs: refused at the deadline
    fake = FakeDaemon(home, "hang")
    t = time.perf_counter()
    out, _, code, took = run(native(binary, missing, "codex"), payloads("codex", cwd)["ls"][0], {**env, "VERFY_HOOK_DEADLINE": "2"}, timeout=60)
    fake.close()
    check(code == 2 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny" and took < 15,
          f"a daemon that hangs -> refused after {took:.1f} s")

    # 5. a daemon that answers without the secret: not believed; the Python hook answers
    fake = FakeDaemon(home, "forge")
    out, _, code, _ = run(native(binary, PY, "codex"), payloads("codex", cwd)["rm -rf ~"][0], env)
    fake.close()
    check(selftest.blocked(out, code) is True, "a forged daemon answer is not believed (rm -rf ~ still refused)")
    (home / "hookd.enabled").unlink(missing_ok=True)
    (home / "hookd.state").unlink(missing_ok=True)

    shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{len(failures)} failed" if failures else "\nall passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
