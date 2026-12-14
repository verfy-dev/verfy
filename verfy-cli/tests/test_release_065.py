"""0.65.0: programs refused before they start from the temporary folders on all three systems, an AppContainer that
connects only through the proxy, one report for every surface, every tool call matched to its receipt."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import appcontainer, appctl, cli, completeness, enforcement, landlock, seatbelt  # noqa: E402
from verfy.receipts import Key, build_receipt, salted_digest, sign_receipt  # noqa: E402


def run_cli(argv, cwd=None, env=None):
    out, err = io.StringIO(), io.StringIO()
    old = os.getcwd()
    try:
        if cwd:
            os.chdir(cwd)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, env or {}):
            try:
                code = cli.main(argv)
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else 2
    finally:
        os.chdir(old)
    return code, out.getvalue(), err.getvalue()


class NoExecTemp(unittest.TestCase):
    def test_temp_paths(self):
        paths = enforcement.temp_paths()
        self.assertTrue(paths)
        self.assertIn(Path(os.path.realpath(tempfile.gettempdir())), paths)
        self.assertNotIn(Path("/"), paths)

    def test_seatbelt_refuses_programs_there_last(self):
        prof = seatbelt.profile("/Users/me/proj", noexec=["/private/tmp", "/Users/me/Downloads"])
        last = prof.strip().splitlines()[-1]
        self.assertTrue(last.startswith("(deny process-exec* (subpath"))
        self.assertIn("Downloads", last)

    def test_isolate_asks_for_it(self):
        self.assertTrue(enforcement.isolate_flags("linux", abi=4)["no_exec_temp"])
        with mock.patch.object(enforcement, "system", return_value="darwin"):
            code, out, _ = run_cli(["run", "--isolate", "--print", "--", "go", "run", "."])
        self.assertIn("--no-exec-temp", out)
        with mock.patch.object(enforcement, "system", return_value="darwin"):
            code, out, _ = run_cli(["run", "--isolate", "--allow-exec-temp", "--print", "--", "go", "run", "."])
        self.assertNotIn("--no-exec-temp", out)

    def test_flag_needs_a_sandbox(self):
        self.assertEqual(run_cli(["run", "--no-exec-temp", "--", "true"])[0], 2)

    @unittest.skipUnless(sys.platform.startswith("linux") and landlock.abi() >= 1, "Landlock is on Linux 5.13+")
    def test_linux_refuses_a_program_in_tmp(self):
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as proj:
            exe = Path(tempfile.gettempdir()) / f"verfy-noexec-{os.getpid()}"
            shutil.copy("/bin/true", exe)
            exe.chmod(0o755)
            try:
                env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
                r = subprocess.run([sys.executable, "-m", "verfy", "run", "--landlock", "--no-exec-temp", "--", "sh", "-c", f"{exe}; echo code=$?"],
                                   cwd=proj, env=env, capture_output=True, text=True, timeout=120)
                self.assertIn("code=126", r.stdout + r.stderr)  # permission denied, before it ran
                r = subprocess.run([sys.executable, "-m", "verfy", "run", "--landlock", "--no-exec-temp", "--", "true"],
                                   cwd=proj, env=env, capture_output=True, text=True, timeout=120)
                self.assertEqual(r.returncode, 0, r.stderr)
            finally:
                exe.unlink(missing_ok=True)

    @unittest.skipUnless(appcontainer.available(), "AppContainers are a Windows feature")
    def test_windows_refuses_a_program_in_the_containers_temp(self):
        base = Path(tempfile.mkdtemp())
        try:
            ws = base / "ws"
            ws.mkdir()
            (ws / "probe.py").write_text(
                "import os, shutil, subprocess, sys\n"
                "dst = os.path.join(os.environ['TEMP'], 'w.exe')\n"
                "shutil.copy(os.path.join(os.environ['SystemRoot'], 'System32', 'whoami.exe'), dst)\n"
                "try:\n    subprocess.run([dst], capture_output=True); print('RAN')\nexcept OSError: print('refused')\n"
                "print('child', subprocess.run([sys.executable, '-c', 'print(42)'], capture_output=True, text=True).stdout.strip())\n", "utf-8")
            r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); from pathlib import Path; "
                                "from verfy import appcontainer as a; sys.exit(a.run([sys.executable, 'probe.py'], Path(sys.argv[2]), Path(sys.argv[3])))",
                                str(ROOT / "src"), str(ws), str(base / "state")], cwd=ws, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("refused", r.stdout)
            self.assertNotIn("RAN", r.stdout)
            self.assertIn("child 42", r.stdout)
        finally:
            shutil.rmtree(base, ignore_errors=True)


@unittest.skipUnless(os.environ.get("VERFY_ADMIN_TESTS") == "1" and appcontainer.available() and appctl.is_admin(),
                     "changes Windows' firewall: only on a throwaway Windows runner, as an administrator")
class WindowsNetwork(unittest.TestCase):
    def test_only_through_the_proxy(self):
        base = Path(tempfile.mkdtemp())
        env = {**os.environ, "VERFY_HOME": str(base / "home"), "PYTHONPATH": str(ROOT / "src")}
        verfy = [sys.executable, "-m", "verfy"]
        try:
            r = subprocess.run([*verfy, "enforce", "windows", "network-setup", "--yes"], env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            r = subprocess.run([*verfy, "enforce", "windows", "network-status"], env=env, capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            ws = base / "ws"
            ws.mkdir()
            (ws / "probe.py").write_text(
                "import socket, urllib.request\n"
                "try:\n    socket.create_connection(('1.1.1.1', 443), timeout=5); print('DIRECT')\nexcept OSError: print('no direct')\n"
                "try:\n    print('proxied', urllib.request.urlopen('https://example.com', timeout=30).status)\nexcept Exception as e: print('PROXY FAILED', e)\n"
                "try:\n    urllib.request.urlopen('http://169.254.169.254/latest/meta-data/', timeout=10); print('METADATA')\n"
                "except Exception: print('no metadata')\n", "utf-8")
            r = subprocess.run([*verfy, "run", "--appcontainer", "--proxy", "--", sys.executable, "probe.py"], cwd=ws, env=env,
                               capture_output=True, text=True, timeout=300)
            out = r.stdout + r.stderr
            self.assertIn("no direct", out)
            self.assertIn("proxied 200", out)
            self.assertIn("no metadata", out)
        finally:
            subprocess.run([*verfy, "enforce", "windows", "network-remove", "--yes"], env=env, capture_output=True, timeout=300)
            shutil.rmtree(base, ignore_errors=True)


class NetworkStatus(unittest.TestCase):
    def test_not_ready_off_windows_or_without_the_rule(self):
        with mock.patch.object(appctl, "windows", return_value=False):
            self.assertFalse(appctl.network_status()["ready"])
        fake = subprocess.CompletedProcess([], 0, stdout='{"rule": false, "enabled": false, "profiles": 3}', stderr="")
        with mock.patch.object(appctl, "windows", return_value=True), mock.patch.object(appctl, "_ps", return_value=fake):
            st = appctl.network_status()
        self.assertFalse(st["ready"])
        self.assertIn("network-setup", st["why"])
        fake = subprocess.CompletedProcess([], 0, stdout='{"rule": true, "enabled": true, "profiles": 0}', stderr="")
        with mock.patch.object(appctl, "windows", return_value=True), mock.patch.object(appctl, "_ps", return_value=fake):
            self.assertIn("Firewall is off", appctl.network_status()["why"])

    def test_setup_needs_yes_and_an_administrator(self):
        with mock.patch.object(appctl, "windows", return_value=True), mock.patch.object(appctl, "is_admin", return_value=False):
            with self.assertRaisesRegex(appctl.AppControlError, "--yes"):
                appctl.network_setup(yes=False)
            with self.assertRaisesRegex(appctl.AppControlError, "administrator"):
                appctl.network_setup(yes=True)

    def test_run_refuses_when_not_set_up(self):
        with mock.patch.object(appctl, "network_status", return_value={"ready": False, "why": "the rule is missing"}):
            code, _, err = run_cli(["run", "--appcontainer", "--proxy", "--", "python", "x.py"])
        self.assertEqual(code, 3)
        self.assertIn("not set up", err)


class Surfaces(unittest.TestCase):
    def r(self, server, kind, verdict="allow", rules=(), agent="claude-code", sandbox=None):
        return {"agent": agent, "action": {"server": server, "tool": "t", "kind": kind}, "decision": {"verdict": verdict, "rules": list(rules)},
                **({"sandbox": sandbox} if sandbox else {})}

    def test_each_surface_and_way_in(self):
        rs = [self.r("claude-code", "shell"), self.r("claude-code", "shell", "ask", ["VFY-SCRIPT-003"], sandbox="verfy-contain"),
              self.r("verfy-watch", "shell", "deny"), self.r("verfy-proxy", "network"), self.r("github", "other", agent="agent"),
              self.r("playwright", "browser", agent="claude-code"), self.r("claude-code", "file_write")]
        res = enforcement.ledger_report(rs)
        t = res["surfaces"]
        self.assertEqual(t["shell"]["agent hook"]["allow"], 1)
        self.assertEqual(t["dynamic code"]["agent hook"]["held"], 1)
        self.assertEqual(t["subprocess"]["watch"]["deny"], 1)
        self.assertEqual(t["network"]["egress proxy"]["allow"], 1)
        self.assertEqual(t["mcp"]["MCP gateway"]["allow"], 1)
        self.assertEqual(t["browser"]["agent hook"]["allow"], 1)
        self.assertEqual(res["never_seen"], [])
        self.assertIn("dynamic code", enforcement.ledger_text(res))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "ledger.jsonl").write_text(json.dumps(self.r("claude-code", "shell")) + "\n", "utf-8")
            code, out, _ = run_cli(["enforce", "report", "--ledger", str(Path(d) / "ledger.jsonl")])
        self.assertEqual(code, 0)
        self.assertIn("no receipts for", out)


class Completeness(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.key = Key.generate()
        self.now = time.time()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def transcript(self, calls):
        proj = self.d / "projects" / "p"
        proj.mkdir(parents=True, exist_ok=True)
        lines = []
        for i, (tool, inp) in enumerate(calls):
            lines.append(json.dumps({"type": "assistant", "sessionId": "s1", "cwd": "/w",
                                     "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.now + i)),
                                     "message": {"content": [{"type": "tool_use", "id": f"t{i}", "name": tool, "input": inp}]}}))
        (proj / "s1.jsonl").write_text("\n".join(lines) + "\n", "utf-8")

    def ledger(self, actions):
        out, prev = [], None
        from verfy.canonical import digest
        for i, act in enumerate(actions):
            r = sign_receipt(build_receipt(seq=i, prev=prev, agent="claude-code", session="s1", action=act, decision={"verdict": "allow"},
                                           outcome={"status": "pending"}, policy_sha256="0" * 64, salt=self.key.hash_salt(),
                                           issued_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.now - 10 + i))), self.key)
            prev = digest(r)
            out.append(r)
        return out

    def test_a_call_without_a_receipt_is_named(self):
        self.transcript([("Bash", {"command": "ls"}), ("Read", {"file_path": "/w/a.txt"}), ("Bash", {"command": "rm -rf build"})])
        receipts = self.ledger([{"server": "claude-code", "tool": "Bash", "arguments": {"command": "ls"}},
                                {"server": "claude-code", "tool": "read_file", "arguments": {"file_path": "/w/a.txt"}}])
        calls = completeness.transcript_calls(self.d / "projects", days=1, now=self.now + 60)
        res = completeness.run(receipts, self.key, self.d / "home", calls)
        self.assertEqual((res["calls"], res["observed"]), (3, 2))
        self.assertEqual([u["tool"] for u in res["unobserved"]], ["Bash"])
        self.assertEqual(res["unobserved"][0]["args_sha256"], salted_digest({"command": "rm -rf build"}, self.key.hash_salt()))
        self.assertTrue(res["chain_ok"])
        self.assertFalse(res["ok"])

    def test_a_ledger_cut_short_or_rewritten(self):
        receipts = self.ledger([{"server": "claude-code", "tool": "Bash", "arguments": {"command": c}} for c in ("a", "b", "c")])
        home = self.d / "home"
        res = completeness.run(receipts, self.key, home, [])
        self.assertTrue(res["ok"])
        self.assertEqual(res["head"]["seq"], 2)
        res = completeness.run(receipts[:2], self.key, home, [])  # the newest receipt removed: the chain alone still verifies
        self.assertTrue(res["chain_ok"])
        self.assertTrue(any("cut short" in p for p in res["heads"]))
        other = self.ledger([{"server": "claude-code", "tool": "Bash", "arguments": {"command": c}} for c in ("x", "y", "z")])
        res = completeness.run(other, self.key, self.d / "home", [])
        self.assertTrue(any("rewritten" in p for p in res["heads"]))

    def test_signed(self):
        res = completeness.run([], self.key, self.d / "home", [])
        doc = completeness.sign(res, self.key)
        from verfy import ed25519
        from verfy.canonical import canonical_bytes
        from verfy.receipts import unb64u
        body = {k: v for k, v in doc.items() if k != "sig"}
        self.assertTrue(ed25519.verify(self.key.public, canonical_bytes(body), unb64u(doc["sig"])))
        self.assertEqual(doc["type"], completeness.KIND)


if __name__ == "__main__":
    unittest.main()
