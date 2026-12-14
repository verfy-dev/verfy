"""0.67.0: macOS holds new programs before they start (Seatbelt), scripts written during the run (--no-run-new), every
agent's calls matched by their id (verfy completeness), the contained network as a script to deploy."""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import appcontainer, appctl, completeness, hook, seatbelt, watch  # noqa: E402
from verfy.policy import load_policy  # noqa: E402
from verfy.receipts import Key  # noqa: E402


class MacOS(unittest.TestCase):
    def test_existing_programs(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".git").mkdir()
            (Path(d) / ".git" / "hook").write_bytes(b"\xcf\xfa\xed\xfe....")
            (Path(d) / "tool").write_bytes(b"\xcf\xfa\xed\xfe....")  # a Mach-O program, whatever its mode
            (Path(d) / "notes.txt").write_text("text")
            found = {Path(p).name for p in seatbelt.existing_programs([d])}
            self.assertIn("tool", found)
            self.assertNotIn("notes.txt", found)
            self.assertNotIn("hook", found)  # .git is left out
            self.assertIsNone(seatbelt.existing_programs([d], limit=0))

    def test_profile_refuses_new_ones_and_keeps_the_old(self):
        prof = seatbelt.profile("/Users/me/p", noexec_new=["/Users/me/p"], existing=["/Users/me/p/.venv/bin/python"],
                                noexec=["/private/tmp"]).strip().splitlines()
        deny = next(i for i, l in enumerate(prof) if l.startswith("(deny process-exec* (subpath") and "p\"" in l)
        allow = next(i for i, l in enumerate(prof) if l.startswith("(allow process-exec* (literal"))
        self.assertLess(deny, allow)  # in Seatbelt the last rule that matches decides
        self.assertTrue(prof[-1].startswith("(deny process-exec*"))  # the temporary folders stay closed after it

    @unittest.skipUnless(sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists(), "Seatbelt is on macOS")
    def test_macos_refuses_a_program_written_during_the_run(self):
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as proj:
            shutil.copy("/bin/echo", Path(proj) / "old")
            time.sleep(1.2)
            env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "VERFY_HOME": proj + "/.home"}
            r = subprocess.run([sys.executable, "-m", "verfy", "run", "--native-sandbox", "--no-exec-new", "--", "/bin/sh", "-c",
                                "./old hi; echo old=$?; cp /bin/echo ./new && ./new hi; echo new=$?"],
                               cwd=proj, env=env, capture_output=True, text=True, timeout=120)
            out = r.stdout + r.stderr
            self.assertIn("old=0", out)
            self.assertIn("new=126", out)


class NewScripts(unittest.TestCase):
    def test_written_since(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "old.py").write_text("print(1)")
            time.sleep(1.5)
            since = time.time() - 0.5
            (Path(d) / "new.py").write_text("print(2)")
            py = shutil.which("python3") or shutil.which("python") or sys.executable
            self.assertIsNone(watch.written_since(py, [py, "old.py"], d, since, True))
            self.assertEqual(watch.written_since(py, [py, "new.py"], d, since, True), "new.py")
            self.assertIsNone(watch.written_since(py, [py, "new.py"], d, since, False))  # programs only
            self.assertIsNone(watch.written_since(py, [py, "-c", "print(3)"], d, since, True))  # inline code is read, not a file

    def test_flag_needs_the_watch(self):
        from verfy import cli
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.main(["run", "--no-run-new", "--", "true"])

    @unittest.skipUnless(sys.platform.startswith("linux") and watch.supported(), "the watch is on Linux")
    def test_linux_refuses_a_script_written_during_the_run(self):
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as proj:
            env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "VERFY_HOME": proj + "/.home"}
            r = subprocess.run([sys.executable, "-m", "verfy", "run", "--watch", "--no-run-new", "--on-ask", "allow", "--", "sh", "-c",
                                f"echo 'print(1)' > n.py; {shutil.which('python3') or 'python3'} n.py; echo code=$?"],
                               cwd=proj, env=env, capture_output=True, text=True, timeout=120)
            out = r.stdout + r.stderr
            self.assertIn("VFY-SCRIPT-006", out)
            self.assertNotIn("code=0", out)

    @unittest.skipUnless(os.name == "nt", "the polling watch on Windows")
    def test_windows_stops_a_script_written_during_the_run(self):
        with tempfile.TemporaryDirectory() as proj:
            (Path(proj) / "outer.py").write_text(
                "import subprocess, sys\nopen('n.py', 'w').write(\"import time\\ntime.sleep(4)\\nopen('done.txt', 'w').write('ran')\\n\")\n"
                "subprocess.run([sys.executable, 'n.py'])\n", "utf-8")
            time.sleep(1.5)
            env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "VERFY_HOME": proj + "/.home"}
            r = subprocess.run([sys.executable, "-m", "verfy", "run", "--watch", "--no-run-new", "--", sys.executable, "outer.py"],
                               cwd=proj, env=env, capture_output=True, text=True, timeout=120)
            self.assertIn("n.py", r.stderr)
            self.assertFalse((Path(proj) / "done.txt").exists())


class CallIndex(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def test_the_hook_indexes_the_call_id(self):
        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "s", "tool_use_id": "toolu_1"}
        hook.run_pre_tool_use(payload, get_policy=lambda cwd: load_policy(None), record=lambda **kw: {"id": "r1", "seq": 0}, home=self.home)
        ids, first = completeness.load_index(self.home)
        self.assertIn(hook.call_id_hash("toolu_1"), ids)
        self.assertIn("claude-code", first)
        hook.run_pre_tool_use({**payload, "tool_use_id": None}, get_policy=lambda cwd: load_policy(None),
                              record=lambda **kw: {"id": "r2", "seq": 1}, home=self.home)
        self.assertEqual(len(completeness.load_index(self.home)[0]), 1)  # no id, nothing indexed

    def test_codex_and_gemini_by_id(self):
        now = time.time()
        receipts = [{"session": "x", "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 100)), "action": {"args_sha256": "h"}}]
        calls = [{"session": "c1", "at": now, "tool": "shell", "input": "{}", "id": "call_a", "cwd": None, "agent": "codex"},
                 {"session": "c1", "at": now, "tool": "shell", "input": "{}", "id": "call_b", "cwd": None, "agent": "codex"},
                 {"session": "g1", "at": now, "tool": "run_shell_command", "input": {}, "id": "g_a", "cwd": None, "agent": "gemini"}]
        index = ({hook.call_id_hash("call_a")}, {"codex": now - 50})
        res = completeness.match(calls, receipts, b"salt", index)
        self.assertEqual(res["observed"], 1)
        self.assertEqual([u["agent"] for u in res["unobserved"]], ["codex"])
        self.assertEqual(res["not_matched"], {"gemini": 1})  # its hook never sent an id: not reported as unseen

    def test_codex_and_gemini_transcripts(self):
        now = time.time()
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        cx = self.home / "codex" / "2026" / "12" / "14"
        cx.mkdir(parents=True)
        (cx / "rollout-x-0123abcd-0123-0123-0123-0123456789ab.jsonl").write_text("\n".join(json.dumps(x) for x in [
            {"type": "session_meta", "payload": {"id": "sess", "cwd": "/w"}},
            {"timestamp": stamp, "type": "response_item", "payload": {"type": "function_call", "name": "shell", "arguments": "{}", "call_id": "call_1"}},
        ]), "utf-8")
        gm = self.home / "gemini" / "p" / "chats"
        gm.mkdir(parents=True)
        (gm / "session-1.jsonl").write_text("\n".join(json.dumps(x) for x in [
            {"sessionId": "gs"},
            {"type": "gemini", "timestamp": stamp, "toolCalls": [{"id": "t1", "name": "read_file", "args": {"path": "a"}}]},
        ]), "utf-8")
        c = completeness.codex_calls(self.home / "codex", days=1, now=now + 10)
        g = completeness.gemini_calls(self.home / "gemini", days=1, now=now + 10)
        self.assertEqual([(x["agent"], x["id"], x["session"]) for x in c], [("codex", "call_1", "sess")])
        self.assertEqual([(x["agent"], x["id"], x["session"]) for x in g], [("gemini", "t1", "gs")])


class NetworkScript(unittest.TestCase):
    def test_script(self):
        s = appctl.network_script("S-1-15-2-1-2-3")
        self.assertIn("$sid = 'S-1-15-2-1-2-3'", s)
        self.assertIn("CheckNetIsolation.exe LoopbackExempt -a -p=$sid", s)
        self.assertIn("New-NetFirewallRule", s)
        self.assertIn("128.0.0.0-255.255.255.255", s)

    @unittest.skipUnless(os.environ.get("VERFY_ADMIN_TESTS") == "1" and appcontainer.available() and appctl.is_admin(),
                         "changes Windows' firewall: only on a throwaway Windows runner, as an administrator")
    def test_the_script_sets_it_up(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "setup.ps1"
            f.write_text(appctl.network_script(), "utf-8")
            r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(f)], capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            try:
                self.assertTrue(appctl.network_status()["ready"])
            finally:
                with mock.patch.object(appctl, "load", return_value={}), mock.patch.object(appctl, "save"):
                    appctl.network_remove(yes=True)


if __name__ == "__main__":
    unittest.main()
