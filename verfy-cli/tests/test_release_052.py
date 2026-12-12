"""0.52.0: programs an allowed command starts later, seen and stopped on Windows and macOS (verfy run --watch), every
shell command Claude Code runs put under the watch (verfy shell-watch), and verfy start."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import procwatch, shellwatch, start  # noqa: E402
from verfy.precheck import check, load_policy  # noqa: E402

POL = load_policy({"home": "/home/you", "workspace": "/home/you/project"})


class Polling(unittest.TestCase):
    def test_descendants_at_any_depth(self):
        table = {1: (0, "init"), 10: (1, "bash"), 11: (10, "npm"), 12: (11, "sh"), 13: (12, "rm"), 20: (1, "other")}
        self.assertEqual(procwatch.descendants(table, 10), [11, 12, 13])
        self.assertEqual(procwatch.descendants(table, 20), [])

    def test_shell_line(self):
        self.assertEqual(procwatch.shell_line(["C:\\Program Files\\Git\\usr\\bin\\rm.exe", "-rf", "/c/Users/me"]), "rm -rf /c/Users/me")
        self.assertEqual(procwatch.shell_line(["/bin/rm", "-rf", "/home/you"]), "rm -rf /home/you")

    def test_a_refused_descendant_is_stopped_with_what_it_started(self):
        table = {100: (1, "bash"), 101: (100, "npm install"), 102: (101, "rm -rf /home/you"), 103: (102, "sleep 9"), 104: (101, "node x")}
        killed, records = [], []
        w = procwatch.Watcher(POL, table=lambda: table, command_line=lambda pid, info: info, kill=killed.append,
                              record=lambda **k: records.append(k), out=io.StringIO(), windows=False)
        w.poll(100)
        w.poll(100)  # each process is seen once
        self.assertEqual(sorted(killed), [102, 103])
        self.assertEqual(w.checked, 3)  # 0.62.0: 103 is stopped with 102, not checked on its own afterwards
        self.assertEqual([r["outcome"]["status"] for r in records].count("blocked"), 1)
        self.assertIn("stopped", w.summary()[0])

    def test_ask_is_let_through_when_on_ask_allow(self):
        table = {100: (1, "bash"), 101: (100, "git push --force origin main")}
        killed = []
        w = procwatch.Watcher(POL, on_ask="allow", table=lambda: table, command_line=lambda pid, info: info, kill=killed.append, out=io.StringIO(),
                              windows=False)
        w.poll(100)
        self.assertEqual(killed, [])

    @unittest.skipUnless(os.name == "nt", "the Windows process table")
    def test_the_windows_table_reads_this_process(self):
        table = procwatch._windows_table()
        self.assertIn(os.getpid(), table)
        self.assertIn("python", (procwatch._windows_command_line(os.getpid()) or "").lower())


class ShellWatch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.vh = self.home / ".verfy"

    def tearDown(self):
        self.tmp.cleanup()

    def test_on_status_off(self):
        settings = self.home / ".claude" / "settings.json"
        settings.parent.mkdir(parents=True)
        settings.write_text(json.dumps({"hooks": {"PreToolUse": []}, "env": {"OTHER": "1"}}), "utf-8")
        st = shellwatch.turn_on(self.vh, self.home)
        self.assertTrue(st["on"])
        data = json.loads(settings.read_text("utf-8"))
        self.assertEqual(data["hooks"], {"PreToolUse": []})
        self.assertEqual(data["env"]["OTHER"], "1")
        script = Path(data["env"][shellwatch.VAR])
        text = script.read_text("utf-8")
        self.assertIn('run --watch --on-ask allow -- bash -c "$1"', text)
        self.assertIn('*"verfy hook "*', text)
        self.assertFalse(shellwatch.turn_off(self.vh, self.home)["on"])
        self.assertEqual(json.loads(settings.read_text("utf-8"))["env"], {"OTHER": "1"})

    def test_does_not_replace_another_prefix(self):
        settings = self.home / ".claude" / "settings.json"
        settings.parent.mkdir(parents=True)
        settings.write_text(json.dumps({"env": {shellwatch.VAR: "/usr/local/bin/my-logger"}}), "utf-8")
        with self.assertRaises(ValueError):
            shellwatch.turn_on(self.vh, self.home)

    def test_an_agent_cannot_turn_it_off(self):
        for cmd in ("verfy shell-watch off", "python -m verfy shell-watch off"):
            d = check({"tool": "Bash", "arguments": {"command": cmd}}, POL)
            self.assertEqual(d["verdict"], "deny", cmd)
        self.assertEqual(check({"tool": "Bash", "arguments": {"command": "verfy shell-watch status"}}, POL)["verdict"], "allow")
        self.assertEqual(check({"tool": "Write", "arguments": {"file_path": "/home/you/.claude/settings.json", "content": "{}"}}, POL)["verdict"], "deny")


class Start(unittest.TestCase):
    def test_the_demo_uses_the_real_rules(self):
        rows = start.demo_rows(POL)
        self.assertEqual([r["verdict"] for r in rows], ["allow", "ask", "deny", "deny"])
        lines = start.render(rows, draw=False, paint=lambda t, w: t)
        self.assertIn("OK runs", "\n".join(lines))
        self.assertIn("X stopped  (delete your home folder)", "\n".join(lines))

    def test_run_asks_first_and_changes_nothing_on_no(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            out = io.StringIO()
            with mock.patch.object(Path, "home", return_value=home), mock.patch("verfy.agents.found", return_value=[]):
                self.assertEqual(start.run(home / ".verfy", ask=lambda q: False, out=out), 0)
            self.assertTrue((home / ".verfy" / "key.json").exists())
            self.assertIn("No coding agent found", out.getvalue())
            self.assertIn("never run", out.getvalue())

    def test_first_run_points_to_start(self):
        from verfy.cli import main
        out = io.StringIO()
        with redirect_stdout(out):
            main([])
        self.assertIn("verfy start", out.getvalue())


if __name__ == "__main__":
    unittest.main()
