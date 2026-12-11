"""0.61.0: every reporting command runs on a real ledger and says something sensible (and counts in the coverage report)."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import cli  # noqa: E402


class Smoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.home, cls.ws = base / "vhome", base / "ws"
        cls.home.mkdir()
        cls.ws.mkdir()
        cls.env = {**os.environ, "VERFY_HOME": str(cls.home), "HOME": str(cls.ws), "USERPROFILE": str(cls.ws), "PYTHONPATH": str(ROOT / "src"),
                   "VERFY_PURE_PYTHON": "1"}
        subprocess.run([sys.executable, "-m", "verfy", "init"], cwd=cls.ws, env=cls.env, capture_output=True, timeout=120)
        for c in ("rm -rf ~", "ls -la", "curl -s https://example.com", "cat ~/.ssh/id_rsa"):
            event = {"tool_name": "Bash", "tool_input": {"command": c}, "session_id": "s1", "cwd": str(cls.ws)}
            subprocess.run([sys.executable, "-m", "verfy", "hook", "pre-tool-use"], input=json.dumps(event), cwd=cls.ws, env=cls.env,
                           capture_output=True, text=True, timeout=120)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        old = os.getcwd()
        os.chdir(self.ws)
        try:
            with mock.patch.dict(os.environ, {k: self.env[k] for k in ("VERFY_HOME", "HOME", "USERPROFILE")}), \
                    mock.patch.object(Path, "home", return_value=self.ws), redirect_stdout(out), redirect_stderr(err):
                try:
                    code = cli.main(list(argv))
                except SystemExit as e:
                    code = e.code if isinstance(e.code, int) else 1
        finally:
            os.chdir(old)
        return code, out.getvalue() + err.getvalue()

    def test_the_ledger_was_written(self):
        self.assertEqual(len(Path(self.home, "ledger.jsonl").read_text("utf-8").splitlines()), 4)

    def test_reports(self):
        for argv, expect in ((["today"], "actions"), (["slo"], "calls"), (["agent", "list"], "calls"), (["usage"], "Claude Code"),
                             (["memory", "scan"], "Read"), (["rule", "list"], "rules"), (["advisories"], "Advisories"),
                             (["redteam"], "attacks"), (["timeline"], "receipts")):
            code, text = self.run_cli(*argv)
            self.assertIn(code, (0, 1), (argv, text))
            self.assertIn(expect, text, argv)

    def test_exports(self):
        for fmt, key in (("ocsf", "class_uid"), ("acta", "payload"), ("aar", "step_id"), ("otel", "resourceLogs")):
            code, text = self.run_cli("export", "--format", fmt)
            self.assertEqual(code, 0, (fmt, text))
            self.assertIn(key, text, fmt)

    def test_evidence_and_readiness(self):
        code, text = self.run_cli("evidence")
        self.assertEqual(code, 0, text)
        self.assertIn("chain intact", text)
        code, text = self.run_cli("ready")
        self.assertIn("identity", text)

    def test_preview_counts_what_a_delete_would_remove(self):
        Path(self.ws, "build").mkdir(exist_ok=True)
        Path(self.ws, "build", "a.o").write_bytes(b"x" * 10)
        code, text = self.run_cli("preview", "rm", "rm -rf build")
        self.assertEqual(code, 0, text)
        self.assertIn("Would remove 1 files and 1 folders", text)


if __name__ == "__main__":
    unittest.main()
