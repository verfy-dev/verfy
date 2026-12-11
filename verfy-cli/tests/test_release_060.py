"""0.60.0: a sandbox without installing anything, `verfy launch` for any agent, and shell-watch on by default."""

import argparse
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import cli  # noqa: E402


def parse(argv):
    """As cli.main reads a command line: what follows `--` is the command."""
    cmd = None
    if "--" in argv:
        i = argv.index("--")
        argv, cmd = argv[:i], argv[i + 1:]
    args = cli.build_parser().parse_args(argv)
    args.cmd = cmd
    return args


class SandboxWithoutSrt(unittest.TestCase):
    def test_falls_back_to_the_systems_own_sandbox(self):
        seen = {}

        def native(args):
            seen.update(sandbox=args.sandbox, native=args.native_sandbox)
            return 0
        err = io.StringIO()
        with mock.patch.object(cli, "_srt_ready", return_value=False), mock.patch.object(cli, "_run_windows_native", native), \
                mock.patch.object(cli.os, "name", "nt"), redirect_stderr(err):
            args = parse(["run", "--sandbox", "--", "python", "-V"])
            self.assertEqual(cli.cmd_run(args), 0)
        self.assertEqual(seen, {"sandbox": False, "native": True})
        self.assertIn("srt` is not installed", err.getvalue())
        self.assertIn("verfy sandbox install", err.getvalue())

    def test_srt_is_used_when_there(self):
        with mock.patch.object(cli, "_srt_ready", return_value=True):
            args = parse(["run", "--sandbox", "--print", "--", "python", "-V"])
            self.assertTrue(args.sandbox)

    def test_agents_still_need_srt(self):
        # an agent with the Verfy hook writes its ledger in Verfy's folder: the native sandboxes close it, so no fallback
        with mock.patch.object(cli, "_srt_ready", return_value=False):
            args = parse(["run", "--sandbox", "--agent", "--", "claude"])
            self.assertTrue(args.agent)

    def test_install_asks_and_says_how(self):
        out = io.StringIO()
        args = argparse.Namespace(yes=False)
        with mock.patch.object(cli.os, "name", "posix"), mock.patch.object(cli.shutil, "which", return_value=None), redirect_stdout(out):
            self.assertEqual(cli.cmd_sandbox_install(args), 1)
        self.assertIn("npm is not installed", out.getvalue())


class Launch(unittest.TestCase):
    def test_runs_the_agent_under_the_watch(self):
        got = []
        with mock.patch.object(cli, "main", side_effect=lambda argv: got.append(argv) or 0), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.cmd_launch(parse(["launch", "--", "codex", "--full-auto"])), 0)
            self.assertEqual(cli.cmd_launch(cli.build_parser().parse_args(["launch", "gemini"])), 0)
        self.assertEqual(got[0], ["run", "--watch", "--on-ask", "allow", "--", "codex", "--full-auto"])
        self.assertEqual(got[1], ["run", "--watch", "--on-ask", "allow", "--", "gemini"])

    def test_needs_an_agent(self):
        with self.assertRaises(SystemExit):
            cli.cmd_launch(parse(["launch"]))

    @unittest.skipUnless(os.name == "nt" or sys.platform == "darwin", "the polling watch")
    def test_a_refused_program_is_stopped(self):
        import subprocess
        with tempfile.TemporaryDirectory() as ws, tempfile.TemporaryDirectory() as home:
            slow = ["powershell", "-NoProfile", "-Command", "Start-Sleep 6; Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 http://169.254.169.254/latest/meta-data/"] \
                if os.name == "nt" else ["sh", "-c", "sleep 6; curl -s -m 5 http://169.254.169.254/latest/meta-data/"]
            code = f"import subprocess,time; t=time.time(); subprocess.call({slow!r}); print('took', round(time.time()-t))"
            py = getattr(sys, "_base_executable", None) or sys.executable  # a venv's python.exe on Windows is a launcher with a child of its own
            r = subprocess.run([sys.executable, "-m", "verfy", "launch", "--", py, "-c", code], cwd=ws, capture_output=True, text=True,
                               timeout=120, env={**os.environ, "VERFY_HOME": home, "PYTHONPATH": str(ROOT / "src")})
            self.assertIn("stopped", r.stderr)
            if os.name == "nt":  # PowerShell's command line names the address, so it is stopped at once; on macOS curl is, after the sleep
                self.assertIn("took 0", r.stdout)
            else:
                self.assertIn("curl", r.stderr)


if __name__ == "__main__":
    unittest.main()
