"""0.66.0: a program written during the run is refused before it starts (Linux: the watch; Windows: the AppContainer)."""

import contextlib
import io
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

from verfy import appcontainer, cli, enforcement, landlock, watch  # noqa: E402


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 2
    return code, out.getvalue(), err.getvalue()


class NewProgram(unittest.TestCase):
    def test_made_during_the_run(self):
        sup = object.__new__(watch.Supervisor)
        with tempfile.TemporaryDirectory() as d:
            old = Path(d) / "old"
            old.write_text("x")
            time.sleep(1.5)  # made before the run started (its change time cannot be set back)
            sup.since = time.time() - 0.5  # as the watch does, with room for a file system clock that lags a little
            new = Path(d) / "new"
            new.write_text("x")
            self.assertFalse(sup._new(str(old), d))
            self.assertTrue(sup._new("new", d))  # relative to the program's folder
            self.assertFalse(sup._new("missing", d))

    def test_isolate_asks_for_it(self):
        self.assertTrue(enforcement.isolate_flags("linux", abi=4)["no_exec_new"])
        with mock.patch.object(enforcement, "system", return_value="win32"):
            self.assertIn("--appcontainer --no-exec-new", run_cli(["run", "--isolate", "--print", "--", "x"])[1])
            self.assertNotIn("--no-exec-new", run_cli(["run", "--isolate", "--allow-exec-new", "--print", "--", "x"])[1])

    def test_where_it_is_offered(self):
        with mock.patch.object(cli.sys, "platform", "darwin"):
            code, _, err = run_cli(["run", "--no-exec-new", "--", "true"])
        self.assertEqual(code, 2)  # 0.67.0: on macOS it goes with --native-sandbox
        with mock.patch.object(cli.sys, "platform", "linux"):
            code, _, err = run_cli(["run", "--landlock", "--no-exec-new", "--", "true"])
        self.assertEqual(code, 2)  # it needs the watch

    @unittest.skipUnless(sys.platform.startswith("linux") and watch.supported() and landlock.abi() >= 0, "the watch is on Linux")
    def test_linux_refuses_it_before_it_starts(self):
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as proj:
            env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "VERFY_HOME": proj + "/.home"}
            shutil.copy("/bin/true", Path(proj) / "old")
            time.sleep(1.5)  # there before the run starts
            r = subprocess.run([sys.executable, "-m", "verfy", "run", "--watch", "--no-exec-new", "--on-ask", "allow", "--", "sh", "-c",
                                "./old; echo old=$?; cp /bin/true ./new && chmod +x ./new && ./new; echo new=$?"],
                               cwd=proj, env=env, capture_output=True, text=True, timeout=120)
            out = r.stdout + r.stderr
            self.assertIn("old=0", out)
            self.assertIn("new=126", out)
            self.assertIn("VFY-SCRIPT-006", out)


@unittest.skipUnless(appcontainer.available(), "AppContainers are a Windows feature")
class WindowsNewProgram(unittest.TestCase):
    def test_written_now_is_refused_and_the_old_one_runs(self):
        base = Path(tempfile.mkdtemp())
        try:
            ws = base / "ws"
            ws.mkdir()
            shutil.copy(Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe", ws / "old.exe")
            (ws / "probe.py").write_text(
                "import os, shutil, subprocess\n"
                "def run(p):\n    try:\n        subprocess.run([p], capture_output=True); return 'ran'\n    except OSError: return 'refused'\n"
                "print('old', run(os.path.abspath('old.exe')))\n"
                "shutil.copy(os.path.join(os.environ['SystemRoot'], 'System32', 'whoami.exe'), 'new.exe')\n"
                "print('new', run(os.path.abspath('new.exe')))\n", "utf-8")
            r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); from pathlib import Path; "
                                "from verfy import appcontainer as a; sys.exit(a.run([sys.executable, 'probe.py'], Path(sys.argv[2]), Path(sys.argv[3]), no_exec_new=True))",
                                str(ROOT / "src"), str(ws), str(base / "state")], cwd=ws, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("old ran", r.stdout)
            self.assertIn("new refused", r.stdout)
            acl = subprocess.run(["icacls", str(ws / "old.exe")], capture_output=True, text=True, errors="replace").stdout
            self.assertNotIn("S-1-15-2-", acl.replace("S-1-15-2-1)", ""))  # the grants were taken back
        finally:
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
