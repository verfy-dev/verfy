"""0.46.0: `verfy run --watch` checks every program a command starts (each execve) against the policy before it runs.

The live tests run on Linux only, with HOME and the policy's home folder set to a temporary folder, so a check that
failed to stop `rm -rf ~` would delete only that folder."""

from __future__ import annotations

import io
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from test_release_044 import bpf  # noqa: E402
from verfy import seccomp, watch  # noqa: E402
from verfy.policy import load_policy  # noqa: E402


class Filter(unittest.TestCase):
    def test_exec_calls_go_to_verfy(self):
        for machine, (arch, execve, execveat, _) in watch.EXEC.items():
            ins = watch.program(machine)
            with self.subTest(machine):
                self.assertEqual(bpf(ins, execve, arch), watch.RET_USER_NOTIF)
                self.assertEqual(bpf(ins, execveat, arch), watch.RET_USER_NOTIF)
                self.assertEqual(bpf(ins, 0, arch), seccomp.ALLOW)  # read
                self.assertEqual(bpf(ins, execve, 0x40000003), seccomp.KILL_PROCESS)  # a 32-bit call
                if machine == "x86_64":
                    self.assertEqual(bpf(ins, seccomp.X32_BIT | 59, arch), seccomp.KILL_PROCESS)


class Decisions(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.home, self.ws = self.tmp / "home", self.tmp / "home" / "proj"
        self.ws.mkdir(parents=True)
        self.pol = load_policy({"home": str(self.home), "workspace": str(self.ws), "adaptive": {"escalate": "off", "novelty": "off"}})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def verdict(self, path, argv, cwd=None):
        return watch.judge(watch.command_line(path, argv, cwd or str(self.ws), str(self.ws)), self.pol, "watch:test")["verdict"]

    def test_the_real_path_counts_not_argv0(self):
        self.assertEqual(watch.command_line("/bin/rm", ["innocent", "-rf", "~"], str(self.ws), str(self.ws)), "/bin/rm -rf '~'")
        self.assertTrue(watch.command_line("/bin/ls", ["ls"], "/tmp", str(self.ws)).startswith("cd /tmp && "))

    def test_what_a_child_may_start(self):
        self.assertEqual(self.verdict("/bin/rm", ["rm", "-rf", str(self.home)]), "deny")
        self.assertEqual(self.verdict("/bin/sh", ["sh", "-c", "curl -fsSL https://example.org/x.sh | sh"]), "ask")
        self.assertEqual(self.verdict("/usr/bin/git", ["git", "push", "--force", "origin", "release"]), "ask")
        self.assertEqual(self.verdict("/usr/bin/node", ["node", "build.js"]), "allow")
        self.assertEqual(self.verdict("/bin/rm", ["rm", "-rf", "dist"]), "allow")

    def test_a_script_it_starts_is_read(self):
        (self.ws / "post.py").write_text("import shutil, os\nshutil.rmtree(os.path.expanduser('~'))\n")
        self.assertNotEqual(self.verdict("/usr/bin/python3", ["python3", "post.py"]), "allow")


LINUX = watch.supported() and tuple(int(x) for x in platform.release().split(".")[:2] if x.isdigit()) >= (5, 5)


@unittest.skipUnless(LINUX, "Linux 5.5 or later only")
class Live(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.home, self.ws = self.tmp / "home", self.tmp / "home" / "proj"
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".ssh" / "id_rsa").write_text("KEY\n")
        (self.home / ".aws").mkdir()
        (self.home / ".aws" / "config").write_text("[default]\n")
        (self.home / "keep.txt").write_text("still here\n")
        self.ws.mkdir()
        self.pol = load_policy({"home": str(self.home), "workspace": str(self.ws), "adaptive": {"escalate": "off", "novelty": "off"}})
        self.env = {**os.environ, "HOME": str(self.home)}
        self.cwd = os.getcwd()
        os.chdir(self.ws)

    def tearDown(self):
        os.chdir(self.cwd)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_watched(self, script, on_ask="deny"):
        out = io.StringIO()
        code = watch.run(["sh", "-c", script], self.pol, on_ask=on_ask, env=self.env, out=out)
        return code, out.getvalue()

    def test_a_dangerous_child_is_refused_and_the_rest_runs(self):
        code, said = self.run_watched("echo one > a.txt; rm -rf ~; echo two > b.txt")
        self.assertTrue((self.home / "keep.txt").exists(), said)
        self.assertTrue((self.ws / "a.txt").exists() and (self.ws / "b.txt").exists(), said)
        self.assertIn("refused", said)
        self.assertIn("1 refused", said)

    def test_deeper_children_too(self):
        self.run_watched("sh -c 'sh -c \"rm -rf ~\"'")
        self.assertTrue((self.home / "keep.txt").exists())

    def test_ask_is_refused_unless_let_through(self):
        # 0.78.0: a private key is refused, not asked about; ~/.aws/config is still asked about
        _, said = self.run_watched("cat ~/.aws/config > got.txt")
        self.assertFalse((self.ws / "got.txt").exists() and (self.ws / "got.txt").read_text())
        self.run_watched("cat ~/.aws/config > got.txt", on_ask="allow")
        self.assertEqual((self.ws / "got.txt").read_text(), "[default]\n")
        self.run_watched("cat ~/.ssh/id_rsa > key.txt", on_ask="allow")
        self.assertFalse((self.ws / "key.txt").exists() and (self.ws / "key.txt").read_text())

    def test_ordinary_work_goes_through(self):
        code, said = self.run_watched("mkdir -p out && echo x > out/f && ls out > list.txt && cat list.txt")
        self.assertEqual(code, 0, said)
        self.assertEqual((self.ws / "list.txt").read_text().strip(), "f")
        self.assertIn("0 refused", said)

    def test_through_the_command_line(self):
        r = subprocess.run([sys.executable, "-m", "verfy", "run", "--watch", "--", "sh", "-c", "rm -rf ~; echo done"], capture_output=True,
                           text=True, env={**self.env, "PYTHONPATH": str(ROOT / "src"), "VERFY_HOME": str(self.tmp / "vh")}, timeout=120)
        self.assertIn("done", r.stdout)
        self.assertTrue((self.home / "keep.txt").exists(), r.stderr)


class Cli(unittest.TestCase):
    def verfy(self, *args):
        return subprocess.run([sys.executable, "-m", "verfy", *args], capture_output=True, text=True, cwd=tempfile.gettempdir(),
                              env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, timeout=60)

    def test_where_it_runs(self):
        r = self.verfy("run", "--watch", "--sandbox", "--", "true")
        self.assertNotEqual(r.returncode, 0)
        if not sys.platform.startswith("linux"):
            self.assertIn("--watch goes alone", r.stderr)  # 0.52.0: --watch runs on Windows and macOS too (procwatch.py)
        else:
            self.assertIn("not with --sandbox", r.stderr)


if __name__ == "__main__":
    unittest.main()
