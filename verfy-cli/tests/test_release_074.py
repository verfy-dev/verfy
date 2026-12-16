"""0.74.0: the lock only an administrator can take off (`sudo verfy protect on`: Linux's immutable flag, macOS's
system-immutable flag), and the replay of the outside audit for an auditor (scripts/reaudit.py)."""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import cli, protect  # noqa: E402
from verfy.fileio import atomic_write  # noqa: E402


class Folder:
    def __init__(self):
        self.root = Path(tempfile.mkdtemp())
        self.verfy = self.root / ".verfy"
        self.verfy.mkdir()
        (self.verfy / "policy.json").write_text('{"mode": "enforce"}')
        (self.verfy / "key.json").write_text('{"secret": "FAKE-TEST-KEY"}')
        self.env = mock.patch.dict(os.environ, {"VERFY_HOME": str(self.verfy), "VERFY_SYSTEM_DIR": str(self.root / "system")})
        self.env.start()

    def close(self):
        self.env.stop()
        shutil.rmtree(self.root, ignore_errors=True)


class AdministratorLockRules(unittest.TestCase):
    """What Verfy does when the administrator's lock is on, with the flag itself mocked: runs everywhere."""

    def setUp(self):
        self.f = Folder()

    def tearDown(self):
        self.f.close()

    def test_verfy_says_to_ask_an_administrator(self):
        pol = self.f.verfy / "policy.json"
        (self.f.verfy / protect.STATE).write_text('{"on": true}')
        with mock.patch.object(protect, "admin_locked", return_value=True), mock.patch.object(protect, "elevated", return_value=False):
            with self.assertRaises(PermissionError) as e:
                atomic_write(pol, '{"mode": "observe"}')
            self.assertIn("sudo verfy protect off", str(e.exception))
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["protect", "off"]), 1)
            self.assertIn("sudo verfy protect off", err.getvalue())
        self.assertEqual(json.loads(pol.read_text())["mode"], "enforce")

    def test_status_says_administrator_only(self):
        st = {"on": True, "elevated": False, "platform": "linux",
              "files": [{"file": "/h/.verfy/policy.json", "locked": True, "admin": True}]}
        out = io.StringIO()
        with mock.patch.object(protect, "status", return_value=st), contextlib.redirect_stdout(out):
            cli.main(["protect", "status"])
        self.assertIn("administrator only", out.getvalue())
        self.assertIn("Only an administrator can change these files", out.getvalue())

    @unittest.skipUnless(hasattr(os, "geteuid"), "sudo is a Linux and macOS thing")
    def test_sudo_uses_the_persons_folder(self):
        import pwd
        me = pwd.getpwuid(os.getuid())
        env = {k: v for k, v in os.environ.items() if k != "VERFY_HOME"}
        env.update(SUDO_USER=me.pw_name, SUDO_UID=str(me.pw_uid), SUDO_GID=str(me.pw_gid), HOME="/root")
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(os, "geteuid", return_value=0):
            self.assertEqual(protect.sudo_home(), Path(me.pw_dir) / ".verfy")
        with mock.patch.dict(os.environ, {**env, "VERFY_HOME": "/x"}, clear=True), mock.patch.object(os, "geteuid", return_value=0):
            self.assertIsNone(protect.sudo_home())
        self.assertIsNone(protect.sudo_home())  # not root


@unittest.skipUnless(os.environ.get("VERFY_ROOT_TESTS") == "1" and hasattr(os, "geteuid") and os.geteuid() != 0,
                     "needs sudo without a password (CI sets VERFY_ROOT_TESTS=1 on Linux and macOS)")
class AdministratorLock(unittest.TestCase):
    """The real flag: set with sudo, then everything the person's own account tries fails."""

    def setUp(self):
        self.f = Folder()
        self.pol = self.f.verfy / "policy.json"

    def tearDown(self):
        self.sudo("off")
        self.f.close()

    def sudo(self, action):
        return subprocess.run(["sudo", "-n", "env", f"VERFY_HOME={self.f.verfy}", f"VERFY_SYSTEM_DIR={os.environ['VERFY_SYSTEM_DIR']}",
                               f"PYTHONPATH={ROOT / 'src'}",
                               sys.executable, "-m", "verfy", "protect", action], capture_output=True, text=True, timeout=60)

    def test_only_an_administrator_takes_it_off(self):
        r = self.sudo("on")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        if not protect.admin_locked(self.pol):
            self.skipTest(f"this file system has no immutable flag: {r.stdout}")
        self.assertIn("administrator only", r.stdout)
        self.assertEqual(self.f.verfy.joinpath(protect.STATE).stat().st_uid, os.getuid())  # the state file stays the person's
        tmp = self.f.verfy / "x.tmp"
        tmp.write_text("{}")
        attempts = {"write": lambda: self.pol.write_text("{}"), "replace": lambda: os.replace(tmp, self.pol),
                    "delete": lambda: os.unlink(self.pol), "rename": lambda: os.rename(self.pol, self.f.verfy / "old.json"),
                    "chmod": lambda: os.chmod(self.pol, 0o644), "clear the flag": lambda: protect._admin_lock(self.pol, False) or (_ for _ in ()).throw(OSError())}
        if sys.platform == "darwin":
            attempts["chflags"] = lambda: os.chflags(self.pol, 0)
        for what, fn in attempts.items():
            with self.assertRaises(OSError, msg=what):
                fn()
        self.assertEqual(json.loads(self.pol.read_text())["mode"], "enforce")
        with self.assertRaises(PermissionError):
            atomic_write(self.pol, '{"mode": "observe"}')  # Verfy's own write as the person: refused, and says why
        self.assertEqual(subprocess.run([sys.executable, "-m", "verfy", "protect", "off"], capture_output=True,
                                        env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, timeout=60).returncode, 1)
        r = self.sudo("off")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(protect.admin_locked(self.pol))
        self.pol.write_text('{"mode": "enforce", "after": true}')  # the person's own again


class ReauditScript(unittest.TestCase):
    """scripts/reaudit.py, the replay of the outside audit for an auditor: every finding holds on this system."""

    def test_every_finding_holds(self):
        path = ROOT.parent / "scripts" / "reaudit.py"
        if not path.exists():
            self.skipTest("the script is in the repository, not in the package")
        spec = importlib.util.spec_from_file_location("reaudit", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = mod.main(["--json", "--try", "cat ~/.verfy/key.json"])
        got = json.loads(out.getvalue())
        self.assertEqual(code, 0, [c for c in got["cases"] if not c["ok"]])
        self.assertGreaterEqual(got["held"], 25)
        self.assertEqual([c["got"] for c in got["cases"] if c["finding"] == "yours"], ["deny"])


if __name__ == "__main__":
    unittest.main()
