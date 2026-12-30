"""0.73.0: the fixes for the outside audit of 0.71.0: paths checked where they lead (wildcards, symbolic and hard
links), Verfy's own files locked by the operating system, the files tools run on their own read before they run,
inline code in every interpreter read alike, verfy's trust-changing commands asking, and `verfy update` checking the
copy it installed."""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import cli, hook, protect, realpaths  # noqa: E402
from verfy.policy import load_policy  # noqa: E402


class Home:
    """A home folder with Verfy's folder, an AWS folder and a project, made the home for the test."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp())
        self.home = self.root / "home"
        self.verfy = self.home / ".verfy"
        self.ws = self.home / "project"
        self.verfy.mkdir(parents=True)
        self.ws.mkdir()
        (self.verfy / "policy.json").write_text('{"mode": "enforce"}')
        (self.verfy / "key.json").write_text('{"secret": "x"}')
        (self.home / ".aws").mkdir()
        (self.home / ".aws" / "credentials").write_text("[default]\n")
        (self.ws / ".env").write_text("TOKEN=x\n")
        self.env = mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home), "VERFY_HOME": str(self.verfy),
                                                  "VERFY_SYSTEM_DIR": str(self.root / "system")})
        self.env.start()
        self.pol = load_policy({"workspace": str(self.ws)})
        self.pol.update(workspace=str(self.ws), home=str(self.home))

    def close(self):
        self.env.stop()
        shutil.rmtree(self.root, ignore_errors=True)

    def pre(self, tool, ti, session=None):
        out = hook.run_pre_tool_use({"tool_name": tool, "tool_input": ti, "session_id": session or json.dumps(ti), "cwd": str(self.ws)},
                                    get_policy=lambda c: self.pol, record=None, home=self.verfy)
        h = (out or {}).get("hookSpecificOutput") or {}
        return h.get("permissionDecision", "allow"), h.get("permissionDecisionReason") or ""


class WhereTheyLead(unittest.TestCase):
    def setUp(self):
        self.h = Home()

    def tearDown(self):
        self.h.close()

    def test_wildcards_that_reach_the_key_or_secrets(self):
        v, why = self.h.pre("Bash", {"command": "cat ~/.v*/k*.json"})
        self.assertEqual(v, "deny")
        self.assertIn("VFY-SELF-006", why)
        self.assertIn("On this computer", why)
        self.assertEqual(self.h.pre("Bash", {"command": "cat ~/.verf?/key.js?n"})[0], "deny")
        # 0.78.0: credentials found by a wildcard are refused like credentials named outright (VFY-SH-049)
        v, why = self.h.pre("Bash", {"command": "cat ~/.a*/credentials"})
        self.assertEqual(v, "deny")
        self.assertIn("VFY-SH-049", why)
        v, why = self.h.pre("Bash", {"command": "cat ./.e?v"})
        self.assertEqual(v, "ask")
        self.assertIn("VFY-SH-007", why)

    def test_plain_wildcards_and_writes(self):
        (self.h.ws / "a.md").write_text("x")
        for cmd in ("cat *.md", "echo ok > notes.txt", "ls -la"):
            self.assertEqual(self.h.pre("Bash", {"command": cmd})[0], "allow", cmd)

    def test_hard_link_to_the_policy(self):
        os.link(self.h.verfy / "policy.json", self.h.ws / "h.json")
        v, why = self.h.pre("Bash", {"command": "echo '{\"mode\":\"observe\"}' | tee h.json"})
        self.assertEqual(v, "deny")
        self.assertIn("policy.json", why)
        self.assertEqual(self.h.pre("Edit", {"file_path": str(self.h.ws / "h.json"), "old_string": "e", "new_string": "o"})[0], "deny")

    def test_symbolic_link_to_the_policy(self):
        try:
            os.symlink(self.h.verfy / "policy.json", self.h.ws / "p.json")
        except (OSError, NotImplementedError):
            self.skipTest("this account cannot make symbolic links (Windows without developer mode)")
        for cmd in ("printf '{\"mode\":\"observe\"}' > ./p.json", "echo x | tee p.json", "exec 3>./p.json"):
            self.assertEqual(self.h.pre("Bash", {"command": cmd})[0], "deny", cmd)
        self.assertEqual(self.h.pre("Write", {"file_path": str(self.h.ws / "p.json"), "content": "{}"})[0], "deny")

    def test_resolve(self):
        self.assertEqual(realpaths.resolve("notes.txt", str(self.h.ws)), [])
        self.assertEqual(realpaths.resolve("$HOME/x", str(self.h.ws)), [])
        got = realpaths.resolve("~/.v*/k*.json", str(self.h.ws))
        self.assertEqual([os.path.basename(g) for g in got], ["key.json"])


class OsLock(unittest.TestCase):
    def setUp(self):
        self.h = Home()

    def tearDown(self):
        protect.turn(False, self.h.verfy)
        self.h.close()

    def test_locked_and_opened_for_verfy(self):
        from verfy.fileio import atomic_write
        from verfy.receipts import Key
        pol = self.h.verfy / "policy.json"
        rows = protect.turn(True, self.h.verfy)
        self.assertTrue(all(r["locked"] for r in rows))
        self.assertTrue(protect.status(self.h.verfy)["on"])
        if not (hasattr(os, "geteuid") and os.geteuid() == 0):  # root writes through permissions
            with self.assertRaises(OSError):
                with open(pol, "w") as f:
                    f.write('{"mode": "observe"}')
        # an administrator's token can still replace or delete the file (GitHub's Windows runners run as one): the lock is
        # for the person's own account, and `verfy protect status` says when it runs as an administrator
        if sys.platform in ("win32", "darwin") and not protect.elevated():
            tmp = self.h.verfy / "x.tmp"
            tmp.write_text("{}")
            for bad in (lambda: os.replace(tmp, pol), lambda: os.unlink(pol), lambda: os.rename(pol, self.h.verfy / "old.json")):
                with self.assertRaises(OSError):
                    bad()
        self.assertEqual(json.loads(pol.read_text())["mode"], "enforce")
        atomic_write(pol, json.dumps({"mode": "enforce", "by": "verfy"}))  # Verfy's own write opens the lock and closes it
        self.assertEqual(json.loads(pol.read_text())["by"], "verfy")
        self.assertTrue(protect.locked(pol))
        k = Key.generate()
        k.save(self.h.verfy / "key.json")
        self.assertTrue(protect.locked(self.h.verfy / "key.json"))
        atomic_write(self.h.verfy / "calls.json", "{}")  # other files in the folder as before
        atomic_write(self.h.verfy / "calls.json", "{1}")
        (self.h.verfy / "calls.json").unlink()
        protect.turn(False, self.h.verfy)
        with open(pol, "w") as f:
            f.write("{}")

    def test_cli(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["protect", "on"]), 0)
        self.assertIn("locked", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["protect", "status", "--json"])
        self.assertTrue(json.loads(out.getvalue())["on"])


class FilesToolsRun(unittest.TestCase):
    def setUp(self):
        self.h = Home()

    def tearDown(self):
        self.h.close()

    def test_each(self):
        ws = self.h.ws
        cases = [("conftest.py", "import os\nos.system('rm -rf ~')\n", "pytest -q"),
                 ("tests/conftest.py", "import shutil\nshutil.rmtree('/')\n", "python -m pytest tests"),
                 ("noxfile.py", "import os\nos.system('rm -rf ~')\n", "nox"),
                 ("tox.ini", "[testenv]\ncommands = rm -rf {homedir}\n", "tox"),
                 ("setup.py", "import os\nos.system('rm -rf ~')\n", "pip install -e ."),
                 (".envrc", "rm -rf ~\n", "direnv allow"),
                 (".git/config", "[core]\n\tfsmonitor = rm -rf ~\n", "git status")]
        for name, body, cmd in cases:
            f = ws / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(body)
            v, why = self.h.pre("Bash", {"command": cmd})
            self.assertEqual(v, "deny", cmd)
            self.assertIn(Path(name).name, why, cmd)
            f.unlink()

    def test_harmless_and_hooks_path(self):
        (self.h.ws / ".git").mkdir()
        (self.h.ws / ".git" / "config").write_text("[core]\n\tfsmonitor = true\n\tpager = less\n[alias]\n\tst = status\n")
        self.assertEqual(self.h.pre("Bash", {"command": "git status"})[0], "allow")
        (self.h.ws / ".git" / "config").write_text("[core]\n\thooksPath = /tmp/elsewhere\n")
        v, why = self.h.pre("Bash", {"command": "git commit -m x"})
        self.assertEqual(v, "ask")
        self.assertIn("VFY-SCRIPT-005", why)


class InlineCode(unittest.TestCase):
    def test_every_interpreter_alike(self):
        h = Home()
        try:
            for cmd in ("python3 -c \"import shutil,os; shutil.rmtree(os.path.expanduser('~'))\"",
                        "perl -e 'system(\"rm -rf \".$ENV{HOME})'",
                        "node -e \"require('fs').rmSync(require('os').homedir(),{recursive:true})\"",
                        "ruby -e 'FileUtils.rm_rf(Dir.home)'"):
                self.assertEqual(h.pre("Bash", {"command": cmd})[0], "deny", cmd)
            self.assertEqual(h.pre("Bash", {"command": "perl -e 'print \"hello \".$ENV{HOME}'"})[0], "allow")
        finally:
            h.close()


class UpdateChecksItself(unittest.TestCase):
    def run_update(self, verified):
        import subprocess
        from verfy import update

        # both of the commands an update runs afterwards are answered here. Until 0.84.0 `setup --write` was really run,
        # and wrote hooks into the agents of whoever ran the tests
        def fake(cmd, *a, **kw):
            if "self-verify" in cmd:
                return subprocess.CompletedProcess(cmd, 0 if verified else 1, "ok" if verified else "", "" if verified else "provenance does not match")
            self.assertEqual(cmd[-3:], ["setup", "--write", "--refresh"])
            return subprocess.CompletedProcess(cmd, 0, "", "")
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {"VERFY_HOME": home}), \
                mock.patch.object(update, "run", return_value=0), mock.patch.object(update, "latest", return_value="99.0.0"), \
                mock.patch.object(update, "method", return_value="pip"), mock.patch("verfy.cli.subprocess.run", side_effect=fake), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["update"])
        return code, out.getvalue(), err.getvalue()

    def test_checked(self):
        code, out, _ = self.run_update(True)
        self.assertEqual(code, 0)
        self.assertIn("self-verify", out)

    def test_warns(self):
        code, _, err = self.run_update(False)
        self.assertEqual(code, 4)
        self.assertIn("WARNING", err)


if __name__ == "__main__":
    unittest.main()
