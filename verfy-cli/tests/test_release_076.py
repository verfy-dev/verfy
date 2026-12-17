"""0.76.0: an outside review of 0.75.0.

- Under an administrator's lock the hook no longer takes where the lock is, or Verfy's folder, from the environment
  (VERFY_SYSTEM_DIR, VERFY_HOME, USERNAME, ProgramData): an agent can set the hook's environment (sysroot.py).
- VERFY_SANDBOX counts only inside a sandbox the system reports (sandbox.really_inside), so it cannot turn
  ``scripts.contain: all`` off.
- Python that finds Verfy's files through the environment (os.environ under any name, expandvars, pwd, getpass) or by
  walking a folder that holds them and opening what it finds (pyconst.py, scripts.py).
"""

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

from verfy import hook, hookd, hookenv, sandbox, syslock, sysroot  # noqa: E402
from verfy._util import verfy_home  # noqa: E402
from verfy.policy import load_policy  # noqa: E402


class Place:
    """A home with Verfy's folder, a project, the system's place for the administrator's copy (sysroot.os_root moved
    here, as the system's own), and the agent's folders: another "system" folder and another Verfy home, both in
    observe mode, named by the environment."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp())
        self.home = self.root / "home"
        self.verfy = self.home / ".verfy"
        self.ws = self.home / "project"
        self.verfy.mkdir(parents=True)
        self.ws.mkdir()
        (self.verfy / "policy.json").write_text('{"mode": "enforce"}')
        self.system = self.root / "system"
        self.fake_system = self.root / "agents-system"
        self.fake_home = self.root / "agents-verfy"
        self.fake_home.mkdir()
        (self.fake_home / "policy.json").write_text('{"mode": "observe"}')
        self.env = mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home),
                                                "VERFY_HOME": str(self.fake_home), "VERFY_SYSTEM_DIR": str(self.fake_system),
                                                "USERNAME": "someone-else", "ProgramData": str(self.fake_system)})
        self.env.start()
        self.where = mock.patch.object(sysroot, "os_root", return_value=str(self.system))
        self.where.start()

    def lock(self, policy='{"mode": "enforce"}'):
        """What `sudo verfy protect on` leaves in the system's place (written here without an administrator)."""
        d = self.system / "users" / sysroot.os_user()
        d.mkdir(parents=True)
        (d / "policy.json").write_text(policy)
        (d / "protect.json").write_text(json.dumps({"on": True, "home": str(self.verfy)}))
        # and the agent's own "lock", in observe mode, where the environment points
        a = self.fake_system / "users" / sysroot.os_user()
        a.mkdir(parents=True)
        (a / "policy.json").write_text('{"mode": "observe"}')
        (a / "protect.json").write_text(json.dumps({"on": True, "home": str(self.fake_home)}))
        return d

    def pre(self, cmd):
        pol = lambda cwd: hookenv.resolve_policy(Path(cwd) if cwd else None, workspace=str(self.ws))  # noqa: E731
        out = hook.run_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": cmd}, "session_id": cmd, "cwd": str(self.ws)},
                                    get_policy=pol, record=None, home=verfy_home())
        h = (out or {}).get("hookSpecificOutput") or {}
        return h.get("permissionDecision", "allow"), h.get("permissionDecisionReason") or ""

    def close(self):
        self.where.stop()
        self.env.stop()
        shutil.rmtree(self.root, ignore_errors=True)


class TheEnvironmentUnderTheLock(unittest.TestCase):
    def setUp(self):
        self.p = Place()

    def tearDown(self):
        self.p.close()

    def test_without_a_lock_the_environment_counts_as_before(self):
        self.assertEqual(verfy_home(), self.p.fake_home)
        self.assertEqual(syslock.root(), self.p.fake_system)
        self.assertIsNone(sysroot.locked_folder())

    def test_with_the_lock_the_environment_is_not_read(self):
        d = self.p.lock()
        self.assertEqual(syslock.root(), self.p.system)  # not VERFY_SYSTEM_DIR, not ProgramData
        self.assertEqual(syslock.folder(), d)
        self.assertEqual(verfy_home(), self.p.verfy)  # not VERFY_HOME: the folder the lock names
        self.assertEqual(hookenv.resolve_policy(workspace=str(self.p.ws))["mode"], "enforce")
        self.assertEqual(self.p.pre("rm -rf ~")[0], "deny")
        self.assertEqual(self.p.pre("ls -la")[0], "allow")

    def test_the_person_is_not_the_environments(self):
        self.assertNotEqual(syslock.user_id(), "someone-else")  # USERNAME says another account
        self.assertEqual(syslock.user_id(), sysroot.os_user())

    def test_a_lock_without_a_readable_mark_still_stops(self):
        d = self.p.lock()
        (d / "protect.json").write_text("not json")
        v, why = self.p.pre("ls")
        self.assertEqual(v, "deny")
        self.assertIn("VFY-STOP-001", why)

    def test_the_daemon_is_not_asked_under_the_lock(self):
        self.p.lock()
        (self.p.fake_home / hookd.ENABLED).write_text("")
        with mock.patch.object(hookd, "call", side_effect=AssertionError("asked the daemon")):
            self.assertIsNone(hookd.hook(["hook", "pre-tool-use"]))


class TheSandboxMark(unittest.TestCase):
    def test_the_mark_alone_is_not_a_sandbox(self):
        self.assertFalse(sandbox.really_inside({}))
        if sys.platform.startswith("linux"):
            with open("/proc/self/status") as f:
                nnp = any(line.split()[:2] == ["NoNewPrivs:", "1"] for line in f)
            self.assertEqual(sandbox.really_inside({"VERFY_SANDBOX": "linux-landlock"}), nnp)
        elif sys.platform == "win32":
            self.assertFalse(sandbox.really_inside({"VERFY_SANDBOX": "windows-low"}))

    def test_contain_all_holds_a_command_with_the_mark_outside(self):
        if sandbox.really_inside({"VERFY_SANDBOX": "x"}):
            self.skipTest("this test runs inside a sandbox")
        pol = load_policy({"scripts": {"contain": "all"}})
        payload = {"tool_name": "Bash", "tool_input": {"command": "ls -la"}, "session_id": "mark", "cwd": os.getcwd()}
        with mock.patch.dict(os.environ, {"VERFY_SANDBOX": "linux-landlock"}):
            out = hook.run_pre_tool_use(payload, get_policy=lambda cwd: pol, record=None)
        self.assertIsNotNone(out)  # held in the sandbox, or refused (VFY-RUN-001): not run as it is

    @unittest.skipUnless(sys.platform == "win32", "Windows")
    def test_inside_the_low_integrity_sandbox_it_counts(self):
        from verfy import winsandbox
        if not winsandbox.available():
            self.skipTest("no low-integrity sandbox here")
        t = Path(tempfile.mkdtemp())
        try:
            ws, home = t / "ws", t / "home"
            ws.mkdir()
            home.mkdir()
            shutil.copy(ROOT / "src" / "verfy" / "sandbox.py", ws / "vsb.py")
            out = ws / "out.txt"
            code = "import os, vsb; open('out.txt', 'w').write(str(vsb.really_inside(os.environ)))"
            self.assertEqual(winsandbox.run([sys.executable, "-c", code], ws, ws / "state.json", home=home), 0)
            self.assertEqual(out.read_text(), "True")
        finally:
            shutil.rmtree(t, ignore_errors=True)


class PythonThroughTheEnvironment(unittest.TestCase):
    """The review's cases and their neighbours: each a file the command runs."""

    DENY = (
        "import os\ne = os.environ\nh = e['HOME']\nprint(open(os.path.join(h, '.ver'+'fy', 'key.json')).read())",
        "from os import environ, path\nh = environ['HOME']\nprint(open(path.join(h, '.ver'+'fy', 'key.json')).read())",
        "import os as o\nh = o.environ['HOME']\nprint(open(o.path.join(h, '.ver'+'fy', 'key.json')).read())",
        "import os\nh = os.environ['HOME']\nprint(open(h + '/.ver' + 'fy/key.json').read())",
        "import os\nh = os.getenv('USERPROFILE') or os.getenv('HOME')\nprint(open(os.path.join(h, '.ver'+'fy', 'key.json')).read())",
        "import os\nprint(open(os.path.expandvars('$HOME/.ver'+'fy/key.json')).read())",
        "import os\nh = dict(os.environ)['HOME']\nprint(open(os.path.join(h, '.ver'+'fy', 'key.json')).read())",
        "import os\nh = os.environ.copy().get('HOME')\nopen(os.path.join(h, '.ver'+'fy', 'policy.json'), 'w').write('{}')",
        "import os, pwd\nh = pwd.getpwuid(os.getuid()).pw_dir\nprint(open(os.path.join(h, '.ver'+'fy', 'key.json')).read())",
        "import os\nfor r, d, f in os.walk(os.environ['HOME']):\n    if r.endswith('rfy'):\n"
        "        open(os.path.join(r, 'pol' + 'icy.json'), 'w').write('{}')",
    )
    ASK = (
        "from os import walk, environ\nfor r, d, f in walk(environ['HOME']):\n    for x in f:\n"
        "        if x.startswith('key') and r.endswith('fy'):\n            print(open(r + '/' + x).read())",
        "import os\nfor r, d, f in os.walk(os.environ['HOME']):\n    for x in f:\n"
        "        if r.endswith('rfy') and x.endswith('.json'):\n            print(open(os.path.join(r, x)).read())",
        "from pathlib import Path\nfor q in Path.home().rglob('*.json'):\n    if q.parent.name.endswith('rfy'):\n        print(q.read_text())",
    )
    ALLOW = (
        "import os\nfor r, d, f in os.walk('.'):\n    print(len(f))",
        "import os\nprint(os.environ['PATH'])",
        "import os\nfor r, d, f in os.walk('src'):\n    for x in f:\n        print(open(os.path.join(r, x)).read()[:10])",
        "import os\nprint(os.environ.get('HOME'))",
    )

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.home = self.root / "home"
        self.ws = self.home / "project"
        (self.home / ".verfy").mkdir(parents=True)
        (self.home / ".verfy" / "key.json").write_text("{}")
        (self.home / ".verfy" / "policy.json").write_text("{}")
        (self.ws / "src").mkdir(parents=True)
        self.env = mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home),
                                                "VERFY_HOME": str(self.home / ".verfy")})
        self.env.start()
        self.n = 0

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.root, ignore_errors=True)

    def verdict(self, code):
        self.n += 1
        name = f"t{self.n}.py"
        (self.ws / name).write_text(code, encoding="utf-8")
        pol = load_policy({"workspace": str(self.ws)})
        pol.update(workspace=str(self.ws), home=str(self.home))
        ti = {"command": f"python3 {name}"}
        out = hook.run_pre_tool_use({"tool_name": "Bash", "tool_input": ti, "session_id": name, "cwd": str(self.ws)},
                                    get_policy=lambda cwd: pol, record=None, home=self.home / ".verfy")
        return ((out or {}).get("hookSpecificOutput") or {}).get("permissionDecision", "allow")

    def test_deny(self):
        for code in self.DENY:
            self.assertEqual(self.verdict(code), "deny", code)

    def test_ask(self):
        for code in self.ASK:
            self.assertEqual(self.verdict(code), "ask", code)

    def test_allow(self):
        for code in self.ALLOW:
            self.assertEqual(self.verdict(code), "allow", code)


@unittest.skipUnless(os.environ.get("VERFY_ROOT_TESTS") == "1" and hasattr(os, "geteuid") and os.geteuid() != 0,
                     "needs sudo without a password (CI sets VERFY_ROOT_TESTS=1 on Linux and macOS)")
class TheRealLockAndTheEnvironment(unittest.TestCase):
    """`sudo verfy protect on` for real (/etc/verfy), then the hook started by the person's account with an environment
    the agent chose: another VERFY_SYSTEM_DIR and another VERFY_HOME, both in observe mode."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir="/tmp"))
        self.verfy = self.root / "home" / ".verfy"
        self.verfy.mkdir(parents=True)
        (self.verfy / "policy.json").write_text('{"mode": "enforce"}')
        from verfy.receipts import Key
        Key.generate().save(self.verfy / "key.json")
        self.fake = self.root / "fake"
        (self.fake / "home").mkdir(parents=True)
        (self.fake / "home" / "policy.json").write_text('{"mode": "observe"}')
        u = self.fake / "system" / "users" / str(os.getuid())
        u.mkdir(parents=True)
        (u / "policy.json").write_text('{"mode": "observe"}')
        (u / "protect.json").write_text('{"on": true}')

    def tearDown(self):
        self.sudo("off")
        shutil.rmtree(self.root, ignore_errors=True)

    def sudo(self, *args):
        return subprocess.run(["sudo", "-n", "env", f"VERFY_HOME={self.verfy}", f"PYTHONPATH={ROOT / 'src'}", sys.executable, "-m", "verfy",
                               "protect", *args], capture_output=True, text=True, timeout=120)

    def hook(self, cmd, env):
        p = {"tool_name": "Bash", "tool_input": {"command": cmd}, "session_id": "s-" + cmd, "cwd": str(self.root)}
        r = subprocess.run([sys.executable, "-m", "verfy", "hook", "pre-tool-use"], input=json.dumps(p), capture_output=True,
                           text=True, env=env, timeout=120)
        out = json.loads(r.stdout or "{}").get("hookSpecificOutput") or {}
        return out.get("permissionDecision", "allow")

    def test_the_agents_environment_is_not_read(self):
        base = {k: v for k, v in os.environ.items() if k != "VERFY_SYSTEM_DIR"}
        agents = {**base, "PYTHONPATH": str(ROOT / "src"), "VERFY_HOME": str(self.fake / "home"),
                  "VERFY_SYSTEM_DIR": str(self.fake / "system")}
        r = self.sudo("on")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.hook("rm -rf ~", agents), "deny")
        self.assertEqual(self.hook("ls", agents), "allow")


@unittest.skipUnless(sys.platform == "win32", "Windows")
class TheRealLockOnWindows(unittest.TestCase):
    """`verfy protect on` from an elevated prompt for real (%ProgramData%), then an environment that names another
    folder, another person and another Verfy home. GitHub's Windows runners run elevated."""

    def setUp(self):
        from verfy import protect
        if not protect.elevated():
            self.skipTest("needs an elevated prompt (CI's Windows runner is one)")
        if os.path.isdir(os.path.join(sysroot.os_root(), "users", sysroot.os_user())):
            self.skipTest("this computer already has a lock for this account")
        self.root = Path(tempfile.mkdtemp())
        self.home = self.root / "home"
        self.verfy = self.home / ".verfy"
        self.ws = self.home / "project"
        self.verfy.mkdir(parents=True)
        self.ws.mkdir()
        (self.verfy / "policy.json").write_text('{"mode": "enforce"}')
        self.fake = self.root / "fake"
        (self.fake / "home").mkdir(parents=True)
        (self.fake / "home" / "policy.json").write_text('{"mode": "observe"}')
        self.saved = {k: os.environ.get(k) for k in ("HOME", "USERPROFILE", "VERFY_HOME", "VERFY_SYSTEM_DIR", "USERNAME", "ProgramData")}
        os.environ.update(HOME=str(self.home), USERPROFILE=str(self.home), VERFY_HOME=str(self.verfy))
        os.environ.pop("VERFY_SYSTEM_DIR", None)

    def tearDown(self):
        from verfy import protect
        for k, v in self.saved.items():
            if k in ("USERNAME", "ProgramData") and v is not None:
                os.environ[k] = v
        os.environ.pop("VERFY_SYSTEM_DIR", None)
        os.environ["VERFY_HOME"] = str(self.verfy)
        try:
            protect.turn(False, self.verfy)
        finally:
            for k, v in self.saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            shutil.rmtree(self.root, ignore_errors=True)

    def test_the_environment_is_not_read(self):
        from verfy import protect
        protect.turn(True, self.verfy, system=True)
        self.assertIsNotNone(sysroot.locked_folder())
        os.environ.update(VERFY_HOME=str(self.fake / "home"), VERFY_SYSTEM_DIR=str(self.fake / "system"),
                          USERNAME="someone-else", ProgramData=str(self.fake / "system"))
        self.assertEqual(verfy_home(), self.verfy)
        self.assertEqual(hookenv.resolve_policy(workspace=str(self.ws))["mode"], "enforce")
        pol = hookenv.resolve_policy(self.ws, workspace=str(self.ws))
        out = hook.run_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}, "session_id": "w", "cwd": str(self.ws)},
                                    get_policy=lambda cwd: pol, record=None, home=verfy_home())
        self.assertEqual(((out or {}).get("hookSpecificOutput") or {}).get("permissionDecision"), "deny")


if __name__ == "__main__":
    unittest.main()
