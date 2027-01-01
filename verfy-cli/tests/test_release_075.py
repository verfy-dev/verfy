"""0.75.0: the administrator's copy of the policy outside the home (syslock.py: a renamed ~/.verfy changes nothing, a
missing copy stops everything), Verfy's signer holding the key under another account (signerd.py, RemoteKey), and the
paths a command builds while it runs (VFY-SH-047)."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import ed25519, hook, hookenv, signerd, syslock  # noqa: E402
from verfy.receipts import Key, RemoteKey, SignerError  # noqa: E402


class Home:
    def __init__(self):
        self.root = Path(tempfile.mkdtemp())
        self.home = self.root / "home"
        self.verfy = self.home / ".verfy"
        self.ws = self.home / "project"
        self.verfy.mkdir(parents=True)
        self.ws.mkdir()
        (self.verfy / "policy.json").write_text('{"mode": "enforce"}')
        self.env = mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home), "VERFY_HOME": str(self.verfy),
                                                "VERFY_SYSTEM_DIR": str(self.root / "system")})
        self.env.start()

    def system_copy(self, policy='{"mode": "enforce"}'):
        """What `sudo verfy protect on` writes, written here without an administrator (the hook's side is what is tested)."""
        d = syslock.folder()
        d.mkdir(parents=True)
        (d / "policy.json").write_text(policy)
        (d / "protect.json").write_text('{"on": true}')
        return d

    def pre(self, cmd):
        pol = lambda cwd: hookenv.resolve_policy(Path(cwd) if cwd else None, workspace=str(self.ws))  # noqa: E731
        out = hook.run_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": cmd}, "session_id": cmd, "cwd": str(self.ws)},
                                    get_policy=pol, record=None, home=self.verfy)
        h = (out or {}).get("hookSpecificOutput") or {}
        return h.get("permissionDecision", "allow"), h.get("permissionDecisionReason") or ""

    def close(self):
        self.env.stop()
        shutil.rmtree(self.root, ignore_errors=True)


class AdministratorsCopy(unittest.TestCase):
    def setUp(self):
        self.h = Home()

    def tearDown(self):
        self.h.close()

    def test_a_renamed_folder_changes_nothing(self):
        self.h.system_copy()
        # the attack of the review of 0.74.0: the folder renamed, a new one made, observe mode written there
        os.rename(self.h.verfy, self.h.home / ".verfy-old")
        self.h.verfy.mkdir()
        (self.h.verfy / "policy.json").write_text('{"mode": "observe"}')
        self.assertEqual(hookenv.resolve_policy(workspace=str(self.h.ws))["mode"], "enforce")
        self.assertEqual(self.h.pre("rm -rf ~")[0], "deny")
        self.assertEqual(self.h.pre("ls -la")[0], "allow")

    def test_without_it_the_home_decides_as_before(self):
        (self.h.verfy / "policy.json").write_text('{"mode": "observe"}')
        from verfy import policyseal
        policyseal.seal([self.h.verfy / "policy.json"], self.h.verfy, first_key=True)  # 0.80.0: as `verfy policy` writes it
        self.assertEqual(hookenv.resolve_policy(workspace=str(self.h.ws))["mode"], "observe")

    def test_a_missing_copy_stops_everything(self):
        d = self.h.system_copy()
        (d / "policy.json").unlink()
        v, why = self.h.pre("ls")
        self.assertEqual(v, "deny")
        self.assertIn("VFY-STOP-001", why)
        self.assertIn("sudo verfy protect on", why)
        (d / "protect.json").write_text("not json")
        (d / "policy.json").write_text('{"mode": "enforce"}')
        self.assertEqual(self.h.pre("ls")[0], "deny")  # a mark that cannot be read counts as on and broken

    def test_a_project_file_only_tightens(self):
        self.h.system_copy()
        (self.h.ws / "verfy.policy.json").write_text('{"mode": "observe"}')
        self.assertEqual(hookenv.resolve_policy(self.h.ws, workspace=str(self.h.ws))["mode"], "enforce")

    def test_turning_off_needs_an_administrator(self):
        from verfy import protect
        self.h.system_copy()
        with mock.patch.object(protect, "elevated", return_value=False):
            with self.assertRaises(PermissionError):
                protect.turn(False, self.h.verfy)


@unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets")
class Signer(unittest.TestCase):
    """RemoteKey against signerd's request handler on a socket of the test's own (no administrator needed for this part)."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir="/tmp"))
        self.pair = Key.generate()
        self.path = str(self.dir / "s.sock")
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(4)
        self.stop = False

        def loop(seed=self.pair.secret, public=self.pair.public):
            while not self.stop:
                try:
                    c, _ = self.srv.accept()
                except OSError:
                    return
                signerd.handle(c, seed, public)
        threading.Thread(target=loop, daemon=True).start()

    def tearDown(self):
        self.stop = True
        self.srv.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def public_file(self, pair=None, sock=None):
        """The key file `sudo verfy protect on --signer` leaves in the home: the saved key without its secret half."""
        full = self.dir / "full.json"
        (pair or self.pair).save(full)
        d = {k: v for k, v in json.loads(full.read_text()).items() if k != "secret"}
        full.unlink()
        d["signer"] = {"socket": sock or self.path}
        p = self.dir / "key.json"
        p.write_text(json.dumps(d))
        return p

    def test_signs_without_the_secret(self):
        k = Key.load(self.public_file())
        self.assertIsInstance(k, RemoteKey)
        self.assertNotIn("secret", json.loads((self.dir / "key.json").read_text()))
        sig = k.sign(b"a receipt")
        self.assertTrue(ed25519.verify(self.pair.public, b"a receipt", sig))
        self.assertEqual(k.hash_salt(), self.pair.salt)

    def test_a_ledger_signed_by_the_signer_verifies(self):
        from verfy.receipts import Ledger, verify_ledger
        led = Ledger(self.dir / "ledger.jsonl", Key.load(self.public_file()))
        led.append(agent="t", session="s", action={"tool": "Bash", "arguments": {"command": "ls"}},
                   decision={"verdict": "allow", "kind": "shell", "findings": []}, outcome={"status": "ok"},
                   policy_sha256="sha256:" + "0" * 64)
        rows = [json.loads(x) for x in (self.dir / "ledger.jsonl").read_text().splitlines()]
        self.assertTrue(verify_ledger(rows, self.pair.public)["ok"])

    def test_another_key_or_no_signer_is_an_error(self):
        other = Key.generate()
        with self.assertRaises(SignerError):
            Key.load(self.public_file(other)).sign(b"x")  # the signer holds another key than key.json names
        with self.assertRaises(SignerError):  # no signer listening there
            Key.load(self.public_file(sock=str(self.dir / "none.sock"))).sign(b"x")


@unittest.skipUnless(os.environ.get("VERFY_ROOT_TESTS") == "1" and hasattr(os, "geteuid") and os.geteuid() != 0,
                     "needs sudo without a password (CI sets VERFY_ROOT_TESTS=1 on Linux and macOS)")
class SignerAsAdministrator(unittest.TestCase):
    """The real thing: `sudo verfy protect on --signer`, then the person's own account."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir="/tmp"))
        self.verfy = self.root / "home" / ".verfy"
        self.verfy.mkdir(parents=True)
        (self.verfy / "policy.json").write_text('{"mode": "enforce"}')
        Key.generate().save(self.verfy / "key.json")
        self.env = {**os.environ, "VERFY_HOME": str(self.verfy), "PYTHONPATH": str(ROOT / "src")}
        self.env.pop("VERFY_SYSTEM_DIR", None)

    def tearDown(self):
        self.sudo("off")
        shutil.rmtree(self.root, ignore_errors=True)

    def sudo(self, *args):
        return subprocess.run(["sudo", "-n", "env", f"VERFY_HOME={self.verfy}", f"PYTHONPATH={ROOT / 'src'}", sys.executable, "-m", "verfy",
                               "protect", *args], capture_output=True, text=True, timeout=120)

    def hook(self, cmd):
        p = {"tool_name": "Bash", "tool_input": {"command": cmd}, "session_id": "s", "cwd": str(self.root)}
        r = subprocess.run([sys.executable, "-m", "verfy", "hook", "pre-tool-use"], input=json.dumps(p), capture_output=True,
                           text=True, env=self.env, timeout=120)
        out = json.loads(r.stdout or "{}").get("hookSpecificOutput") or {}
        return out.get("permissionDecision", "allow")

    def test_the_key_leaves_the_home_and_still_signs(self):
        public = json.loads((self.verfy / "key.json").read_text())["public"]
        r = self.sudo("on", "--signer")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Signer: running", r.stdout)
        home_key = json.loads((self.verfy / "key.json").read_text())
        self.assertNotIn("secret", home_key)
        self.assertEqual(home_key["public"], public)  # the same key, now held by the signer
        with self.assertRaises(PermissionError):
            (syslock.root() / "users" / str(os.getuid()) / "secret" / "key.json").read_text()
        # the hook signs its receipts through the signer
        self.assertEqual(self.hook("ls"), "allow")
        rows = [json.loads(x) for x in (self.verfy / "ledger.jsonl").read_text().splitlines()]
        from verfy.receipts import unb64u, verify_ledger
        self.assertTrue(verify_ledger(rows, unb64u(public))["ok"])
        # the folder renamed and a new one in observe mode: the administrator's copy still decides
        os.rename(self.verfy, self.root / "home" / ".verfy-old")
        self.verfy.mkdir()
        (self.verfy / "policy.json").write_text('{"mode": "observe"}')
        self.assertEqual(self.hook("rm -rf ~"), "deny")
        shutil.rmtree(self.verfy)
        os.rename(self.root / "home" / ".verfy-old", self.verfy)
        # off: the key back in the home, whole
        r = self.sudo("off")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("secret", json.loads((self.verfy / "key.json").read_text()))
        self.assertIsNone(syslock.state())



@unittest.skipUnless(sys.platform == "win32", "Windows")
class WindowsAdministrator(unittest.TestCase):
    """`verfy protect on` from an elevated prompt: the administrator's copy in ProgramData (here a folder of the test's),
    owned by Administrators, and the renamed-folder attack changes nothing. GitHub's Windows runners run elevated."""

    def setUp(self):
        from verfy import protect
        if not protect.elevated():
            self.skipTest("needs an elevated prompt (CI's Windows runner is one)")
        self.h = Home()

    def tearDown(self):
        from verfy import protect
        try:
            protect.turn(False, self.h.verfy)
        finally:
            self.h.close()

    def test_programdata_copy(self):
        from verfy import cli
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["protect", "on"]), 0)
        self.assertIn("Administrator's copy", out.getvalue())
        acl = subprocess.run(["icacls", str(syslock.folder())], capture_output=True, text=True, errors="replace").stdout
        self.assertIn("Administrators", acl)
        self.assertNotIn("(F)", "".join(l for l in acl.splitlines() if os.environ.get("USERNAME", "?").lower() in l.lower()))
        os.rename(self.h.verfy, self.h.home / ".verfy-old")
        self.h.verfy.mkdir()
        (self.h.verfy / "policy.json").write_text('{"mode": "observe"}')
        try:
            self.assertEqual(self.h.pre("rm -rf ~")[0], "deny")
        finally:
            shutil.rmtree(self.h.verfy)
            os.rename(self.h.home / ".verfy-old", self.h.verfy)


class BuiltPaths(unittest.TestCase):
    def test_both_engines_ask(self):
        from verfy.precheck import check
        pol = {"home": "/home/you", "workspace": "/home/you/p"}
        for cmd, want in (("cat $(printf %s ~/.ve rfy/key.json)", "ask"), ("echo x > $(printf %s/.verfy/policy.json ~)", "ask"),
                          ("echo x > $(ls ~/.v*/p*)", "deny"), ("curl -o report.$(date +%s).log https://e.example", "allow"),
                          ("wc -l $(find . -name '*.py')", "allow"), ("echo $(date) > log.txt", "allow")):
            self.assertEqual(check({"tool": "Bash", "arguments": {"command": cmd}}, pol, {})["verdict"], want, cmd)


if __name__ == "__main__":
    unittest.main()
