"""0.64.0: one model on three systems (--isolate, --hide-secrets, enforce status/parity), the App Control lifecycle,
remote servers pinned by key and checked again, signed corpus results, release notes held to CHANGELOG.md."""

import contextlib
import io
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import appctl, cli, cli063, corpus, enforcement, landlock, seatbelt, serverattest  # noqa: E402
from verfy.receipts import Key  # noqa: E402


def run_cli(argv, cwd=None, env=None):
    out, err = io.StringIO(), io.StringIO()
    old = os.getcwd()
    try:
        if cwd:
            os.chdir(cwd)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, env or {}):
            try:
                code = cli.main(argv)
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else 2
    finally:
        os.chdir(old)
    return code, out.getvalue(), err.getvalue()


class Readable(unittest.TestCase):
    def test_everything_but_the_hidden(self):
        with tempfile.TemporaryDirectory() as d:
            r = Path(d)
            for p in ("home/me/.ssh", "home/me/proj", "home/me/.config/gcloud", "home/me/.config/app", "usr/bin", "etc"):
                (r / p).mkdir(parents=True)
            (r / "home/me/.ssh/id").write_text("x")
            (r / "home/me/.bashrc").write_text("x")
            got = {str(p.relative_to(r)).replace("\\", "/") for p in landlock.readable([r / "home/me/.ssh", r / "home/me/.config/gcloud"], root=r)}
            self.assertEqual(got, {"etc", "usr", "home/me/proj", "home/me/.bashrc", "home/me/.config/app"})

    def test_nothing_hidden_means_nothing_listed(self):
        self.assertEqual(landlock.readable([]), [])


class SeatbeltProfile(unittest.TestCase):
    def test_hidden_folders_are_refused_last(self):
        prof = seatbelt.profile("/Users/me/proj", hidden=["/Users/me/.ssh"])
        self.assertTrue(prof.strip().splitlines()[-1].startswith("(deny file-read* file-write* (subpath"))
        self.assertIn(".ssh", prof.strip().splitlines()[-1])
        self.assertNotIn("deny file-read", seatbelt.profile("/Users/me/proj"))


class Isolate(unittest.TestCase):
    def test_flags_per_system(self):
        self.assertEqual(enforcement.isolate_flags("win32"), {"appcontainer": True})
        self.assertEqual(enforcement.isolate_flags("darwin"), {"native_sandbox": True, "proxy": True, "hide_secrets": True, "no_exec_temp": True, "no_exec_new": True})
        self.assertEqual(enforcement.isolate_flags("linux", abi=4), {"landlock": True, "proxy": True, "watch": True, "hide_secrets": True, "no_exec_temp": True, "no_exec_new": True})
        self.assertFalse(enforcement.isolate_flags("linux", abi=3)["proxy"])
        with self.assertRaises(OSError):
            enforcement.isolate_flags("linux", abi=0)

    def test_parity_covers_every_limit_on_every_system(self):
        for s in ("linux", "darwin", "win32"):
            self.assertEqual(set(enforcement.PARITY[s]), set(enforcement.LIMITS))
        text = enforcement.parity_report()
        for label in ("Linux", "macOS", "Windows"):
            self.assertIn(label, text)

    def test_secret_paths(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".ssh").mkdir()
            (Path(d) / ".aws").mkdir()
            got = {p.name for p in enforcement.secret_paths(Path(d), {"files": {"sensitive": [str(Path(d) / "x.key"), "*.pem"]}})}
            self.assertEqual(got, {".ssh", ".aws"})  # only what exists; globs are left to the rules

    def test_windows_and_macos_put_the_watch_outside(self):
        for sysname, inner in (("win32", "--appcontainer --no-exec-new"), ("darwin", "--native-sandbox --proxy --hide-secrets --no-exec-temp --no-exec-new")):
            with mock.patch.object(enforcement, "system", return_value=sysname):
                code, out, _ = run_cli(["run", "--isolate", "--print", "--allow-write", "/tmp/x", "--", "python", "job.py"])
            self.assertEqual(code, 0)
            self.assertIn("run --watch --on-ask deny --", out)
            self.assertIn(f"run {inner} --allow-write /tmp/x -- python job.py", out)

    def test_cli_refuses_mixing(self):
        code, _, err = run_cli(["run", "--isolate", "--landlock", "--", "true"])
        self.assertEqual(code, 2)
        code, _, err = run_cli(["run", "--hide-secrets", "--", "true"])
        self.assertEqual(code, 2)

    @unittest.skipUnless(sys.platform.startswith("linux") and landlock.abi() >= 1, "Landlock is on Linux 5.13+")
    def test_linux_hides_the_credentials(self):
        with tempfile.TemporaryDirectory() as home:
            (Path(home) / ".ssh").mkdir()
            (Path(home) / ".ssh" / "id").write_text("secret")
            proj = Path(home) / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("fine")
            env = {**os.environ, "HOME": home, "PYTHONPATH": str(ROOT / "src")}
            r = subprocess.run([sys.executable, "-m", "verfy", "run", "--landlock", "--hide-secrets", "--", "cat", str(Path(home) / ".ssh" / "id")],
                               cwd=proj, env=env, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn("secret", r.stdout)
            r = subprocess.run([sys.executable, "-m", "verfy", "run", "--landlock", "--hide-secrets", "--", "cat", "a.txt"],
                               cwd=proj, env=env, capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("fine", r.stdout)

    @unittest.skipUnless(sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists(), "Seatbelt is on macOS")
    def test_macos_hides_the_credentials(self):
        with tempfile.TemporaryDirectory() as home:
            (Path(home) / ".ssh").mkdir()
            (Path(home) / ".ssh" / "id").write_text("secret")
            proj = Path(home) / "proj"
            proj.mkdir()
            env = {**os.environ, "HOME": home, "PYTHONPATH": str(ROOT / "src")}
            r = subprocess.run([sys.executable, "-m", "verfy", "run", "--native-sandbox", "--hide-secrets", "--", "cat", str(Path(home) / ".ssh" / "id")],
                               cwd=proj, env=env, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn("secret", r.stdout)


class Status(unittest.TestCase):
    def test_status_reports_every_step(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"VERFY_HOME": d}):
                res = enforcement.status({"scripts": {"contain": "on"}}, home=Path(d))
        self.assertEqual({l["step"] for l in res["layers"]}, {"intercept", "decide", "hold", "record"})
        held = next(l for l in res["layers"] if l["layer"] == "held commands")
        self.assertTrue(held["on"])
        self.assertIn("enforcement on this computer", enforcement.report(res))

    def test_servers_behind_the_gateway(self):
        cfg = {"mcpServers": {"a": {"command": "verfy", "args": ["proxy", "--name", "a", "--", "x"]}, "b": {"command": "npx", "args": ["b"]}}}
        self.assertEqual(enforcement._servers(json.dumps(cfg)), (2, 1))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, _ = run_cli(["enforce", "status", "--json"], env={"VERFY_HOME": d})
            self.assertEqual(code, 0)
            self.assertIn("layers", json.loads(out))
            code, out, _ = run_cli(["enforce", "parity"])
            self.assertEqual(code, 0)
            self.assertIn("Windows", out)


class AppControl(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.out = self.home / "out"

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def test_plan_keeps_the_id_and_raises_the_version(self):
        a = appctl.plan(self.out, ["mshta.exe"], [], home=self.home, compile_it=False)
        b = appctl.plan(self.out, ["mshta.exe", "x.exe"], [], home=self.home, compile_it=False)
        self.assertEqual(a["policy_id"], b["policy_id"])
        self.assertEqual((a["version"], b["version"]), ("1.0.0.0", "1.0.0.1"))
        self.assertEqual(appctl.load(self.home)["mode"], "audit")
        self.assertIn("<VersionEx>1.0.0.1</VersionEx>", (self.out / "verfy-app-control.xml").read_text("utf-8"))

    def test_deploy_needs_a_plan_the_binary_yes_and_an_administrator(self):
        with self.assertRaises(appctl.AppControlError):
            appctl.deploy(self.home, yes=True)  # nothing planned
        appctl.plan(self.out, ["mshta.exe"], [], home=self.home, compile_it=False)
        with self.assertRaisesRegex(appctl.AppControlError, "binary"):
            appctl.deploy(self.home, yes=True)
        st = appctl.load(self.home)
        cip = self.out / "p.cip"
        cip.write_bytes(b"x")
        appctl.save(self.home, {**st, "cip": str(cip)})
        with mock.patch.object(appctl, "windows", return_value=True), mock.patch.object(appctl, "is_admin", return_value=False):
            with self.assertRaisesRegex(appctl.AppControlError, "--yes"):
                appctl.deploy(self.home, yes=False)
            with self.assertRaisesRegex(appctl.AppControlError, "administrator"):
                appctl.deploy(self.home, yes=True)
        calls = []
        with mock.patch.object(appctl, "windows", return_value=True), mock.patch.object(appctl, "is_admin", return_value=True), \
                mock.patch.object(appctl, "_run_citool", side_effect=lambda a: calls.append(a) or {"OperationResult": 0}):
            st = appctl.deploy(self.home, yes=True)
        self.assertEqual(calls, [["--update-policy", str(cip)]])
        self.assertEqual((st["deployed_mode"], bool(st["audited_at"])), ("audit", True))

    def test_a_refusing_policy_needs_audit_first(self):
        appctl.plan(self.out, ["mshta.exe"], [], enforce=True, home=self.home, compile_it=False)
        st = appctl.load(self.home)
        cip = self.out / "p.cip"
        cip.write_bytes(b"x")
        appctl.save(self.home, {**st, "cip": str(cip)})
        with self.assertRaisesRegex(appctl.AppControlError, "audit"):
            appctl.deploy(self.home, yes=True)

    def test_promote_and_status(self):
        with self.assertRaisesRegex(appctl.AppControlError, "audit policy in force"):
            appctl.promote(self.out, home=self.home)
        appctl.plan(self.out, ["mshta.exe"], [], home=self.home, compile_it=False)
        st = appctl.load(self.home)
        appctl.save(self.home, {**st, "deployed_mode": "audit", "deployed_at": "2026-12-14T00:00:00Z"})
        with mock.patch.object(appctl.wdac, "events", return_value=[{"refused": False}]), mock.patch.object(appctl.wdac, "compile_policy", return_value=None):
            res = appctl.promote(self.out, home=self.home)
        self.assertEqual((res["mode"], res["version"], res["audit_events"]), ("enforce", "1.0.0.1", 1))
        active = self.home / "active"
        active.mkdir()
        with mock.patch.object(appctl, "ACTIVE", active):
            self.assertFalse(appctl.status(self.home)["deployed"])
            (active / f"{res['policy_id']}.cip").write_bytes(b"x")
            self.assertTrue(appctl.status(self.home)["deployed"])

    def test_citool_access_denied_is_explained(self):
        fake = subprocess.CompletedProcess([], 0, stdout='{"OperationResult":-2147024891}', stderr="")
        with mock.patch.object(appctl, "citool", return_value="CiTool.exe"), mock.patch.object(appctl.subprocess, "run", return_value=fake):
            with self.assertRaisesRegex(appctl.AppControlError, "administrator"):
                appctl._run_citool(["--list-policies"])

    def test_cli_plan(self):
        with mock.patch.dict(os.environ, {"VERFY_HOME": str(self.home)}):
            code, out, err = run_cli(["enforce", "windows", "plan", "--xml-only", "--out", str(self.out)])
            self.assertEqual(code, 0, err)
            self.assertIn("deploy --yes", out)
            code, out, err = run_cli(["enforce", "windows", "status"])
            self.assertIn("not in force", out)


class RemoteKey(unittest.TestCase):
    def test_spki_from_real_certificates(self):
        ctx = ssl.create_default_context()
        certs = ctx.get_ca_certs(binary_form=True)
        if len(certs) < 2:
            self.skipTest("no CA certificates loaded here")
        keys = set()
        for der in certs[:20]:
            k = serverattest.spki(der)
            self.assertEqual(k[0], 0x30)
            self.assertLess(len(k), len(der))
            self.assertIn(k, der)
            keys.add(k)
        self.assertGreater(len(keys), 1)
        with self.assertRaises(ValueError):
            serverattest.spki(b"\x04\x02ab")

    def test_digest_follows_the_key_not_the_certificate(self):
        a = {"sha256": "1" * 64, "spki_sha256": "k" * 64}
        b = {"sha256": "2" * 64, "spki_sha256": "k" * 64}
        c = {"sha256": "2" * 64, "spki_sha256": "z" * 64}
        with mock.patch.object(serverattest, "tls_fingerprint", side_effect=[a, b, c]):
            d1, d2, d3 = (serverattest.identity(url="https://mcp.example.com/sse")["digest"] for _ in range(3))
        self.assertEqual(d1, d2)  # renewed for the same key
        self.assertNotEqual(d1, d3)

    def test_recheck_stops_a_swapped_server(self):
        stop, exited = threading.Event(), threading.Event()
        ident = {"parts": {"tls": {"sha256": "x"}}, "digest": "d", "unpinned": []}
        with mock.patch.object(serverattest, "identity", return_value=ident), \
                mock.patch.object(serverattest, "check_pin", return_value="the key changed"), \
                mock.patch.object(cli063.os if hasattr(cli063, "os") else os, "_exit", side_effect=lambda c: exited.set()):
            cli063.recheck("demo", "https://mcp.example.com", Path("."), every=0.05, stop=stop)
            self.assertTrue(exited.wait(5))
            stop.set()


class SignedCorpus(unittest.TestCase):
    def test_sign_and_check(self):
        raw = (ROOT / "tests" / "corpus" / "community.jsonl").read_bytes()
        cases, _ = corpus.parse(raw.decode("utf-8").splitlines())
        res = corpus.run(cases)
        key = Key.generate()
        doc = corpus.signed_result(res, raw, key, "0.64.0")
        self.assertTrue(corpus.verify_result(doc, raw)["ok"])
        self.assertFalse(corpus.verify_result(doc, raw + b"\n")["ok"])  # another file
        self.assertFalse(corpus.verify_result({**doc, "misses": []} if doc["misses"] else {**doc, "misses": ["x"]})["ok"])

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            f = ROOT / "tests" / "corpus" / "community.jsonl"
            out = Path(d) / "result.json"
            code, _, err = run_cli(["bench", "corpus", str(f), "--sign", str(out)], env={"VERFY_HOME": d})
            self.assertEqual(code, 0, err)
            code, text, _ = run_cli(["bench", "corpus", str(f), "--check-result", str(out)])
            self.assertEqual(code, 0)
            self.assertTrue(text.startswith("valid"))


class ReleaseNotes(unittest.TestCase):
    def test_changelog_section(self):
        sys.path.insert(0, str(ROOT.parent / "scripts"))
        import release_consistency
        sec = release_consistency.section("0.63.0")
        self.assertIn("AppContainer", sec)
        self.assertNotIn("## 0.62.0", sec)
        self.assertEqual(release_consistency.section("0.0.1"), "")


if __name__ == "__main__":
    unittest.main()
