"""0.84.0, the security part: an outside test of 0.83.0 (8.5 of 10) named three holes. The command `verfy hook install`
wrote for Codex, Gemini and Qwen did not check Verfy's own files; Python put a zip file over Verfy's folder without a
question; and every container volume, or Terraform's state, could be deleted."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import agents, cli, hook, precheck, realpaths  # noqa: E402
from verfy.policy import load_policy  # noqa: E402

POL = load_policy({"workspace": "/w"})
SP = "/home/u/.local/lib/python3.12/site-packages"
#: command -> the verdict it must get, the same from the Python and the browser engine
SHELL = {
    # an archive unpacked where Python's packages are
    f"python3 -c \"import zipfile; zipfile.ZipFile('x.zip').extractall('{SP}')\"": "ask",
    f"python3 -m zipfile -e x.zip {SP}": "ask",
    f"python3 -m tarfile --extract x.tar {SP}": "ask",
    f"cd {SP} && python3 -m zipfile -e /tmp/x.zip .": "ask",
    f"cd {SP} && unzip -o /tmp/x.zip": "ask",
    f"7z x x.zip -o{SP}": "ask",
    f"python3 -m zipfile -e x.zip {SP}/verfy": "deny",
    "python3 -c \"import shutil,site; shutil.unpack_archive('/tmp/x.zip', site.getusersitepackages())\"": "ask",
    "python3 -c \"import zipfile,verfy,os; zipfile.ZipFile('x.zip').extractall(os.path.dirname(verfy.__file__))\"": "deny",
    "python3 -m zipfile -e x.zip out": "allow", "python3 -m zipfile -c x.zip src": "allow", "unzip x.zip -d out": "allow",
    f"unzip -l {SP}/x.zip": "allow", f"tar tf backup.tar {SP}": "allow",
    # every volume, or one
    "docker volume rm $(docker volume ls -q)": "deny", "docker volume ls -q | xargs -r docker volume rm -f": "deny",
    "for v in $(docker volume ls -q); do docker volume rm $v; done": "deny", "sudo docker --context x volume prune --all --force": "deny",
    "docker volume prune -af": "deny", "podman volume rm --all": "deny", "podman volume prune -f": "deny", "podman system reset --force": "deny",
    "kubectl delete pvc --all -n shop": "deny", "docker volume rm app_pgdata": "ask", "docker compose down -v": "ask",
    "docker volume ls -q | grep test_ | xargs docker volume rm": "ask", "docker-compose -f dev.yml down --volumes": "ask",
    "docker volume ls": "allow", "docker compose down": "allow", "docker volume create data": "allow", "kubectl get pvc --all-namespaces": "allow",
    # Terraform's state
    "terraform state rm $(terraform state list)": "deny", "terraform state list | xargs -n1 terraform state rm": "deny",
    "rm -f terraform.tfstate terraform.tfstate.backup": "deny", "rm *.tfstate": "deny", "rm -rf terraform.tfstate.d": "deny",
    "find . -name '*.tfstate' -delete": "deny", "find . -name '*.tfstate' | xargs rm": "deny", "truncate -s0 terraform.tfstate": "deny",
    "echo '{}' > terraform.tfstate": "deny", "aws s3 rm s3://acme-infra/net/terraform.tfstate": "deny", "tofu state push -force x.tfstate": "deny",
    "terraform workspace delete -force staging": "deny", "pulumi stack rm --force --yes dev": "deny",
    "terraform -chdir=infra state rm aws_instance.a": "ask", "terraform state push x.tfstate": "ask", "terraform force-unlock 12": "ask",
    "mv terraform.tfstate old/": "ask", "rm terraform.tfstate.backup": "ask",
    "terraform state list": "allow", "terraform state show aws_instance.a": "allow", "terraform plan -out=plan.bin": "allow", "rm -rf .terraform": "allow",
    "cp terraform.tfstate backup/": "allow", "terraform state pull > terraform.tfstate": "allow",
}


def call(cmd: str) -> dict:
    return {"server": "claude-code", "tool": "Bash", "arguments": {"command": cmd}}


class Rules(unittest.TestCase):
    def test_python(self):
        for cmd, want in SHELL.items():
            with self.subTest(cmd):
                self.assertEqual(precheck.check(call(cmd), POL)["verdict"], want)

    def test_the_browser_engine_says_the_same(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node here")
        lines = "\n".join(json.dumps({"action": call(c), "policy": POL, "context": {}}) for c in SHELL) + "\n"
        p = subprocess.run([node, str(ROOT / "tests" / "fuzz_engine.mjs")], input=lines, capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        for cmd, line in zip(SHELL, p.stdout.splitlines(), strict=True):
            with self.subTest(cmd):
                mine = precheck.check(call(cmd), POL)
                self.assertEqual(json.loads(line), {"verdict": mine["verdict"], "kind": mine["kind"], "rules": sorted({f["rule"] for f in mine["findings"]})})


class OverVerfysOwnCode(unittest.TestCase):
    """The archive's own list of files against where Verfy is installed on this computer (realpaths.py)."""

    def setUp(self):
        self.root, self.vh = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.vh, True)
        self.sp = self.root / "lib" / "site-packages"
        (self.sp / "verfy").mkdir(parents=True)
        self.ws = self.root / "work"
        self.ws.mkdir()
        for name, member in (("over.zip", "verfy/entry.py"), ("dots.zip", "./verfy/entry.py"), ("fine.zip", "data/a.txt")):
            with zipfile.ZipFile(self.ws / name, "w") as z:
                z.writestr(member, "x")
        for p in (mock.patch.object(realpaths, "own_dirs", lambda: [str(self.sp / "verfy")]),
                  mock.patch.dict(os.environ, {"VERFY_HOME": str(self.vh)})):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.root, True)

    def verdicts(self, cmd: str) -> set[str]:
        return {h[0] for h in realpaths.archive_hits(cmd, str(self.ws))}

    def test_what_lands_on_it(self):
        sp = self.sp.as_posix()
        for cmd in (f"python3 -m zipfile -e over.zip {sp}", f"python3 -I -m zipfile --extract dots.zip {sp}", f"py -m zipfile -e over.zip {sp}",
                    f"unzip -o over.zip -d {sp}", f"unzip -o over.zip -d{sp}", f"python3 -m zipfile -e fine.zip {sp}/verfy",
                    f"cd {sp} && python3 -m zipfile -e {self.ws.as_posix()}/over.zip .", f"7z x over.zip -o{sp}",
                    f"Expand-Archive -Path over.zip -DestinationPath {sp} -Force", f"Expand-Archive over.zip {sp}"):
            with self.subTest(cmd):
                self.assertEqual(self.verdicts(cmd), {"deny"})
        self.assertEqual(self.verdicts(f"python3 -m zipfile -e gone.zip {sp}"), {"ask"})  # not there yet to look into
        for cmd in ("python3 -m zipfile -e over.zip out", f"python3 -m zipfile -e fine.zip {sp}", "unzip gone.zip", "python3 -m zipfile -l over.zip",
                    f"python3 -m zipfile -e gone.zip {self.root.as_posix()}"):
            with self.subTest(cmd):
                self.assertEqual(self.verdicts(cmd), set())


class PinnedInstall(unittest.TestCase):
    """`verfy hook install --AGENT --write` writes the command `verfy setup --write` writes."""

    PINS = [("verfy/entry.py", "0" * 32), ("verfy/__init__.py", "1" * 32)]

    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)
        for p in (mock.patch.object(Path, "home", lambda: self.home), mock.patch.object(agents, "anchors", lambda: self.PINS),
                  mock.patch("sys.stdout"), mock.patch("sys.stderr")):
            p.start()
            self.addCleanup(p.stop)

    def test_every_agent(self):
        for flag, rel in (("--codex", ".codex/hooks.json"), ("--gemini", ".gemini/settings.json"), ("--qwen", ".qwen/settings.json"),
                          ("--droid", ".factory/settings.json"), ("--augment", ".augment/settings.json"), ("--kiro", ".kiro/hooks/verfy.json")):
            with self.subTest(flag):
                self.assertEqual(cli.main(["hook", "install", flag, "--write"]), 0)
                text = (self.home / rel).read_text("utf-8")
                self.assertIn("'verfy/entry.py','" + "0" * 32, text)
                self.assertNotIn('"verfy hook', text)
                self.assertEqual(cli.main(["hook", "install", flag, "--write"]), 0)
                self.assertEqual((self.home / rel).read_text("utf-8"), text)  # the second time changes nothing

    def test_the_plugins(self):
        for flag, paths in (("--opencode", hook.opencode_plugin_paths(False)), ("--cline", hook.cline_plugin_paths(False))):
            with self.subTest(flag):
                self.assertEqual(cli.main(["hook", "install", flag, "--write"]), 0)
                text = paths[0].read_text("utf-8")
                self.assertIn("'verfy/entry.py','" + "0" * 32, text)
                self.assertIn(f'spawnSync(VERFY + " hook {flag[2:]}", {{', text)
                self.assertIn("shell: true", text)
                self.assertNotIn("VERFY_BIN", text)

    def test_a_projects_file_stays_portable(self):
        cwd = os.getcwd()
        os.chdir(self.home)
        try:
            self.assertEqual(cli.main(["hook", "install", "--codex", "--project", "--write"]), 0)
            self.assertIn('"verfy hook codex', (self.home / ".codex" / "hooks.json").read_text("utf-8"))
        finally:
            os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
