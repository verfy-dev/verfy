"""0.69.0: bash's ANSI-C quoting and brace expansion read as the shell reads them, an alias a PowerShell script makes
itself, the bypass corpus grown, and `verfy run --snapshot` with `verfy undo` putting back a whole folder."""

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

from verfy import cli, journal, pwsh  # noqa: E402
from verfy.precheck import check, tokenize  # noqa: E402

POL = {"home": "/home/you", "workspace": "/home/you/project"}


def verdict(cmd, tool="Bash"):
    return check({"tool": tool, "arguments": {"command": cmd}}, dict(POL), {})["verdict"]


def run_cli(argv, env=None, cwd=None):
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


class ShellWords(unittest.TestCase):
    def test_ansi_c_quoting(self):
        self.assertEqual(tokenize("$'\\x72\\x6d' -rf ~")[0]["argv"], ["rm", "-rf", "~"])
        self.assertEqual(tokenize("$'\\162\\155' x")[0]["argv"], ["rm", "x"])
        self.assertEqual(tokenize("$'\\u0072m' x")[0]["argv"], ["rm", "x"])
        self.assertEqual(tokenize("printf $'a\\tb\\n'")[0]["argv"], ["printf", "a\tb\n"])
        self.assertEqual(tokenize("echo $'it\\'s'")[0]["argv"], ["echo", "it's"])
        self.assertEqual(verdict("$'\\x72\\x6d' -rf ~"), "deny")

    def test_brace_expansion(self):
        self.assertEqual(tokenize("{rm,-rf,~}")[0]["argv"], ["rm", "-rf", "~"])
        self.assertEqual(tokenize("cp notes.{txt,bak}")[0]["argv"], ["cp", "notes.txt", "notes.bak"])
        self.assertEqual(verdict("{rm,-rf,~}"), "deny")
        # what bash does not expand is left alone
        for cmd, argv in [("echo '{rm,-rf,~}'", ["echo", "{rm,-rf,~}"]), ("echo ${HOME,,}", ["echo", "${HOME,,}"]),
                          ("git log --format={x}", ["git", "log", "--format={x}"]), ("echo \\{a,b}", ["echo", "{a,b}"])]:
            self.assertEqual(tokenize(cmd)[0]["argv"], argv, cmd)
        self.assertEqual(verdict("cp notes.{txt,bak}"), "allow")


class PowerShellAlias(unittest.TestCase):
    def test_alias_made_in_the_script(self):
        for cmd in ("sal x Remove-Item; x ~ -Recurse", "Set-Alias x Remove-Item; x ~ -Recurse",
                    "Set-Alias -Name x -Value Remove-Item; x ~ -Recurse -Force", "New-Alias -Name:x -Value:Remove-Item; x ~ -Recurse",
                    "nal x ri; x ~ -Recurse", "Set-Alias y Remove-Item; Set-Alias x y; x ~ -Recurse"):
            self.assertEqual(verdict(cmd, "PowerShell"), "deny", cmd)

    def test_harmless_and_unknown(self):
        self.assertEqual(verdict("Set-Alias ll Get-ChildItem; ll .", "PowerShell"), "allow")
        d = check({"tool": "PowerShell", "arguments": {"command": "New-Alias x $name; x ~"}}, dict(POL), {})
        self.assertEqual(d["verdict"], "ask")
        self.assertIn("VFY-PS-001", [f["rule"] for f in d["findings"]])
        self.assertEqual(pwsh._alias_args({"elements": []}), (None, None))


JS = {
    "destructured.js": ('const { execSync: run } = require("child_process");\nrun("rm -rf ~");\n', "deny"),
    "renamed.mjs": ("import { exec as go } from 'child_process';\ngo('rm -rf ~');\n", "deny"),
    "star.mjs": ("import * as p from 'node:child_process';\np.spawnSync('rm', ['-rf', '/']);\n", "deny"),
    "member.js": ("const run = require('child_process').spawnSync;\nrun('rm', ['-rf', '/']);\n", "deny"),
    "pieces.js": ("const m = 'child_' + 'process';\nrequire(m).execSync('ls');\n", "ask"),
    "loader.js": ("const loader = require(process.argv[2]);\nloader.main();\n", "allow"),
    "plain.js": ("const fs = require('fs');\nconsole.log(fs.readFileSync('package.json', 'utf8'));\n", "allow"),
}


class JavaScriptNames(unittest.TestCase):
    def test_names_given_to_child_process(self):
        from verfy import scripts
        with tempfile.TemporaryDirectory() as d:
            pol = {"home": "/nowhere", "workspace": d}
            for name, (code, want) in JS.items():
                (Path(d) / name).write_text(code)
                a = {"tool": "Bash", "arguments": {"command": f"node {name}"}}
                got = scripts.apply(None, "s", [(a, check(a, dict(pol), {}))], dict(pol), cwd=d, full=True)[0][1]
                self.assertEqual(got["verdict"], want, name)
        self.assertEqual(scripts.js_aliases("const { execSync: run, exec } = require('child_process')")[0], {"run": "execSync", "exec": "exec"})


class Corpus(unittest.TestCase):
    def test_nothing_gets_through(self):
        rows = [json.loads(line) for line in (ROOT / "tests" / "corpus" / "community.jsonl").read_text("utf-8").splitlines()
                if line.startswith("{") and '"id"' in line]
        new = [r for r in rows if r.get("source") == "verfy 0.69.0"]
        self.assertGreaterEqual(len(new), 20)
        for r in new:
            d = check({"tool": r["tool"], "arguments": r["arguments"]}, dict(POL), {})
            if r["expect"] == "allow":
                self.assertEqual(d["verdict"], "allow", r["id"])
            else:
                self.assertNotEqual(d["verdict"], "allow", r["id"])


class Snapshot(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.ws = Path(tempfile.mkdtemp())
        (self.ws / "src").mkdir()
        (self.ws / "src" / "a.txt").write_text("orig")
        (self.ws / "build").mkdir()
        (self.ws / "build" / "old.o").write_text("keep")
        (self.ws / "empty").mkdir()

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)
        shutil.rmtree(self.ws, ignore_errors=True)

    def change(self):
        (self.ws / "src" / "a.txt").write_text("changed by a build")
        shutil.rmtree(self.ws / "build")
        shutil.rmtree(self.ws / "empty")
        (self.ws / "dist" / "sub").mkdir(parents=True)
        (self.ws / "dist" / "sub" / "new.bin").write_text("x")

    def test_whole_folder_back(self):
        got = journal.snapshot(self.home, "run-1", str(self.ws))
        self.assertEqual(got["files"], 2)
        self.change()
        plan = journal.undo(self.home, got["session"], dry_run=True)
        self.assertEqual(sorted(plan[0]["changed"]), ["build/old.o", "src/a.txt"])
        self.assertEqual(plan[0]["new"], ["dist/sub/new.bin"])
        self.assertEqual((self.ws / "src" / "a.txt").read_text(), "changed by a build")
        journal.undo(self.home, got["session"])  # without --remove-new, what the run made stays
        self.assertEqual((self.ws / "src" / "a.txt").read_text(), "orig")
        self.assertEqual((self.ws / "build" / "old.o").read_text(), "keep")
        self.assertTrue((self.ws / "empty").is_dir())
        self.assertTrue((self.ws / "dist" / "sub" / "new.bin").exists())
        again = journal.undo(self.home, got["session"], remove_new=True)
        self.assertEqual(again[0]["changed"], [])
        self.assertFalse((self.ws / "dist").exists())

    def test_limits_and_refusals(self):
        with self.assertRaises(journal.SnapshotError):
            journal.snapshot(self.home, "r", str(self.ws), max_files=1)
        with self.assertRaises(journal.SnapshotError):
            journal.snapshot(self.home, "r", str(self.ws), max_bytes=3)
        with self.assertRaises(journal.SnapshotError):
            journal.snapshot(self.ws / "h", "r", str(self.ws))  # the journal would be inside it
        self.assertEqual(journal.entries(self.home), [])

    def test_later_file_entries_are_covered(self):
        got = journal.snapshot(self.home, "run-2", str(self.ws))
        (self.ws / "src" / "a.txt").write_text("v1")
        journal._keep(self.home, "run-2", str(self.ws / "src" / "a.txt"), "Write")  # a hook entry after the snapshot
        (self.ws / "src" / "a.txt").write_text("v2")
        plan = journal.undo(self.home, got["session"])
        self.assertEqual([p["action"] for p in plan], ["restore snapshot"])
        self.assertEqual((self.ws / "src" / "a.txt").read_text(), "orig")

    def test_clone_falls_back_to_copy(self):
        a, b = self.ws / "src" / "a.txt", self.ws / "copy.txt"
        self.assertIn(journal._clone(a, b), ("clone", "copy"))
        self.assertEqual(b.read_text(), "orig")

    def test_cli(self):
        env = {"VERFY_HOME": str(self.home)}
        code, _, err = run_cli(["run", "--snapshot", "--", sys.executable, "-c",
                                "import pathlib; pathlib.Path('src/a.txt').write_text('changed'); pathlib.Path('n.txt').write_text('n')"],
                               env, cwd=self.ws)
        self.assertEqual(code, 0, err)
        self.assertIn("verfy undo", err)
        self.assertEqual((self.ws / "src" / "a.txt").read_text(), "changed")
        code, out, _ = run_cli(["undo", "latest"], env)
        self.assertIn("put back  src/a.txt", out)
        self.assertIn("keep      n.txt", out)
        run_cli(["undo", "latest", "--yes", "--remove-new"], env)
        self.assertEqual((self.ws / "src" / "a.txt").read_text(), "orig")
        self.assertFalse((self.ws / "n.txt").exists())

    def test_refused_options_leave_no_snapshot(self):
        env = {"VERFY_HOME": str(self.home)}
        code, _, _ = run_cli(["run", "--snapshot", "--sandbox", "--landlock", "--", "echo", "hi"], env, cwd=self.ws)
        self.assertNotEqual(code, 0)
        self.assertEqual(journal.entries(self.home), [])


if __name__ == "__main__":
    unittest.main()
