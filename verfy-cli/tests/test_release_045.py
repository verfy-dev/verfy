"""0.45.0: the JavaScript engine reads PowerShell as the Python one does (the reader of 0.44.0, ported), so the website,
the npm package and the CLI give a PowerShell command the same verdict."""

from __future__ import annotations

import json
import random
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from verfy import pwsh  # noqa: E402
from verfy.precheck import check  # noqa: E402

POLICY = {"home": "C:/Users/me", "workspace": "C:/Users/me/proj"}
# pieces of PowerShell, and of attacks on the reader; no characters outside the Basic Multilingual Plane, which Python
# counts as one and JavaScript as two (only the length limit sees the difference)
PIECES = list("ab $@(){}[];|&`'\"\n\r\t#<>-=,.:%?!+*/\\0123~") + [
    "\u2013", "\u2014", "\u2018", "\u2019", "\u201c", "\u201d", "\u00a0", "\u3000", "é", "日本", "$(", "@(", "@{", "@'\n", "\n'@", "@\"\n",
    "\n\"@", "--%", "<#", "#>", "-Recurse", "-r", "-Force", "Remove-Item", "ri", "iex", "Invoke-Expression", "Get-Content", "~/.ssh/id_rsa",
    "Invoke-WebRequest", "-InFile", "https://x.io", "foreach", "if", "else", "switch", "function", "&&", "||", "2>&1", "${", "$env:",
    "$env:GITHUB_TOKEN", "::", "[IO.File]::ReadAllText(", "do", "try", "catch", "trap", "param", "class", "break", "data", "Start-Process",
    "-Verb RunAs", "powershell -enc ", "cmd /c ", "git push --force", "Out-File .claude/settings.json", "\\\\srv\\share\\", "C:\\",
    "$HOME", "Copy-Item", "Set-Content", "verfy.lock", "-EncodedCommand", "UgBlAG0AbwB2AGUA", "%", "?", "& ", ". ", "$_", "@p"]
NODE = shutil.which("node")


def texts(n: int, seed: int) -> list[str]:
    r = random.Random(seed)
    return ["".join(r.choice(PIECES) for _ in range(r.randint(1, 40))) for _ in range(n)]


def python_side(text: str) -> dict:
    d = check({"server": "claude-code", "tool": "PowerShell", "arguments": {"command": text}}, POLICY)
    return {"commands": [[n, e] for n, e in pwsh.commands_of(text)], "verdict": d["verdict"], "kind": d["kind"],
            "rules": sorted({f["rule"] for f in d["findings"]})}


@unittest.skipUnless(NODE, "needs node")
class SameInBothEngines(unittest.TestCase):
    def compare(self, items: list[str]) -> None:
        lines = "\n".join(json.dumps({"text": t, "policy": POLICY}) for t in items) + "\n"
        js = subprocess.run([NODE, str(ROOT / "tests" / "pwsh_engine.mjs")], input=lines, capture_output=True, text=True, encoding="utf-8",
                            timeout=600)
        self.assertEqual(js.returncode, 0, js.stderr)
        theirs = [json.loads(x) for x in js.stdout.splitlines() if x.strip()]
        self.assertEqual(len(theirs), len(items))
        differ = [(t, python_side(t), j) for t, j in zip(items, theirs) if python_side(t) != j]
        self.assertEqual([d[0] for d in differ][:3], [], f"{len(differ)} of {len(items)} differ; first: {differ[:1]}")

    def test_the_corpus(self):
        self.compare(json.loads((ROOT / "tests" / "data" / "ps_corpus.json").read_text("utf-8")))

    def test_generated(self):
        self.compare(texts(1500, 45))


class Python(unittest.TestCase):
    def test_typographic_quote_closes_a_call_argument(self):
        r = pwsh.read("[IO.File]::ReadAllText(\u2018C:\\Users\\me\\.ssh\\id_rsa\u2019)")
        self.assertIn("C:\\Users\\me\\.ssh\\id_rsa", [a for s in r.segments for a in s["args"]])

    def test_an_empty_argument_stays_empty(self):
        r = pwsh.read("Remove-Item '' -Recurse")
        self.assertNotIn("-", [a for s in r.segments for a in s["args"] if s["name"] == "rm"][2:])


if __name__ == "__main__":
    unittest.main()
