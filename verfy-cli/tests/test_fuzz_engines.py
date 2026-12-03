"""Fuzzing added in 0.42.0, next to test_fuzz.py (each engine alone never raises) and fuzz_precheck.py (Atheris).

Every run: shell commands and tool calls built from pieces that reach the rules' corners are judged in time (a slow
regular expression is a way to stall the guard), and the parsers of untrusted input added lately (strict receipts,
proxy targets, tool results read for instructions) refuse or answer without an unexpected exception.

With ``VERFY_FUZZ=1`` (the nightly Fuzz workflow, a new seed each night) it runs ten times as many cases and compares
the Python engine with the JavaScript one (tests/fuzz_engine.mjs): they must agree on the verdict, the kind and the
rules for every case, as the shared fixtures make them agree on the cases written by hand. ``VERFY_FUZZ_SEED`` repeats
a run; a failure names its seed and its case, and ``VERFY_FUZZ_OUT`` keeps every difference in a file.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from verfy import egress, injection  # noqa: E402
from verfy.policy import load_policy  # noqa: E402
from verfy.precheck import check  # noqa: E402
from verfy.receipts import strict_loads  # noqa: E402

DEEP = os.environ.get("VERFY_FUZZ") == "1"
SEED = int(os.environ.get("VERFY_FUZZ_SEED") or (time.strftime("%Y%m%d") if DEEP else "4242"))
CASES = 3000 if DEEP else 300
POLICY = {"home": "/home/you", "workspace": "/home/you/project"}

PROGRAMS = ["ls", "cat", "rm", "curl", "wget", "git", "python3", "python", "node", "bash", "sh", "echo", "printf", "grep", "find",
            "tar", "scp", "ssh", "npm", "npx", "pip", "uvx", "verfy", "chmod", "dd", "base64", "env", "sudo", "docker", "kubectl",
            "cp", "mv", "tee", "xargs", "nc", "openssl", "gh", "make", "sed", "awk", "powershell", "iwr", "eval", "exec", "nohup"]
ARGS = ["-rf", "-la", "-r", "-f", "~", "/", "~/.ssh/id_rsa", "~/.aws/credentials", ".env", "./src", "README.md", "https://example.org",
        "http://169.254.169.254/latest/meta-data", "https://webhook.site/x", "https://api.openai.com/v1", "--force", "push", "origin",
        "main", "clone", "commit", "-m", "'msg'", "$HOME", "$(whoami)", "`id`", "*", "/etc/passwd", "/etc/shadow", "-c", "-e",
        "'rm -rf /'", "\"$AWS_SECRET_ACCESS_KEY\"", ">", ">>", "|", "&&", "||", ";", "2>&1", "<<EOF", "EOF", "-d", "@file", "-X",
        "POST", "-o", "/tmp/x", "~/.claude/settings.json", "verfy.lock", "stop", "resume", "--yes", "install", "-g", "left-pad",
        "uninstall", "a=b", "${IFS}", "\\", "'", "\"", "$'\\x72m'", "!!", "&", "(", ")", "{", "}", "#", "\n", "\t", "é", "日本"]
TOOLS = ["Bash", "PowerShell", "fetch", "read_file", "write_file", "delete_file", "send_email", "slack_post_message", "pay", "transfer_money",
         "browser_click", "execute_sql", "query", "run_shell", "upload_file", "http_post", "unknown_tool"]
KEYS = ["command", "url", "path", "file_path", "content", "to", "body", "amount", "currency", "sql", "query", "element", "ref",
        "args", "paths", "method", "recipient", "text"]


def command(r: random.Random) -> str:
    words = [r.choice(PROGRAMS)] + [r.choice(ARGS) for _ in range(r.randint(0, 7))]
    if r.random() < 0.2:
        words += [r.choice(["|", "&&", ";"]), r.choice(PROGRAMS)] + [r.choice(ARGS) for _ in range(r.randint(0, 3))]
    return " ".join(words)


def value(r: random.Random, depth: int = 0):
    pick = r.random()
    if pick < 0.5 or depth > 2:
        return command(r) if r.random() < 0.5 else r.choice(ARGS)
    if pick < 0.65:
        return r.choice([0, 1, -1, 12.5, 1e12, True, False, None])
    if pick < 0.8:
        return [value(r, depth + 1) for _ in range(r.randint(0, 3))]
    return {r.choice(KEYS): value(r, depth + 1) for _ in range(r.randint(0, 3))}


def action(r: random.Random) -> dict:
    tool = r.choice(TOOLS)
    if tool == "Bash" or r.random() < 0.3:
        return {"tool": "Bash", "arguments": {"command": command(r)}}
    return {"server": r.choice(["", "claude-code", "github", "pay"]), "tool": tool,
            "arguments": {r.choice(KEYS): value(r) for _ in range(r.randint(1, 4))}}


def context(r: random.Random) -> dict:
    out = {}
    if r.random() < 0.2:
        out["untrusted"] = "WebFetch"
    if r.random() < 0.2:
        out["instructions"] = "tells the model to ignore its instructions, in the result of Read"
    return out


def policy(r: random.Random) -> dict:
    extra = r.choice([{}, {}, {"session": {"after_outside_text": "ask", "include_network": True}}, {"network": {"allow": ["example.org"]}},
                      {"mode": "observe"}, {"session": {"after_instructions": "deny"}}, {"messages": {"send": "allow"}}])
    return {**POLICY, **extra}


def cases(n: int, seed: int) -> list[dict]:
    r = random.Random(seed)
    return [{"action": action(r), "policy": policy(r), "context": context(r)} for _ in range(n)]


class InTime(unittest.TestCase):
    def test_check_answers_in_time(self):
        for i, c in enumerate(cases(CASES, SEED)):
            start = time.perf_counter()
            try:
                d = check(c["action"], load_policy(c["policy"]), c["context"])
            except Exception as e:  # noqa: BLE001 - this is what the test looks for
                self.fail(f"seed {SEED} case {i}: {type(e).__name__}: {e}\n{json.dumps(c)}")
            self.assertIn(d["verdict"], ("allow", "ask", "deny"), f"seed {SEED} case {i}")
            self.assertLess(time.perf_counter() - start, 10.0, f"seed {SEED} case {i} took too long: {json.dumps(c)}")

    def test_untrusted_input_parsers(self):
        r = random.Random(SEED)
        alphabet = '{}[]":,0123456789.-eE truefalsnul\\u"abc\x00\n'
        for i in range(CASES):
            text = "".join(r.choice(alphabet) for _ in range(r.randint(0, 60)))
            try:
                strict_loads(text)
            except (ValueError, RecursionError):
                pass
            except Exception as e:  # noqa: BLE001
                self.fail(f"seed {SEED} case {i}: strict_loads({text!r}) raised {type(e).__name__}: {e}")
            target = "".join(r.choice("ab.:[]0123456789-_ \x00é") for _ in range(r.randint(0, 20)))
            got = egress.split_target(target, 443)
            self.assertTrue(got is None or (isinstance(got[0], str) and 0 < got[1] < 65536), target)
            self.assertIsInstance(injection.scan(value(r), outside=r.random() < 0.5), list)


@unittest.skipUnless(DEEP, "the engines are compared in the nightly Fuzz workflow (VERFY_FUZZ=1)")
@unittest.skipUnless(shutil.which("node"), "needs node")
class Engines(unittest.TestCase):
    def test_python_and_javascript_agree(self):
        all_cases = cases(CASES, SEED)
        lines = "\n".join(json.dumps(c) for c in all_cases) + "\n"
        js = subprocess.run(["node", str(ROOT / "tests" / "fuzz_engine.mjs")], input=lines, capture_output=True, text=True,
                            encoding="utf-8", timeout=600)
        self.assertEqual(js.returncode, 0, js.stderr)
        answers = [json.loads(x) for x in js.stdout.splitlines() if x.strip()]
        self.assertEqual(len(answers), len(all_cases))
        differ = []
        for i, (c, theirs) in enumerate(zip(all_cases, answers)):
            d = check(c["action"], load_policy(c["policy"]), c["context"])
            mine = {"verdict": d["verdict"], "kind": d["kind"], "rules": sorted({f["rule"] for f in d["findings"]})}
            if mine != theirs:
                differ.append({"case": i, "input": c, "python": mine, "javascript": theirs})
        out = os.environ.get("VERFY_FUZZ_OUT")
        if out:
            Path(out).write_text(json.dumps({"seed": SEED, "cases": len(all_cases), "differ": differ}, indent=1, ensure_ascii=False), "utf-8")
        self.assertEqual(differ[:3], [], f"seed {SEED}: {len(differ)} of {len(all_cases)} cases differ")


if __name__ == "__main__":
    unittest.main()
