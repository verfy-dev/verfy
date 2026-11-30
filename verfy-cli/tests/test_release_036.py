"""0.36.0: result receipts from Claude Code's PostToolUse, and network endpoints (method and path per host)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from verfy import hook, hookenv  # noqa: E402
from verfy.policy import load_policy, tighten  # noqa: E402
from verfy.precheck import check, shell_method  # noqa: E402
from verfy.receipts import Key, read_ledger, verify_ledger  # noqa: E402


def env(**kw):
    return {**os.environ, "PYTHONPATH": str(ROOT / "src"), **kw}


class ResultReceipts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.env = mock.patch.dict(os.environ, {"VERFY_HOME": str(self.home)})
        self.env.start()
        self.key = Key.generate()
        self.key.save(self.home / "key.json")

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def hook(self, event, payload):
        return subprocess.run([sys.executable, "-m", "verfy", "hook", event], input=json.dumps(payload), capture_output=True, text=True,
                              env=env(VERFY_HOME=str(self.home)), timeout=60)

    def call(self, **kw):
        return {"session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "ls -la"}, "cwd": str(self.home), **kw}

    def test_a_call_gets_its_result(self):
        p = self.hook("pre-tool-use", self.call(tool_use_id="toolu_1", hook_event_name="PreToolUse"))
        self.assertEqual((p.returncode, p.stdout.strip()), (0, ""))
        p = self.hook("post-tool-use", self.call(tool_use_id="toolu_1", hook_event_name="PostToolUse", tool_response={"stdout": "a", "stderr": ""}))
        self.assertEqual((p.returncode, p.stdout), (0, ""))
        ledger = read_ledger(self.home / "ledger.jsonl")
        self.assertEqual(len(ledger), 2)
        pre, post = ledger
        self.assertEqual(post["outcome"]["of"], pre["id"])
        self.assertEqual(post["outcome"]["status"], "ok")
        self.assertTrue(post["outcome"]["result_sha256"].startswith("sha256:"))
        self.assertIsInstance(post["outcome"]["duration_ms"], int)
        self.assertEqual((post["action"]["tool"], post["action"]["args_sha256"]), (pre["action"]["tool"], pre["action"]["args_sha256"]))
        self.assertTrue(verify_ledger(ledger, self.key.public)["ok"])
        # the same call is not completed twice
        self.hook("post-tool-use", self.call(tool_use_id="toolu_1", hook_event_name="PostToolUse", tool_response={}))
        self.assertEqual(len(read_ledger(self.home / "ledger.jsonl")), 2)

    def test_matched_without_a_tool_use_id(self):
        self.hook("pre-tool-use", self.call(hook_event_name="PreToolUse"))
        self.hook("post-tool-use", self.call(hook_event_name="PostToolUse", tool_response={"interrupted": True}))
        post = read_ledger(self.home / "ledger.jsonl")[-1]
        self.assertEqual(post["outcome"]["status"], "error")

    def test_nothing_for_a_call_the_hook_did_not_see_or_blocked(self):
        self.hook("post-tool-use", self.call(tool_use_id="toolu_x", hook_event_name="PostToolUse", tool_response={}))
        self.assertFalse((self.home / "ledger.jsonl").exists())
        p = self.hook("pre-tool-use", self.call(tool_use_id="toolu_2", tool_input={"command": "rm -rf /"}))
        self.assertIn('"deny"', p.stdout)
        self.hook("post-tool-use", self.call(tool_use_id="toolu_2", tool_input={"command": "rm -rf /"}, tool_response={}))
        self.assertEqual(len(read_ledger(self.home / "ledger.jsonl")), 1)  # a blocked call never ran

    def test_never_disturbs_the_agent(self):
        for raw in ("", "not json", "[]", json.dumps({"tool_name": 5})):
            p = subprocess.run([sys.executable, "-m", "verfy", "hook", "post-tool-use"], input=raw, capture_output=True, text=True,
                               env=env(VERFY_HOME=str(self.home)), timeout=60)
            self.assertEqual((p.returncode, p.stdout), (0, ""), raw)

    def test_failure_event(self):
        self.assertTrue(hook.response_failed({"hook_event_name": "PostToolUseFailure"}))
        self.assertTrue(hook.response_failed({"tool_response": {"is_error": True}}))
        self.assertTrue(hook.response_failed({"tool_response": {"error": "boom"}}))
        self.assertFalse(hook.response_failed({"tool_response": {"stdout": "ok", "error": ""}}))
        self.assertFalse(hook.response_failed({"tool_response": "text"}))

    def test_calls_waiting_are_bounded(self):
        for i in range(hook.CALLS_KEPT + 20):
            hook.remember_call(self.home, {"tool_use_id": f"t{i}"}, {"of": f"rcpt_{i}"})
        data = json.loads((self.home / hook.CALLS_FILE).read_text("utf-8"))
        self.assertEqual(len(data), hook.CALLS_KEPT)
        self.assertIsNone(hook.take_call(self.home, {"tool_use_id": "t0"}))  # the oldest went first

    def test_install_adds_post_tool_use(self):
        out, changed = hook.with_claude_hooks({})
        self.assertTrue(changed)
        self.assertEqual(out["hooks"]["PostToolUse"][0]["hooks"][0]["command"], hook.POST_TOOL_COMMAND)
        again, changed = hook.with_claude_hooks(out)
        self.assertFalse(changed)
        self.assertEqual(again, out)


class Endpoints(unittest.TestCase):
    POL = {"network": {"allow": [], "deny": [], "unknown": "ask",
                       "endpoints": [{"host": "api.github.com", "allow": ["GET /repos/*", "POST /repos/*/issues"], "then": "deny"}]}}

    def run_(self, action):
        return check(action, load_policy(self.POL))

    def test_policy_checks(self):
        for bad in ([{"host": "x"}, 1], [{"host": "x", "allow": ["get"]}], [{"host": "x", "allow": ["GET repos"]}],
                    [{"host": "x", "then": "allow"}], [{"allow": ["GET /"]}], [{"host": "x", "extra": 1}], {"host": "x"}):
            with self.assertRaises(ValueError, msg=bad):
                load_policy({"network": {"endpoints": bad}})
        load_policy(self.POL)

    def test_methods_and_paths(self):
        self.assertEqual(self.run_({"tool": "fetch_url", "arguments": {"url": "https://api.github.com/repos/a/b?x=1"}})["verdict"], "allow")
        d = self.run_({"tool": "Bash", "arguments": {"command": "curl -XPATCH https://api.github.com/repos/a/b"}})
        self.assertEqual(d["verdict"], "deny")
        self.assertIn("`PATCH /repos/a/b` on `api.github.com`", d["findings"][0]["message"])
        self.assertEqual(self.run_({"tool": "Bash", "arguments": {"command": "wget --post-data=x https://api.github.com/repos/a/b/issues"}})["verdict"], "allow")

    def test_shell_method(self):
        for cmd, want in (("curl https://x", "GET"), ("curl -X post https://x", "POST"), ("curl --request=PUT https://x", "PUT"),
                          ("curl --json '{}' https://x", "POST"), ("curl -T f https://x", "PUT"), ("curl -I https://x", "HEAD"),
                          ("wget --method=DELETE https://x", "DELETE"), ("wget https://x", "GET"), ("python fetch.py https://x", None)):
            self.assertEqual(shell_method(cmd), want, cmd)

    def test_a_cloned_policy_may_add_endpoints(self):
        base = load_policy({})
        out = tighten(base, {"network": {"endpoints": [{"host": "api.github.com", "allow": ["GET /*"]}, {"host": "x", "allow": ["nope"]}]}})
        self.assertEqual(out["network"]["endpoints"], [{"host": "api.github.com", "allow": ["GET /*"]}])
        both = tighten(load_policy(self.POL), {"network": {"endpoints": [{"host": "api.github.com", "allow": ["GET /repos/a/*"]}]}})
        d = check({"tool": "fetch_url", "arguments": {"url": "https://api.github.com/repos/z/y"}}, both)
        self.assertEqual(d["verdict"], "ask")  # every matching entry must allow it


if __name__ == "__main__":
    unittest.main()
