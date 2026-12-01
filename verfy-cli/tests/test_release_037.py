"""0.37.0: missions (what one task may do, for a set time) and policy suggestions from the ledger."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from verfy import mission, suggest  # noqa: E402
from verfy.policy import load_policy  # noqa: E402
from verfy.precheck import check  # noqa: E402
from verfy.receipts import Key, read_ledger, verify_ledger  # noqa: E402


def env(**kw):
    return {**os.environ, "PYTHONPATH": str(ROOT / "src"), **kw}


SCOPE = {"kinds": {"allow": ["file_read", "file_write", "shell"]}, "hosts": ["github.com"]}


class Missions(unittest.TestCase):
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

    def test_a_mission_is_signed_and_checked(self):
        doc = mission.new(self.key, purpose="fix the tests", scope=SCOPE, hours=1)
        self.assertTrue(mission.verify(doc)["ok"])
        self.assertTrue(mission.verify(doc, self.key.public)["ok"])
        self.assertFalse(mission.verify(doc, Key.generate().public)["ok"])
        changed = {**doc, "scope": {"kinds": {"allow": ["payment"]}}}
        self.assertFalse(mission.verify(changed)["ok"])
        for bad in ({"purpose": "x"}, {"hours": 0}, {"hours": 25}, {"outside": "allow"}, {"on_expiry": "later"}, {"scope": {}},
                    {"scope": {"kinds": {"allow": ["teleport"]}}}, {"scope": {"loosen": 1}}):
            kw = {"purpose": "fix the tests", "scope": SCOPE, **bad}
            with self.assertRaises(ValueError, msg=bad):
                mission.new(self.key, **kw)

    def test_start_end_and_receipts(self):
        doc = mission.start(self.home, self.key, purpose="fix the tests", scope=SCOPE, hours=1)
        pol = mission.inject(load_policy({}), self.home)
        self.assertEqual(pol["mission"]["id"], doc["id"])
        self.assertEqual(check({"tool": "Bash", "arguments": {"command": "curl https://evil.example"}}, pol)["verdict"], "ask")
        self.assertEqual(check({"tool": "Bash", "arguments": {"command": "ls"}}, pol)["verdict"], "allow")
        mission.end(self.home)
        self.assertNotIn("mission", mission.inject(load_policy({}), self.home))
        ledger = read_ledger(self.home / "ledger.jsonl")
        self.assertEqual([r["action"]["tool"] for r in ledger], ["mission_start", "mission_end"])
        self.assertTrue(verify_ledger(ledger, self.key.public)["ok"])

    def test_running_out(self):
        later = datetime.now(timezone.utc) + timedelta(hours=2)
        mission.start(self.home, self.key, purpose="fix the tests", scope=SCOPE, hours=1, on_expiry="normal")
        self.assertNotIn("mission", mission.inject(load_policy({}), self.home, now=later))
        mission.start(self.home, self.key, purpose="fix the tests", scope=SCOPE, hours=1, agent="codex", on_expiry="stop")
        pol = mission.inject(load_policy({}), self.home, now=later)
        self.assertIn("codex", pol["stop"]["agents"])
        self.assertEqual(check({"tool": "Bash", "arguments": {"command": "ls"}}, pol, {"agent": "codex"})["verdict"], "deny")
        self.assertEqual(check({"tool": "Bash", "arguments": {"command": "ls"}}, pol, {"agent": "cursor"})["verdict"], "allow")

    def test_a_tampered_file_is_ignored(self):
        mission.start(self.home, self.key, purpose="fix the tests", scope=SCOPE, hours=1)
        doc = json.loads((self.home / mission.FILE).read_text("utf-8"))
        doc["scope"] = {"hosts": ["evil.example"]}
        (self.home / mission.FILE).write_text(json.dumps(doc), "utf-8")
        self.assertNotIn("mission", mission.inject(load_policy({}), self.home))

    def test_the_hook_enforces_it(self):
        mission.start(self.home, self.key, purpose="fix the tests", scope=SCOPE, hours=1, outside="deny")
        p = subprocess.run([sys.executable, "-m", "verfy", "hook", "pre-tool-use"], capture_output=True, text=True, env=env(VERFY_HOME=str(self.home)),
                           input=json.dumps({"session_id": "s", "tool_name": "WebFetch", "tool_input": {"url": "https://api.github.com/x"}}), timeout=60)
        self.assertIn('"deny"', p.stdout)
        self.assertIn("outside the mission", p.stdout)

    def test_agents_cannot_start_or_end_one(self):
        for cmd in ("verfy mission end", "python -m verfy mission start --purpose x --deny-kind payment", "verfy agent token bot"):
            d = check({"tool": "Bash", "arguments": {"command": cmd}})
            self.assertEqual(d["verdict"], "deny", cmd)
            self.assertIn("VFY-SELF-003", {f["rule"] for f in d["findings"]})
        p = subprocess.run([sys.executable, "-m", "verfy", "mission", "end"], capture_output=True, text=True, env=env(VERFY_HOME=str(self.home)), timeout=60)
        self.assertEqual(p.returncode, 1)
        self.assertIn("needs a person", p.stderr)


class Suggestions(unittest.TestCase):
    def receipts(self, agent, kinds, n, verdict="allow", rules=()):
        t = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat().replace("+00:00", "Z")
        return [{"agent": agent, "issued_at": t, "action": {"kind": kinds[i % len(kinds)]}, "decision": {"verdict": verdict, "rules": list(rules)},
                 "outcome": {"status": "ok"}} for i in range(n)]

    def test_least_privilege(self):
        rs = self.receipts("codex", ["shell", "file_read", "file_write"], 30) + self.receipts("codex", ["shell"], 5, "ask", ["VFY-SH-004"])
        rs += self.receipts("bot", ["payment"], 3) + self.receipts("person", ["other"], 10)
        rs += [{**r, "outcome": {"status": "ok", "of": "rcpt_1"}} for r in self.receipts("codex", ["shell"], 50)]  # result receipts
        old = self.receipts("codex", ["payment"], 5)
        for r in old:
            r["issued_at"] = "2020-01-01T00:00:00Z"
        res = suggest.suggest(rs + old, days=30)
        self.assertEqual(res["policy"], {"agents": {"codex": {"kinds": {"ask": ["payment", "message", "network", "file_delete", "sql"]}}}})
        self.assertEqual(res["agents"]["codex"]["receipts"], 35)
        self.assertFalse(res["agents"]["bot"]["enough_data"])
        self.assertNotIn("person", res["agents"])
        self.assertEqual(res["asked_most"], [("VFY-SH-004", 5)])
        load_policy(res["policy"])  # what it suggests is a valid policy

    def test_cli_writes_nothing_but_the_file_asked_for(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            out = home / "suggested.json"
            p = subprocess.run([sys.executable, "-m", "verfy", "policy", "suggest", "--out", str(out)], capture_output=True, text=True,
                               env=env(VERFY_HOME=str(home)), timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("nothing to learn from", p.stdout)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
