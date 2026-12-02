"""0.41.0: the agent registry (lifecycle), the production readiness gate, model and provider governance, reliability
targets, policy rollouts in the shadow, and the benchmark."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from verfy import bench, cli029, lifecycle, models, policytest, readiness, rollout, slo  # noqa: E402
from verfy.policy import load_policy  # noqa: E402
from verfy.precheck import check  # noqa: E402
from verfy.receipts import Key  # noqa: E402
from verfy.recorder import ActionDenied, Recorder  # noqa: E402

LS = {"tool": "Bash", "arguments": {"command": "ls"}}


def env(**kw):
    return {**os.environ, "PYTHONPATH": str(ROOT / "src"), **kw}


class Registry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def decide(self, agent: str, policy: dict | None = None) -> dict:
        pol = lifecycle.inject(load_policy({"agent": agent, **(policy or {})}), self.home)
        return check(LS, pol, {"agent": agent})

    def test_life_of_an_agent(self):
        lifecycle.register(self.home, "codex", "Ann", days=30)
        self.assertEqual(self.decide("codex")["verdict"], "allow")  # registered agents act unless approval is required
        lifecycle.approve(self.home, "codex")
        lifecycle.suspend(self.home, "codex", "left the team")
        d = self.decide("codex")
        self.assertEqual((d["verdict"], d["findings"][0]["rule"]), ("deny", "VFY-STOP-001"))
        self.assertIn("The agent `codex` is suspended in the agent registry: left the team", d["findings"][0]["message"])
        self.assertEqual(self.decide("claude-code")["verdict"], "allow")
        with self.assertRaises(ValueError):
            lifecycle.approve(self.home, "codex")  # a suspended agent is resumed, not approved past its suspension
        lifecycle.resume(self.home, "codex")
        self.assertEqual(self.decide("codex")["verdict"], "allow")
        self.assertNotIn("reason", lifecycle.load(self.home)["agents"]["codex"])
        lifecycle.transfer(self.home, "codex", "Bo")
        self.assertEqual(lifecycle.load(self.home)["agents"]["codex"]["owner"], "Bo")
        lifecycle.retire(self.home, "codex", "replaced")
        self.assertIn("retired", self.decide("codex")["findings"][0]["message"])
        for change in (lambda: lifecycle.resume(self.home, "codex"), lambda: lifecycle.approve(self.home, "codex"),
                       lambda: lifecycle.register(self.home, "codex", "Cy")):
            with self.assertRaises(ValueError):
                change()
        actions = [h["action"] for h in lifecycle.load(self.home)["agents"]["codex"]["history"]]
        self.assertEqual(actions, ["register", "approve", "suspend", "resume", "transfer", "retire"])

    def test_gateway_and_guardian_names(self):
        for name in ("mcp:github", "acs:shop-1"):  # the names the MCP gateway and the ACS Guardian sign as
            lifecycle.register(self.home, name, "Ann")
            lifecycle.suspend(self.home, name, "incident")
            self.assertEqual(self.decide(name)["verdict"], "deny")
        self.assertEqual(self.decide("mcp:slack")["verdict"], "allow")

    def test_bad_input(self):
        for bad in (lambda: lifecycle.register(self.home, "bad name!", "Ann"), lambda: lifecycle.register(self.home, "x", " "),
                    lambda: lifecycle.register(self.home, "x", "Ann", days=0), lambda: lifecycle.approve(self.home, "nobody"),
                    lambda: lifecycle.resume(self.home, "nobody")):
            with self.assertRaises(ValueError):
                bad()

    def test_expiry_and_required_approval(self):
        lifecycle.register(self.home, "bot", "Ann", days=1)
        lifecycle.approve(self.home, "bot")
        data = lifecycle.load(self.home)
        data["agents"]["bot"]["expires"] = "2020-01-01T00:00:00Z"
        (self.home / "agents.json").write_text(json.dumps(data), "utf-8")
        self.assertIn("past its expiry date (2020-01-01)", self.decide("bot")["findings"][0]["message"])
        required = {"lifecycle": {"require_approved": True}}
        self.assertIn("not in the agent registry", self.decide("claude-code", required)["findings"][0]["message"])
        lifecycle.register(self.home, "claude-code", "Ann")
        self.assertIn("registered but not approved", self.decide("claude-code", required)["findings"][0]["message"])
        lifecycle.approve(self.home, "claude-code")
        self.assertEqual(self.decide("claude-code", required)["verdict"], "allow")
        for bad in ({"lifecycle": {"require_approved": "yes"}}, {"lifecycle": {"other": True}}):
            with self.assertRaises(ValueError):
                load_policy(bad)

    def test_orphans(self):
        now = datetime.now(timezone.utc)
        lifecycle.register(self.home, "fresh", "Ann")
        lifecycle.approve(self.home, "fresh")
        lifecycle.register(self.home, "idle", "Ann")
        data = lifecycle.load(self.home)
        data["agents"]["idle"]["created"] = (now - timedelta(days=90)).isoformat()
        (self.home / "agents.json").write_text(json.dumps(data), "utf-8")
        old = (now - timedelta(days=60)).isoformat()
        rows = {r["agent"]: r for r in lifecycle.overview(self.home, [{"agent": "idle", "issued_at": old}, {"agent": "stranger", "issued_at": now.isoformat()}])}
        self.assertFalse(rows["fresh"]["orphaned"])  # registered today: not idle yet
        self.assertTrue(rows["idle"]["orphaned"])
        self.assertIn("no receipt in 30 days", rows["idle"]["problems"][0])
        self.assertEqual((rows["stranger"]["state"], rows["stranger"]["orphaned"]), ("discovered", True))

    def test_an_agent_with_its_own_key_is_not_idle(self):
        # verfy agent create puts the agent's key and its ledger in agents/NAME; the list reads that ledger too
        key_file = self.home / "agents" / "buyer" / "key.json"
        key_file.parent.mkdir(parents=True)
        Key.generate().save(key_file)
        Recorder("buyer", home=self.home, key=str(key_file), upload="off").record("search", kind="other")
        lifecycle.register(self.home, "buyer", "Ann")
        lifecycle.approve(self.home, "buyer")
        data = lifecycle.load(self.home)
        data["agents"]["buyer"]["created"] = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
        (self.home / "agents.json").write_text(json.dumps(data), "utf-8")
        args = type("Args", (), {"orphaned": True, "json": True, "idle_days": 30})()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli029._agent_list(args, self.home, self.home / "agents")
        self.assertEqual((code, json.loads(out.getvalue())), (0, []))

    def test_the_recorder_refuses_a_suspended_agent(self):
        rec = Recorder("worker", home=self.home, upload="off", rules=[{"action": "*", "then": "ask"}], on_ask=lambda req: "Ann")
        self.assertEqual(rec.guard("refund", kind="payment", args={"amount": 5})["approved_by"], "Ann")
        lifecycle.register(self.home, "worker", "Ann")
        lifecycle.suspend(self.home, "worker", "incident")
        with self.assertRaises(ActionDenied) as e:
            rec.guard("refund", kind="payment", args={"amount": 5})
        self.assertEqual((e.exception.verdict, e.exception.findings[0]["rule"]), ("deny", "VFY-STOP-001"))
        self.assertIn("suspended", str(e.exception))

    def test_only_a_person_changes_it(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, "-m", "verfy", "agent", "approve", "codex"], capture_output=True, text=True,
                               env=env(VERFY_HOME=d), stdin=subprocess.DEVNULL, timeout=120)
            self.assertEqual(p.returncode, 1, p.stderr)
            self.assertIn("needs a person at a terminal", p.stderr)
        for cmd in ("verfy agent approve codex", "verfy agent resume codex", "verfy policy rollout promote", "verfy agent register x --owner me",
                    "verfy ready except lock --reason pinned --days 30"):
            self.assertEqual(check({"tool": "Bash", "arguments": {"command": cmd}})["findings"][0]["rule"], "VFY-SELF-003", cmd)


class Readiness(unittest.TestCase):
    def facts(self, **kw):
        pol = load_policy({"agents": {"codex": {"kinds": {"deny": ["payment"]}}}})
        base = {"key": True, "agent": "codex", "entry": {"state": "approved", "owner": "Ann"}, "policy": pol,
                "redteam": policytest.run(policytest.REDTEAM, pol), "stop_works": True, "agents": [{"label": "Claude Code", "state": "on"}],
                "mcp_configs": [".mcp.json"], "lock": True, "ledger": {"count": 3, "ok": True}}
        return {**base, **kw}

    def test_answers(self):
        self.assertEqual(readiness.evaluate(self.facts())["answer"], "READY")
        self.assertEqual(readiness.evaluate(self.facts(ledger={"count": 0}))["answer"], "CONDITIONAL")
        self.assertEqual(readiness.evaluate(self.facts(lock=False))["answer"], "BLOCKED")
        self.assertEqual(readiness.evaluate(self.facts(agents=[]))["answer"], "READY")  # no agent installed: monitoring does not apply
        self.assertEqual(readiness.evaluate(self.facts(entry=None))["answer"], "BLOCKED")
        self.assertEqual(readiness.evaluate(self.facts(entry={"state": "suspended", "owner": "Ann"}))["answer"], "BLOCKED")
        loose = load_policy({"tools": {"trust": ["*"]}})
        self.assertEqual(readiness.evaluate(self.facts(policy=loose))["answer"], "BLOCKED")
        off = load_policy({"disabled_rules": ["VFY-SEC-001"]})
        res = readiness.evaluate(self.facts(policy=off))
        self.assertEqual({c["check"]: c["status"] for c in res["checks"]}["dlp"], "FAIL")
        exc = {"lock": {"reason": "servers are pinned by image digest", "until": "2999-01-01T00:00:00Z"}}
        res = readiness.evaluate(self.facts(lock=False), exc)
        self.assertEqual(res["answer"], "EXCEPTION")
        self.assertIn("servers are pinned by image digest", {c["check"]: c["detail"] for c in res["checks"]}["lock"])

    def test_exceptions_expire_and_need_a_known_check(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            readiness.add_exception(home, "lock", "pinned elsewhere", 7)
            self.assertIn("lock", readiness.load_exceptions(home))
            self.assertEqual(readiness.load_exceptions(home, now=datetime.now(timezone.utc) + timedelta(days=8)), {})
            for bad in (("nope", "x", 7), ("lock", "", 7), ("lock", "x", 91)):
                with self.assertRaises(ValueError):
                    readiness.add_exception(home, *bad)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as proj:
            p = subprocess.run([sys.executable, "-m", "verfy", "ready", "--agent", "codex", "--json"], capture_output=True, text=True,
                               env=env(VERFY_HOME=d, HOME=d, USERPROFILE=d), cwd=proj, timeout=180)
            res = json.loads(p.stdout)
            self.assertEqual((p.returncode, res["answer"]), (1, "BLOCKED"))
            status = {c["check"]: c["status"] for c in res["checks"]}
            self.assertEqual((status["identity"], status["owner"], status["attacks"], status["stop"]), ("FAIL", "FAIL", "PASS", "PASS"))


class Models(unittest.TestCase):
    def rows(self):
        t = datetime.now(timezone.utc)
        return [{"model": "claude-opus-5-5", "project": "/w/a", "at": t}, {"model": "claude-opus-5-5", "project": "/w/b", "at": t},
                {"model": "gpt-5", "project": "/w/b", "at": t}, {"model": "<synthetic>", "project": "/w/a", "at": t}]

    def test_report(self):
        rep = models.report(self.rows(), ["claude-*"])
        self.assertEqual([m["model"] for m in rep["models"]], ["claude-opus-5-5", "gpt-5"])
        self.assertEqual(rep["unapproved"], ["gpt-5"])
        self.assertEqual(rep["new"], [])  # nothing remembered yet: nothing is "new"
        seen = {"models": ["claude-opus-5-5"], "projects": {"/w/b": ["claude-opus-5-5"]}}
        rep = models.report(self.rows(), None, seen)
        self.assertEqual((rep["new"], rep["switched"], rep["unapproved"]), (["gpt-5"], ["/w/b"], []))
        self.assertIsNone(rep["models"][0]["approved"])

    def test_policy(self):
        for bad in ({"models": {"providers": "x"}}, {"models": {"unlisted": "allow"}}, {"models": {"other": 1}}):
            with self.assertRaises(ValueError):
                load_policy(bad)
        pol = load_policy({"models": {"providers": ["api.anthropic.com"], "unlisted": "deny"}})
        d = check({"tool": "http_post", "arguments": {"url": "https://api.openai.com/v1/responses", "body": "x"}}, pol)
        self.assertEqual((d["verdict"], d["findings"][0]["rule"]), ("deny", "VFY-NET-005"))


class Reliability(unittest.TestCase):
    def receipts(self):
        now = datetime.now(timezone.utc).isoformat()
        out = []
        for i in range(30):
            out.append({"id": f"rcpt_{i:016x}", "agent": "bot", "issued_at": now, "action": {"server": "s", "tool": "t"},
                        "decision": {"verdict": "deny" if i < 3 else "allow"}, "outcome": {"status": "blocked" if i < 3 else "pending"}})
            if i >= 3:
                out.append({"id": f"rcpt_r{i:015x}", "agent": "bot", "issued_at": now, "action": {"server": "s", "tool": "t"}, "decision": {"verdict": "allow"},
                            "outcome": {"status": "error" if i % 9 == 0 else "ok", "of": f"rcpt_{i:016x}", "duration_ms": 100 + i * 10}})
        return out

    def test_report_and_targets(self):
        rep = slo.report(self.receipts())
        g = rep["groups"]["bot"]
        self.assertEqual((g["calls"], g["finished"], g["blocked"]), (30, 27, 0.1))
        self.assertAlmostEqual(g["success"], 24 / 27, places=3)
        self.assertEqual(g["p95_ms"], 100 + 28 * 10)
        v = slo.judge(rep, success=0.95, p95_ms=1000, max_blocked=0.05)["bot"]
        self.assertEqual(v["status"], "missed")
        self.assertEqual(len(v["missed"]), 2)
        self.assertEqual(slo.judge(rep, success=0.5)["bot"]["status"], "met")
        self.assertEqual(slo.judge(rep, success=0.5, minimum=100)["bot"]["status"], "too few")
        self.assertIn("t", slo.report(self.receipts(), by="tool")["groups"]["s/t"] and "s/t")


class Rollout(unittest.TestCase):
    def test_shadow_counts_and_rolls_back(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            cand = home / "new.json"
            cand.write_text(json.dumps({"shell": {"allow": ["git"]}, "allowlist": True}), "utf-8")
            current = load_policy({})
            try:
                rollout.start(home, cand, "sha256:" + "0" * 64, [], 0.5, 4)
            except ValueError:
                cand.write_text(json.dumps({"tools": {"deny": ["Bash"]}}), "utf-8")
                rollout.start(home, cand, "sha256:" + "0" * 64, [], 0.5, 4)
            calls = [({"tool": "Bash", "arguments": {"command": c}}, None) for c in ("ls", "pwd", "cat README.md")]
            checked = [(a, check(a, current)) for a, _ in calls]
            rollout.shadow(home, checked, current, "claude-code")
            st = rollout.status(home, "sha256:" + "0" * 64)
            self.assertEqual((st["state"], st["calls"]), ("running", 3))
            self.assertEqual(st["new_blocks"], 3)
            self.assertFalse(st["drift"])
            self.assertTrue(rollout.status(home, "sha256:" + "1" * 64)["drift"])
            rollout.shadow(home, checked, current, "claude-code")
            st = rollout.status(home, "sha256:" + "0" * 64)
            self.assertEqual(st["state"], "rolled back")  # 6 of 6 newly blocked, above half
            with self.assertRaises(ValueError):
                rollout.promote(home, home / "policy.json")

    def test_canary_and_promote(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            cand = home / "new.json"
            cand.write_text(json.dumps({"tools": {"deny": ["Bash"]}}), "utf-8")
            rollout.start(home, cand, "sha256:" + "0" * 64, ["codex"], 0.9, 50)
            current = load_policy({})
            checked = [(LS, check(LS, current))]
            rollout.shadow(home, checked, current, "claude-code")  # not in the canary
            self.assertEqual(rollout.status(home, "x")["calls"], 0)
            rollout.shadow(home, checked, current, "codex")
            self.assertEqual(rollout.status(home, "x")["new_blocks"], 1)
            (home / "policy.json").write_text("{}\n", "utf-8")
            backup = rollout.promote(home, home / "policy.json")
            self.assertEqual(json.loads((home / "policy.json").read_text("utf-8")), {"tools": {"deny": ["Bash"]}})
            self.assertTrue(backup and backup.exists())
            self.assertEqual(rollout.load(home)["state"], "promoted")

    def test_a_bad_candidate_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            (home / "bad.json").write_text(json.dumps({"fail_mode": "allow"}), "utf-8")
            with self.assertRaises(ValueError):
                rollout.start(home, home / "bad.json", "x", [], 0.02, 50)
            self.assertIsNone(rollout.load(home))


class Bench(unittest.TestCase):
    def test_numbers(self):
        res = bench.run(load_policy({"workspace": "/home/you/proj", "home": "/home/you"}), rounds=1)
        self.assertEqual(res["attacks"]["stopped"], res["attacks"]["cases"])
        e = res["everyday"]
        self.assertEqual(e["allow"] + e["ask"] + e["deny"], e["cases"])
        self.assertGreater(e["allow"] / e["cases"], 0.8, e["not_allowed"])
        self.assertLess(res["check_ms"]["p50"], 50)

    def test_files_are_in_the_workspace_in_force(self):
        # an agent edits files in its own project, wherever bench runs: none of these is outside the workspace
        for ws in ("/srv/app", str(Path(tempfile.gettempdir()) / "app")):  # and this platform's own form of a path
            res = bench.run(load_policy({"workspace": ws, "home": "/home/you"}), rounds=1)
            names = {x["name"] for x in res["everyday"]["not_allowed"]}
            self.assertFalse(names & {"read a source file", "edit a source file", "write a test", "search the code"}, (ws, names))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, "-m", "verfy", "bench", "--rounds", "1", "--json"], capture_output=True, text=True,
                               env=env(VERFY_HOME=d), timeout=300)
            self.assertEqual(p.returncode, 0, p.stderr)
            res = json.loads(p.stdout)
            self.assertIn("system", res["platform"])


if __name__ == "__main__":
    unittest.main()
