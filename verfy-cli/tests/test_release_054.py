"""0.54.0: the mandate ledger (merchants, currency, idempotent payments, reconciliation) and the coverage matrix."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import identity, team  # noqa: E402
from verfy.receipts import Key  # noqa: E402


class Ledger(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.h = Path(self.tmp.name)
        self.owner, self.agent = Key.generate(), Key.generate()
        self.agent.save(self.h / "agent.json")
        self.m = identity.mandate(self.owner, to_public=self.agent.public, to_agent="buyer", task="Rent one server for the demo",
                                  budget=100, currency="usd", merchants=["Hetzner", "Acme Cloud"])

    def tearDown(self):
        self.tmp.cleanup()

    def rec(self, budget=None):
        from verfy.recorder import Recorder
        return Recorder("buyer", home=self.h, key=self.h / "agent.json", delegation=self.m, upload="off", policy_rules=False,
                        **({"budget": budget} if budget else {}))

    def test_terms(self):
        self.assertEqual(self.m["mandate"]["currency"], "USD")
        self.assertEqual(self.m["mandate"]["merchants"], ["Hetzner", "Acme Cloud"])
        with self.assertRaises(ValueError):
            identity.mandate(self.owner, to_public=self.agent.public, to_agent="b", task="something to do", currency="dollars")

    def test_outside(self):
        t = self.m["mandate"]
        self.assertIsNone(identity.outside_mandate(t, {"amount": 5, "currency": "USD", "merchant": "hetzner"}))
        self.assertIsNone(identity.outside_mandate(t, {"amount": 5, "currency": "usd", "payee": "Acme Cloud"}))
        self.assertIn("no currency", identity.outside_mandate(t, {"amount": 5, "payee": "Acme Cloud"}))  # 0.84.0
        self.assertIn("EUR", identity.outside_mandate(t, {"amount": 5, "currency": "eur", "merchant": "Hetzner"}))
        self.assertIn("Evil Shop", identity.outside_mandate(t, {"amount": 5, "currency": "USD", "to": "Evil Shop"}))
        self.assertIn("no merchant", identity.outside_mandate(t, {"amount": 5, "currency": "USD"}))

    def test_recorder_refuses_on_the_machine(self):
        from verfy.recorder import ActionDenied
        rec = self.rec()
        self.assertEqual(rec.guard("pay", kind="payment", args={"amount": 5, "currency": "USD", "merchant": "Hetzner"})["verdict"], "allow")
        for args in ({"amount": 5, "currency": "EUR", "merchant": "Hetzner"}, {"amount": 5, "merchant": "Evil Shop"}):
            with self.assertRaises(ActionDenied) as e:
                rec.guard("pay", kind="payment", args=args)
            self.assertEqual(e.exception.findings[0]["rule"], "VFY-DLG-004")
        self.assertEqual(rec.guard("list_servers", args={})["verdict"], "allow")  # not a payment

    def test_cloud_gets_key_currency_merchant(self):
        sent = []

        def spend(home, mandate, amount, transport=None, **kw):
            sent.append(kw)
            return {"allowed": True, "spent": amount, "budget": 100}
        with mock.patch.object(team, "spend_mandate", spend), mock.patch.object(team, "mandate_status", return_value=[]):
            rec = self.rec("cloud")
            rec.guard("pay", kind="payment", args={"amount": 5, "currency": "usd", "merchant": "Hetzner", "idempotency_key": "order-000123"})
            rec._revoked_cache = None
            rec.guard("pay", kind="payment", args={"amount": 6, "currency": "USD", "merchant": "Hetzner"})
        self.assertEqual(sent[0], {"key": "order-000123", "currency": "USD", "merchant": "Hetzner"})
        self.assertTrue(sent[1]["key"].startswith("vfy_"))

    def test_team_body(self):
        calls = []
        with mock.patch.object(team, "_client") as c:
            c.return_value.call = lambda m, path, body=None: calls.append((path, body)) or {"allowed": True}
            team.spend_mandate(self.h, self.m, 5, key="order-000123", currency="USD", merchant=None)
            team.mandate_payments(self.h, self.m["id"])
        self.assertEqual(calls[0][1], {"mandate": self.m, "amount": 5, "key": "order-000123", "currency": "USD"})
        self.assertEqual(calls[1], ("/api/v1/mandates/payments", {"mandate_id": self.m["id"]}))

    def test_cli_payments(self):
        from verfy.cli import main
        data = {"mandate": self.m["id"], "budget": 100, "spent": 40, "currency": "USD", "payments": [
            {"key": "order-000123", "amount": 40, "currency": "USD", "merchant": "Hetzner", "allowed": True, "reason": None, "at": "2026-12-07T10:00:00Z"},
            {"key": "vfy_aa", "amount": 9, "currency": "EUR", "merchant": "Hetzner", "allowed": False, "reason": "paid in EUR", "at": "2026-12-07T10:01:00Z"}]}
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"VERFY_HOME": str(self.h)}), mock.patch.object(team, "mandate_payments", return_value=data), redirect_stdout(out):
            self.assertEqual(main(["mandate", "payments", self.m["id"]]), 0)
        text = out.getvalue()
        self.assertIn("spent 40 of 100 USD", text)
        self.assertIn("refused", text)
        self.assertIn("paid in EUR", text)


class TrustRedTeam(unittest.TestCase):
    def test_every_attack_is_refused(self):
        from verfy import trustbench
        res = trustbench.run()
        self.assertGreaterEqual(res["attacks"], 30)
        self.assertEqual(res["misses"], [], trustbench.report(res))

    def test_negative_amount_cannot_lower_a_total(self):
        from verfy import limits
        rules = [{"id": "cap", "kind": "payment", "amount": "amount", "total": 100, "currency": "USD", "then": "deny"}]
        res = limits.evaluate(rules, action="pay", system="", kind="payment", args={"amount": -500}, spent={}, agent="a")
        self.assertEqual(res["verdict"], "deny")
        self.assertEqual(res["amounts"], {})


class Coverage(unittest.TestCase):
    def test_matrix_is_complete_and_honest(self):
        from verfy import coverage
        m = coverage.load()
        self.assertGreaterEqual(len(m["rows"]), 15)
        for row in m["rows"]:
            for action in coverage.ACTIONS:
                cell = row["actions"][action]
                self.assertIn(cell["level"], coverage.LEVELS, (row["name"], action))
                if cell["level"] != "none":
                    self.assertTrue(cell.get("how"), (row["name"], action))
        names = {r["id"] for r in m["rows"]}
        for want in ("claude-code", "codex", "cursor", "gemini", "copilot", "devin", "mcp-gateway", "langgraph", "crewai", "openai-agents"):
            self.assertIn(want, names)
        # what only watching gives is never called prevention
        win = next(r for r in m["rows"] if r["id"] == "run-watch-windows-macos")
        self.assertEqual(win["actions"]["process"]["level"], "detect-stop")

    def test_cli(self):
        from verfy.cli import main
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["coverage", "--matrix"]), 0)
        self.assertIn("Claude Code", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["coverage", "--matrix", "--json"]), 0)
        self.assertIn("rows", json.loads(out.getvalue()))


if __name__ == "__main__":
    unittest.main()
