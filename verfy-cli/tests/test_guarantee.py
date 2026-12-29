"""The guarantee's files and rules (verfy.guarantee), against the shared vectors and by hand.
Run from verfy-cli/ with src on PYTHONPATH: ``python -m unittest tests.test_guarantee``."""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from verfy import guarantee as g
from verfy.canonical import digest
from verfy.receipts import Key, unb64u

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / "fixtures" / "guarantee.json").read_text("utf-8"))
AGENT, ISSUER, COVER = (Key(bytes([n]) * 32) for n in (11, 12, 13))


class Vectors(unittest.TestCase):
    def test_every_case(self):
        self.assertGreaterEqual(len(VECTORS["cases"]), 50)
        self.assertEqual({c["expect"]["rule"] for c in VECTORS["cases"]}, set(g.RULES))
        for c in VECTORS["cases"]:
            with self.subTest(c["name"]):
                d = {**VECTORS["base"], **c["docs"]}
                got = g.decide(d["loss"], d["terms"], d["certificate"], d["receipt"], issuer_public=unb64u(d["issuer_public"]),
                               coverage_public=unb64u(d["coverage_public"]), claimed_at=g.when(d["claimed_at"]))
                self.assertEqual({k: got[k] for k in ("verdict", "rule", "payable")}, c["expect"])
                self.assertIs(type(got["payable"]), int)

    def test_the_file_is_what_the_generator_makes(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("make_guarantee_vectors", HERE / "make_guarantee_vectors.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(json.loads(json.dumps(mod.make())), VECTORS)

    @unittest.skipUnless(shutil.which("node"), "needs Node")
    def test_javascript_gives_the_same_answers(self):
        r = subprocess.run(["node", str(HERE / "test_guarantee.mjs")], capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class Documents(unittest.TestCase):
    NOW = datetime(2027, 1, 10, 9, tzinfo=timezone.utc)

    def terms(self, **kw):
        return g.guarantee(ISSUER, **{"issuer": "Example", "agent_public": AGENT.public, "coverage_public": COVER.public, "config": "sha256:" + "c" * 64,
                                      "policy_sha256": "sha256:" + "d" * 64, "currency": "usd", "per_event_max": 100, "exposure_max": 1000, "stop_loss": 500,
                                      "days": 30, "now": self.NOW, **kw})

    def test_a_guarantee_that_makes_no_sense_is_not_signed(self):
        self.assertEqual(g.guarantee_problems(self.terms(), ISSUER.public), [])
        for bad in ({"per_event_max": 0}, {"per_event_max": 1001}, {"stop_loss": 1.5}, {"days": 0}, {"covers": ["x"]}, {"currency": "USD"}, {"issuer": " "}, {"claim_window_days": 0}):
            with self.assertRaises(ValueError, msg=str(bad)):
                self.terms(**bad)

    def test_the_configuration_hash_moves_with_everything_measured(self):
        base = {"model": "m-1", "prompt": "p", "lock": {"a": 1}, "policies": [{"x": 1}, {"y": 2}]}
        same = g.config_sha256(**{**base, "policies": [{"y": 2}, {"x": 1}]})
        self.assertEqual(g.config_sha256(**base), same)
        for change in ({"model": "m-2"}, {"prompt": "p "}, {"lock": {"a": 2}}, {"lock": None}, {"policies": [{"x": 1}]}):
            self.assertNotEqual(g.config_sha256(**{**base, **change}), same, change)

    def test_policy(self):
        ok = VECTORS["policy"]
        self.assertEqual(g.policy_problems(ok), [])
        signed = g.sign_policy(ok, ISSUER)
        self.assertEqual((g.policy_problems(signed), g.policy_digest(signed)), ([], digest(ok)))
        self.assertTrue(g.policy_problems({**signed, "window_days": 60}))
        for bad in ({"window_days": -1}, {"window_days": 1.5}, {"needs_return": 1}, {"shipping": "sometimes"}, {"restocking_bps": 10001}, {"goodwill_max": 5},
                    {"goodwill_max": 5, "currency": "USD"}, {"v": "x"}, {"windowdays": 3}):
            self.assertTrue(g.policy_problems({**ok, **bad}), bad)

    def test_a_loss_record_is_followed_never_changed(self):
        r = VECTORS["base"]["receipt"]
        f = {"kind": "over_refund", "currency": "usd", "due_min": 3000, "due_max": 3000, "paid": 6000, "loss": 3000}
        first = g.loss(f, r, {"provider": "stripe", "ref": "re_0", "email": "x"}, "sha256:" + "d" * 64, AGENT, state="open")
        self.assertEqual((g.loss_problems(first, AGENT.public), first["source"], first["confirmed_by"]), ([], {"provider": "stripe", "ref": "re_0"}, None))
        second = g.loss_next(first, "confirmed", AGENT, by="Sara")
        third = g.loss_next(second, "recovered", AGENT, recovered=1000)
        self.assertEqual((second["previous"], third["previous"], third["recovered"]), (digest(first), digest(second), 1000))
        for rec, state, kw in ((first, "recovered", {"recovered": 1}), (second, "open", {}), (third, "confirmed", {}), (second, "recovered", {}),
                               (second, "recovered", {"recovered": 3001}), (first, "confirmed", {"recovered": 5}), ({**first, "loss": 1}, "confirmed", {})):
            with self.assertRaises(ValueError, msg=(rec["state"], state, kw)):
                g.loss_next(rec, state, AGENT, **kw)
        for bad in ({"kind": "match"}, {"loss": 0}, {"kind": "under_refund"}):
            with self.assertRaises(ValueError):
                g.loss({**f, **bad}, r, {}, "sha256:" + "d" * 64, AGENT)


class AskingTheCloud(unittest.TestCase):
    def test_only_a_signed_yes_for_this_payment_is_a_yes(self):
        from verfy import Money
        from verfy.payments import NotCovered
        now = g.now_utc()
        terms = Documents().terms(now=now - timedelta(days=1))
        cert = g.sign({"v": g.COVERAGE, "id": "cov_1", "agent_kid": AGENT.kid, "action": "refund", "amount": 100, "currency": "usd", "covered": True, "why": None,
                       "terms": terms["id"], "terms_sha256": digest(terms), "at": g.iso(now), "until": g.iso(now + g.TTL)}, COVER)
        c = g.Coverage(config="sha256:" + "c" * 64, home=HERE)
        said = {"certificate": cert, "terms": terms}
        c._call = lambda path, body: said
        self.assertEqual(c.ask(agent_kid=AGENT.kid, amount=Money(100, "usd")), cert)
        for amount, kid in ((Money(101, "usd"), AGENT.kid), (Money(100, "eur"), AGENT.kid), (Money(100, "usd"), ISSUER.kid)):
            with self.assertRaises(NotCovered):
                c.ask(agent_kid=kid, amount=amount)
        said = {"certificate": {**cert, "amount": 9999}, "terms": terms}
        with self.assertRaises(NotCovered):
            c.ask(agent_kid=AGENT.kid, amount=Money(100, "usd"))

        def down(path, body):
            raise OSError("no route")
        c._call = down
        with self.assertRaisesRegex(NotCovered, "Nothing was sent"):
            c.ask(agent_kid=AGENT.kid, amount=Money(100, "usd"))


if __name__ == "__main__":
    unittest.main()
