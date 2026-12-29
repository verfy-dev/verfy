"""0.84.0: money, limits in a currency, and one receipt before the money moves and one after (payments.py, providers.py).
Run from verfy-cli/: ``python -m unittest tests.test_payments`` with src on PYTHONPATH.

The payment systems here behave as their documentation says: a refund over what is left fails, the same idempotency key
returns the first answer, metadata is kept, the key is forgotten after a day. Orders and mistakes are made up."""

from __future__ import annotations

import json
import os
import random
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

from verfy import Money, MoneyError, limits, outcome, payments, safehttp, slo
from verfy.payments import NotCovered, PaymentRefused, PaymentUnknown, ProviderUnknown, Refund, is_payment_facts
from verfy.providers import Shopify, Stripe
from verfy.receipts import read_ledger, verify_ledger
from verfy.recorder import ActionDenied, RecordError, Recorder


class Died(BaseException):
    """The process ends here."""


class StripeServer:
    """Stripe as documented, in memory."""

    def __init__(self, charges):
        self.charges = {c: {"id": c, "amount": a, "amount_refunded": 0, "currency": cur, "status": "succeeded"} for c, (a, cur) in charges.items()}
        self.refunds, self.keys, self.posts, self.fail, self.lock = [], {}, 0, [], threading.Lock()

    def __call__(self, method, url, headers, body):
        assert headers["Authorization"] == "Bearer rk_test_1" and headers["Stripe-Version"]
        u = urlsplit(url)
        q = dict(parse_qsl(body.decode() if body else u.query))
        with self.lock:
            if method == "GET" and u.path.startswith("/v1/charges/"):
                return self.say(200, self.charges[u.path.rsplit("/", 1)[1]])
            if method == "GET" and u.path == "/v1/refunds":
                rows = [r for r in reversed(self.refunds) if r["charge"] == q.get("charge", r["charge"])]
                if q.get("starting_after"):
                    ids = [r["id"] for r in rows]
                    rows = rows[ids.index(q["starting_after"]) + 1:]
                n = int(q["limit"])
                return self.say(200, {"object": "list", "data": rows[:n], "has_more": len(rows) > n})
            assert (method, u.path) == ("POST", "/v1/refunds")
            self.posts += 1
            step = self.fail.pop(0) if self.fail else None
            if step == "before":
                raise Died
            if step == "timeout-before":
                raise safehttp.HTTPProblem("timed out")
            key = headers["Idempotency-Key"]
            if key in self.keys:
                out = self.keys[key]
            else:
                c, amount = self.charges[q["charge"]], int(q["amount"])
                if amount > c["amount"] - c["amount_refunded"]:
                    out = (400, {"error": {"type": "invalid_request_error", "code": "charge_already_refunded", "message": "over what is left"}})
                else:
                    c["amount_refunded"] += amount
                    r = {"id": f"re_{len(self.refunds)}", "charge": q["charge"], "amount": amount, "currency": c["currency"], "status": "succeeded",
                         "created": 1798000000 + len(self.refunds), "metadata": {k[9:-1]: v for k, v in q.items() if k.startswith("metadata[")}}
                    self.refunds.append(r)
                    out = (200, r)
                self.keys[key] = out
            if step == "after":
                raise Died
            if step == "timeout-after":
                raise safehttp.HTTPProblem("timed out")
            return self.say(*out)

    @staticmethod
    def say(status, data):
        return status, {}, json.dumps(data).encode()


class Base(unittest.TestCase):
    def setUp(self):
        self.home = self.folder()
        env = mock.patch.dict(os.environ, {"STRIPE_KEY": "rk_test_1", "SHOPIFY_TOKEN": "shpat_1"})
        env.start()
        self.addCleanup(env.stop)

    def folder(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return Path(d.name)

    def rec(self, **kw):
        return Recorder("refund-bot", **{"home": self.home, "upload": "off", "on_error": "raise", "policy_rules": False, **kw})

    def ledger(self):
        return read_ledger(self.home / "ledger.jsonl")


class MoneyTests(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(Money.major("49.99", "USD"), Money(4999, "usd"))
        self.assertEqual(Money.major("499", "jpy").minor, 499)
        self.assertEqual(Money.major("100.0", "JPY").minor, 100)
        self.assertEqual(Money.major("1.234", "kwd").minor, 1234)
        self.assertEqual((Money.stripe(500, "isk"), Money(5, "isk").to_stripe()), (Money(5, "isk"), 500))
        self.assertEqual([str(Money(5, c)) for c in ("usd", "jpy", "kwd")], ["0.05 USD", "5 JPY", "0.005 KWD"])
        self.assertEqual(Money(-5, "usd").to_major(), "-0.05")
        for bad in (lambda: Money.major("1.5", "jpy"), lambda: Money.major(49.99, "usd"), lambda: Money(49.99, "usd"), lambda: Money(True, "usd"),
                    lambda: Money.stripe(501, "ugx"), lambda: Money.stripe(5.0, "usd"), lambda: Money(1, "usd") > Money(1, "jpy"),
                    lambda: Money(1, "usd") + Money(1, "eur"), lambda: Money.major("NaN", "usd"), lambda: Money.major("1e400", "usd"), lambda: Money(2**53, "usd"),
                    lambda: Money(1, "USD"), lambda: Money.major("", "usd"), lambda: Money(1, "us"), lambda: Money(1, "usd") - 1):
            with self.assertRaises(MoneyError):
                bad()

    def test_major_and_back(self):
        rnd = random.Random(4)
        for _ in range(500):
            m = Money(rnd.randint(0, 10**9), rnd.choice(["usd", "jpy", "kwd", "isk"]))
            self.assertEqual(Money.major(m.to_major(), m.currency), m)
            self.assertEqual(Money.stripe(m.to_stripe(), m.currency), m)


class LimitTests(Base):
    """The four cases that went wrong before 0.84.0, and what a limit must say about its currency."""
    OVER = {"id": "big", "kind": "payment", "amount": "amount_minor", "over": {"amount": 50000, "currency": "USD"}, "then": "ask"}
    DAY = {"id": "day", "kind": "payment", "amount": "amount_minor", "daily": [{"amount": 50000, "currency": "USD"}, {"amount": 60000, "currency": "JPY"}], "then": "deny"}

    def ev(self, rule, args, spent=None):
        return limits.evaluate(limits.load_rules([rule]), action="refund", system="", kind="payment", args=args, spent=spent or {}, agent="a")

    def test_the_four_cases(self):
        r = self.ev(self.OVER, {"amount_minor": 499000, "currency": "KWD"})  # 499 dinars, about 1,600 dollars
        self.assertEqual(r["verdict"], "deny")
        self.assertIn("KWD", r["findings"][0]["message"])
        self.assertEqual(self.ev(self.OVER, {"amount_minor": 4999, "currency": "usd"})["verdict"], "allow")  # 49.99 dollars
        rec = self.rec(rules=[self.DAY])  # yen and dollars are counted apart
        rec.guard("refund", kind="payment", args={"amount_minor": 40000, "currency": "USD"})
        rec.guard("refund", kind="payment", args={"amount_minor": 40000, "currency": "JPY"})
        with self.assertRaises(ActionDenied):
            rec.guard("refund", kind="payment", args={"amount_minor": 10001, "currency": "USD"})
        rec.guard("refund", kind="payment", args={"amount_minor": 10000, "currency": "USD"})
        rec.guard("refund", kind="payment", args={"amount_minor": 20000, "currency": "JPY"})
        for bad in (49.99, 50.0, "4999", True, None):
            self.assertEqual(self.ev(self.OVER, {"amount_minor": bad, "currency": "USD"})["verdict"], "deny", bad)

    def test_at_the_limit(self):
        self.assertEqual([self.ev(self.OVER, {"amount_minor": n, "currency": "USD"})["verdict"] for n in (49999, 50000, 50001)], ["allow", "allow", "ask"])

    def test_no_currency_is_a_no(self):
        for args in ({"amount_minor": 1}, {"amount_minor": 1, "currency": ""}, {"amount_minor": 1, "currency": "dollars"}, {"amount_minor": 1, "currency": 840}):
            self.assertEqual(self.ev(self.OVER, args)["verdict"], "deny", args)
        nested = {**self.OVER, "amount": "payment.amount_minor"}
        self.assertEqual(self.ev(nested, {"payment": {"amount_minor": 5, "currency": "USD"}, "currency": "EUR"})["verdict"], "allow")
        self.assertEqual(self.ev({**nested, "currency_at": "currency"}, {"payment": {"amount_minor": 5, "currency": "USD"}, "currency": "EUR"})["verdict"], "deny")

    def test_the_old_shape(self):
        old = {"kind": "payment", "amount": "amount", "over": 500, "then": "ask"}
        with self.assertRaisesRegex(limits.RuleError, "names its currency"):
            limits.load_rules([old])
        with self.assertRaises(RecordError):
            self.rec(rules=[old])
        limits.load_rules([{"kind": "delete", "amount": "rows", "over": 500, "then": "ask"}])  # rows have no currency
        named = {**old, "currency": "usd"}
        self.assertEqual([self.ev(named, {"amount": n, "currency": c})["verdict"] for n, c in ((501, "USD"), (499, "USD"), (499, "KWD"), (1, None))],
                         ["ask", "allow", "deny", "deny"])
        # a policy file from before still loads, and stops payments until it names a currency
        (self.home / "policy.json").write_text(json.dumps({"actions": [old]}), "utf-8")
        with self.assertRaisesRegex(ActionDenied, "names no currency"):
            self.rec(policy_rules=True).guard("refund", kind="payment", args={"amount": 1, "currency": "USD"})
        # a rule for every kind of action also covers payments
        self.assertEqual(self.ev({"amount": "amount", "over": 500, "then": "ask"}, {"amount": 1, "currency": "USD"})["verdict"], "deny")

    def test_shapes_that_are_refused(self):
        for bad in ({"amount": 5.0, "currency": "USD"}, {"amount": 5}, {"amount": -1, "currency": "USD"}, {"amount": 5, "currency": "US"}, [],
                    [{"amount": 5, "currency": "USD"}, {"amount": 6, "currency": "usd"}], {"amount": 5, "currency": "USD", "x": 1}, ["USD"]):
            with self.assertRaises(limits.RuleError, msg=str(bad)):
                limits.normalize({**self.OVER, "over": bad})
        with self.assertRaises(limits.RuleError):
            limits.normalize({**self.OVER, "daily": 5})  # one with a currency, one without
        with self.assertRaises(limits.RuleError):
            limits.normalize({**self.OVER, "currency": "USD"})

    def test_total_is_kept_per_currency(self):
        rec = self.rec(rules=[{"id": "t", "kind": "payment", "amount": "amount_minor", "total": {"amount": 100, "currency": "USD"}, "then": "deny"}])
        rec.guard("refund", kind="payment", args={"amount_minor": 100, "currency": "USD"})
        with self.assertRaises(ActionDenied):
            rec.guard("refund", kind="payment", args={"amount_minor": 1, "currency": "USD"})


class PayTests(Base):
    def shop(self, n, amount=5000):
        return StripeServer({f"ch_{i}": (amount, "usd") for i in range(n)})

    def pay(self, rec, server, i=0, amount=700, **kw):
        return rec.pay(Stripe(transport=server), **{"order": f"A-{i}", "charge": f"ch_{i}", "amount": Money(amount, "usd"), "lines": [{"id": "l1", "qty": 1}], **kw})

    def test_two_receipts(self):
        srv, rec = self.shop(1), self.rec()
        got = self.pay(rec, srv)
        first, second = self.ledger()
        self.assertEqual((first["outcome"], second["outcome"]["status"], second["outcome"]["of"]),
                         ({"status": "pending", "result_sha256": None}, "ok", first["id"]))
        self.assertEqual(first["action"]["args"], {"order": "A-0", "charge": "ch_0", "amount_minor": 700, "currency": "usd", "lines": [{"id": "l1", "qty": 1}]})
        self.assertEqual(srv.refunds[0]["metadata"]["verfy_receipt"], first["id"])
        self.assertIn(first["id"], srv.keys)
        self.assertEqual((got.refund.id, got.recovered, second["action"]["args"]["provider_ref"]), ("re_0", False, "re_0"))
        self.assertTrue(verify_ledger(self.ledger(), rec.key.public)["ok"])
        self.assertTrue(all(is_payment_facts(r["action"]["args"]) for r in self.ledger()))

    def test_a_thousand_refunds_a_tenth_interrupted(self):
        n, rnd = 1000, random.Random(5)
        srv, rec, died = self.shop(n), self.rec(), 0
        for i in range(n):
            point = rnd.choice(["no-intent", "before", "after", "no-result"]) if rnd.random() < 0.1 else None
            if point in ("before", "after"):
                srv.fail = [point]
            elif point:
                rec._ledger.append = self.dies_at(rec._ledger.append, 1 if point == "no-intent" else 2)
            try:
                self.pay(rec, srv, i)
            except Died:
                died += 1
                rec = self.rec()  # a new process
                self.pay(rec, srv, i)
        self.assertGreater(died, 60)
        self.assertEqual((len(srv.refunds), len({r["charge"] for r in srv.refunds})), (n, n))  # none twice
        led = self.ledger()
        begun = {r["id"] for r in led if r["outcome"]["status"] == "pending"}
        ended = {r["outcome"]["of"]: r["action"]["args"]["provider_ref"] for r in led if "of" in r["outcome"]}
        self.assertTrue(all(r["metadata"]["verfy_receipt"] in begun for r in srv.refunds))  # none without a receipt
        self.assertEqual({r["metadata"]["verfy_receipt"]: r["id"] for r in srv.refunds}, ended)
        self.assertTrue(verify_ledger(led, rec.key.public)["ok"])

    @staticmethod
    def dies_at(append, nth):
        calls = []

        def write(**kw):
            calls.append(1)
            if len(calls) == nth:
                raise Died
            return append(**kw)
        return write

    def test_a_full_disk_sends_nothing(self):
        srv, rec = self.shop(1), self.rec()

        def full(**_):
            raise OSError(28, "No space left on device")
        rec._ledger.append = full
        with self.assertRaises(OSError):
            self.pay(rec, srv)
        self.assertEqual((srv.posts, srv.refunds), (0, []))

    def test_only_with_on_error_raise(self):
        with self.assertRaisesRegex(RecordError, "no receipt, no payment"):
            self.pay(self.rec(on_error="log"), self.shop(1))

    def test_no_answer_then_the_same_payment_again(self):
        for step, posts in (("timeout-after", 1), ("timeout-before", 2)):
            with self.subTest(step):
                self.home = self.folder()
                srv, rec = self.shop(1), self.rec()
                srv.fail = [step]
                with self.assertRaises(PaymentUnknown) as cm:
                    self.pay(rec, srv)
                self.assertEqual(cm.exception.intent["outcome"]["status"], "pending")
                got = self.pay(rec, srv)
                self.assertEqual((got.recovered, len(srv.refunds), srv.posts), (step == "timeout-after", 1, posts))
                self.assertEqual(got.intent["id"], cm.exception.intent["id"])

    def test_after_a_day_the_refund_is_looked_up_first(self):
        srv, rec = self.shop(1), self.rec()
        srv.fail = ["timeout-after"]
        with self.assertRaises(PaymentUnknown):
            self.pay(rec, srv)
        srv.keys.clear()  # Stripe has forgotten the key
        self.assertTrue(self.pay(rec, srv).recovered)
        self.assertEqual((srv.posts, len(srv.refunds)), (1, 1))

    def test_a_refusal_is_on_record(self):
        srv, rec = self.shop(1, amount=1000), self.rec()
        self.pay(rec, srv, amount=700)
        with self.assertRaisesRegex(PaymentRefused, "3.00 USD is left"):
            self.pay(rec, srv, amount=500)
        self.assertEqual(len(self.ledger()), 2)  # refused before anything was written
        srv.charges["ch_0"]["amount_refunded"] = 0  # the look says there is room, the refund itself says no

        def server(method, url, headers, body):
            if method == "POST":
                srv.charges["ch_0"]["amount_refunded"] = 1000
            return srv(method, url, headers, body)
        with self.assertRaises(PaymentRefused) as cm:
            self.pay(rec, server, amount=500)
        self.assertEqual((cm.exception.result["outcome"]["status"], cm.exception.result["outcome"]["of"]), ("error", cm.exception.intent["id"]))
        self.assertEqual(len(srv.refunds), 1)

    def test_two_right_refunds_of_one_order(self):
        srv, rec = self.shop(1), self.rec()
        a, b = self.pay(rec, srv), self.pay(rec, srv)  # one unit now, the other later
        self.assertEqual((len(srv.refunds), a.intent["id"] == b.intent["id"]), (2, False))

    def test_many_processes_finish_the_same_payment(self):
        srv, rec = self.shop(1), self.rec()
        srv.fail = ["timeout-after"]
        with self.assertRaises(PaymentUnknown):
            self.pay(rec, srv)
        got = []
        ts = [threading.Thread(target=lambda r=self.rec(): got.append(payments._resume(
            r, Stripe(transport=srv), self.ledger()[0], payments.OpenPayments(r.ledger_path, r.kid), r.ledger_path.with_name("payments"), Money(700, "usd"),
            {}, None, "refund", None, {}).refund.id)) for _ in range(8)]
        [t.start() for t in ts], [t.join() for t in ts]
        self.assertEqual((got, len(srv.refunds), len(self.ledger())), (["re_0"] * 8, 1, 2))  # one result receipt, not eight

    def test_ids_only(self):
        rec, srv = self.rec(), self.shop(1)
        base = {"order": "A-0", "charge": "ch_0", "amount": Money(700, "usd")}
        for bad in ({"order": "jane@example.com"}, {"order": "Jane Doe"}, {"request": "for jane@example.com"}, {"lines": [{"id": "l1", "qty": 0}]},
                    {"lines": [{"id": "l1", "qty": 1, "name": "Jane"}]}, {"amount": 7.0}, {"amount": Money(0, "usd")}, {"amount": Money(-5, "usd")}):
            with self.assertRaises(RecordError, msg=str(bad)):
                rec.pay(Stripe(transport=srv), **{**base, **bad})
        self.assertEqual((self.ledger(), srv.posts), ([], 0))

    def test_another_currency_than_the_charge(self):
        srv = StripeServer({"ch_0": (5000, "jpy")})
        with self.assertRaisesRegex(PaymentRefused, "JPY"):
            self.pay(self.rec(), srv)
        self.assertEqual(srv.posts, 0)

    def test_rules_stop_it_first(self):
        srv = self.shop(2)
        rec = self.rec(rules=[{"id": "big", "kind": "payment", "amount": "amount_minor", "over": {"amount": 600, "currency": "USD"}, "then": "ask"}])
        with self.assertRaises(ActionDenied):
            self.pay(rec, srv)
        self.assertEqual(srv.posts, 0)
        rec.on_ask = lambda req: "sara"
        self.pay(rec, srv)
        first = self.ledger()[1]
        self.assertEqual((first["decision"]["verdict"], first["decision"]["rules"], first["decision"]["approved_by"]), ("ask", ["big"], "sara"))

    def test_a_retry_is_not_counted_twice(self):
        srv = self.shop(1)
        rec = self.rec(rules=[{"id": "day", "kind": "payment", "amount": "amount_minor", "daily": {"amount": 1000, "currency": "USD"}, "then": "deny"}])
        srv.fail = ["timeout-before"]
        with self.assertRaises(PaymentUnknown):
            self.pay(rec, srv)
        self.pay(rec, srv)  # 700 + 700 would be over 1,000
        self.assertEqual(len(srv.refunds), 1)

    def test_a_stop_holds_for_a_retry_too(self):
        srv, rec = self.shop(1), self.rec()
        srv.fail = ["timeout-before"]
        with self.assertRaises(PaymentUnknown):
            self.pay(rec, srv)
        with mock.patch.object(Recorder, "_stopped", lambda s: "every agent is stopped"):
            with self.assertRaises(ActionDenied):
                self.pay(rec, srv)
        self.assertEqual(srv.refunds, [])

    def test_more_than_the_policy_allows_goes_to_a_person(self):
        srv, asked = self.shop(3), []
        rec = self.rec(on_ask=lambda req: asked.append(req["findings"][0]["rule"]) or "sara")
        self.pay(rec, srv, 0, due={"due_min": 700, "due_max": 700})
        self.assertEqual(asked, [])
        self.pay(rec, srv, 1, due={"due_min": 500, "due_max": 600})
        self.pay(rec, srv, 2, due={"due_min": 800, "due_max": 900})
        self.assertEqual(asked, ["VFY-DUE-001", "VFY-DUE-002"])
        rec.on_ask = "deny"
        with self.assertRaises(ActionDenied):
            self.pay(rec, srv, 0, due={"due_min": 0, "due_max": 0})

    def test_a_pending_refund(self):
        srv, rec = self.shop(1), self.rec()

        class Later(Stripe):
            def refund(self, *a, **kw):
                return Refund("re_9", "pending", Money(700, "usd"))
        got = rec.pay(Later(transport=srv), order="A-0", charge="ch_0", amount=Money(700, "usd"))
        self.assertEqual((got.result["outcome"]["status"], got.result["outcome"]["of"]), ("pending", got.intent["id"]))
        self.assertEqual(payments.OpenPayments(rec.ledger_path, rec.key.kid).refresh().open, {})

    def test_the_key_is_in_no_message(self):
        def server(method, url, headers, body):
            raise OSError(f"bad header {headers['Authorization']}")
        with self.assertRaises(PaymentUnknown) as cm:
            self.pay(self.rec(), server)
        self.assertNotIn("rk_test_1", str(cm.exception))
        self.assertNotIn("rk_test_1", repr(Stripe(transport=server)))


class CoverTests(Base):
    def cert(self, rec, **kw):
        now = datetime.now(timezone.utc)
        f = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
        return {"v": "verfy.coverage/1", "id": "cov_1", "agent_kid": rec.kid, "amount": 1000, "currency": "usd", "covered": True, "why": None,
                "at": f(now), "until": f(now + timedelta(minutes=15)), **kw}

    def test_named_by_the_first_receipt(self):
        srv, rec = StripeServer({"ch_0": (5000, "usd")}), self.rec()
        rec.pay(Stripe(transport=srv), order="A-0", charge="ch_0", amount=Money(700, "usd"), cover=self.cert(rec))
        self.assertEqual([r["action"]["args"]["cover"] for r in self.ledger()], ["cov_1", "cov_1"])

    def test_a_certificate_that_does_not_cover(self):
        srv, rec = StripeServer({"ch_0": (5000, "usd")}), self.rec()
        for kw in ({"covered": False, "why": "exposure_full"}, {"amount": 699}, {"currency": "eur"}, {"agent_kid": "atl_0000000000000000"},
                   {"until": "2026-01-01T00:00:00Z"}, {"at": "2099-01-01T00:00:00Z"}, {"v": "x"}, {"until": None}):
            with self.assertRaises(NotCovered, msg=str(kw)):
                rec.pay(Stripe(transport=srv), order="A-0", charge="ch_0", amount=Money(700, "usd"), cover=self.cert(rec, **kw))
        self.assertEqual((self.ledger(), srv.posts), ([], 0))

    def test_asked_for_used_and_given_back(self):
        srv, rec, said = StripeServer({"ch_0": (5000, "usd")}), self.rec(), []
        test = self

        class Cover:
            n = 0

            def ask(self, *, agent_kid, amount, facts):
                self.n += 1
                return test.cert(rec, id=f"cov_{self.n}")

            def used(self, cid):
                said.append(("used", cid))

            def released(self, cid):
                said.append(("released", cid))
        c = Cover()

        def go(amount=700):
            return rec.pay(Stripe(transport=srv), order="A-0", charge="ch_0", amount=Money(amount, "usd"), cover=c)
        go()
        self.assertEqual(said, [("used", "cov_1")])
        srv.fail = ["timeout-after"]
        with self.assertRaises(PaymentUnknown):
            go(600)
        go(600)  # the same certificate, still good
        self.assertEqual((said[-1], c.n), (("used", "cov_2"), 2))
        srv.fail = ["timeout-before"]
        with self.assertRaises(PaymentUnknown):
            go(500)
        with mock.patch.object(payments, "_now", lambda: datetime.now(timezone.utc) + timedelta(minutes=11)):
            go(500)  # too old for its certificate: closed as not made, and begun again under a new one
        self.assertEqual((said[-1], len(srv.refunds)), (("used", "cov_4"), 3))
        closed = [r for r in self.ledger() if r["action"]["args"].get("provider_status") == "not_made"]
        self.assertEqual([(r["outcome"]["status"], r["action"]["args"]["cover"]) for r in closed], [("error", "cov_3")])


class ShopifyServer:
    """The parts of Shopify's Admin API that a refund uses, in memory."""
    ORDER = "gid://shopify/Order/1"

    def __init__(self, suggested="7.00"):
        self.refunds, self.keys, self.suggest, self.busy, self.mutations, self.lose = [], {}, suggested, 0, 0, False

    @staticmethod
    def money(text):
        return {"presentmentMoney": {"amount": text, "currencyCode": "USD"}}

    def __call__(self, method, url, headers, body):
        assert url == "https://my-shop.myshopify.com/admin/api/2026-10/graphql.json" and headers["X-Shopify-Access-Token"] == "shpat_1"
        d = json.loads(body)
        q, v = d["query"], d["variables"]
        if self.busy:
            self.busy -= 1
            return self.say({"errors": [{"message": "Throttled", "extensions": {"code": "THROTTLED"}}],
                             "extensions": {"cost": {"requestedQueryCost": 101, "throttleStatus": {"currentlyAvailable": 1, "restoreRate": 50}}}})
        if "suggestedRefund" in q:
            return self.say({"data": {"order": {"suggestedRefund": {"amountSet": self.money(self.suggest)}}}})
        if "refundCreate" in q:
            self.mutations += 1
            key = q.split("@idempotent(key: ")[1].split(")")[0].strip('"')
            if key not in self.keys:
                i = v["input"]
                r = {"id": f"gid://shopify/Refund/{len(self.refunds) + 1}", "note": i["note"], "input": i,
                     "transactions": {"nodes": [{"id": "t", "kind": "REFUND", "status": "SUCCESS", "amountSet": self.money(i["transactions"][0]["amount"])}]}}
                self.refunds.append(r)
                self.keys[key] = r
            if self.lose:
                raise safehttp.HTTPProblem("timed out")
            return self.say({"data": {"refundCreate": {"refund": {k: x for k, x in self.keys[key].items() if k != "input"}, "userErrors": []}}})
        if "node(id" in q:
            return self.say({"data": {"node": next({k: x for k, x in r.items() if k != "input"} for r in self.refunds if r["id"] == v["id"])}})
        if "refunds(first: 250)" in q:
            return self.say({"data": {"order": {"refunds": [{"id": r["id"], "note": r["note"]} for r in self.refunds]}}})
        return self.say({"data": {"order": {"id": self.ORDER, "presentmentCurrencyCode": "USD", "transactions": [
            {"id": "gid://shopify/OrderTransaction/1", "kind": "SALE", "status": "SUCCESS", "gateway": "shopify_payments", "amountSet": self.money("50.00"), "parentTransaction": None}]}}})

    @staticmethod
    def say(data, status=200):
        return status, {}, json.dumps(data).encode()


class ShopifyTests(Base):
    def pay(self, srv, rec=None, amount="7.00", **kw):
        return (rec or self.rec()).pay(Shopify("my-shop", transport=srv, sleep=lambda s: None), order=srv.ORDER, amount=Money.major(amount, "USD"),
                                       lines=[{"id": "gid://shopify/LineItem/1", "qty": 1}], **kw)

    def test_a_refund(self):
        srv = ShopifyServer()
        srv.busy = 2
        got = self.pay(srv)
        i = srv.refunds[0]["input"]
        self.assertEqual((i["note"], list(srv.keys)), (f"verfy:{got.intent['id']}", [got.intent["id"]]))
        self.assertEqual(i["transactions"], [{"orderId": srv.ORDER, "parentId": "gid://shopify/OrderTransaction/1", "gateway": "shopify_payments", "kind": "REFUND", "amount": "7.00"}])
        self.assertEqual(i["refundLineItems"], [{"lineItemId": "gid://shopify/LineItem/1", "quantity": 1, "restockType": "NO_RESTOCK"}])
        self.assertEqual((got.refund.status, got.refund.amount), ("succeeded", Money(700, "usd")))

    def test_shopify_counts_something_else(self):
        srv, asked = ShopifyServer("6.50"), []
        with self.assertRaises(ActionDenied):
            self.pay(srv)
        self.assertEqual(srv.mutations, 0)
        self.pay(srv, self.rec(on_ask=lambda r: asked.append(r["findings"]) or "sara"))
        self.assertEqual([f["rule"] for f in asked[0]], ["VFY-DUE-003"])

    def test_found_by_its_note(self):
        srv = ShopifyServer()
        srv.lose = True
        with self.assertRaises(PaymentUnknown):
            self.pay(srv)
        srv.lose = False
        self.assertTrue(self.pay(srv).recovered)
        self.assertEqual((srv.mutations, len(srv.refunds)), (1, 1))

    def test_what_is_a_no_and_what_is_not_known(self):
        c = Shopify("my-shop", transport=None, sleep=lambda s: None)
        said = lambda **kw: {"data": {"refundCreate": {"refund": None, "userErrors": [], **kw}}}  # noqa: E731
        for status, body, kind in ((401, {}, "ProviderRefused"), (500, {}, "ProviderUnknown"), (429, {}, "ProviderUnknown"),
                                   (200, {"errors": [{"message": "x", "extensions": {"code": "INTERNAL_SERVER_ERROR"}}]}, "ProviderUnknown"),
                                   (200, {"errors": [{"message": "no", "extensions": {"code": "ACCESS_DENIED"}}]}, "ProviderRefused"),
                                   (200, said(userErrors=[{"message": "Another request with the same idempotency key is running"}]), "ProviderUnknown"),
                                   (200, said(userErrors=[{"message": "Refund amount is too large"}]), "ProviderRefused"), (200, said(), "ProviderUnknown")):
            c._transport = lambda *a, s=status, b=body: (s, {}, json.dumps(b).encode())
            with self.assertRaises((payments.ProviderRefused, ProviderUnknown)) as cm:
                c.refund({"order": ShopifyServer.ORDER}, Money(700, "usd"), key="rcpt_1", prepared={"parent": "p", "gateway": "g"}, options={})
            self.assertEqual(type(cm.exception).__name__, kind, body)
        with self.assertRaises(ValueError):
            Shopify("shop.example.com/x")


class SloTests(unittest.TestCase):
    NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)

    def receipt(self, rid, status, of=None, verdict="allow", ms=None, minute=0):
        return {"id": rid, "agent": "refund-bot", "issued_at": f"2026-12-28T10:{minute:02d}:00Z", "action": {"tool": "refund"}, "decision": {"verdict": verdict},
                "outcome": {"status": status, "result_sha256": None, **({"of": of} if of else {}), **({"duration_ms": ms} if ms is not None else {})}}

    def test_receipts_that_say_how_they_ended(self):
        rs = [self.receipt(f"r{i}", "ok") for i in range(194)] + [self.receipt("bad", "error"), self.receipt("no", "blocked", verdict="deny")]
        g = slo.report(rs, now=self.NOW)["groups"]["refund-bot"]
        self.assertEqual((g["finished"], g["success"], g["calls"]), (195, round(194 / 195, 4), 196))  # 99.5 %, not 0.0 %

    def test_a_later_result_wins_and_counts_once(self):
        rs = [self.receipt("a", "ok"), self.receipt("a2", "error", of="a", minute=2), self.receipt("b", "pending"), self.receipt("b1", "ok", of="b", ms=30, minute=1),
              self.receipt("c", "pending"), self.receipt("c1", "pending", of="c", minute=1), self.receipt("d", "ok"), self.receipt("d3", "ok", of="d", minute=3),
              self.receipt("d1", "error", of="d", minute=1)]
        g = slo.report(rs, now=self.NOW)["groups"]["refund-bot"]
        self.assertEqual((g["calls"], g["finished"], g["success"], g["p50_ms"]), (4, 3, round(2 / 3, 4), 30))


class Answer:
    """What urllib gives back."""
    status, headers = 200, {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n):
        return b'{"status": "failed", "echo": "rk_test_1"}'


class AuthEnvTests(Base):
    def test_the_key_goes_in_the_header_and_nowhere_else(self):
        seen = []

        def opener(req, timeout):
            seen.append(req.get_header("Authorization") or req.get_header("X-shopify-access-token"))
            return Answer()
        res = outcome.check_http("https://api.stripe.com/v1/refunds/re_1", json_path="echo", equals="x", auth_env="STRIPE_KEY", opener=opener)
        self.assertEqual(seen, ["Bearer rk_test_1"])
        self.assertNotIn("rk_test_1", json.dumps(res))
        outcome.check_http("https://my-shop.myshopify.com/x", auth_env="SHOPIFY_TOKEN", auth_header="X-Shopify-Access-Token", opener=opener)
        self.assertEqual(seen[1], "shpat_1")
        for url, env in (("http://api.stripe.com/", "STRIPE_KEY"), ("https://api.stripe.com/?k=rk_test_1", "STRIPE_KEY"), ("https://a.example/", "NOT_SET"),
                         ("https://a.example/", "the key itself")):
            with self.assertRaises(ValueError) as cm:
                outcome.check_http(url, auth_env=env, opener=opener)
            self.assertNotIn("the key itself, abc", str(cm.exception))
        with mock.patch.dict(os.environ, {"ODD": "abc\r\nX: y"}), self.assertRaises(ValueError) as cm:
            outcome.check_http("https://a.example/", auth_env="ODD", opener=opener)
        self.assertNotIn("abc", str(cm.exception))
        self.assertEqual(len(seen), 2)

    def test_no_redirect_to_another_host(self):
        import urllib.request
        h = safehttp._SameOrigin()
        req = urllib.request.Request("https://api.stripe.com/v1/x", headers={"Authorization": "Bearer k"})
        for to in ("https://other.example/v1/x", "http://api.stripe.com/v1/x", "https://api.stripe.com:8443/v1/x", "https://api.stripe.com.other.example/"):
            with self.assertRaises(safehttp.HTTPProblem):
                h.redirect_request(req, None, 302, "Found", {}, to)
        self.assertEqual(h.redirect_request(req, None, 302, "Found", {}, "https://api.stripe.com/v2/x").full_url, "https://api.stripe.com/v2/x")
        post = urllib.request.Request("https://api.stripe.com/v1/x", data=b"a=1", method="POST")
        with self.assertRaises(safehttp.HTTPProblem):
            h.redirect_request(post, None, 307, "Temporary", {}, "https://api.stripe.com/v2/x")


class UploadTests(Base):
    def test_payment_receipts_upload_without_allow_args(self):
        from verfy import team
        srv, rec = StripeServer({"ch_0": (5000, "usd")}), self.rec()
        rec.pay(Stripe(transport=srv), order="A-0", charge="ch_0", amount=Money(700, "usd"))
        team.save_team(self.home, {"url": "https://verfy.example", "token": "t", "kid": rec.kid, "device_id": "d"})
        sent = []

        def transport(method, url, body, headers):
            sent.append(body)
            return 200, {"accepted": len(body["receipts"]), "duplicates": 0}
        self.assertEqual(rec.sync(transport=transport)["uploaded"], 2)
        rec.record("refund", kind="payment", args={"order": "A-1", "amount_minor": 5, "currency": "usd", "customer": "Jane"}, include_args=True)
        with self.assertRaises(team.TeamError):
            rec.sync(transport=transport)
        self.assertEqual(len(sent), 1)
        for bad in ({"order": "Jane Doe", "amount_minor": 5, "currency": "usd"}, {"order": "A", "amount_minor": 5.5, "currency": "usd"}, {"order": "A"}, [], None,
                    {"order": "A", "amount_minor": 5, "currency": "usd", "cover": "a b"}):
            self.assertFalse(is_payment_facts(bad), bad)


if __name__ == "__main__":
    unittest.main()
