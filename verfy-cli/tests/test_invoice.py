"""An invoice from a signed timesheet: the sheet's sum exactly, never twice, and "paid" only when the money is there."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "src"), str(Path(__file__).resolve().parent)]

from test_timesheet import Desk  # noqa: E402
from verfy import cli_work, invoice, outcome, safehttp  # noqa: E402
from verfy.money import Money  # noqa: E402
from verfy.payments import ProviderRefused  # noqa: E402
from verfy.team import TeamError  # noqa: E402

M = "2026-10"
KEY = "MAXFIYKALIT"


class Payme:
    """A cash register: it keeps what it was asked to make, and can lose an answer after doing the work."""

    def __init__(self, listed=False):
        self.receipts, self.calls, self.lose, self.listed, self.phones, self.extra = {}, [], set(), listed, [], 0

    def __call__(self, method, url, *, headers=None, body=None, secret="", timeout=0, opener=None):
        assert url == "https://checkout.test.paycom.uz/api" and headers["X-Auth"] == "kassa1:" + KEY and secret == KEY, url
        q = json.loads(body)
        m, p = q["method"], q["params"]
        self.calls.append(m)
        got = getattr(self, m.replace("receipts.", ""))(p)
        if m in self.lose:
            self.lose.discard(m)
            raise TimeoutError(KEY)
        return 200, {}, json.dumps(got if "error" in got else {"result": got}).encode()

    def create(self, p):
        rid = f"r{len(self.receipts) + 1}"
        account = [{"name": k, "title": "x", "value": v} for k, v in p["account"].items()] if self.listed else p["account"]
        self.receipts[rid] = {"_id": rid, "state": 0, "amount": p["amount"] + self.extra, "account": account, "create_time": 1794000000000, "pay_time": 0, "cancel_time": 0, "description": p["description"]}
        return {"receipt": self.receipts[rid]}

    def get_all(self, p):
        self.span = p
        return list(self.receipts.values())[p["offset"]:p["offset"] + p["count"]]

    def send(self, p):
        self.phones.append((p["id"], p["phone"]))
        return {"success": True}

    def get(self, p):
        return {"receipt": self.receipts[p["id"]]} if p["id"] in self.receipts else {"error": {"code": -31601}}


class Stripe:
    def __init__(self):
        self.invoices, self.keys, self.calls, self.lose, self.tax, self.sent, self.payments, self.charges = {}, {}, [], set(), 0, [], {}, {}

    def __call__(self, method, url, *, headers=None, body=None, secret="", timeout=0, opener=None):
        u = urlsplit(url)
        assert u.netloc == "api.stripe.com" and headers["Authorization"] == "Bearer sk_test_" + KEY, url
        p = {k: v[0] for k, v in parse_qs((body or b"").decode() if method == "POST" else u.query, keep_blank_values=True).items()}
        what = f"{method} {u.path}"
        self.calls.append(what)
        key = headers.get("Idempotency-Key")
        if key and key in self.keys:
            got = self.keys[key]
        else:
            got = self.do(method, u.path.split("/")[2:], p)
            if key:
                self.keys[key] = got
        if what in self.lose:
            self.lose.discard(what)
            raise TimeoutError("sk_test_" + KEY)
        return 200, {}, json.dumps(got).encode()

    def do(self, method, path, p):
        if path == ["invoices"] and method == "POST":
            v = {"id": f"in_{len(self.invoices) + 1}", "status": "draft", "currency": p["currency"], "total": 0, "amount_due": 0, "livemode": False, "customer": p["customer"], "description": p["description"],
                 "metadata": {"verfy_timesheet": p["metadata[verfy_timesheet]"]}, "lines": {"data": []}, "hosted_invoice_url": None}
            assert p["discounts"] == "" and p["auto_advance"] == "false" and p["pending_invoice_items_behavior"] == "exclude"
            self.invoices[v["id"]] = v
            return v
        if path == ["invoices"]:
            return {"data": list(reversed(self.invoices.values())), "has_more": False}
        if path == ["invoiceitems"]:
            v = self.invoices[p["invoice"]]
            v["lines"]["data"].append(p)
            v["total"] = v["amount_due"] = v["total"] + int(p["amount"]) + self.tax
            return {"id": "ii_1"}
        if path == ["invoice_payments"]:
            return {"data": [{"status": "paid", "payment": {"type": "payment_intent", "payment_intent": self.payments[p["invoice"]]}}] if p["invoice"] in self.payments else [], "has_more": False}
        if path[0] == "payment_intents":
            return {"latest_charge": self.charges[path[1]]}
        if path[0] == "refunds":
            return {"data": [{"status": "succeeded", "created": 1794100000}], "has_more": False}
        v = self.invoices[path[1]]
        if path[2:] == ["finalize"]:
            v.update(status="open", hosted_invoice_url="https://invoice.stripe.com/i/x")
        elif path[2:] == ["send"]:
            self.sent.append(v["id"])
        return json.loads(json.dumps(v))


class Pay(Desk):
    def setUp(self):
        super().setUp()
        self.answers = {"phone": "+998 (90) 123-45-67", "yes": "yes"}
        p = mock.patch("builtins.input", lambda q: self.answers["phone"] if "phone" in q else self.answers["yes"])
        p.start()
        self.addCleanup(p.stop)
        for p in (mock.patch.dict("os.environ", {"PAYME_AUTH": "kassa1:" + KEY, "STRIPE_KEY": "sk_test_" + KEY}),):
            p.start()
            self.addCleanup(p.stop)
        self.asked_cloud = []

    made: dict = {}

    @classmethod
    def tearDownClass(cls):
        for d in cls.made.values():
            shutil.rmtree(d, ignore_errors=True)
        cls.made.clear()

    def signed(self, price="15 000 UZS"):
        """A month both sides signed; the two of them sign it once, and each test gets a copy."""
        if price not in self.made:
            self.sign_month(price)
            self.made[price] = tempfile.mkdtemp()
            shutil.copytree(self.d, self.made[price], dirs_exist_ok=True)
        else:
            shutil.copytree(self.made[price], self.d, dirs_exist_ok=True)

    def sign_month(self, price):
        self.run_as("seller", "deal", "--agent", "sales-bot", "--customer", "Shop", "--work", "a sale", "--price", price, "--evidence-from", "Payme", "--done", "paid", "--wait-days", "3", "--first", M)
        self.run_as("buyer", "accept")
        self.run_as("seller", "--month", M, *self.FILES)
        self.run_as("seller", "sign", "--month", M, *self.FILES)
        self.assertIn("not signed by both sides", self.pay("payme", Payme(), want=1))
        self.run_as("buyer", "sign", "--month", M, *self.FILES)

    def pay(self, provider, till, *more, want=0, side="seller", test=True):
        with mock.patch.object(safehttp, "request", till):
            said = self.run_as(side, "pay", "--month", M, "--provider", provider, *(["--test"] if test else []), *(["--customer", "cus_1"] if provider == "stripe" else []), *more, want=want)
        self.assertNotIn(KEY, said)
        return said

    def old(self):
        """As if the last attempt was an hour ago."""
        p = Path(f"timesheet-{M}.invoice-test.json")
        d = json.loads(p.read_text("utf-8"))
        d["started"] = "2026-11-05T10:00:00+00:00"
        p.write_text(json.dumps(d), "utf-8")

    def test_payme_the_sheets_sum_once(self):
        self.signed()
        till = Payme()
        self.assertIn("Sent: r1, 30000.00 UZS, Payme (test)", self.pay("payme", till))
        self.assertEqual([(r["amount"], r["account"]["order_id"][:14]) for r in till.receipts.values()], [(3000000, "verfy-2026-10-")])  # tiyin, and the sheet's sum
        self.assertEqual(till.phones, [("r1", "998901234567")])
        self.assertEqual(till.calls, ["receipts.get_all", "receipts.create", "receipts.send"])
        self.assertIn("was sent already", self.pay("payme", till))
        self.assertEqual((len(till.receipts), len(till.phones)), (1, 1))
        for p in (*Path().glob("*.json"), Path("seller/ledger.jsonl")):  # the phone and the key are in no file
            self.assertNotIn("901234567", p.read_text("utf-8"), p)
            self.assertNotIn(KEY, p.read_text("utf-8"), p)

    def test_any_other_sum_is_refused_before_anything_is_asked(self):
        self.signed()
        till = Payme()
        self.assertIn("more than what the timesheet says", self.pay("payme", till, "--sum", "45 000 UZS", want=1))
        self.assertIn("is not what the timesheet says", self.pay("payme", till, "--sum", "10 000 UZS", want=1))
        self.assertIn("is not what the timesheet says", self.pay("payme", till, "--sum", "45 000 USD", want=1))
        self.assertEqual(till.calls, [])
        self.pay("payme", till, "--sum", "30 000")

    def test_a_changed_sheet_makes_no_invoice(self):
        self.signed()
        p = Path(f"timesheet-{M}.json")
        d = json.loads(p.read_text("utf-8"))
        d["details"]["bill"]["due_minor"] = 9000000
        p.write_text(json.dumps(d), "utf-8")
        till = Payme()
        self.assertIn("does not hold up", self.pay("payme", till, want=1))
        self.assertEqual(till.calls, [])

    def test_payme_that_makes_another_sum_is_not_sent(self):
        self.signed()
        till = Payme()
        till.extra = 100
        self.assertIn("the timesheet says 30000.00 UZS", self.pay("payme", till, want=1))
        self.assertEqual(till.phones, [])

    def test_a_lost_answer_does_not_make_two(self):
        for listed in (False, True):  # the account comes back in two shapes
            with self.subTest(listed=listed):
                for f in Path().glob("*.json"):
                    f.unlink()
                self.signed()
                till = Payme(listed)
                till.lose.add("receipts.create")
                self.assertIn("never made twice", self.pay("payme", till, want=3))
                self.assertIn("Try again in two minutes", self.pay("payme", till, want=1))
                self.old()
                self.assertIn("Sent: r1", self.pay("payme", till))
                self.assertEqual((len(till.receipts), till.phones), (1, [("r1", "998901234567")]))

    def test_a_lost_answer_to_sending_is_a_persons_to_settle(self):
        self.signed()
        till = Payme()
        till.lose.add("receipts.send")
        self.pay("payme", till, want=3)
        self.assertIn("may have been sent already", self.pay("payme", till, want=1))
        self.assertEqual(len(till.phones), 1)
        self.pay("payme", till, "--send-again")
        self.assertEqual((len(till.receipts), [r for r, _ in till.phones]), (1, ["r1", "r1"]))

    def test_without_the_file_it_is_found_at_the_cash_register(self):
        self.signed()
        till = Payme()
        for i in range(120):  # among many others
            till.create({"amount": 5, "account": {"order_id": str(i)}, "description": ""})
        self.pay("payme", till)
        Path(f"timesheet-{M}.invoice-test.json").unlink()
        self.assertIn("Sent: r121", self.pay("payme", till))
        self.assertEqual(len(till.receipts), 121)
        self.assertLess(till.span["from"], 1793750400000)  # from the day the month closed
        # cancelled before it was paid: it is no longer an invoice, and a new one may be made
        till.receipts["r121"].update(state=50)
        Path(f"timesheet-{M}.invoice-test.json").unlink()
        self.assertIn("Sent: r122", self.pay("payme", till))

    def test_paid_is_what_payme_says(self):
        self.signed()
        till = Payme()
        self.assertIn("no invoice was made", self.pay("payme", till, "--check", want=1))
        self.pay("payme", till)
        self.assertIn("NOT PAID", self.pay("payme", till, "--check", want=1))
        r = till.receipts["r1"]
        r.update(state=4, pay_time=1794000500000)
        self.assertIn("PAID  2026-10, 30000.00 UZS, Payme (test): paid on 2026-11-06", self.pay("payme", till, "--check"))
        r.update(amount=100)
        self.assertIn("the timesheet says", self.pay("payme", till, "--check", want=1))
        r.update(amount=3000000, state=50)
        self.assertIn("the money went back", self.pay("payme", till, "--check", want=1))
        r.update(state=21)
        self.assertIn("a person looks", self.pay("payme", till, "--check", want=1))

    def test_who_may_and_when(self):
        self.signed()
        till = Payme()
        self.assertIn("made by the seller", self.pay("payme", till, side="buyer", want=1))
        self.answers["yes"] = "no"
        self.assertIn("Nothing was made", self.pay("payme", till, want=1))
        self.answers.update(yes="yes", phone="12345")
        self.assertIn("nine digits", self.pay("payme", till, want=2))
        self.assertEqual(till.calls, [])
        self.assertIn("so'm or in tiyin", self.pay("click", till, want=1))
        # for real money Verfy Cloud is asked first, and says no until a lawyer has looked at it
        with mock.patch.object(cli_work, "_cloud", side_effect=TeamError("Verfy Cloud answered 403: Invoices from a timesheet are not switched on yet.")):
            self.assertIn("not switched on yet", self.pay("payme", till, test=False, want=3))
        self.assertEqual(till.calls, [])
        self.assertFalse(Path(f"timesheet-{M}.invoice.json").exists())

    def test_stripe_a_draft_is_compared_before_it_is_sent(self):
        self.signed("2 USD")
        till = Stripe()
        said = self.pay("stripe", till)
        self.assertIn("Sent: in_1, 4.00 USD, Stripe (test)", said)
        self.assertIn("https://invoice.stripe.com/i/x", said)
        self.assertEqual((till.invoices["in_1"]["total"], len(till.invoices["in_1"]["lines"]["data"]), till.sent), (400, 1, ["in_1"]))
        self.assertIn("was sent already", self.pay("stripe", till))
        Path(f"timesheet-{M}.invoice-test.json").unlink()
        self.pay("stripe", till)
        self.assertEqual(len(till.invoices), 1)

    def test_stripe_adding_tax_is_not_sent(self):
        self.signed("2 USD")
        till = Stripe()
        till.tax = 48
        self.assertIn("Stripe would ask for 4.48 USD", self.pay("stripe", till, want=1))
        self.assertEqual((till.invoices["in_1"]["status"], till.sent), ("draft", []))
        # the seller takes the tax rate off, and the same draft goes on: no second line, no second invoice
        till.tax = 0
        till.invoices["in_1"].update(total=400, amount_due=400)
        self.old()
        self.pay("stripe", till)
        self.assertEqual((len(till.invoices), len(till.invoices["in_1"]["lines"]["data"]), till.sent), (1, 1, ["in_1"]))

    def test_stripe_a_lost_answer_at_every_step(self):
        self.signed("2 USD")
        for step in ("POST /v1/invoices", "POST /v1/invoiceitems", "GET /v1/invoices/in_1", "POST /v1/invoices/in_1/finalize"):
            with self.subTest(step=step):
                p = Path(f"timesheet-{M}.invoice-test.json")
                p.unlink(missing_ok=True)
                till = Stripe()
                till.lose.add(step)
                self.pay("stripe", till, want=3)
                self.old()
                self.pay("stripe", till)
                self.assertEqual((len(till.invoices), till.invoices["in_1"]["total"], till.sent), (1, 400, ["in_1"]))

    def test_stripe_paid_needs_a_payment_behind_it(self):
        self.signed("2 USD")
        till = Stripe()
        self.pay("stripe", till)
        till.invoices["in_1"]["status"] = "paid"  # marked as paid by hand
        self.assertIn("no payment stands behind", self.pay("stripe", till, "--check", want=1))
        till.payments["in_1"] = "pi_1"
        till.charges["pi_1"] = {"id": "ch_1", "status": "succeeded", "captured": True, "amount": 400, "amount_refunded": 0, "currency": "usd", "created": 1794000000}
        self.assertIn("PAID  2026-10, 4.00 USD", self.pay("stripe", till, "--check"))
        till.charges["pi_1"]["amount_refunded"] = 100
        self.assertIn("1.00 went back", self.pay("stripe", till, "--check", want=1))
        till.charges["pi_1"]["amount_refunded"] = 400
        self.assertIn("the money went back", self.pay("stripe", till, "--check", want=1))

    def test_a_key_of_the_other_mode_is_refused(self):
        with mock.patch.dict("os.environ", {"L": "sk_live_x", "T": "rk_test_x", "P": "pk_live_x"}):
            for env, test, why in (("L", True, "live key"), ("T", False, "add --test"), ("P", False, "not a secret key")):
                with self.assertRaisesRegex(ValueError, why):
                    invoice.StripeInvoices(auth_env=env, test=test, customer="cus_1")
            with self.assertRaisesRegex(ValueError, "cus_"):
                invoice.StripeInvoices(auth_env="T", test=True, customer="me")
            v = {"id": "in_1", "metadata": {"verfy_timesheet": "r"}, "livemode": False}
            with self.assertRaisesRegex(Exception, "other mode"):
                invoice.StripeInvoices(auth_env="L", customer="cus_1")._one(v, "r")

    def test_a_reference_belongs_to_one_count(self):
        a = invoice.reference("sha256:" + "ab" * 32, M)
        self.assertEqual(a, invoice.reference("sha256:" + "ab" * 32, M))
        self.assertNotEqual(a, invoice.reference("sha256:" + "ac" * 32, M))
        self.assertRegex(a, r"^[a-z0-9-]{1,40}$")

    def test_payme_refusals_hold_no_secret(self):
        c = invoice.PaymeInvoices(test=True, transport=lambda *a: (200, {}, json.dumps({"error": {"code": -32504, "message": KEY}}).encode()))
        with self.assertRaises(ProviderRefused) as e:
            c.make("r", Money(100, "uzs"), "x")
        self.assertNotIn(KEY, str(e.exception) + repr(c))
        self.assertEqual(outcome.PAYME[True], c.urls[True])


if __name__ == "__main__":
    unittest.main()
