"""verfy outcome payme and click: did the customer's money really go back? Asked of the payment system, not of the agent."""
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from verfy import outcome
from verfy.cli import main

ENV = {"PAYME_AUTH": "kassa1:MAXFIYKALIT", "CLICK_AUTH": "777:MAXFIYKALIT"}
ID = "63119303ce6aa28772bbb77e"


class Answer:
    headers: dict = {}

    def __init__(self, data, status=200):
        self.status, self.data = status, data if isinstance(data, bytes) else json.dumps(data).encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n):
        return self.data


class Base(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(os.environ, ENV)
        p.start()
        self.addCleanup(p.stop)
        self.asked = []

    def opener(self, data, status=200):
        def f(req, timeout):
            self.asked.append(req)
            if isinstance(data, Exception):
                raise data
            return Answer(data, status)
        return f


class Payme(Base):
    def ask(self, data, amount="450000", **kw):
        return outcome.check_payme(ID, amount, opener=self.opener(data), **kw)

    def receipt(self, state, amount=45000000, **more):
        return {"jsonrpc": "2.0", "id": 1, "result": {"receipt": {"_id": ID, "state": state, "amount": amount, **more}}}

    def test_each_state(self):
        want = {50: ("match", True), 21: ("incomplete", False), 4: ("wrong", False), **{s: ("unclear", False) for s in (0, 1, 2, 3, 5, 6, 20, 30, 99, -1)}}
        for state, (verdict, ok) in want.items():
            with self.subTest(state=state):
                r = self.ask(self.receipt(state))
                self.assertEqual((r["verdict"], r["ok"]), (verdict, ok))
                self.assertEqual(r["problems"] == [], ok)
        self.assertEqual(self.ask(self.receipt(4))["severity"], "critical")

    def test_another_sum_is_wrong_even_when_cancelled(self):
        for tiyin in (44900000, 450000, 0):
            with self.subTest(tiyin=tiyin):
                r = self.ask(self.receipt(50, tiyin))
                self.assertEqual((r["verdict"], r["ok"], r["severity"]), ("wrong", False, "critical"))
        self.assertIn("4 500 so'm, not 450 000 so'm", self.ask(self.receipt(50, 450000))["problems"][0])
        self.assertTrue(self.ask(self.receipt(50, 45000050), amount="450000.50")["ok"])

    def test_it_only_reads_and_asks_only_payme(self):
        self.ask(self.receipt(50))
        self.ask(self.receipt(50), test=True)
        self.assertEqual([r.full_url for r in self.asked], ["https://checkout.paycom.uz/api", "https://checkout.test.paycom.uz/api"])
        sent = json.loads(self.asked[0].data)
        self.assertEqual((sent["method"], sent["params"]), ("receipts.get", {"id": ID}))
        self.assertEqual(self.asked[0].get_header("X-auth"), "kassa1:MAXFIYKALIT")

    def test_what_cannot_be_read_is_never_confirmed(self):
        cases = [b"<html>", b"", b"[]", b"null", {}, {"result": None}, {"result": {"receipt": {"state": "50", "amount": 45000000}}}, {"result": {"receipt": {"state": True, "amount": 45000000}}},
                 {"result": {"receipt": {"state": 50}}}, self.receipt(50, 45000000.0), {"error": {"code": -32504, "message": "MAXFIYKALIT"}}, {"error": {"code": "MAXFIYKALIT"}},
                 TimeoutError("MAXFIYKALIT"), OSError("MAXFIYKALIT"), urllib.error.URLError("MAXFIYKALIT"), b"[" * 100000, {"result": {"receipt": {"_id": "other", "state": 50, "amount": 45000000}}}]
        for data in cases:
            with self.subTest(data=str(data)[:60]):
                r = self.ask(data)
                self.assertEqual((r["verdict"], r["ok"]), ("unclear", False))
                self.assertNotIn("MAXFIY", json.dumps(r))
                self.assertTrue(r["problems"])

    def test_bad_questions_are_not_sent(self):
        for kw in ({"amount": "0"}, {"amount": "-5"}, {"amount": "abc"}, {"amount": "1.005"}, {"amount": "nan"}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.ask(self.receipt(50), **kw)
        for bad in ("", "a b", "../x", 'x"}', "x" * 65):
            with self.subTest(id=bad), self.assertRaises(ValueError):
                outcome.check_payme(bad, "1", opener=self.opener({}))
        for env in ("just-a-key", ":", "a:", ":b"):
            with self.subTest(env=env), mock.patch.dict(os.environ, {"PAYME_AUTH": env}), self.assertRaises(ValueError) as cm:
                self.ask(self.receipt(50))
            self.assertNotIn("just-a-key", str(cm.exception))
        self.assertEqual(self.asked, [])


class Click(Base):
    def ask(self, data, **kw):
        return outcome.check_click("123456", "55", now=1767052800, opener=self.opener(data), **kw)

    def test_a_person_decides_until_the_code_is_known(self):
        data = {"error_code": 0, "error_note": "ok", "payment_id": 123456, "payment_status": -99}
        r = self.ask(data)
        self.assertEqual((r["verdict"], r["ok"], r["state"]), ("unclear", False, -99))
        self.assertEqual(self.ask(data, returned=-99)["verdict"], "match")
        wrong = self.ask(data, returned=-5)
        self.assertEqual((wrong["verdict"], wrong["severity"], wrong["ok"]), ("wrong", "critical", False))

    def test_how_it_is_asked(self):
        self.ask({"error_code": 0, "payment_status": 2})
        req = self.asked[0]
        self.assertEqual((req.get_method(), req.full_url), ("GET", "https://api.click.uz/v2/merchant/payment/status/55/123456"))
        self.assertEqual(req.get_header("Auth"), "777:" + hashlib.sha1(b"1767052800MAXFIYKALIT").hexdigest() + ":1767052800")
        self.assertNotIn("MAXFIY", str(req.header_items()))

    def test_what_cannot_be_read_is_never_confirmed(self):
        for data in (b"", b"[]", {}, {"error_code": -1, "error_note": "MAXFIYKALIT", "payment_status": 2}, {"error_code": 0}, {"error_code": 0, "payment_status": "2"}, {"error_code": 0, "payment_status": True},
                     {"error_code": 0, "payment_status": 2, "payment_id": 9}, TimeoutError("MAXFIYKALIT")):
            with self.subTest(data=str(data)[:60]):
                r = self.ask(data, returned=2)
                self.assertEqual((r["verdict"], r["ok"]), ("unclear", False))
                self.assertNotIn("MAXFIY", json.dumps(r))
        for payment, service in (("", "5"), ("1/../2", "5"), ("5", "a"), ("5", "")):
            with self.subTest(payment=payment), self.assertRaises(ValueError):
                outcome.check_click(payment, service, opener=self.opener({}))


class Command(Base):
    def run_cli(self, *argv, data=None):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"VERFY_HOME": d}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch("verfy.safehttp.request", return_value=(200, {}, json.dumps(data).encode())) as sent:
            code = main(["outcome", *argv])
            files = [p.read_text("utf-8", "replace") for p in Path(d).rglob("*") if p.is_file() and p.name != "key.json"]
        return code, out.getvalue(), err.getvalue(), sent.call_count, "".join(files)

    def test_payme(self):
        for state, code, says in ((50, 0, "CONFIRMED  payme"), (4, 1, "NOT CONFIRMED  payme"), (5, 1, "UNCLEAR  payme")):
            with self.subTest(state=state):
                got = self.run_cli("payme", "--receipt", ID, "--amount", "450000", data={"result": {"receipt": {"state": state, "amount": 45000000}}})
                self.assertEqual((got[0], got[2], got[3]), (code, "", 1))
                self.assertTrue(got[1].startswith(says), got[1])
                self.assertNotIn("MAXFIY", got[1] + got[4])

    def test_click_and_what_is_missing(self):
        code, out, _, _, _ = self.run_cli("click", "--payment-id", "1", "--service-id", "2", "--json", data={"error_code": 0, "payment_status": 7})
        self.assertEqual((code, json.loads(out)["verdict"]), (1, "unclear"))
        for argv in (["payme"], ["payme", "--receipt", ID], ["click", "--payment-id", "1"]):
            with self.subTest(argv=argv):
                code, _, err, sent, _ = self.run_cli(*argv, data={})
                self.assertEqual((code, sent), (2, 0))
                self.assertIn("needs", err)


if __name__ == "__main__":
    unittest.main()
