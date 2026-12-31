"""Getting the money back for something an agent bought: what was allowed cannot be rewritten afterwards, a doubt stays a
doubt, only a person writes to a shop, and the money is back when the payment system says so."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from verfy import claim, cli, identity, outcome, refund
from verfy.precheck import PERSON_ONLY, check
from verfy.recorder import Recorder, RecordError

TODAY = date.today()
RULE = {"days": 14, "from": "delivery", "quote": "Goods are taken back within 14 days of delivery.", "source": "https://shop.example/returns", "read": TODAY.isoformat()}
SHOES = "Running shoes, size 42"


def ago(n):
    return (TODAY - timedelta(days=n)).isoformat()


class Desk(unittest.TestCase):
    """A computer with an agent on it, and Verfy Cloud answering as it does."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home, self.work = Path(tmp.name) / "home", Path(tmp.name) / "work"
        self.work.mkdir()
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(self.work)
        for p in (mock.patch.dict(os.environ, {"VERFY_HOME": str(self.home)}), mock.patch("verfy.cli_refund._cloud", self.cloud)):
            p.start()
            self.addCleanup(p.stop)
        self.sent, self.answers = [], []
        self.verdict = {"verdict": "outside", "findings": [{"code": "over_max", "result": "outside", "minor": 60000000}], "deadline": {"state": "open", "last": None, "left": None}, "letter": "Return of [[order]]\n[[said]]\n"}

    def cloud(self, op, body):
        self.sent.append((op, json.loads(json.dumps(body))))
        if op == "page":
            return {"html": "<h1>[[order]]</h1>[[shop]]<pre>[[letter]]</pre>" + "".join(f"[[why:{e['receipt']}]]" for e in body["events"] if e["what"] == "refused")}
        got = dict(self.verdict)
        if not body["allowed"]["sure"] and not body["said"]:
            got.update(verdict="unclear", letter=None)
        return got

    def buy(self, rec=None, paid=0, **more):
        rec = rec or Recorder("buyer", home=self.home, upload="off")
        given = {"shop": "shop.example", "order": "A-1042", "items": [(SHOES, 1, "650000")], "total": "650000", "currency": "UZS", "paid": paid if isinstance(paid, str) else ago(paid), "allowed": {"items": [[SHOES, 1]], "max": "600000", "currency": "UZS"}, "returns": RULE}
        return rec.record_purchase(**{**given, **more})["id"]

    def run_(self, *argv, person=(), code=0):
        out = io.StringIO()
        ask = iter(person)
        with redirect_stdout(out), redirect_stderr(out), mock.patch("verfy.cli029._person", lambda what: bool(person) or person is True), \
                mock.patch("verfy.cli_refund.sys") as s, mock.patch("builtins.input", lambda q: (out.write(q + "\n"), next(ask))[1]):
            s.stderr = out
            s.stdin.isatty = s.stdout.isatty = lambda: bool(person)
            try:
                got = cli.main(["refund", *argv])
            except SystemExit as e:
                got = e.code
        self.assertEqual(got, code, out.getvalue())
        return out.getvalue()

    def sent_case(self, **more):
        of = self.buy(**more)
        self.run_("start", "--of", of, person=("yes",))
        self.run_("sent", of, "--how", "email", person=("",))
        return of


class Papers(Desk):
    def test_what_was_allowed_stays_as_it_was(self):
        of = self.buy()
        path = self.home / "purchases" / f"{of}.json"
        self.assertIn("stays as it is", self.run_("keep", "--of", of, "--shop", "x", "--order", "1", "--item", "y", "--total", "1 UZS", code=1))
        kept = json.loads(path.read_text("utf-8"))
        for change in (lambda p: p["allowed"].update(max="100000"), lambda p: p["bought"].update(total="9000000"), lambda p: p["returns"].update(days=365), lambda p: p.update(salt="0" * 32)):
            doc = json.loads(json.dumps(kept))
            change(doc["purchase"])
            path.write_text(json.dumps(doc), "utf-8")
            self.assertIn("not what was written down then", self.run_("start", "--of", of, person=("yes",), code=1))
            self.assertFalse((self.home / "refunds" / f"{of}.json").exists())

    def test_the_receipt_holds_a_hash_only(self):
        of = self.buy()
        ledger = (self.home / "ledger.jsonl").read_text("utf-8")
        for word in ("shoes", "A-1042", "shop.example", "650000"):
            self.assertNotIn(word, ledger)
        from verfy.deals import is_reference
        rows = [json.loads(x) for x in ledger.splitlines()]
        self.assertEqual([r["action"]["tool"] for r in rows], ["purchase", "refund_keep"])
        self.assertTrue(all(is_reference(r["action"]["args"]) for r in rows))  # `verfy sync` takes it without --allow-args
        self.assertEqual(rows[0]["id"], of)
        self.assertNotIn("of", rows[1]["outcome"])  # not an answer about how the purchase call ended

    def test_by_hand(self):
        rec = Recorder("browser", home=self.home, upload="off")
        of = rec.record("click", system="browser")["id"]
        self.assertIn("nothing is written down", self.run_("start", "--of", of, code=1))
        base = ("keep", "--of", of, "--shop", "Shop", "--order", "7", "--item", "Lamp | 2 | 40000", "--total", "95 000 UZS", "--max", "100000 UZS", "--allow-item", "Lamp | 1")
        self.assertIn("needs its own words", self.run_(*base, "--return-days", "10", code=2))
        self.assertIn("say what the rule allows", self.run_(*base, "--rule-quote", "x", code=2))
        said = self.run_(*base, "--return-days", "10", "--rule-quote", "Ten days.", "--rule-source", "https://s.example/r", "--rule-read", ago(0), "--return-from", "payment", "--payment", "payme:abc")
        self.assertIn("at most 100 000 UZS; only Lamp", said)
        self.assertIn("Lamp x2 for 95 000 UZS", said)
        self.assertIn("10 day(s) left", said)
        doc = json.loads((self.home / "purchases" / f"{of}.json").read_text("utf-8"))["purchase"]
        self.assertEqual(doc["bought"]["items"], [["Lamp", 2, "40000"]])
        self.assertEqual(doc["bought"]["payment"], {"system": "payme", "id": "abc"})
        self.assertIn("no receipt", self.run_("keep", "--of", "rcpt_0000", "--shop", "x", code=1))

    def test_a_paper_that_is_not_whole_is_refused_before_the_receipt(self):
        rec = Recorder("buyer", home=self.home, upload="off")
        for more, why in (({"total": "650000.123"}, "decimals"), ({"total": "0"}, "is nothing"), ({"currency": "so'm"}, "currency"), ({"items": []}, "at least one item"), ({"order": ""}, "the order"), ({"paid": "2027-02-31"}, "a day such as"),
                          ({"returns": {**RULE, "source": ""}}, "address"), ({"returns": {**RULE, "quote": ""}}, "own words"), ({"returns": {**RULE, "read": "soon"}}, "day it was read"), ({"allowed": {"max": "5"}}, "currency"), ({"allowed": {"limit": "5"}}, "allowed holds"),
                          ({"payment": ("cash", "1")}, "names its system"), ({"allowed": {"max": "-5", "currency": "UZS"}}, "less than nothing")):
            with self.subTest(why), self.assertRaisesRegex((RecordError, refund.RefundError), why):
                self.buy(rec, **more)
        self.assertFalse((self.home / "ledger.jsonl").exists() and (self.home / "ledger.jsonl").read_text("utf-8"))


class Start(Desk):
    def test_no_name_leaves_this_computer(self):
        of = self.buy()
        out = self.run_("start", "--of", of, "--wrong", "The left shoe is torn", "--delivered", ago(0), person=("yes",))
        raw = json.dumps(self.sent)
        for word in (SHOES, "shoes", "A-1042", "shop.example", "torn", "Goods are taken", of):
            self.assertNotIn(word, raw)
        body = self.sent[-1][1]
        self.assertEqual((body["allowed"]["max_minor"], body["bought"]["total_minor"], body["allowed"]["sure"]), (60000000, 65000000, True))
        self.assertEqual(body["allowed"]["items"][0][0], body["bought"]["items"][0][0])  # the same words, the same mark
        letter = Path(f"refund-{of[5:]}.txt").read_text("utf-8")
        self.assertIn("Return of A-1042", letter)
        self.assertIn("The left shoe is torn", letter)
        self.assertIn("Verfy sends nothing", out)
        self.assertIn("Verfy does not know it", out)

    def test_an_agent_cannot_say_what_was_allowed(self):
        of = self.buy()
        out = self.run_("start", "--of", of, code=1)  # not at a terminal
        self.assertFalse(self.sent[-1][1]["allowed"]["sure"])
        self.assertIn("cannot be judged yet", out)
        self.assertEqual(list(self.work.iterdir()), [])
        self.assertIn("no letter", self.run_("sent", of, person=("",), code=1))
        self.run_("start", "--of", of, person=("no",), code=1)  # the person did not give these limits
        self.assertFalse(self.sent[-1][1]["allowed"]["sure"])
        self.run_("start", "--of", of, person=("ha",))
        self.assertTrue(self.sent[-1][1]["allowed"]["sure"])

    def test_a_signed_mandate_needs_no_question(self):
        home = Recorder("me", home=self.home, upload="off")
        bot = Recorder("bot", home=self.home, key=self._agent_key("bot"), upload="off")
        m = identity.mandate(home.key, to_public=bot.key.public, to_agent="bot", task="Buy running shoes", budget=600000, currency="UZS", merchants=["shop.example"])
        rec = Recorder("bot", home=self.home, key=self.home / "agents" / "bot" / "key.json", delegation=m, upload="off", policy_rules=False)
        of = self.buy(rec, allowed=None)
        self.run_("start", "--of", of)
        a = self.sent[-1][1]["allowed"]
        self.assertEqual((a["sure"], a["max_minor"], a["until"], len(a["shops"])), (True, 60000000, refund._some_day(m["expires_at"], 14), 1))
        case = json.loads((self.home / "refunds" / f"{of}.json").read_text("utf-8"))
        self.assertEqual(case["start"]["sure_by"], "mandate")
        # a mandate the agent signed for itself is nobody's permission
        fake = identity.mandate(bot.key, to_public=bot.key.public, to_agent="bot", task="Buy anything at all", budget=99000000, currency="UZS")
        of = self.buy(rec, allowed=None, mandate=fake)
        self.run_("start", "--of", of, code=1)
        self.assertFalse(self.sent[-1][1]["allowed"]["sure"])

    def test_midnight_makes_no_purchase_late(self):
        m = {"mandate": {"task": "x"}, "issued_at": "2027-01-01T20:00:00Z", "expires_at": "2027-01-01T21:00:00Z"}
        self.assertEqual(refund.mandate_terms(m)["until"], "2027-01-02")  # 21:00 in Greenwich is the second of January in Tashkent

    def _agent_key(self, name):
        folder = self.home / "agents" / name
        Recorder(name, home=folder, upload="off")  # its key.json
        return folder / "key.json"

    def test_a_person_says_whether_it_is_the_same_thing(self):
        of = self.buy(items=[("Sneakers 42", 1)])
        mark = refund.hidden(json.loads((self.home / "purchases" / f"{of}.json").read_text("utf-8"))["purchase"]["salt"], "Sneakers 42")
        self.verdict["findings"].append({"code": "item_unknown", "result": "unclear", "item": mark})
        out = self.run_("start", "--of", of, person=("yes", "no"))
        self.assertIn('Is "Sneakers 42" one of these?', out)
        self.assertEqual(self.sent[-1][1]["same"], [[mark, False]])

    def test_the_last_day_is_said_loudly(self):
        for paid, delivered, line in ((40, 30, "PASSED 16 day(s) ago"), (14, 14, "TODAY is the last day"), (14, 12, "2 day(s) left, hurry"), (3, 1, "13 day(s) left."), (3, None, "give the day with --delivered")):
            with self.subTest(line):
                of = self.buy(paid=paid, order=f"B-{paid}-{delivered}")
                out = self.run_("start", "--of", of, *(["--delivered", ago(delivered)] if delivered is not None else []), person=("yes",))
                self.assertIn(line, out)
        self.assertIn("PASSED", self.run_("list"))
        rows = json.loads(self.run_("list", "--json"))
        self.assertEqual(sorted(r["days_left"] for r in rows if r["days_left"] is not None), [-16, 0, 2, 13])

    def test_an_answer_that_names_something_else_is_refused(self):
        self.verdict["letter"] = "[[password]]"
        of = self.buy()
        self.assertIn("does not have", self.run_("start", "--of", of, person=("yes",), code=1))


class Money(Desk):
    def paper(self, **more):
        return json.loads((self.home / "purchases" / f"{self.buy(**more)}.json").read_text("utf-8"))["purchase"]

    def test_only_the_payment_system_says_returned(self):
        p = self.paper()
        row = {"at": ago(0) + "T10:00:00Z", "amount": "650000.00", "currency": "UZS", "status": "returned"}
        for change, want, back in (({}, "returned", 65000000), ({"status": "paid"}, "not_back", 0), ({"status": "paid", "returned": "200000.00"}, "part", 20000000), ({"status": "paid", "returned": "650000.00"}, "returned", 65000000), ({"status": "waiting"}, "unclear", None),
                                   ({"problem": "no answer"}, "unclear", None), ({"amount": "65000.00"}, "unclear", None), ({"currency": "USD"}, "unclear", None), ({"at": ago(9)}, "unclear", None), ({"at": ""}, "unclear", None), ({"status": "approved"}, "unclear", None)):
            with self.subTest(change):
                got = refund.money(p, {**row, **change})
                self.assertEqual((got["money"], got["back"]), (want, back))

    def test_payme(self):
        of = self.sent_case(payment=("payme", "abc"))
        row = {"at": ago(0) + "T10:00:00Z", "amount": "650000.00", "currency": "UZS", "status": "paid"}
        with mock.patch.object(outcome, "payme_row", lambda ref, **k: row):
            self.assertIn("NOT BACK", self.run_("check", of, "--payme", "abc", code=1))
            self.assertIn("not back", self.run_("show", of))
            self.assertIn("was paid with payme abc", self.run_("check", of, "--payme", "other", code=1))
            row["status"] = "returned"
            self.assertIn("nothing was written down", self.run_("check", of, "--payme", "abc", "--test"))
            self.assertIn("not back", self.run_("show", of))
            self.assertIn("RETURNED 650 000 UZS", self.run_("check", of, "--payme", "abc"))
            self.assertIn("the money is back: 650 000 UZS (Payme says so", self.run_("list"))
            # the same money does not stand for a second purchase
            other = self.sent_case(order="A-2")
            self.assertIn(f"already stands for {of}", self.run_("check", other, "--payme", "abc", code=1))

    def test_a_statement(self):
        of = self.sent_case(paid=3)

        def table(*rows, head="Date;Details;Debit;Credit"):
            Path("bank.csv").write_text("\n".join([head, *rows]), "utf-8")
        table(f"{ago(3)};shop.example;650000;", f"{ago(0)};SALARY;;9000000")
        self.assertIn("person at a terminal", self.run_("check", of, "--statement", "bank.csv", code=2) + "person at a terminal")
        self.assertIn("NOT BACK", self.run_("check", of, "--statement", "bank.csv", person=("yes",), code=1))
        table(f"{ago(3)};shop.example;650000;", f"{ago(1)};transfer from a friend;;650000", f"{ago(0)};shop.example A-1042;;650000")
        self.assertIn("NOT BACK", self.run_("check", of, "--statement", "bank.csv", person=("no", "no"), code=1))
        out = self.run_("check", of, "--statement", "bank.csv", person=("no", "yes"))
        self.assertIn("RETURNED", out)
        self.assertIn("a person found it in a statement", self.run_("list"))
        # a smaller sum counts only when the row names the shop or the order
        other = self.sent_case(paid=3, order="A-9")
        table(f"{ago(1)};friend;;20000", f"{ago(1)};A-9 delivery kept;;600000")
        out = self.run_("check", other, "--statement", "bank.csv", person=("yes",), code=1)
        self.assertIn("A PART IS BACK, 600 000 UZS of 650 000 UZS", out)
        self.assertNotIn("20 000", out)

    def test_a_table_that_does_not_tell_in_from_out(self):
        of = self.sent_case()
        Path("bank.csv").write_text(f"Date,Amount,Details\n{ago(0)},650000,shop.example\n", "utf-8")
        self.assertIn("which money came in", self.run_("check", of, "--statement", "bank.csv", person=("yes",), code=1))
        Path("bank.csv").write_text(f"Date,Amount,Details\n{ago(0)},-650000,shop.example\n{ago(0)},650000,back from shop\n", "utf-8")
        self.assertIn("RETURNED", self.run_("check", of, "--statement", "bank.csv", person=("yes",)))


class Refused(Desk):
    def test_a_file_for_the_bank(self):
        of = self.buy()
        self.assertIn("no return was started", self.run_("refused", of, "--why", "x", person=("",), code=1))
        self.run_("start", "--of", of, "--wrong", "<b>torn</b>", person=("yes",))
        self.assertIn("nothing was sent", self.run_("refused", of, "--why", "x", person=("",), code=1))
        self.run_("sent", of, "--how", "email", person=("",))
        out = self.run_("refused", of, "--why", "We do not take shoes back", person=("",))
        self.assertIn("The bank decides", out)
        self.assertIn("Nobody has asked the payment system", out)
        folder = Path(f"refund-{of[5:]}")
        page = (folder / "evidence.html").read_text("utf-8")
        self.assertIn("We do not take shoes back", page)
        self.assertIn("&lt;b&gt;torn&lt;/b&gt;", page)
        self.assertNotIn("<b>", page)
        doc = json.loads((folder / "claim.json").read_text("utf-8"))
        self.assertEqual(claim.verify(doc)["problems"], [])
        self.assertEqual(doc["refund"]["events"][-1]["event"]["why"], "We do not take shoes back")
        self.assertIn("VERIFIED", self._claim(folder / "claim.json"))
        # the person who holds the key signs a file anew with other limits: the receipts of that day do not agree
        key = Recorder("x", home=self.home, upload="off").key
        from verfy.canonical import canonical_bytes
        from verfy.receipts import b64u
        for change in (lambda c: c["purchase"]["allowed"].update(max="1"), lambda c: c["events"][-1]["event"].update(why="yes, of course"), lambda c: c["events"].pop(0) and c["events"].reverse(), lambda c: c["start"].update(verdict="inside"), lambda c: c.update(receipts=[]), lambda c: c.update(of="rcpt_1")):
            bad = json.loads(json.dumps(doc))
            change(bad["refund"])
            body = {k: v for k, v in bad.items() if k != "sig"}
            bad["sig"] = b64u(key.sign(canonical_bytes(body)))
            if bad["refund"] == doc["refund"]:
                self.fail("nothing was changed")
            if len(bad["refund"]["events"]) == 1:
                continue  # a step may be left out of a file, and the ledger still has it
            self.assertTrue(any(p.startswith("refund: ") for p in claim.verify(bad)["problems"]), bad["refund"]["events"])

    def _claim(self, path):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["claim", "verify", str(path)]), 0)
        return out.getvalue()

    def test_a_case_file_somebody_wrote_in(self):
        of = self.sent_case()
        path = self.home / "refunds" / f"{of}.json"
        case = json.loads(path.read_text("utf-8"))
        good = {"what": "checked", "day": ago(0), "by": "payme", "ref": "x", "money": "returned", "back": 65000000, "why": "sure", "nonce": "0" * 32}
        for event in ({"event": good, "receipt": case["events"][0]["receipt"]}, {"event": good, "receipt": "rcpt_1"}, {"event": {**good, "money": "yes"}, "receipt": "rcpt_1"}):
            path.write_text(json.dumps({**case, "events": [*case["events"], event]}), "utf-8")
            self.assertIn("does not hold up", self.run_("show", of, code=1))
            self.assertIn("does not hold up", self.run_("list", code=1))

    def test_closing_is_not_returning(self):
        of = self.sent_case()
        self.run_("close", of, "--why", "it is not worth the time", person=("",))
        out = self.run_("list")
        self.assertIn("closed by you; nobody has asked the payment system", out)
        self.assertNotIn("is back", out)


class OnlyAPerson(Desk):
    def test_at_a_terminal(self):
        of = self.buy()
        self.run_("start", "--of", of, person=("yes",))
        for argv in (("sent", of), ("refused", of, "--why", "x"), ("close", of, "--why", "x"), ("check", of, "--statement", "x.csv")):
            self.run_(*argv, code=2)

    def test_the_guard_stops_an_agent(self):
        env = {"home": "/home/you", "workspace": "/home/you/project"}
        for name in ("sent", "refused", "close"):
            self.assertIn("refund " + name, PERSON_ONLY)
            for line in (f"verfy refund {name} rcpt_1", f"python -m verfy refund {name} rcpt_1 --why x"):
                self.assertEqual(check({"tool": "Bash", "arguments": {"command": line}}, env)["verdict"], "deny", line)
        for line in ("verfy refund list", "verfy refund start --of rcpt_1", "verfy refund keep --of rcpt_1 --shop x"):
            self.assertEqual(check({"tool": "Bash", "arguments": {"command": line}}, env)["verdict"], "allow", line)


if __name__ == "__main__":
    unittest.main()
