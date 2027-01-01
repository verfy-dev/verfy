"""Timesheets: how a table is read, what leaves this computer, and what a finished sheet can and cannot hide."""
import copy
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from verfy import cli, cli_work, outcome, timesheet as ts
from verfy.precheck import PERSON_ONLY, check
from verfy.recorder import Recorder

SALT = "ab" * 16
TERMS = {"v": ts.WORK, "agent": "sales-bot", "work": "a sale paid through Payme", "price": {"amount": "15000", "currency": "UZS"}, "sum": "UZS", "wait_days": 3,
         "status": {"done": ["paid", "To'langan"], "returned": ["returned"], "waiting": ["waiting"]}, "evidence": "Payme cabinet", "from": "2026-10", "zone": "+05:00", "salt": SALT}


class Sums(unittest.TestCase):
    def test_as_tables_write_them(self):
        for text, cur, want in (
                ("4500000", "uzs", 450000000), ("4 500 000", "uzs", 450000000), ("4 500 000 so'm", "uzs", 450000000), ("4 500 000 so‘m", "uzs", 450000000), ("4\u00a0500\u00a0000 сум", "uzs", 450000000),
                ("4,500,000.00", "uzs", 450000000), ("4.500.000,50", "uzs", 450000050), ("1.234,56", "eur", 123456), ("$1,234.5", "usd", 123450), ("1 234,5 USD", "usd", 123450),
                ("4500000 UZS", "uzs", 450000000), ("1,234", "usd", 123400), ("0.5", "usd", 50), ("-100", "uzs", -10000), ("−100", "uzs", -10000), ("(100.00)", "usd", -10000), ("499", "jpy", 499), ("1.234", "jpy", 1234),
                ("12'500", "usd", 1250000), ("+70", "usd", 7000)):
            self.assertEqual(ts.minor_of(text, cur), want, text)

    def test_what_is_not_one_clear_sum_is_refused(self):
        for text, cur in (("4.5 mln", "uzs"), ("4,5 ming", "uzs"), ("100-200", "uzs"), ("", "uzs"), ("yo'q", "uzs"), ("1.234", "kwd"), ("12,34,56", "usd"), ("1.2345", "usd"), ("1,23,456", "usd"), ("5,5,5", "usd"), ("..", "usd"), ("NaN", "usd"), ("1e5", "usd")):
            with self.assertRaises(ValueError, msg=text):
                ts.minor_of(text, cur)

    def test_another_currency_is_said(self):
        for text in ("100 $", "100 USD", "100 евро"):
            with self.assertRaises(ts.OtherCurrency, msg=text):
                ts.minor_of(text, "uzs")


class Days(unittest.TestCase):
    def test_the_deals_clock(self):
        z = "+05:00"
        for text, want in (("2026-12-31", "2026-12-31"), ("31.12.2026", "2026-12-31"), ("31.12.2026 23:59", "2026-12-31"), ("2026-12-31 23:30", "2026-12-31"), ("2026-12-31T20:30:00Z", "2027-01-01"),
                           ("2026-12-31 20:30 UTC", "2027-01-01"), ("2026-12-31T18:59:59+00:00", "2026-12-31"), ("2027-01-01T01:00:00+05:00", "2027-01-01")):
            self.assertEqual(ts.day_of(text, z), want, text)
        self.assertEqual(ts.day_of("2027-01-01T01:00:00Z", "-05:00"), "2026-12-31")
        self.assertEqual((ts.day_of("03/04/2026", z, "dmy"), ts.day_of("03/04/2026", z, "mdy")), ("2026-04-03", "2026-03-04"))

    def test_what_is_not_a_day(self):
        for text in ("", "31.02.2026", "1735689600", "soon", "2026-13-01", "12:30", "31.12.26", "20261231"):
            with self.assertRaises(ValueError, msg=text):
                ts.day_of(text, "+05:00")

    def test_the_order_of_day_and_month_comes_from_the_column(self):
        self.assertEqual([ts.day_order(x) for x in (["13/04/2026", "01/02/2026"], ["04/13/2026"], ["01/02/2026"], ["13/01/2026", "01/13/2026"], ["2026-01-02"])], ["dmy", "mdy", "", "", "dmy"])

    def test_a_month_ends_after_its_waiting_days(self):
        self.assertEqual([ts.closes("2026-12", 3), ts.closes("2028-02", 0), ts.next_month("2026-12")], ["2027-01-03", "2028-02-29", "2027-01"])


class Tables(unittest.TestCase):
    def test_names_in_three_languages_and_what_is_left_alone(self):
        rows, unread = ts.read_table("Buyurtma raqami;Mijoz;Telefon;Summa;Sana\nA-1;Ali;+998901112233;100;2026-10-01\n;;;;\n".encode(), "claims", True)
        self.assertEqual(rows, [{"order": "A-1", "amount": "100", "at": "2026-10-01"}])
        self.assertEqual(unread, ["Mijoz", "Telefon"])
        rows, _ = ts.read_table("№ заказа\tСтатус\tДата оплаты\tСумма\nA-1\tОплачен\t01.10.2026\t100\n".encode("cp1251"), "evidence", True)
        self.assertEqual(rows[0]["status"], "Оплачен")
        rows, _ = ts.read_table("\ufefforder_id,payment_status,created_at,total\r\n1,paid,2026-10-01,5\r\n".encode(), "evidence", True)
        self.assertEqual(rows[0]["order"], "1")

    def test_a_table_that_cannot_be_read_whole_is_refused(self):
        for data, what, why in (
                (b"", "claims", "empty"), (b"PK\x03\x04xx", "claims", "Excel"), (b"order,day\n1,2026-10-01\n", "claims", "no column for the amount"), (b"order,day,amount,order id\n", "claims", "two columns could be the order"),
                (b"order,day,amount\n1,2026-10-01,5,6\n", "claims", "row 2 has more cells"), (b"order,day,amount\n", "evidence", "no column for the status"), (b'order,day,amount\n"1,2026-10-01,5\n', "claims", "not a table")):
            with self.assertRaises(ts.TimesheetError, msg=str(data)) as e:
                ts.read_table(data, what, True)
            self.assertIn(why, str(e.exception))

    def test_a_column_can_be_named(self):
        data = b"no,day,amount,sum\n1,2026-10-01,5,9\n"
        rows, _ = ts.read_table(data, "claims", True, {"order": "no", "amount": "sum"})
        self.assertEqual(rows, [{"order": "1", "at": "2026-10-01", "amount": "9"}])
        for columns, why in (({"order": "nope"}, "no column 'nope'"), ({"phone": "no"}, "not a column Verfy reads")):
            with self.assertRaises(ts.TimesheetError) as e:
                ts.read_table(data, "claims", True, columns)
            self.assertIn(why, str(e.exception))


class Deal(unittest.TestCase):
    """Two sides, two keys, one deal."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.seller, self.buyer, self.other = (Recorder(n, home=Path(self.dir.name) / n, upload="off") for n in ("seller", "buyer", "other"))
        self.doc = self.buyer.accept(self.seller.offer("timesheet-deal", counterparty="Shop", terms=TERMS))
        self.deal = ts.read_deal(self.doc)

    def test_both_signatures_are_needed(self):
        self.assertEqual((self.deal["seller"], self.deal["buyer"]), (self.seller.kid, self.buyer.kid))
        with self.assertRaisesRegex(ts.TimesheetError, "customer has not signed"):
            ts.read_deal({k: v for k, v in self.doc.items() if not k.startswith("accept")})
        cheaper = copy.deepcopy(self.doc)
        cheaper["terms"]["price"]["amount"] = "1"
        with self.assertRaisesRegex(ts.TimesheetError, "does not hold up"):
            ts.read_deal(cheaper)

    def test_terms(self):
        self.assertEqual(ts.terms_problems(TERMS), [])
        for change, why in (({"price": {"amount": "0", "currency": "UZS"}}, "price"), ({"price": {"amount": 15000, "currency": "UZS"}}, "price"), ({"price": {"amount": "1", "currency": "uzs"}}, "price"), ({"wait_days": True}, "wait_days"),
                            ({"wait_days": 121}, "wait_days"), ({"from": "2026-13"}, "first month"), ({"zone": "Tashkent"}, "zone"), ({"salt": "short"}, "salt"), ({"sum": "so'm"}, "sum"), ({"status": {"done": []}}, "status"),
                            ({"status": {"done": ["paid"], "returned": ["PAID "]}}, "two things"), ({"agent": "a\u202eb"}, "agent"), ({"phone": "x"}, "not a field"), ({"agent_did": "x"}, "did:key")):
            self.assertIn(why, " ".join(ts.terms_problems({**TERMS, **change})), change)

    def test_what_is_sent_names_nobody(self):
        claims, names = ts.claims_of([{"order": "A-1043", "at": "2026-10-05", "amount": "450 000"}, {"order": "+998 90 111 22 33", "at": "x", "amount": "1"}], self.deal)
        evidence, strange = ts.evidence_of([{"order": "#a-1043", "at": "2026-10-05", "amount": "450000", "status": "TO‘LANGAN", "proof": "pay-7"}, {"order": "9999", "at": "2026-10-05", "amount": "1", "status": "Ali aka to'ladi"}], self.deal)
        self.assertEqual(claims[0][0], evidence[0][0])  # one order, written two ways
        self.assertEqual((claims[1][3], evidence[0][1], evidence[1][1], strange), ("day", "done", "unknown", {"Ali aka to'ladi": 1}))
        body = ts.request(self.deal, "2026-10", "2026-12-01", claims, evidence, [])
        sent = json.dumps(body, ensure_ascii=False)
        for secret in ("1043", "998", "Ali", "pay-7", SALT, "sales-bot", "Payme", self.deal["id"]):
            self.assertNotIn(secret, sent)
        self.assertEqual(len(body["evidence"]), 1)  # a row nobody claims stays here
        self.assertEqual(names[claims[0][0]], "A-1043")
        self.assertNotEqual(ts.order_key(SALT, "1"), ts.order_key("cd" * 16, "1"))

    def month(self, month="2026-10", before=(), confirmed=1, **over):
        """A sheet as `verfy timesheet` makes it, with the Cloud's answer written out by hand."""
        rows = [{"line": i + 1, "order": ts.order_key(SALT, f"{month}-{i}"), "day": month + "-05", "sum": 100, "result": "confirmed", "why": "ok"} for i in range(confirmed)]
        n = confirmed * 1500000
        got = {"rows": rows, "as_of": ts.closes(month, 3), "taken_back": [], "watch": [], "other_month": 0, "month": month, "closes": ts.closes(month, 3), "claimed": confirmed, "disputed": 0, "final": True,
               "counts": {**dict.fromkeys(ts.RESULTS, 0), "confirmed": confirmed},
               "bill": {"price_minor": 1500000, "currency": "uzs", "confirmed_minor": n, "taken_back_minor": 0, "carried_in_minor": 0, "due_minor": n, "carried_out_minor": 0, "sellers_own_minor": n, "difference_minor": 0}}
        return ts.build(self.deal, got, list(before), {"claims_sha256": "sha256:x", "evidence_sha256": "sha256:y"}, **over)

    def sign(self, sheet, first=None, second=None):
        doc = (first or self.seller).offer("timesheet", counterparty="x", terms=sheet["core"])
        return {**sheet, "signed": (second or self.buyer).accept(doc) if second is not False else doc}

    def test_a_signed_month(self):
        s = self.sign(self.month())
        self.assertEqual(ts.problems(s, self.deal), [])
        self.assertEqual(ts.signed_by(s)[0], [self.seller.kid, self.buyer.kid])
        self.assertEqual(ts.signed_by(self.sign(self.month(), second=False))[0], [self.seller.kid])
        self.assertEqual(ts.signed_by(self.month()), ([], []))
        self.assertEqual(self.month(), self.month())  # the same files, the same file
        for name in ("a-1043", SALT):
            self.assertNotIn(name, json.dumps(s["core"]))

    def test_nothing_in_it_can_be_changed(self):
        s = self.sign(self.month(confirmed=2))

        def broken(change, why):
            t = copy.deepcopy(s)
            change(t)
            self.assertIn(why, " ".join(ts.problems(t, self.deal)))
        broken(lambda t: t["details"]["bill"].update(due_minor=9), "changed after")
        broken(lambda t: t["details"]["rows"][0].update(result="unclear"), "changed after")
        broken(lambda t: t["core"]["counts"].update(confirmed=3), "add up")
        broken(lambda t: t["core"].update(closes="2026-10-31"), "closing day")
        broken(lambda t: t["core"].update(note="x"), "not a verfy.timesheet/1")
        broken(lambda t: t["core"]["counts"].update(confirmed=True), "not whole")
        broken(lambda t: t["core"].update(buyer=self.other.kid), "another deal")

        def other(t):  # a Cloud that answers in another currency, or with another price, is not believed either
            t["details"]["bill"].update(currency="usd")
            t["core"]["details_sha256"] = ts.digest({"salt": SALT, "details": t["details"]})
        broken(other, "do not add up")

        def cooked(t):  # someone rewrites the rows, the bill and every hash, but cannot sign for the other side
            t["details"]["rows"].append({**t["details"]["rows"][0], "line": 3, "order": "o_" + "0" * 32})
            t["details"]["bill"].update(confirmed_minor=4500000, due_minor=4500000)
            t["core"].update(claimed=3, details_sha256=ts.digest({"salt": SALT, "details": t["details"]}))
            t["core"]["counts"]["confirmed"] = 3
        broken(cooked, "the signatures are for other figures")
        self.assertIn("is not a side of this deal", " ".join(ts.problems(self.sign(self.month(), second=self.other), self.deal)))
        self.assertIn("not a file", ts.problems({}, self.deal)[0])

    def test_no_month_is_left_out(self):
        a = self.month("2026-10")
        b = self.month("2026-11", [a])
        c = self.month("2026-12", [a, b], last=True)
        d = self.month("2027-01", [a, b, c])
        cores = [x["core"] for x in (a, b, c, d)]
        self.assertEqual(ts.chain_problems(cores[:3], "2026-10"), [])
        self.assertEqual(ts.chain_problems([cores[0], cores[2]], "2026-10"), ["2026-11 is missing"])
        self.assertEqual(ts.chain_problems(cores[1:3], "2026-10"), ["2026-10 is missing"])
        self.assertIn("2026-11 names a month before it", ts.chain_problems([cores[1]], "2026-11"))
        self.assertIn("signed after another 2026-10", ts.chain_problems([self.month("2026-10", confirmed=5)["core"], cores[1]], "2026-10")[0])
        self.assertIn("last month", ts.chain_problems(cores, "2026-10")[0])

    def test_what_the_months_before_say(self):
        a = self.month("2026-10", confirmed=2)
        k = [r["order"] for r in a["details"]["rows"]]
        a["details"]["rows"].append({"line": 3, "order": "o_" + "1" * 32, "day": "2026-10-31", "sum": 100, "result": "pending", "why": "waiting"})
        a["details"]["rows"][0]["proof"] = ["p_" + "2" * 32]
        b = self.month("2026-11", [a])
        b["details"]["taken_back"] = [{"order": k[0], "month": "2026-10"}]
        got = ts.earlier_of([a, b])
        self.assertEqual(got["counted"], {k[1]: "2026-10", b["details"]["rows"][0]["order"]: "2026-11"})
        self.assertEqual(got["proofs"], {"p_" + "2" * 32: "2026-10"})
        self.assertEqual(ts.earlier_of([a])["pending"], [["o_" + "1" * 32, "2026-10-31", 100, "2026-10"]])
        self.assertIsNone(ts.earlier_of([]))


def fake_cloud(op, body):
    """A stand-in with one rule (paid is paid) for the commands' own work; the real rules are tested in Verfy Cloud."""
    if op == "page":
        return {"html": "[[agent]] [[work]] [[source]] " + " ".join(r["order"] for r in body["rows"])}
    paid = {e[0] for e in body["evidence"] if e[1] == "done"}
    d = {k: v for k, v in body["decisions"]}
    rows = []
    for i, c in enumerate(body["claims"], 1):
        r = {"line": i, "order": c[0], "day": c[1], "sum": c[2]}
        rows.append({**r, "result": "unclear", "why": "disputed", "disputed": True} if d.get(c[0]) == "disputed" else {**r, "result": "confirmed", "why": "ok"} if c[0] in paid else {**r, "result": "not_found", "why": "no_evidence"})
    counts = {k: sum(r["result"] == k for r in rows) for k in ts.RESULTS}
    n, own = counts["confirmed"] * body["terms"]["price_minor"], len(rows) * body["terms"]["price_minor"]
    closes = ts.closes(body["month"], body["terms"]["wait_days"])
    return {"month": body["month"], "closes": closes, "as_of": closes, "final": body["today"] > closes, "claimed": len(rows), "counts": counts, "disputed": sum("disputed" in r for r in rows), "rows": rows, "taken_back": [], "watch": [],
            "other_month": 0, "unused_decisions": [], "bill": {"price_minor": body["terms"]["price_minor"], "currency": body["terms"]["currency"], "confirmed_minor": n, "taken_back_minor": 0, "carried_in_minor": 0, "due_minor": n, "carried_out_minor": 0,
                                                              "sellers_own_minor": own, "difference_minor": own - n}}


class Desk(unittest.TestCase):
    """Two people at two terminals, with Verfy Cloud played by ``fake_cloud``."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.d = Path(self.dir.name)
        old = os.getcwd()
        self.addCleanup(os.chdir, old)
        os.chdir(self.d)
        for p in (mock.patch.object(cli_work, "_cloud", fake_cloud), mock.patch("verfy.cli029._person", lambda what: True), mock.patch("builtins.input", lambda *_: "yes")):
            p.start()
            self.addCleanup(p.stop)
        Path("works.csv").write_text("order,day,amount,client\nA-1,2026-10-05,100,Ali\nA-2,2026-10-06,100,Vali\nA-3,2026-10-07,100,Gani\n", "utf-8")
        Path("payments.csv").write_text("order,day,amount,status\nA-1,2026-10-05,100,paid\nA-2,2026-10-06,100,paid\n", "utf-8")

    def run_as(self, side, *argv, want=0):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"VERFY_HOME": str(self.d / side)}), redirect_stdout(out), redirect_stderr(out):
            try:
                code = cli.main(["timesheet", *argv])
            except SystemExit as e:
                code = e.code
        self.assertEqual(code, want, out.getvalue())
        return out.getvalue()

    FILES = ("--claims", "works.csv", "--evidence", "payments.csv")

    def make_deal(self):
        self.run_as("seller", "deal", "--agent", "sales-bot", "--customer", "Shop", "--work", "a sale", "--price", "15 000 UZS", "--evidence-from", "Payme", "--done", "paid", "--returned", "returned", "--wait-days", "3", "--first", "2026-10")
        self.assertIn("customer has not signed", self.run_as("seller", "--month", "2026-10", *self.FILES, want=1))
        self.run_as("buyer", "accept", "deal.json")


class Commands(Desk):
    def test_from_a_deal_to_a_page_both_sides_signed(self):
        self.make_deal()
        said = self.run_as("seller", "--month", "2026-10", *self.FILES)
        for x in ("2 of 3 works confirmed", "TO PAY           30 000 UZS", "A-3", "the evidence has no such order", "difference is 15 000 UZS", "columns not read: client"):
            self.assertIn(x, said)
        self.assertIn("not signed", self.run_as("buyer", "verify", "--month", "2026-10", want=1))
        self.assertIn("one signature", self.run_as("seller", "sign", "--month", "2026-10", *self.FILES))
        self.assertIn("You have signed", self.run_as("seller", "sign", "--month", "2026-10", *self.FILES))
        self.assertIn("is not a side", self.run_as("stranger", "sign", "--month", "2026-10", *self.FILES, want=1))
        # the customer's own copy says another thing: nothing is signed
        Path("mine.csv").write_text("order,day,amount,status\nA-1,2026-10-05,100,paid\n", "utf-8")
        self.assertIn("counted from these files the month is different", self.run_as("buyer", "sign", "--month", "2026-10", "--claims", "works.csv", "--evidence", "mine.csv", want=1))
        # options may stand before the word too
        self.assertIn("both signatures", self.run_as("buyer", "--deal", "deal.json", "--month", "2026-10", *self.FILES, "sign"))
        self.assertIn("VERIFIED", self.run_as("buyer", "verify", "--month", "2026-10", *self.FILES))
        self.assertIn("signed by 2 of 2", self.run_as("seller", "--month", "2026-10", *self.FILES))
        self.assertIn("A signed month does not change", self.run_as("seller", "--month", "2026-10", "--claims", "works.csv", "--evidence", "mine.csv", want=1))
        self.run_as("buyer", "page", "--month", "2026-10", "--claims", "works.csv", "--out", "p.html")
        self.assertEqual(Path("p.html").read_text("utf-8"), "sales-bot a sale Payme A-1 A-2 A-3")
        self.run_as("buyer", "page", "--month", "2026-10", "--out", "q.html")
        self.assertNotIn("A-1", Path("q.html").read_text("utf-8"))

    def test_a_page_cannot_be_written_by_an_order_number(self):
        Path("works.csv").write_text('order,day,amount\n"<img src=x onerror=alert(1)>",2026-10-05,100\n', "utf-8")
        self.make_deal()
        self.run_as("seller", "--month", "2026-10", *self.FILES)
        self.run_as("seller", "page", "--month", "2026-10", "--claims", "works.csv", "--out", "p.html")
        self.assertNotIn("<img", Path("p.html").read_text("utf-8"))

    def test_months_come_in_order_and_files_differ(self):
        self.make_deal()
        self.assertIn("2026-10 comes first", self.run_as("seller", "--month", "2026-11", *self.FILES, want=1))
        self.assertIn("same file", self.run_as("seller", "--month", "2026-10", "--claims", "works.csv", "--evidence", "works.csv", want=1))
        self.assertIn("name the month", self.run_as("seller", *self.FILES, want=2))
        self.assertIn("give both lists", self.run_as("seller", "--month", "2026-10", want=2))

    def test_a_person_disputes_a_work(self):
        self.make_deal()
        self.assertIn("say why", self.run_as("buyer", "decide", "--month", "2026-10", "--order", "a-2", "--result", "disputed", "--by", "Shop", "--note", " ", want=2))
        self.run_as("buyer", "decide", "--month", "2026-10", "--order", "a-2", "--result", "disputed", "--by", "Shop", "--note", "never sent")
        said = self.run_as("seller", "--month", "2026-10", *self.FILES)
        self.assertIn("1 of 3 works confirmed", said)
        self.assertIn("one side does not agree (Shop: never sent)", said)
        self.run_as("seller", "sign", "--month", "2026-10", *self.FILES)
        self.assertIn("is signed", self.run_as("buyer", "decide", "--month", "2026-10", "--order", "a-1", "--result", "disputed", "--by", "S", "--note", "x", want=1))

    def test_only_a_person_signs(self):
        for name in ("deal", "accept", "sign", "decide"):
            for line in (f"verfy timesheet {name}", f"verfy timesheet --month 2026-12 {name}", f"python -m verfy timesheet --deal d.json {name} --month 2026-12"):
                self.assertEqual(check({"tool": "Bash", "arguments": {"command": line}}, {"home": "/home/you", "workspace": "/home/you/project"})["verdict"], "deny", line)
        for line in ("verfy timesheet --month 2026-12 --claims a.csv --evidence b.csv", "verfy timesheet verify --month 2026-12", "verfy timesheet page --month 2026-12"):
            self.assertNotEqual(check({"tool": "Bash", "arguments": {"command": line}}, {"home": "/home/you", "workspace": "/home/you/project"})["verdict"], "deny", line)


    @unittest.skipUnless(shutil.which("node"), "node")
    def test_the_browser_engine_keeps_the_same_commands_for_people(self):
        """Every command only a person runs, in both engines, also with its own options before the second word."""
        lines = [f"verfy {k} x" for k in PERSON_ONLY] + [f"verfy timesheet --month 2026-12 {k.split()[1]}" for k in PERSON_ONLY if k.startswith("timesheet ")]
        free = ["verfy timesheet --month 2026-12", "verfy timesheet verify", "verfy timesheet page", "verfy truth check", "verfy receipts"]
        pol = {"home": "/home/you", "workspace": "/home/you/project"}
        data = [{"action": {"tool": "Bash", "arguments": {"command": c}}, "policy": pol, "context": None} for c in lines + free]
        Path("cases.json").write_text(json.dumps(data), "utf-8")
        js = json.loads(subprocess.run(["node", str(Path(__file__).parent / "engine_verdicts.mjs"), str(self.d / "cases.json")], capture_output=True, text=True, check=True, timeout=120).stdout)
        py = [check(d["action"], pol)["verdict"] for d in data]
        self.assertEqual([(c, p, j) for c, p, j in zip(lines + free, py, js) if p != j], [])
        self.assertEqual([c for c, p in zip(lines, py) if p != "deny"], [])
        self.assertNotIn("deny", py[len(lines):])


class Evidence(unittest.TestCase):
    def payme(self, receipt=None, error=None, raw=None):
        def opener(req, timeout=0):
            self.assertEqual((req.full_url, req.headers["X-auth"]), ("https://checkout.test.paycom.uz/api", "cash:key"))
            body = raw if raw is not None else json.dumps({"error": error} if error else {"result": {"receipt": receipt}}).encode()
            r = mock.MagicMock(status=200, headers={})
            r.read.return_value = body
            r.__enter__.return_value = r
            return r
        with mock.patch.dict(os.environ, {"PAYME_AUTH": "cash:key"}):
            return outcome.payme_row("r1", test=True, opener=opener)

    def test_payme(self):
        base = {"_id": "r1", "amount": 4500000, "create_time": 1790000000000, "pay_time": 1790000100000, "cancel_time": 0}
        self.assertEqual(self.payme({**base, "state": 4}), {"at": "2026-09-21T14:15:00+00:00", "amount": "45000.00", "currency": "UZS", "status": "paid"})
        self.assertEqual({k: v for k, v in self.payme({**base, "state": 50, "cancel_time": 1790100000000}).items() if k in ("status", "returned_at")}, {"status": "returned", "returned_at": "2026-09-22T18:00:00+00:00"})
        self.assertTrue(self.payme({**base, "state": 50, "pay_time": 0})["unknown"])
        self.assertEqual(self.payme({**base, "state": 0})["status"], "waiting")
        self.assertIn("person looks", self.payme({**base, "state": 21})["problem"])
        for bad in ({"receipt": {**base, "state": "4"}}, {"receipt": {**base, "state": 4, "amount": 0}}, {"receipt": {**base, "state": 4, "_id": "other"}}, {"error": {"code": -32504}}, {"raw": b"<html>"}, {"raw": b"[]"}):
            got = self.payme(**bad)
            self.assertIn("problem", got, bad)
            self.assertNotIn("status", got)
        self.assertIn("not the id", outcome.payme_row("a b")["problem"])

    def test_stripe(self):
        ch = {"id": "ch_1", "status": "succeeded", "captured": True, "amount": 4999, "amount_refunded": 0, "currency": "usd", "created": 1790000000}

        def ask(charge, ref="ch_1", refunds=(), code=200):
            def transport(method, url, headers, body):
                self.assertEqual(method, "GET")
                doc = {"data": list(refunds), "has_more": False} if "/refunds" in url else {"latest_charge": charge} if "payment_intents" in url else charge
                return code, {}, json.dumps(doc).encode()
            with mock.patch.dict(os.environ, {"STRIPE_KEY": "sk_test_x"}):
                return outcome.stripe_row(ref, transport=transport)
        self.assertEqual(ask(ch), {"at": "2026-09-21T14:13:20+00:00", "amount": "49.99", "currency": "USD", "status": "paid"})
        self.assertEqual(ask(ch, "pi_1")["status"], "paid")
        self.assertTrue(ask(None, "pi_1")["unknown"])
        back = [{"status": "succeeded", "created": 1790100000}, {"status": "failed", "created": 1799999999}]
        self.assertEqual({k: v for k, v in ask({**ch, "amount_refunded": 4999}, refunds=back).items() if k.startswith(("st", "re"))}, {"status": "returned", "returned": "49.99", "returned_at": "2026-09-22T18:00:00+00:00"})
        self.assertEqual({k: v for k, v in ask({**ch, "amount_refunded": 1000}, refunds=back).items() if k in ("status", "returned")}, {"status": "paid", "returned": "10.00"})
        self.assertIn("person looks", ask({**ch, "disputed": True})["problem"])
        self.assertTrue(ask({**ch, "status": "failed"})["unknown"])
        self.assertEqual(ask({**ch, "captured": False})["status"], "waiting")
        self.assertTrue(ask({"error": {"message": "No such charge"}}, code=404)["unknown"])
        self.assertTrue(ask({"error": {"message": "Invalid API Key"}}, code=401)["stop"])
        self.assertIn("could not be read", ask({"status": "succeeded"})["problem"])
        self.assertIn("not a Stripe payment", outcome.stripe_row("cus_1")["problem"])

    def test_the_table_that_is_written_can_be_counted_by(self):
        with tempfile.TemporaryDirectory() as d:
            works, out = Path(d) / "w.csv", Path(d) / "p.csv"
            works.write_text("order,day,receipt\n1,2026-10-01,r1\n2,2026-10-01,r2\n3,2026-10-01,r3\n4,2026-10-01,\n", "utf-8")
            said = {"r1": {"status": "paid", "at": "2026-10-01T05:00:00+00:00", "amount": "100.00", "currency": "UZS"}, "r2": {"problem": "it was cancelled before it was paid", "unknown": True}, "r3": {"problem": "Payme refused the question (code 1)"}}
            with mock.patch.object(outcome, "payme_row", lambda ref, **_: said[ref]), redirect_stdout(io.StringIO()) as text, redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["timesheet", "evidence", "payme", "--claims", str(works), "--out", str(out)]), 0)
            self.assertIn("3 payment(s) asked of Payme, 2 without an answer", text.getvalue())
            rows, _ = ts.read_table(out.read_bytes(), "evidence", True)
            self.assertEqual([(r["order"], r["status"], r["proof"]) for r in rows], [("1", "paid", "r1"), ("3", "no answer", "r3")])


if __name__ == "__main__":
    unittest.main()
