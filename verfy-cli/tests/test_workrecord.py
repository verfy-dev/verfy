"""Work records: numbers only both sides signed, every month or none, and what one cannot show said out loud.

``python tests/test_workrecord.py --write FILE`` makes the vectors Verfy Cloud's own checker is tested with."""
import copy
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from verfy import exchange, passport, timesheet as ts, workrecord as wr
from verfy.identity import did_key
from verfy.recorder import Recorder

VECTORS = Path(__file__).parent / "fixtures" / "workrecord.json"
SALT = "ab" * 16
ISSUED = datetime(2027, 1, 20, 9, 0, tzinfo=timezone.utc)
AT = "2027-01-25T00:00:00Z"


class Office:
    """A seller with two agents, and two customers."""

    def __init__(self, folder):
        self.seller, self.shop, self.cafe = (Recorder(n, home=Path(folder) / n, upload="off") for n in ("seller", "shop", "cafe"))
        self.did = did_key(Recorder("bot", home=Path(folder) / "bot", upload="off").key.public)
        self.other_did = did_key(Recorder("bot2", home=Path(folder) / "bot2", upload="off").key.public)

    def deal(self, customer, first="2026-10", did="", name="sales-bot"):
        terms = {"v": ts.WORK, "agent": name, "work": "a sale", "price": {"amount": "15000", "currency": "UZS"}, "sum": "UZS", "wait_days": 3, "status": {"done": ["paid"]}, "evidence": "Payme", "from": first, "zone": "+05:00", "salt": SALT}
        if did is not None:
            terms["agent_did"] = did or self.did
        return ts.read_deal(customer.accept(self.seller.offer("timesheet-deal", counterparty="x", terms=terms)))

    def months(self, deal, customer, *plan, last=False, sign=True):
        """``plan``: for each month (confirmed, not found, disputed, money that went back later)."""
        out, month = [], deal["terms"]["from"]
        for i, (yes, no, dis, back) in enumerate(plan):
            row = lambda n, res: [{"line": n + j + 1, "order": f"o_{month.replace('-', '')}{n + j:026x}", "day": month + "-05", "sum": 1, "result": res, "why": "ok"} for j in range({"confirmed": yes, "not_found": no, "unclear": dis}[res])]  # noqa: B023, E731
            n, claimed, taken = 1500000, yes + no + dis, [{"order": "o_" + "0" * 32, "month": deal["terms"]["from"]}] * back
            total = (yes - back) * n
            got = {"rows": row(0, "confirmed") + row(yes, "not_found") + row(yes + no, "unclear"), "as_of": ts.closes(month, 3), "taken_back": taken, "watch": [], "other_month": 0, "month": month, "closes": ts.closes(month, 3), "claimed": claimed,
                   "disputed": dis, "final": True, "counts": {**dict.fromkeys(ts.RESULTS, 0), "confirmed": yes, "not_found": no, "unclear": dis},
                   "bill": {"price_minor": n, "currency": "uzs", "confirmed_minor": yes * n, "taken_back_minor": back * n, "carried_in_minor": 0, "due_minor": max(0, total), "carried_out_minor": min(0, total), "sellers_own_minor": claimed * n, "difference_minor": (no + dis) * n}}
            s = ts.build(deal, got, out, {}, None, last and i == len(plan) - 1)
            assert ts.problems(s, deal) == [], ts.problems(s, deal)
            if sign:
                s["signed"] = customer.accept(self.seller.offer("timesheet", counterparty=customer.kid, terms=s["core"]))
            out.append(s)
            month = ts.next_month(month)
        return out

    def record(self, deals, now=ISSUED):
        with mock.patch.object(passport, "_now", lambda: now):
            return wr.build(self.seller.key, deals)

    def again(self, doc, change):
        """The owner changes a record and signs it anew: everything but the other side's signatures is in their hands."""
        d = copy.deepcopy(doc)
        change(d["credentialSubject"], d)
        return passport.sign(d, self.seller.key, created="2027-01-20T09:00:00Z")


def vectors(folder):
    o = Office(folder)
    shop, cafe = o.deal(o.shop), o.deal(o.cafe, "2026-12")
    good = o.record([(shop, o.months(shop, o.shop, (87, 20, 3, 0), (40, 5, 0, 2), (10, 60, 7, 1))), (cafe, o.months(cafe, o.cafe, (5, 0, 0, 0)))])
    bot2 = o.deal(o.shop, did=o.other_did)
    others = o.months(bot2, o.shop, (500, 0, 0, 0), (500, 0, 0, 0), (500, 0, 0, 0))
    half = o.months(shop, o.shop, (87, 20, 3, 0), sign=False)[0]
    half = o.seller.offer("timesheet", counterparty="x", terms=half["core"])

    def total(s):
        s["totals"] = wr._add([wr.totals([m["terms"] for m in d["months"]]) for d in s["deals"]])

    def without(i, until=None):
        def change(s, d):
            del s["deals"][0]["months"][i]
            total(s)
            if until:
                d["validUntil"] = until
        return change

    def number(s, d):
        s["deals"][0]["months"][2]["terms"]["counts"].update(confirmed=70, not_found=0)
        total(s)
    cases = {
        "good": (good, AT),
        "the last day": (good, good["validUntil"]),
        "a day too late": (good, "2027-03-20T00:00:00Z"),
        "not yet": (good, "2027-01-01T00:00:00Z"),
        "a changed word": ({**good, "validUntil": "2028-01-01T00:00:00Z"}, AT),
        "the middle month left out": (o.again(good, without(1)), AT),
        "the first month left out": (o.again(good, without(0)), AT),
        "the last, bad month left out": (o.again(good, without(2)), AT),
        "the last month left out, honestly dated": (o.again(good, without(2, "2027-02-04T00:00:00Z")), "2027-02-10T00:00:00Z"),
        "a number changed by the owner": (o.again(good, number), AT),
        "another agent's months": (o.again(good, lambda s, d: (s["deals"].__setitem__(0, {"months": [m["signed"] for m in others]}), total(s))), AT),
        "another agent's name": (o.again(good, lambda s, d: s.update(name="best-bot")), AT),
        "prettier totals": (o.again(good, lambda s, d: s["totals"].update(not_found=0)), AT),
        "one side's signature": (o.again(good, lambda s, d: s["deals"][0]["months"].__setitem__(0, half)), AT),
        "one deal twice": (o.again(good, lambda s, d: (s["deals"].append(s["deals"][0]), total(s))), AT),
        "valid for ten years": (o.again(good, lambda s, d: d.update(validUntil="2037-01-01T00:00:00Z")), AT),
        "nothing in it": (o.again(good, lambda s, d: s.update(deals=[])), AT),
        "a figure that is not a number": (o.again(good, lambda s, d: s["deals"][0]["months"][0]["terms"].update(claimed="110")), AT),
        "signed by somebody else": (passport.sign({k: v for k, v in good.items() if k != "proof"}, o.shop.key), AT),
        "a passport": (passport.issue(o.seller.key, "x", o.shop.key.public), AT),
    }
    return [{"name": n, "at": at, "doc": doc, "ok": (r := wr.check(doc, at))["ok"], "problems": r["problems"], "totals": r["totals"]} for n, (doc, at) in cases.items()]


class Vectors(unittest.TestCase):
    WHY = {
        "good": "", "the last day": "", "a day too late": "out of date since 2027-03", "not yet": "not valid yet", "a changed word": "signature does not check out", "the middle month left out": "2026-11 is missing",
        "the first month left out": "2026-11 names a month before it", "the last, bad month left out": "2026-12 should be in it by then", "the last month left out, honestly dated": "out of date since 2027-02-04",
        "a number changed by the owner": "2026-12: ", "another agent's months": "another agent's work", "another agent's name": "not the one both sides signed", "prettier totals": "not the sum of its months",
        "one side's signature": "2026-10: ", "one deal twice": "one deal is in it twice", "valid for ten years": "should be in it by then", "nothing in it": "no months in it", "a figure that is not a number": "not whole",
        "signed by somebody else": "a key other than its issuer's", "a passport": "not a Verfy work record"}

    def look(self, cases):
        self.assertEqual({c["name"] for c in cases}, set(self.WHY))
        for c in cases:
            with self.subTest(c["name"]):
                r = wr.check(c["doc"], c["at"])
                self.assertEqual((r["ok"], r["problems"], r["totals"]), (c["ok"], c["problems"], c["totals"]))
                self.assertEqual(r["ok"], not self.WHY[c["name"]])
                self.assertIn(self.WHY[c["name"]], " ".join(r["problems"]))

    def test_made_now(self):
        with tempfile.TemporaryDirectory() as d:
            self.look(vectors(d))

    def test_kept_ones(self):  # the file Verfy Cloud's checker is held to as well
        self.look(json.loads(VECTORS.read_text("utf-8")))


class Records(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.o = Office(self.dir.name)

    def test_numbers_and_what_they_do_not_show(self):
        o, d = self.o, self.o.deal(self.o.shop)
        doc = o.record([(d, o.months(d, o.shop, (87, 20, 3, 0), (40, 5, 0, 2), (0, 0, 0, 0)))])
        r = wr.check(doc, AT)
        self.assertEqual({k: r["totals"][k] for k in ("claimed", "confirmed", "not_found", "disputed", "taken_back", "months")}, {"claimed": 155, "confirmed": 127, "not_found": 25, "disputed": 3, "taken_back": 2, "months": 3})
        said = wr.table(r)
        self.assertIn("127 of 155 claimed works confirmed, from 3 signed monthly sheet(s); the money of 2 of them went back later; 25 not found, 3 disputed", said)
        self.assertIn("one the owner left out cannot be seen", " ".join(r["notes"]))
        self.assertIn("does not say who holds it", " ".join(r["notes"]))
        raw = json.dumps(doc)
        for private in (SALT, "15000", "Payme", "a sale", "o_2026"):  # no price, order, evidence or secret number
            self.assertNotIn(private, raw)
        self.assertEqual(doc["validUntil"], "2027-03-07T00:00:00Z")  # January closes on 3 February; its sheet has 31 days

    def test_there_is_no_record_when(self):
        o = self.o
        d, quiet, bot2 = o.deal(o.shop), o.deal(o.shop, did=None), o.deal(o.shop, did=o.other_did)
        three = o.months(d, o.shop, (1, 0, 0, 0), (1, 0, 0, 0), (1, 0, 0, 0))
        for deals, why in (
                ([], "name the deals"), ([(d, [])], "no signed month"), ([(quiet, o.months(quiet, o.shop, (1, 0, 0, 0)))], "customer did not agree"), ([(d, three), (bot2, o.months(bot2, o.shop, (1, 0, 0, 0)))], "different agents"),
                ([(d, o.months(d, o.shop, (1, 0, 0, 0), sign=False))], "not signed by both sides"), ([(d, three[:1])], "2026-11 closed more than 31 days ago and is not signed"), ([(d, three[1:])], "does not hold up"), ([(d, [three[0], three[2]])], "2026-11 is missing")):
            with self.subTest(why), self.assertRaisesRegex(wr.RecordRefused, why):
                o.record(deals)
        with self.assertRaisesRegex(wr.RecordRefused, "not the seller"):
            wr.build(o.shop.key, [(d, three)])

    def test_a_deal_that_ended_needs_no_new_months(self):
        o, d = self.o, self.o.deal(self.o.shop)
        doc = o.record([(d, o.months(d, o.shop, (5, 1, 0, 0), last=True))])
        self.assertTrue(wr.check(doc, "2027-12-01T00:00:00Z")["ok"])
        self.assertTrue(wr.check(doc, "2027-12-01T00:00:00Z")["deals"][0]["ended"])
        self.assertFalse(wr.check(doc, "2028-02-01T00:00:00Z")["ok"])

    def test_junk_never_raises(self):
        good = json.loads(VECTORS.read_text("utf-8"))[0]["doc"]
        junk = [None, [], 5, "x", {}, {"proof": {}}, {"type": "VerfyWorkRecord", "proof": {}}]
        for path in (("credentialSubject",), ("credentialSubject", "deals"), ("credentialSubject", "deals", 0), ("credentialSubject", "deals", 0, "months"), ("credentialSubject", "deals", 0, "months", 0),
                     ("credentialSubject", "deals", 0, "months", 0, "terms"), ("credentialSubject", "deals", 0, "months", 0, "accept"), ("credentialSubject", "deals", 0, "months", 0, "terms", "counts"), ("issuer",), ("validUntil",), ("type",)):
            for v in (None, 1, "x", [], {}, [None], True):
                d = copy.deepcopy(good)
                at = d
                for k in path[:-1]:
                    at = at[k]
                at[path[-1]] = v
                junk.append(passport.sign(d, self.o.seller.key) if v is not None else d)
        for d in junk:
            r = wr.check(d, AT)
            self.assertFalse(r["ok"])
            self.assertTrue(r["problems"], str(d)[:100])

    def test_the_exchange_page_is_not_taken_on_trust(self):
        o, d = self.o, self.o.deal(self.o.shop)
        doc = o.record([(d, o.months(d, o.shop, (5, 1, 0, 0), last=True))], datetime.now(timezone.utc).replace(microsecond=0))
        bot = Recorder("bot", home=Path(self.dir.name) / "bot", upload="off")
        mine, not_mine = passport.issue(o.seller.key, "sales-bot", bot.key.public), passport.issue(o.seller.key, "other", o.cafe.key.public)
        for vc, record, ok in ((mine, doc, True), (not_mine, doc, False), (mine, {**doc, "validFrom": "2020-01-01T00:00:00Z"}, False)):
            with mock.patch.object(exchange, "_get", lambda url: {"listing": {"slug": "x-y", "passport": vc, "work_record": record}}):  # noqa: B023
                self.assertEqual(exchange.show("x-y")["work_check"]["ok"], ok)
        with mock.patch.object(exchange, "_get", lambda url: {"listing": {"slug": "x-y", "passport": mine, "work_record": None}}):
            self.assertNotIn("work_check", exchange.show("x-y"))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--write"]:
        with tempfile.TemporaryDirectory() as folder:
            Path(sys.argv[2]).write_text(json.dumps(vectors(folder), ensure_ascii=False, separators=(",", ":")) + "\n", "utf-8", newline="\n")
    else:
        unittest.main()
