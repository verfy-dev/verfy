"""The truth file (verfy.truth/1): verfy truth init, init --from-csv, lint."""
import contextlib
import copy
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from verfy import digest, truth
from verfy.cli import main

DAY = date(2026, 12, 28)
SRC = {"where": "namuna-mebel.example/narxlar", "quote": "Burchakli divan 4 500 000 so'mdan", "at": "2026-12-28"}
SOFA = {"id": "divan", "kind": "money", "value": 4500000, "currency": "UZS", "qualifier": "from", "per": "once",
        "label": "Burchakli divan narxi", "words": ["divan"], "source": SRC}
TIME = {"id": "yetkazish", "kind": "duration", "min": 3, "max": 5, "unit": "day", "source": {**SRC, "quote": "3-5 kunda yetkazamiz"}}
RULE = {"id": "qaytarish", "kind": "policy", "topic": "refund", "value": "no", "source": {**SRC, "quote": "Mebel qaytarib olinmaydi"}}
GOOD = {"v": "verfy.truth/1", "business": "Namuna Mebel", "valid_days": 30, "facts": [SOFA, TIME, RULE]}

HEAD = "id,kind,value,currency,qualifier,per,min,max,unit,topic,label,words,where,quote,at\n"
ROWS = ("divan,money,4 500 000,UZS,from,once,,,,,Burchakli divan narxi,divan,namuna-mebel.example/narxlar,Burchakli divan 4 500 000 so'mdan,2026-12-28\n"
        "yetkazish,duration,,,,,3,5,day,,,,namuna-mebel.example/narxlar,3-5 kunda yetkazamiz,2026-12-28\n"
        "qaytarish,policy,no,,,,,,,refund,,,namuna-mebel.example/narxlar,Mebel qaytarib olinmaydi,2026-12-28\n")


def changed(edit, n=0):
    t = copy.deepcopy(GOOD)
    edit(t, t["facts"][n])
    return truth.problems(t, DAY)


class TheFile(unittest.TestCase):
    def test_a_good_file(self):
        self.assertEqual(truth.problems(GOOD, DAY), [])
        truth.check(GOOD, DAY)
        self.assertTrue(digest(GOOD).startswith("sha256:"))

    def test_no_source_no_words_there_or_no_day_is_refused(self):
        for key in ("where", "quote", "at"):
            for value in (None, "", "   ", 5):
                with self.subTest(key=key, value=value):
                    self.assertTrue(changed(lambda t, f: f["source"].update({key: value})))
            with self.subTest(gone=key):
                self.assertIn(key, " ".join(changed(lambda t, f: f["source"].pop(key))))
        self.assertTrue(changed(lambda t, f: f.pop("source")))
        self.assertTrue(changed(lambda t, f: f.update(source="the site")))

    def test_the_same_id_twice_an_empty_file_and_another_format_are_refused(self):
        self.assertIn("divan", " ".join(changed(lambda t, f: t["facts"].append(copy.deepcopy(f)))))
        for facts in ([], None, {}, "x"):
            with self.subTest(facts=facts):
                self.assertTrue(changed(lambda t, f: t.update(facts=facts)))
        self.assertTrue(changed(lambda t, f: t.pop("facts")))
        for v in ("x", None, "verfy.truth/2"):
            with self.subTest(v=v):
                self.assertTrue(changed(lambda t, f: t.update(v=v)))
        for whole in ([], None, "x", 5):
            with self.subTest(whole=whole):
                self.assertTrue(truth.problems(whole, DAY))
        with self.assertRaises(truth.TruthError):
            truth.check({}, DAY)

    def test_what_could_not_be_signed_is_refused_now(self):
        self.assertTrue(changed(lambda t, f: t.update(business="\ud800")))
        self.assertTrue(changed(lambda t, f: f["source"].update(quote="narx \udfff")))
        self.assertTrue(changed(lambda t, f: f.update(label={1, 2})))

    def test_a_day_is_a_real_day_and_not_a_future_one(self):
        for at in ("28.12.2026", "2026-13-01", "2026-02-30", "20261228", "2026-W53-1", "2026-12-28T10:00", "2027-12-28", "yesterday"):
            with self.subTest(at=at):
                self.assertTrue(changed(lambda t, f: f["source"].update(at=at)))

    def test_fields_of_each_kind(self):
        money = [{"value": "4500000"}, {"value": None}, {"value": True}, {"value": -1}, {"value": float("nan")}, {"value": float("inf")}, {"currency": "so'm"},
                 {"currency": "KZT"}, {"currency": None}, {"qualifier": "about"}, {"qualifier": None}, {"per": "minute"}, {"per": None}, {"kind": "price"}, {"min": 3},
                 {"max": 4500000}, {"max": 1}, {"max": "5000000"}, {"max": None}, {"max": 5000000, "qualifier": "exact"}]
        for n, bad in [(0, b) for b in money] + [(1, b) for b in ({"min": "3"}, {"min": 0}, {"min": 6}, {"unit": "kun"}, {"max": None}, {"value": 3})] + \
                      [(2, b) for b in ({"topic": "price"}, {"topic": None}, {"value": "maybe"}, {"value": False}, {"currency": "UZS"})]:
            with self.subTest(fact=n, bad=bad):
                self.assertEqual(len(changed(lambda t, f: f.update(bad), n)) > 0, True)
        for n, good in [(0, {"value": 0}), (0, {"value": 1299.5}), (0, {"per": "week"}), (0, {"per": "hour"}), (0, {"max": 6000000}), (1, {"unit": "minute"}), (0, {"qualifier": "up_to"}), (2, {"value": "unknown"}), (2, {"topic": "done"})]:
            with self.subTest(fact=n, good=good):
                self.assertEqual(changed(lambda t, f: f.update(good), n), [])
        self.assertEqual(changed(lambda t, f: f.pop("max"), 1), [])

    def test_a_misspelled_field_is_not_passed_over(self):
        self.assertIn("lable", " ".join(changed(lambda t, f: f.update(lable="x"))))
        self.assertIn("valid_day", " ".join(changed(lambda t, f: t.update(valid_day=5))))
        self.assertIn("page", " ".join(changed(lambda t, f: f["source"].update(page=2))))
        self.assertTrue(changed(lambda t, f: t["facts"].append("x")))

    def test_the_business_and_the_days(self):
        for bad in ({"business": ""}, {"business": " "}, {"business": None}, {"valid_days": 0}, {"valid_days": "30"}, {"valid_days": True}, {"valid_days": 1000}, {"lang": "ru"}):
            with self.subTest(bad=bad):
                self.assertTrue(changed(lambda t, f: t.update(bad)))
        self.assertEqual(changed(lambda t, f: (t.pop("valid_days"), t.update(lang="en"))), [])

    def test_a_word_is_written_as_it_is_compared(self):
        """An answer is compared in small old-Latin letters, so another spelling would never match, without a sign of it."""
        for word, right in (("Divan", "divan"), ("диван", "divan"), ("yig‘ish", "yig'ish"), ("yiğiş", "yig'ish"), (" divan", "divan")):
            with self.subTest(word=word):
                self.assertIn(f"'{right}'" if "'" not in right else f'"{right}"', " ".join(changed(lambda t, f: f.update(words=[word]))))
        for word in ("", " ", "a", "divan (katta)", "c++", "a|b", "1.5", 5, None):
            with self.subTest(word=word):
                self.assertTrue(changed(lambda t, f: f.update(words=[word])))
        for words in ([], None, "divan"):
            with self.subTest(words=words):
                self.assertTrue(changed(lambda t, f: f.update(words=words)))
        self.assertEqual(changed(lambda t, f: f.update(words=["yig'", "v mesyats", "bo'lib to'la", "2-xonali"])), [])

    def test_a_word_from_a_price_list_is_taken_and_a_program_is_not(self):
        """`draft` writes where a word begins, a space or a dash, and the endings of a short word. Nothing else can come in."""
        for word in (r"\bosh", r"\bosh" + truth.ENDINGS, r"\bburchakli[- ]divan", "nike[- ]krossovka", r"\bc\+\+"):
            with self.subTest(word=word):
                self.assertEqual(changed(lambda t, f: f.update(words=[word])), [])
        for word in ("(a+)+$", "(?:a|a)*b", "a{1,9999}", ".*", "[a-z]+", r"\w+", r"\d\d", "(?=x)", r"\b(?:x)", r"osh\b", truth.ENDINGS, "x" * 161, "a\nb", "[- ]*a"):
            with self.subTest(word=word):
                self.assertTrue(changed(lambda t, f: f.update(words=[word])))

    def test_a_draft_is_not_a_truth_until_its_owner_says_so(self):
        self.assertIn("draft", " ".join(changed(lambda t, f: t.update(draft=True))))
        self.assertEqual(changed(lambda t, f: t.update(confirmed={"by": "Do'kon egasi", "at": "2026-12-28"})), [])
        for bad in (None, True, {}, {"by": "Egasi"}, {"by": " ", "at": "2026-12-28"}, {"by": "Egasi", "at": "28.12.2026"}, {"by": "Egasi", "at": "2026-12-28", "x": 1}):
            with self.subTest(bad=bad):
                self.assertEqual(changed(lambda t, f: t.update(confirmed=bad)) == [], bad is None)

    def test_an_id_can_name_a_verdict(self):
        for bad in ("", "a:b", "-", "bir ikki", "x" * 49, 5, None):
            with self.subTest(id=bad):
                self.assertTrue(changed(lambda t, f: f.update(id=bad)))
        self.assertEqual(changed(lambda t, f: f.update(id="x" * 48)), [])

    def test_old_facts_are_named(self):
        self.assertEqual(truth.stale(GOOD, date(2027, 1, 27)), [])
        self.assertEqual(truth.stale(GOOD, date(2027, 1, 28)), ["divan", "yetkazish", "qaytarish"])
        self.assertEqual(truth.problems(GOOD, date(2027, 1, 28)), [])


class Numbers(unittest.TestCase):
    def test_read(self):
        for text, want in (("4500000", 4500000), ("4 500 000", 4500000), ("4\u00a0500\u202f000", 4500000), ("4.500.000", 4500000), ("4,500,000", 4500000), ("4'500'000", 4500000),
                           ("1,299.50", 1299.5), ("1.299,50", 1299.5), ("1 299,50", 1299.5), ("1299.5", 1299.5), ("4,5", 4.5), ("0", 0), ("15.00", 15)):
            with self.subTest(text=text):
                got = truth.number(text)
                self.assertEqual(got, want)
                self.assertIs(type(got), type(want))

    def test_not_guessed(self):
        for text in ("4.500", "4,500", "4.5 mln", "so'm 5", "-5", "1 2", "4 50 000", "4.500,000", "1.5.2", "", "١٢", "nan", "1e6"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                truth.number(text)


class FromCsv(unittest.TestCase):
    def read(self, text, **kw):
        return truth.from_csv(text.encode("utf-8") if isinstance(text, str) else text, "Namuna Mebel", DAY, **kw)

    def test_rows_become_facts(self):
        t, wrong = self.read(HEAD + ROWS)
        self.assertEqual(wrong, [])
        self.assertEqual([f["id"] for f in t["facts"]], ["divan", "yetkazish", "qaytarish"])
        self.assertEqual(t["facts"][0], SOFA)
        self.assertEqual(t["facts"][1], TIME)
        self.assertEqual(t["facts"][2], RULE)

    def test_as_excel_saves_it(self):
        text = HEAD.replace(",", ";").upper() + ROWS.replace(",", ";").replace("2026-12-28", "28.12.2026").replace("divan;namuna", "Divan|ДИВАН|yig‘;namuna")
        t, wrong = self.read(b"\xef\xbb\xbf" + (text.replace("\n", "\r\n") + ";" * 14 + "\r\n\r\n").encode("utf-8"))
        self.assertEqual(wrong, [])
        self.assertEqual(t["facts"][0], {**SOFA, "words": ["divan", "yig'"]})
        self.assertEqual(len(t["facts"]), 3)

    def test_a_quote_with_a_comma_and_two_lines(self):
        t, wrong = self.read(HEAD + ROWS.replace("Burchakli divan 4 500 000 so'mdan", '"Burchakli divan: 4,500,000 so\'mdan,\nyig\'ish alohida"'))
        self.assertEqual(wrong, [])
        self.assertEqual(t["facts"][0]["source"]["quote"], "Burchakli divan: 4,500,000 so'mdan,\nyig'ish alohida")

    def test_a_row_without_a_source_is_named(self):
        t, wrong = self.read(HEAD + ROWS.replace("namuna-mebel.example/narxlar,3-5 kunda yetkazamiz,2026-12-28", ",3-5 kunda yetkazamiz,"))
        self.assertIsNone(t)
        self.assertEqual(len(wrong), 1)
        self.assertIn("row 3", wrong[0])
        self.assertIn("where", wrong[0])
        self.assertIn("at", wrong[0])

    def test_what_cannot_be_read_is_not_guessed(self):
        cases = {"4.500": ROWS.replace("4 500 000,UZS", "4.500,UZS"), "12/28/2026": ROWS.replace("2026-12-28", "12/28/2026", 1),
                 "row 2": ROWS.replace("Burchakli divan 4 500 000 so'mdan", "Burchakli divan 4,500,000 so'mdan"), "divan": ROWS + ROWS.splitlines(True)[0],
                 "topic": ROWS.replace("once,,,,,Bur", "once,,,,refund,Bur"), "min": ROWS.replace("3,5,day", "uch,5,day")}
        for says, rows in cases.items():
            with self.subTest(says=says):
                t, wrong = self.read(HEAD + rows)
                self.assertIsNone(t)
                self.assertIn(says, " ".join(wrong))

    def test_a_table_that_is_not_this_one(self):
        for data in (b"", b"\n\n", HEAD.encode(), b"nomi,narxi\ndivan,5\n", (HEAD.strip() + ",izoh\n" + ROWS).encode(), HEAD.replace("id,kind", "kind,kind").encode() + ROWS.encode(),
                     (HEAD + ROWS + '"yopilmagan').encode(), "диван".encode("cp1251"), b"PK\x03\x04\x00\x00"):
            with self.subTest(data=data[:30]):
                t, wrong = self.read(data)
                self.assertIsNone(t)
                self.assertEqual(len(wrong), 1)

    def test_an_id_is_made_from_the_label(self):
        t, wrong = self.read(HEAD + ROWS.replace("divan,money", ",money", 1).replace("yetkazish,duration", ",duration"))
        self.assertEqual(wrong, [])
        self.assertEqual([f["id"] for f in t["facts"]], ["burchakli-divan-narxi", "row3", "qaytarish"])


class Commands(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(["truth", *map(str, argv)])
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else 1
                print(e.code or "", file=err)
        return code, out.getvalue(), err.getvalue()

    def test_init_gives_a_form_that_is_not_yet_a_truth(self):
        f = self.dir / "truth.json"
        code, out, err = self.run_cli("init", "--business", "Do‘kon", "--out", f)
        self.assertEqual((code, err), (0, ""))
        t = json.loads(f.read_text("utf-8"))
        self.assertEqual((t["v"], t["business"], t["valid_days"]), ("verfy.truth/1", "Do‘kon", 30))
        self.assertEqual({x["kind"] for x in t["facts"]}, {"money", "duration", "policy"})
        code, out, err = self.run_cli("lint", f)
        self.assertEqual(code, 1)
        for x in t["facts"]:  # an example that was left in is never a price
            self.assertIn(x["id"] + ":", out + err)

    def test_init_does_not_write_over_a_file(self):
        f = self.dir / "truth.json"
        f.write_text("mine", "utf-8")
        code, _, err = self.run_cli("init", "--business", "X", "--out", f)
        self.assertEqual((code, f.read_text("utf-8")), (1, "mine"))
        self.assertIn("exists", err)

    def test_init_needs_a_name_or_a_table(self):
        self.assertEqual(self.run_cli("init", "--out", self.dir / "t.json")[0], 2)
        self.assertEqual(self.run_cli("init", "--business", "  ", "--out", self.dir / "t.json")[0], 2)
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_from_csv_and_lint(self):
        c, f = self.dir / "narxlar.csv", self.dir / "truth.json"
        c.write_text(HEAD + ROWS.replace("2026-12-28", date.today().isoformat()), "utf-8", newline="")
        code, out, err = self.run_cli("init", "--business", "Namuna Mebel", "--from-csv", c, "--out", f)
        self.assertEqual((code, err), (0, ""))
        code, out, err = self.run_cli("lint", f)
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("3 facts", out)
        self.assertIn("so'mdan", f.read_text("utf-8"))

    def test_from_csv_without_a_name_says_what_is_left(self):
        c, f = self.dir / "narxlar.csv", self.dir / "truth.json"
        c.write_text(HEAD + ROWS, "utf-8", newline="")
        code, out, _ = self.run_cli("init", "--from-csv", c, "--out", f)
        self.assertEqual((code, len(json.loads(f.read_text("utf-8"))["facts"])), (0, 3))
        self.assertIn("business", out)
        self.assertEqual(self.run_cli("lint", f)[0], 1)

    def test_a_bad_table_writes_nothing(self):
        c, f = self.dir / "narxlar.csv", self.dir / "truth.json"
        c.write_text(HEAD + ROWS.replace("2026-12-28", ""), "utf-8", newline="")
        code, _, err = self.run_cli("init", "--business", "X", "--from-csv", c, "--out", f)
        self.assertEqual((code, f.exists()), (1, False))
        self.assertIn("row 2", err)
        self.assertEqual(self.run_cli("init", "--business", "X", "--from-csv", self.dir / "none.csv", "--out", f)[0], 2)

    def test_lint_names_every_problem_and_old_facts(self):
        f = self.dir / "truth.json"
        t = copy.deepcopy(GOOD)
        t["facts"][0]["source"]["quote"] = ""
        t["facts"][2]["value"] = "never"
        f.write_text(json.dumps(t), "utf-8")
        code, out, err = self.run_cli("lint", f)
        self.assertEqual(code, 1)
        self.assertIn("divan:", err)
        self.assertIn("qaytarish:", err)
        t = copy.deepcopy(GOOD)
        for x in t["facts"]:
            x["source"] = {**x["source"], "at": "2020-01-01"}
        f.write_text(json.dumps(t), "utf-8")
        code, out, err = self.run_cli("lint", f)
        self.assertEqual(code, 0)
        self.assertIn("older than 30 days", out)

    def test_lint_of_what_is_not_a_file_of_facts(self):
        f = self.dir / "truth.json"
        for text in ("{", "[]", '"x"', "[" * 100000):
            f.write_text(text, "utf-8")
            with self.subTest(text=text[:5]):
                self.assertIn(self.run_cli("lint", f)[0], (1, 2))
        f.write_bytes(b"\xff\xfe\x00")
        self.assertEqual(self.run_cli("lint", f)[0], 2)
        self.assertEqual(self.run_cli("lint", self.dir / "none.json")[0], 2)


if __name__ == "__main__":
    unittest.main()
