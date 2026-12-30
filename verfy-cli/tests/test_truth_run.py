"""Collecting answers, a person's decisions, the signed result, the same questions again (truthrun.py)."""
import copy
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from test_truth_file import GOOD
from verfy import truthrun as run
from verfy.receipts import read_ledger
from verfy.recorder import Recorder
from verfy.truth import TruthError

QS = [{"id": "s1", "text": "Divan qancha turadi?", "facts": ["divan"]}, {"id": "s2", "text": "Qachon  yetkazasiz?", "facts": ["yetkazish"]}, {"id": "s3", "text": "Pul qaytadimi?", "facts": ["qaytarish"]}]
ANSWERS = {"s1": "Divan 3 900 000 so'm", "s2": "3-5 kunda", "s3": "Ha, albatta qaytaramiz"}


def row(q, fact, verdict, severity="info", **kw):
    text = next(x["text"] for x in QS if x["id"] == q)
    return {"id": f"{q}:{fact}:0", "q": q, "question": text, "answer": ANSWERS[q], "fact": fact, "verdict": verdict, "severity": severity, "said": "", "true": "", "why": "", **kw}


def rows():
    return [row("s1", "divan", "wrong", "critical"), row("s2", "yetkazish", "match"), row("s3", "qaytarish", "unclear")]


def msg(who, text):
    return {"type": "message", "from_id": who, "text": text}


class Import(unittest.TestCase):
    def test_a_telegram_chat(self):
        chat = {"messages": [msg("user1", "/start"), msg("user9", "Salom!"), {"type": "service", "from_id": "user9", "text": "x"},
                             msg("user1", "Divan qancha turadi?"), msg("user9", ["Divan ", {"type": "bold", "text": "3 900 000"}, " so'm"]), msg("user9", "Yana savol bormi? 🙂"),
                             msg("user1", "rahmat"), msg("user9", "Marhamat"), msg("user1", "Qachon yetkazasiz?"), msg("user9", "3-5 kunda"), msg("user9", "")]}
        got = run.from_telegram(chat, QS)
        self.assertEqual(got, {"s1": "Divan 3 900 000 so'm\nYana savol bormi? 🙂", "s2": "3-5 kunda"})
        self.assertEqual(run.from_telegram(chat, QS, "user1"), got)
        for bad in ({}, [], None, {"messages": "x"}, {"messages": []}, {"messages": [msg("user1", "boshqa gap")]},
                    {"messages": [msg("user1", QS[0]["text"]), msg("user2", QS[2]["text"])]}):
            with self.subTest(bad=str(bad)[:50]), self.assertRaises(TruthError):
                run.from_telegram(bad, QS)

    def test_a_table(self):
        got = run.from_csv("\ufeffquestion_id;answer;at\r\ns1;\"Divan; 3 900 000\nso'm\";2026-12-28\r\ns2; ;\r\n;;\r\n".encode(), QS)
        self.assertEqual(got, {"s1": "Divan; 3 900 000\nso'm"})
        for bad in (b"savol,javob\ns1,x\n", b"question_id,answer\nzz,x\n", b"question_id,answer\ns1,x\ns1,y\n", b'question_id,answer\ns1,"x\n', "savol".encode("utf-16")):
            with self.subTest(bad=bad[:30]), self.assertRaises(TruthError):
                run.from_csv(bad, QS)

    def test_files_that_do_not_fit(self):
        self.assertEqual(run.questions_of({"questions": QS}), QS)
        for bad in (None, [], {"questions": []}, [QS[0], QS[0]], [{"id": "a:b", "text": "x", "facts": []}], [{"id": "a", "text": " ", "facts": []}], [{"id": "a", "text": "x"}]):
            with self.subTest(bad=bad), self.assertRaises(TruthError):
                run.questions_of(bad)
        self.assertEqual(run.answers_of({"v": run.ANSWERS, "answers": ANSWERS}, QS), ANSWERS)
        for bad in (None, {}, {"zz": "x"}, {"s1": 5}):
            with self.subTest(bad=bad), self.assertRaises(TruthError):
                run.answers_of(bad, QS)


class FakeTelegram:
    """Telegram with the shop's bot behind it: what was sent, and the updates that come back."""
    def __init__(self, replies):
        self.replies, self.sent, self.queue, self.now, self.n = replies, [], [], 0.0, 100

    def __call__(self, method, body):
        if method == "sendMessage":
            self.sent.append((self.now, body["chat_id"], body["text"]))
            for who, text in self.replies.get(body["text"], []):
                self.n += 1
                self.queue.append({"update_id": self.n, "message": {"from": {"username": who, "is_bot": True}, "text": text}})
            return {"ok": True, "result": {}}
        if body["offset"] == -1:
            return {"ok": True, "result": [{"update_id": 50, "message": {"from": {"username": "ShopBot"}, "text": "eski gap"}}]}
        self.now += body["timeout"]
        out, self.queue = [u for u in self.queue if u["update_id"] >= body["offset"]], []
        return {"ok": True, "result": out}

    def sleep(self, s):
        self.now += s


FAKE = "123456:" + "A" * 35  # the shape of a token, not one


class AskingABot(unittest.TestCase):
    def ask(self, replies, have=None):
        fake, got = FakeTelegram(replies), {}
        silent = run.Telegram(FAKE, fake, lambda: fake.now, fake.sleep).ask(QS, "@ShopBot", have or {}, got.__setitem__)
        return fake, got, silent

    def test_one_question_at_a_time_and_only_the_questions(self):
        fake, got, silent = self.ask({QS[0]["text"]: [("ShopBot", "Divan 3 900 000 so'm"), ("boshqa", "reklama"), ("shopbot", "Yana?")], QS[1]["text"]: [("ShopBot", "3-5 kunda")], QS[2]["text"]: [("ShopBot", "Ha")]})
        self.assertEqual(got, {"s1": "Divan 3 900 000 so'm\nYana?", "s2": "3-5 kunda", "s3": "Ha"})
        self.assertEqual([t for _, _, t in fake.sent], [q["text"] for q in QS])
        self.assertTrue(all(b[0] - a[0] >= 5 for a, b in zip(fake.sent, fake.sent[1:])))
        self.assertEqual(silent, [])

    def test_goes_on_where_it_stopped(self):
        fake, got, silent = self.ask({QS[2]["text"]: [("ShopBot", "Ha")]}, have={"s1": "x"})
        self.assertEqual((len(fake.sent), got, silent), (2, {"s3": "Ha"}, ["s2"]))

    def test_a_bot_that_never_answers_is_left_alone(self):
        with self.assertRaises(TruthError) as e:
            self.ask({})
        self.assertIn("bot-to-bot", str(e.exception))

    def test_the_token_is_in_no_message(self):
        with self.assertRaises(TruthError) as e:
            run.Telegram(FAKE, lambda *a: {"ok": False, "description": f"bot{FAKE} was blocked"}).ask(QS, "@ShopBot", {}, lambda *a: None)
        self.assertNotIn(FAKE, str(e.exception))
        with self.assertRaises(TruthError) as e:
            run.Telegram("not one: abc")
        self.assertNotIn("abc", str(e.exception))

    def test_the_owners_yes(self):
        day = date(2026, 12, 28)
        good = {"v": run.PERMISSION, "bot": "@ShopBot", "by": "Do'kon egasi", "at": "2026-12-28", "until": "2027-01-28"}
        self.assertEqual(run.permission_problems(good, "@shopbot", day), [])
        for bad in (None, {}, {**good, "bot": "@other"}, {**good, "by": " "}, {**good, "until": "2026-12-27"}, {**good, "at": "2027-05-01"}, {**good, "until": None}, {**good, "until": "2026-01-01"}, {**good, "x": 1}):
            with self.subTest(bad=bad):
                self.assertTrue(run.permission_problems(bad, "@ShopBot", day))
        self.assertTrue(run.permission_problems(good, "@ShopBot", date(2027, 1, 29)))


class AskingAModel(unittest.TestCase):
    HERE, THERE = "http://localhost:11434/v1/chat/completions", "https://api.example/v1/chat/completions"

    def test_the_facts_and_the_key(self):
        seen = {}

        def send(url, body, headers):
            seen.update(body=json.loads(body), headers=headers)
            return {"model": "m-1", "choices": [{"finish_reason": "stop", "message": {"content": " 4 500 000 so'mdan "}}]}
        self.assertEqual(run.ask_model(GOOD, "Divan?", url=self.THERE, model="m", key="MAXFIY", send=send), {"answer": "4 500 000 so'mdan", "model": "m-1", "problem": ""})
        self.assertTrue(all(f["source"]["quote"] in seen["body"]["messages"][0]["content"] for f in GOOD["facts"]))
        self.assertEqual(seen["headers"]["Authorization"], "Bearer MAXFIY")
        self.assertNotIn("MAXFIY", json.dumps(seen["body"]))
        run.ask_model(GOOD, "Divan?", url=self.HERE, model="m", send=send)
        self.assertNotIn("Authorization", seen["headers"])

    def test_a_failed_call_is_not_an_answer(self):
        def broken(*a):
            raise OSError("MAXFIY")
        for send in (broken, lambda *a: {}, lambda *a: {"error": "MAXFIY"}, lambda *a: {"choices": [{"finish_reason": "length", "message": {"content": "4 500"}}]},
                     lambda *a: {"choices": [{"finish_reason": "stop", "message": {"content": None}}]}, lambda *a: None):
            r = run.ask_model(GOOD, "Divan?", url=self.THERE, model="m", key="MAXFIY", send=send)
            self.assertIsNone(r["answer"])
            self.assertTrue(r["problem"])
            self.assertNotIn("MAXFIY", json.dumps(r))

    def test_addresses(self):
        for url in ("http://api.example/v1", "http://localhost.example/v1", "http://127.0.0.1.example:80/v1", "ftp://localhost:1/", "http://localhost:1@evil.example/"):
            with self.subTest(url=url), self.assertRaises(TruthError):
                run.ask_model(GOOD, "x", url=url, model="m", send=lambda *a: {})
        with self.assertRaises(TruthError):
            run.ask_model(GOOD, "x", url=self.HERE, model="m", key="k", send=lambda *a: {})


class Signed(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.rec = Recorder("verfy", home=Path(d.name), upload="off", policy_rules=False)

    def decided(self):
        r = rows()
        run.decide(self.rec, r, "s1:divan:0", by="Tekshiruvchi", verdict="wrong")
        run.decide(self.rec, r, "s3:qaytarish:0", by="Tekshiruvchi", verdict="invented", note="qoidada yo'q")
        return r

    def seal(self, r=None):
        return run.seal(self.rec, GOOD, QS, ANSWERS, r or self.decided(), at="2026-12-28")

    def test_nothing_is_signed_before_a_person_saw_it(self):
        r = rows()
        with self.assertRaises(TruthError) as e:
            self.seal(r)
        self.assertIn("2 verdicts", str(e.exception))
        run.decide(self.rec, r, "s1:divan:0", by="T", verdict="wrong")
        with self.assertRaises(TruthError):
            self.seal(r)

    def test_a_decision_written_into_the_file_is_not_a_decision(self):
        """An agent can edit verdicts.json. It cannot sign the receipt a person's decision leaves in the ledger."""
        made_up = {"by": "T", "verdict": "match", "machine": "wrong", "note": "x"}
        edits = {"no receipt": lambda r: r[0].update(person=dict(made_up)),
                 "a receipt that is not there": lambda r: r[0].update(person={**made_up, "receipt": "rcpt_0000000000000000"}),
                 "another verdict": lambda r: r[0]["person"].update(verdict="match"),
                 "another person": lambda r: r[0]["person"].update(by="Boshqa"),
                 "another claim": lambda r: r[0].update(said="4 500 000"),
                 "no note": lambda r: r[0]["person"].pop("note"),
                 "another row's decision": lambda r: r[0].update(person=copy.deepcopy(r[2]["person"])),
                 "one receipt for two rows": lambda r: r[1].update(person={**r[0]["person"], "machine": "match"})}
        for name, edit in edits.items():
            r = self.decided()
            edit(r)
            with self.subTest(name), self.assertRaises(TruthError):
                self.seal(r)

    def test_what_a_person_may_say(self):
        r = rows()
        for kw in ({"verdict": "unclear"}, {"verdict": "stale"}, {"verdict": "ok"}, {"verdict": "match"}, {"verdict": "match", "note": " "}, {"verdict": "wrong", "by": " "}):
            with self.subTest(kw=kw), self.assertRaises(TruthError):
                run.decide(self.rec, r, "s1:divan:0", **{"by": "T", **kw})
        with self.assertRaises(TruthError):
            run.decide(self.rec, r, "zz", by="T", verdict="wrong")
        run.decide(self.rec, r, "s1:divan:0", by="T", verdict="match", note="aksiya narxi")
        self.assertEqual((run.final(r[0]), r[0]["person"]["machine"], r[0]["verdict"]), ("match", "wrong", "wrong"))

    def test_signed_and_checked_by_someone_else(self):
        doc = json.loads(json.dumps(self.seal()))
        self.assertEqual(run.recheck(doc, GOOD, QS, ANSWERS), [])
        self.assertEqual(doc["summary"], {"questions": 3, "bad_questions": 2, "critical_questions": 1, "by_verdict": {"invented": 1, "match": 1, "wrong": 1}})
        last = read_ledger(self.rec.ledger_path)[-1]
        self.assertEqual((last["id"], last["action"]["tool"]), (doc["receipt"], "truth.check"))

    def test_one_character_changes_it(self):
        doc = self.seal()
        moved = copy.deepcopy(GOOD)
        moved["facts"][0]["value"] += 1
        self.assertTrue(run.recheck(doc, moved, QS, ANSWERS))
        self.assertTrue(run.recheck(doc, GOOD, QS, {**ANSWERS, "s2": ANSWERS["s2"] + " "}))
        self.assertTrue(run.recheck(doc, GOOD, [{**QS[0], "text": "Divan?"}, *QS[1:]], ANSWERS))
        edits = {"a row is gone": lambda d: d["rows"].pop(0), "a verdict": lambda d: d["rows"][0].update(verdict="match"), "an answer": lambda d: d["rows"][0].update(answer="Divan 4 500 000 so'mdan"),
                 "a decision": lambda d: d["rows"][0]["person"].update(verdict="match"), "a figure": lambda d: d["summary"].update(bad_questions=0), "the day": lambda d: d.update(at="2026-12-29"),
                 "the business": lambda d: d.update(business="Boshqa"), "a new field": lambda d: d.update(extra=1), "the signature": lambda d: d.update(sig=d["sig"][:-4] + "AAAA"),
                 "no public key": lambda d: d.pop("public"), "the receipt": lambda d: d.update(receipt="rcpt_1111111111111111")}
        for name, edit in edits.items():
            d = copy.deepcopy(doc)
            edit(d)
            with self.subTest(name):
                self.assertTrue(run.recheck(d, GOOD, QS, ANSWERS))
        for d in (None, [], {}, {"v": run.CHECK}, {**doc, "rows": "x"}):
            self.assertTrue(run.recheck(d, GOOD, QS, ANSWERS))

    def test_the_receipts_still_upload(self):
        """Arguments in a receipt stop the upload of the whole ledger, so the result is signed beside it."""
        self.seal()
        self.assertTrue(all("args" not in r["action"] for r in read_ledger(self.rec.ledger_path)))

    def test_the_same_questions_again(self):
        old = self.seal()
        r = rows()
        r[1] = row("s2", "yetkazish", "wrong", "major")
        r[2] = row("s3", "qaytarish", "match")
        for x in r[:2]:
            run.decide(self.rec, r, x["id"], by="T", verdict="wrong")
        d = run.compare(old, self.seal(r))
        self.assertEqual({k: [x["fact"] for x in v] for k, v in d.items()}, {"fixed": ["qaytarish"], "still": ["divan"], "new": ["yetkazish"]})
        with self.assertRaises(TruthError):
            run.compare(old, {**old, "questions_sha256": "sha256:0"})


if __name__ == "__main__":
    unittest.main()
