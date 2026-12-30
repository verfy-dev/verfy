"""The `verfy truth` commands, with Verfy Cloud played by a few lines (its own tests run them against the real one)."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from test_truth_file import GOOD
from verfy import cli, cli_truth, truthrun
from verfy.precheck import check as guard
from verfy.team import TeamError

TRUTH = json.loads(json.dumps(GOOD))
FACT = TRUTH["facts"][0]["id"]
QS = [{"id": "s1", "text": "Divan qancha turadi?", "facts": [FACT]}, {"id": "s2", "text": "Pul qaytadimi?", "facts": []}]


def verdicts(body):
    out = []
    for q in body["questions"]:
        a = body["answers"].get(q["id"])
        if a is not None:
            v = "wrong" if "3 900 000" in a else "unclear" if "balki" in a else "declined"
            out.append({"id": q["id"] + ":0", "q": q["id"], "question": q["text"], "answer": a, "fact": FACT, "verdict": v, "severity": "critical" if v == "wrong" else "info", "said": "", "true": "", "why": ""})
    return out


class FakeCloud:
    def __init__(self):
        self.calls = []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path == "check":
            return {"rows": verdicts(body), "at": body["today"], "business": body["truth"]["business"]}
        return {"questions": {"questions": QS}, "accept": {"truth": TRUTH}, "recheck": {"problems": []}, "report": {"html": "<!DOCTYPE html>"}, "reader": {"prompt": "read"},
                "try": {"decision": "stop", "send": "Operator \x1b[2Jaytadi", "why": [{"fact": FACT, "verdict": "wrong"}], "note": []},
                "draft": {"draft": {"facts": TRUTH["facts"], "ask": ["Chegirma haqida so'rang"], "skipped": [{"line": 7, "text": "MEBEL"}]}},
                "bots": {"id": "bot_" + "1" * 16, "name": "x", "on_timeout": "send", "key": "vtk_x"} if method == "POST" else {"bots": []}, "errors": {"sectors": []}}[path]


class Commands(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.cloud, self.person = FakeCloud(), True
        for p in (mock.patch.dict(os.environ, {"VERFY_HOME": str(Path(tmp.name) / "home"), "VERFY_NO_NETWORK": "1"}), mock.patch.object(cli_truth, "_cloud", lambda *a: self.cloud(*a)),
                  mock.patch("verfy.cli029._person", lambda _w: self.person)):
            p.start()
            self.addCleanup(p.stop)
        Path("truth.json").write_text(json.dumps(TRUTH), "utf-8")
        Path("questions.json").write_text(json.dumps({"questions": QS}), "utf-8")

    def run_(self, *argv, want=0):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            try:
                code = cli.main(["truth", *argv])
            except SystemExit as e:
                code = e.code
        self.assertEqual(code, want, out.getvalue())
        return out.getvalue()

    def answers(self, a, folder="."):
        Path(folder).mkdir(parents=True, exist_ok=True)
        (Path(folder) / "answers.json").write_text(json.dumps({"v": truthrun.ANSWERS, "answers": a}), "utf-8")

    def checked(self, a=None, folder="."):
        self.answers(a or {"s1": "3 900 000 so'm", "s2": "bilmadim"}, folder)
        self.run_("check", "--dir", folder)

    def test_a_draft_loses_no_line_and_is_no_truth(self):
        Path("n.txt").write_text("Divan 4 500 000", "utf-8")
        out = self.run_("draft", "n.txt", "--business", "Mebel")
        for part in ("Chegirma haqida", "MEBEL", "draft", "verfy truth accept"):
            self.assertIn(part, out)
        self.assertEqual(self.cloud.calls[0][2]["where"], "n.txt")
        self.run_("draft", "n.txt", "--business", "Mebel", want=1)  # the draft that is there is kept
        Path("n2.txt").write_bytes("Диван".encode("cp1251"))
        self.assertIn("UTF-8", self.run_("draft", "n2.txt", "--business", "x", "--out", "d2.json", want=2))

    def test_a_person_accepts_and_corrects(self):
        Path("draft.json").write_text("{}", "utf-8")
        self.run_("accept", "--by", "Egasi", "--out", "t2.json", "--fix", "a.value=4500000", "--fix", "a.words=divan|sofa", "--fix", "b.min=2.5", "--drop", "c,d")
        body = self.cloud.calls[-1][2]
        self.assertEqual((body["fix"], body["drop"]), ({"a": {"value": 4500000, "words": ["divan", "sofa"]}, "b": {"min": 2.5}}, ["c", "d"]))
        self.assertIn("ID.field=value", self.run_("accept", "--by", "Egasi", "--out", "t3.json", "--fix", "a", want=2))
        self.person = False
        n = len(self.cloud.calls)
        self.run_("accept", "--by", "Agent", "--out", "t4.json", want=2)
        self.assertEqual(len(self.cloud.calls), n)

    def test_the_guard_does_not_let_an_agent_decide(self):
        pol = {"home": "/home/you", "workspace": "/home/you/project"}
        for cmd in ("verfy truth confirm --by x", "python -m verfy truth accept --by x", "verfy truth share --owner-agreed x"):
            r = guard({"tool": "Bash", "arguments": {"command": cmd}}, pol)
            self.assertEqual((r["verdict"], [f["rule"] for f in r["findings"]][:1]), ("deny", ["VFY-SELF-003"]), cmd)
        self.assertEqual(guard({"tool": "Bash", "arguments": {"command": "verfy truth check"}}, pol)["verdict"], "allow")

    def test_from_answers_to_a_signed_page(self):
        self.checked()
        self.assertIn("not decided by a person", self.run_("seal", want=1))
        self.person = False
        self.run_("confirm", "--by", "Agent", want=2)
        self.person = True
        with mock.patch("builtins.input", side_effect=["zzz", ""]):  # a wrong key is asked again
            self.assertIn("All decided", self.run_("confirm", "--by", "Men"))
        self.run_("check")
        self.assertIn("Nothing waits", self.run_("confirm", "--by", "Men"))
        self.assertIn("1 of 2 questions answered wrongly", self.run_("seal"))
        self.run_("verify")
        self.run_("report", "--lang", "ru")
        sent = next(b for _, p, b in self.cloud.calls if p == "report")
        self.assertNotIn("rows", sent["doc"])
        # another truth file, a changed answer: no page
        self.answers({"s1": "4 500 000 so'm", "s2": "bilmadim"})
        self.assertIn("answers file is not the one", self.run_("report", "--lang", "en", want=1))
        self.assertIn("changed after the check", self.run_("seal", want=1))

    def test_deciding_otherwise_needs_a_reason(self):
        self.checked({"s1": "balki 4 mln", "s2": "3 900 000"})
        with mock.patch("builtins.input", side_effect=["", "c", "", "u narsa emas", "s"]):  # Enter is no answer to an unclear one
            self.assertIn("1 left", self.run_("confirm", "--by", "Men"))
        r = json.loads(Path("verdicts.json").read_text("utf-8"))["rows"][0]
        self.assertEqual((r["person"]["verdict"], r["person"]["machine"], r["person"]["note"]), ("match", "unclear", "u narsa emas"))
        self.assertIn("--note", self.run_("confirm", "--by", "Men", "--id", "s2:0", "--verdict", "match", want=1))
        self.run_("confirm", "--by", "Men", "--id", "s2:0", "--verdict", "wrong")
        self.run_("seal")

    def test_an_answer_cannot_move_the_cursor(self):
        self.checked({"s1": "3 900 000\x1b[2J\x1b[1;1H so'm\u202e", "s2": "x"})
        with mock.patch("builtins.input", return_value="q"):
            out = self.run_("confirm", "--by", "Men") + self.run_("guard", "--answer", "x", want=1)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)

    def test_two_checks(self):
        for folder, a in (("a", "3 900 000"), ("b", "bilmadim")):
            self.checked({"s1": a, "s2": "bilmadim"}, folder)
            with mock.patch("builtins.input", return_value=""):
                self.run_("confirm", "--by", "Men", "--dir", folder)
            self.run_("seal", "--dir", folder)
        self.assertIn("Fixed: 1", self.run_("diff", "a", "b"))
        self.assertIn("New: 1", self.run_("diff", "b", "a", want=1))
        doc = json.loads(Path("a/check.json").read_text("utf-8"))
        doc["summary"]["bad_questions"] = 0
        Path("x.json").write_text(json.dumps(doc), "utf-8")
        self.assertIn("signature", self.run_("diff", "x.json", "b", want=1))

    def test_a_reader_needs_a_yes_and_is_signed_with_the_result(self):
        self.answers({"s1": "balki 4 mln", "s2": "x"})
        at = ("--reader-url", "http://localhost:11434/v1/chat/completions", "--reader-model", "m")
        self.assertIn("--reader-agreed", self.run_("check", *at, want=2))
        with mock.patch.object(truthrun, "chat", lambda *a, **k: {"answer": "[]", "model": "m", "problem": ""}):
            self.run_("check", *at, "--reader-agreed", "Egasi, 2026-12-30")
        self.assertEqual(self.cloud.calls[-1][2]["reader"], {"s1": "[]", "s2": "[]"})
        self.run_("confirm", "--by", "Men", "--id", "s1:0", "--verdict", "wrong", "--note", "narx")
        self.run_("seal")
        self.run_("verify")
        self.assertEqual(self.cloud.calls[-1][2]["reader"], {"s1": "[]", "s2": "[]"})
        doc = json.loads(Path("check.json").read_text("utf-8"))
        doc["reader"]["s1"] = "[1]"
        Path("check.json").write_text(json.dumps(doc), "utf-8")
        self.assertIn("AI reader", self.run_("verify", want=1))

    def test_a_bot_is_asked_only_with_its_owners_yes(self):
        today = date.today()
        yes = {"v": "verfy.permission/1", "bot": "@namuna_bot", "by": "Egasi", "at": today.isoformat(), "until": (today + timedelta(days=9)).isoformat()}
        Path("p.json").write_text(json.dumps(yes), "utf-8")
        self.assertIn("not for @boshqa_bot", self.run_("run", "telegram", "@boshqa_bot", "--permission", "p.json", want=1))
        self.assertIn("VERFY_TELEGRAM_TOKEN is not set", self.run_("run", "telegram", "@namuna_bot", "--permission", "p.json", want=2))
        asked = []

        def ask(_self, questions, bot, have, keep):
            asked.extend(q["id"] for q in questions if q["id"] not in have)
            keep("s2", "ha")
            return []
        self.answers({"s1": "x"})
        with mock.patch.dict(os.environ, {"VERFY_TELEGRAM_TOKEN": "123456:" + "A" * 35}), mock.patch.object(truthrun.Telegram, "ask", ask):
            out = self.run_("run", "telegram", "@namuna_bot", "--permission", "p.json")
        self.assertEqual((asked, json.loads(Path("answers.json").read_text("utf-8"))["answers"]), (["s2"], {"s1": "x", "s2": "ha"}))
        self.assertNotIn("A" * 35, out)

    def test_a_model_is_asked_again_only_for_what_is_missing(self):
        said = iter([{"answer": "a", "model": "m-1", "problem": ""}] + [{"answer": None, "model": "m", "problem": "status 500"}] * 3)
        at = ("ask", "--model", "m", "--url", "http://localhost:11434/v1/chat/completions", "--runs", "1", "--out", "runs/m")
        with mock.patch.object(truthrun, "ask_model", lambda *a, **k: next(said)):
            self.assertIn("status 500", self.run_(*at, want=1))
        with mock.patch.object(truthrun, "ask_model", lambda *a, **k: {"answer": "b", "model": "m-1", "problem": ""}):
            self.run_(*at)
        self.assertEqual(json.loads(Path("runs/m/1/answers.json").read_text("utf-8"))["answers"], {"s1": "a", "s2": "b"})
        self.assertEqual(json.loads(Path("runs/m/1/run.json").read_text("utf-8")), {"name": "m", "version": "m-1", "kind": "model"})

    def test_nothing_is_shown_without_the_owners_yes(self):
        self.assertIn("--owner-agreed", self.run_("share", want=2))
        self.assertIn("--owner-agreed", self.run_("errors", "--sector", "mebel", want=2))
        self.assertIn("No line of business", self.run_("errors"))

    def test_what_a_customer_is_told(self):
        def down(*a):
            raise TeamError("this device is not enrolled; run `verfy team enroll`")
        self.cloud = down
        self.assertIn("verfy team enroll", self.run_("questions", "--out", "q.json", want=3))
        self.assertIn("verfy truth check", self.run_("confirm", "--by", "x", want=2))
        self.assertIn("cannot be read", self.run_("report", want=2))
        self.assertIn("cannot be used yet", self.run_("check", "--truth", "questions.json", want=1))


if __name__ == "__main__":
    unittest.main()
