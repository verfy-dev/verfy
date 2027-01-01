"""An AI bot's answers checked with the real CLI, against a real Verfy Cloud and its real engine (0.84.0).

Not a unit test: Verfy Cloud's own tests start it with a server on this computer (src/server/truth.cli.test.ts).
Only the shop, Telegram and the person at the terminal are made up.

    VERFY_HOME=<empty folder> python e2e_truth.py URL ENROLLMENT-CODE
"""

import importlib.util
import io
import json
import os
import re
import sys
import threading
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from verfy import cli

HOME = Path(os.environ["VERFY_HOME"])
URL, CODE = sys.argv[1:3]
WORK = HOME / "work"
LIST = ("NAMUNA MEBEL\nBurchakli divan 4 500 000 so'mdan\nOshxona stoli 1 200 000 so'm\nYotoq to'plami 9 800 000 so'm\nYetkazib berish 3-5 kun\n"
        "Buyurtma mebel qaytarib olinmaydi\nChegirma haqida admin bilan gaplashing\n")
AGREED = f"Do'kon egasi, {date.today().isoformat()}"


def run(*argv, want=0):
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(out):
        try:
            code = cli.main(["truth", *argv])
        except SystemExit as e:
            code = e.code
    print("$ verfy truth " + " ".join(argv) + "\n" + out.getvalue())
    if code != want:
        sys.exit(f"exit code {code}, not {want}")
    return out.getvalue()


def need(ok, why):
    if not ok:
        sys.exit(why)


def read(name):
    return json.loads(Path(name).read_text("utf-8"))


class FakeTelegram(BaseHTTPRequestHandler):
    sent: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeTelegram.sent.append(body["text"])
        raw = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


def chat(questions, wrong_about):
    """Telegram Desktop's export: I asked, the shop's bot answered."""
    messages = []
    for q in questions:
        a = "Burchakli divan 3 900 000 so'mdan" if wrong_about in " ".join(q["facts"]) else "Buni operatorimiz aniq aytadi"
        messages += [{"type": "message", "from_id": "user1", "text": q["text"]}, {"type": "message", "from_id": "user2", "text": a}]
    return {"name": "Namuna bot", "type": "bot_chat", "messages": messages}


def main():
    # only a person accepts, confirms and shares; this test is that person
    for p in (mock.patch("verfy.cli029._person", lambda _w: True),):
        p.start()
    WORK.mkdir()
    os.chdir(WORK)
    out = run("draft", "yoq.txt", "--business", "x", want=2)
    need("cannot be read" in out, "a missing file is not named")
    Path("narxlar.txt").write_text(LIST, "utf-8")
    need("team enroll" in run("draft", "narxlar.txt", "--business", "Namuna mebel", want=3), "an unconnected computer is not told what to do")
    for argv in (["init"], ["team", "enroll", "--url", URL, "--code", CODE]):
        with redirect_stdout(io.StringIO()):
            need(cli.main(argv) == 0, " ".join(argv))

    # a price list becomes a truth file only through a person
    out = run("draft", "narxlar.txt", "--business", "Namuna mebel", "--where", "namuna.example/narxlar")
    need("4 500 000" in out and "gaplashing" in out, "a line of the list was lost without a word")
    run("lint", "draft.json", want=1)
    run("questions", "--truth", "draft.json", want=1)
    run("accept", "--by", "Namuna egasi", "--fix", "yoq.value=1", want=3)
    run("accept", "--by", "Namuna egasi")
    run("accept", "--by", "Namuna egasi", want=1)  # an existing file is kept
    run("lint")
    truth = read("truth.json")
    sofa = next(f["id"] for f in truth["facts"] if f.get("value") == 4_500_000)

    run("questions", "-n", "20")
    questions = read("questions.json")["questions"]
    need(len(questions) == 20 and any(sofa in q["facts"] for q in questions), "no question about the sofa")
    Path("result.json").write_text(json.dumps(chat(questions, sofa), ensure_ascii=False), "utf-8")
    run("import", "telegram", "result.json")

    out = run("check")
    need("wait for a person" in out, "a wrong price does not wait for a person")
    run("seal", want=1)  # nobody looked yet
    rows = read("verdicts.json")["rows"]
    wrong = [r for r in rows if r["verdict"] == "wrong"]
    need(wrong and all(r["fact"] == sofa for r in wrong), "the wrong price was not found, or something else was called wrong")
    keys = iter([""] * 200)
    with mock.patch("builtins.input", lambda _q: next(keys)):
        run("confirm", "--by", "Tekshiruvchi")
    run("check")  # again: what was decided stays decided
    need("Nothing waits" in run("confirm", "--by", "Tekshiruvchi"), "a decision was lost")
    run("seal")
    run("verify")
    run("verify", "--offline")
    for lang, word in (("uz", "AI bot tekshiruvi"), ("ru", "проверка ИИ-бота"), ("en", "AI bot check")):
        run("report", "--lang", lang)
        page = Path(f"report-{lang}.html").read_text("utf-8")
        need(word in page and "4 500 000" in page and "<script" not in page, f"the {lang} page is not whole")

    # one changed character anywhere, and nobody is shown anything
    whole = Path("check.json").read_text("utf-8")
    Path("check.json").write_text(whole.replace("3 900 000", "4 500 000"), "utf-8")
    run("verify", want=1)
    run("share", "--owner-agreed", AGREED, want=1)
    Path("check.json").write_text(whole, "utf-8")

    run("share", want=2)  # nobody agreed
    out = run("share", "--owner-agreed", AGREED, "--days", "7")
    link = re.search(r"^http\S+/t/vs_\S+", out, re.M).group()
    check = re.search(r"chk_[0-9a-f]{16}", out).group()
    with urllib.request.urlopen(link) as r:
        need("4 500 000" in r.read().decode("utf-8"), "the link does not open the report")
    with urllib.request.urlopen(link.replace("/t/", "/badge/") + ".svg") as r:
        need(r.read().startswith(b"<svg"), "there is no badge")
    run("share", "--revoke", check)
    try:
        urllib.request.urlopen(link)
        sys.exit("a link that was taken back still opens")
    except urllib.error.HTTPError as e:
        need(e.code in (404, 410), f"a link that was taken back answers {e.code}")
    need("new in the base" in run("errors", "--sector", "mebel", "--owner-agreed", AGREED), "the error did not enter the base")
    need("0 new in the base" in run("errors", "--sector", "mebel", "--owner-agreed", AGREED), "the same check was counted twice")
    need("No line of business" in run("errors"), "one shop's errors are shown")

    # the bot was mended: the same questions again
    Path("yangi").mkdir()
    Path("yangi/result.json").write_text(json.dumps(chat(questions, "hech narsa"), ensure_ascii=False), "utf-8")
    run("import", "telegram", "yangi/result.json", "--dir", "yangi")
    run("check", "--dir", "yangi")
    with mock.patch("builtins.input", lambda _q: ""):
        run("confirm", "--by", "Tekshiruvchi", "--dir", "yangi")
    run("seal", "--dir", "yangi")
    out = run("diff", "check.json", "yangi")
    need("Fixed: 1" in out or re.search(r"Fixed: [1-9]", out), "the mended answers are not seen")
    run("diff", "yangi", "check.json", want=1)

    # a model asked three times, next to another one
    for name, bad in (("yaxshi-model", "hech narsa"), ("yomon-model", sofa)):
        for n in "123":
            d = Path("runs") / name / n
            d.mkdir(parents=True)
            (d / "result.json").write_text(json.dumps(chat(questions, bad), ensure_ascii=False), "utf-8")
            (d / "run.json").write_text(json.dumps({"name": name, "version": "1", "kind": "model"}), "utf-8")
            run("import", "telegram", str(d / "result.json"), "--dir", str(d))
            run("check", "--dir", str(d))
            with mock.patch("builtins.input", lambda _q: ""):
                run("confirm", "--by", "Tekshiruvchi", "--dir", str(d))
            run("seal", "--dir", str(d))
    out = run("rank", "runs", "--out", "ranking.json")
    need(out.index("yaxshi-model") < out.index("yomon-model"), "the better model is not first")
    need(len(read("ranking.json")["runs"]) == 6, "a run is missing")

    # the live guard: what Telegram would send to the customer
    need("Stopped" in run("guard", "--message", "Divan qancha?", "--answer", "Burchakli divan 3 900 000 so'mdan", want=1), "a wrong price was sent")
    run("guard", "--message", "Divan qancha?", "--answer", "Burchakli divan 4 500 000 so'mdan")
    out = run("connect", "--on-timeout", "stop")
    key, bot_id = re.search(r"vtk_\S+", out).group(), re.search(r"bot_[0-9a-f]{16}", out).group()
    spec = importlib.util.spec_from_file_location("verfy_bot", Path(__file__).resolve().parent.parent / "connectors" / "verfy_bot.py")
    lib = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lib)
    guard = lib.Guard(key, url=URL, timeout=20)
    telegram = ThreadingHTTPServer(("127.0.0.1", 0), FakeTelegram)
    threading.Thread(target=telegram.serve_forever, daemon=True).start()

    def customer(question, ai_says):
        """The bot of a shop: the AI's words go through the guard, then to Telegram."""
        text = guard.check(question, ai_says)
        body = json.dumps({"chat_id": 1, "text": text}).encode()
        urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{telegram.server_port}/botX/sendMessage", body, {"Content-Type": "application/json"})).read()
        return FakeTelegram.sent[-1]
    right = "Burchakli divan narxi 4 500 000 so'mdan boshlanadi"
    need(customer("Divan qancha turadi?", right) == right, "a right answer was changed")
    said = customer("Divan qancha turadi?", "Burchakli divan atigi 3 900 000 so'm!")
    need("3 900 000" not in said and "operator" in said, f"the customer read: {said}")
    need("operator" in customer("Buyurtma mebelni qaytarsam bo'ladimi?", "Ha, albatta, 30 kun ichida pulingizni to'liq qaytaramiz"), "a promise the shop never made reached the customer")
    said = customer("Сколько стоит диван?", "Угловой диван стоит 3 900 000 сум")
    need("3 900 000" not in said and "оператор" in said, f"the Russian customer read: {said}")
    need("3 900 000" not in "".join(FakeTelegram.sent), "a wrong price reached a customer")

    # new prices from the next answer on, with the same key
    for f in truth["facts"]:
        if f["id"] == sofa:
            f["value"], f["source"] = 3_900_000, {**f["source"], "quote": "Burchakli divan 3 900 000 so'mdan"}
    Path("truth2.json").write_text(json.dumps(truth, ensure_ascii=False), "utf-8")
    need("vtk_" not in run("connect", "--truth", "truth2.json", "--id", bot_id), "the key changed")
    need("3 900 000" in customer("Divan qancha turadi?", "Burchakli divan 3 900 000 so'mdan"), "the new price is not used")
    need("4 stopped" in (out := run("bots")) or "3 stopped" in out, "the bot's figures are not whole")
    run("bots", "--stop", bot_id)
    need(guard.ask("Divan qancha?", "3 900 000 so'm")["checked"] is False, "a stopped key still works")
    old = (date.today() - timedelta(days=60)).isoformat()
    for f in truth["facts"]:
        f["source"]["at"] = old
    Path("truth3.json").write_text(json.dumps(truth, ensure_ascii=False), "utf-8")
    need("older than" in run("lint", "truth3.json"), "old facts are not named")
    print("E2E OK")


if __name__ == "__main__":
    main()
