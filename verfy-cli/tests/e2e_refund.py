"""A wrong purchase taken back, by the real CLI and a real Verfy Cloud (0.84.0).

Not a unit test: Verfy Cloud's own tests start it with a server on this computer (src/server/refund.cli.test.ts). Only the
shop's answers, the bank's table and the person at the terminal are made up.

    VERFY_HOME=<empty folder> python e2e_refund.py URL CODE
"""

import io
import json
import os
import sys
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from verfy import claim, cli, identity
from verfy.recorder import Recorder

HOME = Path(os.environ["VERFY_HOME"])
URL, CODE = sys.argv[1:3]
SHOP, ORDER, SHOES = "https://www.krossovka.example/", "KR-77120", "Yugurish krossovkasi, 42"


def ago(n):
    return (date.today() - timedelta(days=n)).isoformat()


def run(*argv, want=0, answers=None):
    """``answers``: what the person at the terminal types; None when nobody is there."""
    out, ask = io.StringIO(), iter(answers or ())
    with redirect_stdout(out), redirect_stderr(out), mock.patch("verfy.cli029._person", lambda what: answers is not None), mock.patch("verfy.cli_refund.sys") as s, \
            mock.patch("builtins.input", lambda q: (out.write(q + "\n"), next(ask))[1]):
        s.stderr = out
        s.stdin.isatty = s.stdout.isatty = lambda: answers is not None
        try:
            code = cli.main(list(argv))
        except SystemExit as e:
            code = e.code
    print("$ verfy " + " ".join(argv) + "\n" + out.getvalue())
    if code != want:
        sys.exit(f"exit code {code}, not {want}")
    return out.getvalue()


def need(ok, why):
    if not ok:
        sys.exit(why)


def main():
    os.chdir(HOME)
    run("team", "enroll", "--url", URL, "--code", CODE)
    key = Recorder("me", upload="off").key
    folder = HOME / "agents" / "xaridor"
    bot = Recorder("xaridor", home=folder, upload="off").key  # an agent with a key of its own
    task = identity.mandate(key, to_public=bot.public, to_agent="xaridor", task="Krossovka 42 olib ber", budget=600000, currency="UZS", merchants=["krossovka.example"])
    rec = Recorder("xaridor", home=HOME, key=folder / "key.json", delegation=task, upload="off", policy_rules=False)
    rule = {"days": 10, "from": "delivery", "quote": "Tovar 10 kun ichida qaytariladi.", "source": "https://krossovka.example/qaytarish", "read": ago(0)}
    of = rec.record_purchase(shop=SHOP, order=ORDER, items=[(SHOES, 1, "640000")], total="655000", currency="UZS", paid=ago(0), payment=("card", None), returns=rule)["id"]

    # outside the mandate the person signed: found without a question, and the shop's name is the same with https and www
    out = run("refund", "start", "--of", of, "--delivered", ago(0))
    need("over the limit of 600 000 UZS" in out and "not a shop you allowed" not in out and "15 000 UZS more than the items" in out and "10 day(s) left" in out, "the comparison is wrong")
    letter = Path(f"refund-{of[5:]}.txt").read_text("utf-8")
    print(letter)
    need(all(x in letter for x in (ORDER, SHOES, "655\u00a0000\u00a0so'm", "ko'pi bilan 600\u00a0000\u00a0so'm", rule["quote"], rule["source"])) and "[[" not in letter, "the letter is not whole")

    # an agent cannot say it was sent; the money is not back because the shop promised it
    run("refund", "sent", of, want=2)
    run("refund", "sent", of, "--how", "email", answers=())
    Path("bank.csv").write_text(f"Sana;Izoh;Chiqim;Kirim\n{ago(0)};KROSSOVKA.EXAMPLE;655000;\n{ago(0)};maosh;;3000000\n", "utf-8")
    need("NOT BACK" in run("refund", "check", of, "--statement", "bank.csv", want=1, answers=()), "money that is not there")
    need("sent, no answer yet; not back" in run("refund", "list"), "the list says something else")

    # the shop refuses: a page for the bank, and a file anyone can check
    run("refund", "refused", of, "--why", "Aksiya tovari qaytarilmaydi", answers=())
    page = Path(f"refund-{of[5:]}", "evidence.html").read_text("utf-8")
    need(all(x in page for x in ("Xarid ruxsatdan tashqari qilingan", "Pul qaytmagan", "Aksiya tovari qaytarilmaydi", "Bu cheklovlarni xaridor o'zi tasdiqlagan", ORDER, rule["quote"])) and "[[" not in page, "the page is not whole")
    doc = json.loads(Path(f"refund-{of[5:]}", "claim.json").read_text("utf-8"))
    need(claim.verify(doc)["ok"] and "VERIFIED" in run("claim", "verify", str(Path(f"refund-{of[5:]}", "claim.json"))), "the claim does not check out")

    # the money comes after all
    Path("bank.csv").write_text(f"Sana;Izoh;Chiqim;Kirim\n{ago(0)};KROSSOVKA.EXAMPLE;655000;\n{ago(0)};KROSSOVKA.EXAMPLE qaytarish;;655000\n", "utf-8")
    run("refund", "check", of, "--statement", "bank.csv", answers=("ha",))
    need("the money is back: 655 000 UZS (a person found it in a statement" in run("refund", "list"), "money that is back")

    # a purchase from long ago, outside nothing: no letter without a reason, and the passed day is said
    mine = Recorder("brauzer", home=HOME, upload="off").record("checkout", system="browser")["id"]
    run("refund", "keep", "--of", mine, "--shop", "Kitob do'koni", "--order", "9", "--item", "Kitob", "--total", "50000 UZS", "--paid", ago(30), "--max", "60000 UZS",
        "--return-days", "14", "--return-from", "payment", "--rule-quote", "14 kun", "--rule-source", "https://kitob.example", "--rule-read", ago(30))
    need("cannot be judged yet" in run("refund", "start", "--of", mine, want=1), "nobody confirmed the limits")
    need("nothing here went beyond" in run("refund", "start", "--of", mine, want=1, answers=("ha",)), "a letter without a reason")
    out = run("refund", "start", "--of", mine, "--wrong", "20 ta varaq yo'q", "--lang", "ru", answers=("ha",))
    need("PASSED 16 day(s) ago" in out, "the passed day is not said")
    need("он уже прошёл" in Path(f"refund-{mine[5:]}.txt").read_text("utf-8"), "the letter hides that the day has passed")
    run("sync")
    print("E2E OK")


main()
