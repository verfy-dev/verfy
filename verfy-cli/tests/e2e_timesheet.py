"""Three months of an agent's works, counted by the real CLI and a real Verfy Cloud for both sides (0.84.0).

Not a unit test: Verfy Cloud's own tests start it with a server on this computer (src/server/timesheet.cli.test.ts).
Only the shop's tables and the two people at the terminals are made up.

    VERFY_HOME=<empty folder> python e2e_timesheet.py URL SELLER'S-CODE CUSTOMER'S-CODE
"""

import io
import json
import os
import shutil
import sys
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from test_invoice import KEY, Payme
from verfy import cli
from verfy.timesheet import closes, next_month

HOME = Path(os.environ["VERFY_HOME"])
URL, SELLER, BUYER = sys.argv[1:4]
WORK = HOME / "work"


def back(m, n):
    d = date.fromisoformat(m + "-01")
    for _ in range(n):
        d = (d - timedelta(days=1)).replace(day=1)
    return d.isoformat()[:7]


NOW = date.today().isoformat()[:7]
M1, M2, M3 = back(NOW, 5), back(NOW, 4), back(NOW, 3)


def run(side, *argv, want=0):
    out = io.StringIO()
    os.environ["VERFY_HOME"] = str(HOME / side)
    with redirect_stdout(out), redirect_stderr(out):
        try:
            code = cli.main(list(argv))
        except SystemExit as e:
            code = e.code
    print(f"[{side}] $ verfy " + " ".join(argv) + "\n" + out.getvalue())
    if code != want:
        sys.exit(f"exit code {code}, not {want}")
    return out.getvalue()


def need(ok, why):
    if not ok:
        sys.exit(why)


def table(name, *rows):
    Path(name).write_text("\n".join(";".join(r) for r in rows) + "\n", "utf-8")


def record(vc):
    """The agent's work record: every deal and month, on Verfy Exchange too; one taken out is not taken back."""
    shutil.copy("deal.json", HOME / "deal1.json")
    second = HOME / "second"
    second.mkdir()
    main_folder = os.getcwd()
    os.chdir(second)
    run("seller", "timesheet", "deal", "--passport", vc, "--agent", "Savdo boti", "--customer", "Boshqa do'kon", "--work", "savdo", "--price", "9 USD", "--no-sum", "--evidence-from", "CRM", "--done", "sold", "--wait-days", "0", "--first", M3)
    run("buyer", "timesheet", "accept")
    table("w.csv", ("order", "day"), ("1", M3 + "-01"), ("2", M3 + "-02"))
    table("e.csv", ("order", "day", "status"), ("1", M3 + "-01", "sold"))
    files = ("--month", M3, "--claims", "w.csv", "--evidence", "e.csv")
    run("seller", "timesheet", *files, "--last")
    run("seller", "timesheet", "sign", *files)
    os.chdir(main_folder)
    both = ("passport", "record", "savdo-boti", "--deal", "deal.json", "--deal", str(second / "deal.json"))
    # the second deal's month has one signature: it is left for later, and an unsigned one is no record at all
    need("no signed month yet" in run("seller", *both, want=2), "a month one side signed is in a record")
    os.chdir(second)
    run("buyer", "timesheet", "sign", *files)
    os.chdir(main_folder)
    said = run("seller", *both, "--publish")
    need("5 of 13 claimed works confirmed, from 4 signed monthly sheet(s); the money of 2 of them went back later" in said and "Published" in said, "the record's numbers are not the months'")
    need("that was shown before is not in this record" in run("seller", *both[:5], "--publish", want=3), "a deal could be hidden")
    run("seller", "passport", "record", "savdo-boti", "--withdraw")
    need("that was shown before is not in this record" in run("seller", *both[:5], "--publish", want=3), "a deal could be hidden after taking the record off")
    run("seller", *both, "--publish")
    out = run("buyer", "passport", "verify", str(HOME / "seller" / "passports" / "savdo-boti.record.json"))
    need("VALID" in out and "cannot be seen from here" in out, "the record does not say what it cannot show")
    need("VALID" in run("seller", "passport", "show", "savdo-boti", "--record"), "the record is not shown")


def main():
    for p in (mock.patch("verfy.cli029._person", lambda _w: True), mock.patch("builtins.input", lambda *_: "ha")):
        p.start()
    WORK.mkdir()
    os.chdir(WORK)
    for side, code in (("seller", SELLER), ("buyer", BUYER)):
        run(side, "init")
        run(side, "team", "enroll", "--url", URL, "--code", code)

    run("seller", "agent", "create", "savdo-boti")
    run("seller", "passport", "issue", "savdo-boti")
    vc = str(HOME / "seller" / "passports" / "savdo-boti.json")
    run("seller", "timesheet", "deal", "--passport", vc, "--agent", "Savdo boti", "--customer", "Namuna do'koni", "--work", "Payme orqali to'langan savdo", "--price", "15 000 UZS", "--evidence-from", "Payme kabineti",
        "--done", "To'langan", "--returned", "Bekor qilingan", "--waiting", "Kutilmoqda", "--wait-days", "3", "--first", M1)
    need("may be shown to others" in run("buyer", "timesheet", "accept"), "the customer is not told about the work record")
    need(json.loads(Path("deal.json").read_text("utf-8")).get("accept"), "the customer's signature is not in the deal")

    # the first month: what is unpaid, refunded, written twice or of another sum does not count
    head = ("Buyurtma raqami", "Sana", "Summa", "Mijoz", "Telefon")
    ali = ("Ali Valiyev", "+998901112233")
    table("ish1.csv", head, *((o, f"{M1}-{d}", s, *ali) for o, d, s in (
        ("A-1", "05", "450 000 so'm"), ("A-2", "06", "300 000 so'm"), ("A-3", "07", "200 000 so'm"), ("A-4", "08", "500 000 so'm"), ("a-1", "09", "450 000 so'm"), ("A-5", "20", "90 000 so'm"), ("A-6", "21", "70 000 so'm"))))
    pays = [("Buyurtma", "Sana", "Holati", "Summa", "Qaytarilgan sana")]
    pays += [("A-1", f"{M1}-05 14:20", "To'langan", "450000", ""), ("A-3", f"{M1}-07 10:00", "Bekor qilingan", "200000", f"{M1}-08"), ("A-4", f"{M1}-08 10:00", "To'langan", "50000", ""),
             ("A-5", f"{M1}-20 10:00", "To'langan", "90000", ""), ("A-6", f"{M1}-21 10:00", "Operator tekshirmoqda", "70000", "")]
    table("tolov1.csv", *pays)
    month = lambda m, n: ("--month", m, "--claims", f"ish{n}.csv", "--evidence", f"tolov{n}.csv")  # noqa: E731
    said = run("seller", "timesheet", *month(M1, 1))
    need("2 of 7 works confirmed" in said and "TO PAY           30 000 UZS" in said, "the first month is not 2 works, 30 000")
    for why in ("the evidence has no such order", "the money went back", "the evidence has 50 000 UZS", "this order is on the list twice", "a status the deal does not name", "Operator tekshirmoqda", "columns not read: Mijoz, Telefon"):
        need(why in said, f"not said: {why}")
    # what the rules cannot settle a person answers; missing money nobody can bring back
    run("buyer", "timesheet", "decide", "--month", M1, "--order", "A-6", "--result", "confirmed", "--by", "Do'kon egasi", "--note", "kabinetda ko'rdim")
    run("seller", "timesheet", "decide", "--month", M1, "--order", "A-2", "--result", "confirmed", "--by", "Sotuvchi", "--note", "to'lagan edi")
    said = run("seller", "timesheet", *month(M1, 1))
    need("3 of 7 works confirmed" in said and "1 decision(s) changed nothing" in said, "a person's answer was not used as it should be")
    run("seller", "timesheet", "sign", *month(M1, 1))
    need("both signatures" in run("buyer", "timesheet", "sign", *month(M1, 1)), "the first month is not signed by both")
    need("the files give the same count" in run("buyer", "timesheet", "verify", *month(M1, 1)), "the first month does not verify")

    # an invoice for exactly that sum: real money is switched off in Verfy Cloud, a test cash register gets it once
    till = Payme()
    os.environ["PAYME_AUTH"] = "kassa1:" + KEY
    pay = ("timesheet", "pay", "--month", M1, "--provider", "payme")
    need("not switched on yet" in run("seller", *pay, want=3), "an invoice for real money was not refused")
    with mock.patch("verfy.safehttp.request", till), mock.patch("builtins.input", lambda q: "998901112233" if "phone" in q else "ha"):
        need("more than what the timesheet says" in run("seller", *pay, "--test", "--sum", "105 000 UZS", want=1), "the seller's own count was taken for the sheet's")
        run("seller", *pay, "--test")
        need("was sent already" in run("seller", *pay, "--test"), "sent twice")
        run("seller", *pay, "--test", "--check", want=1)
        till.receipts["r1"].update(state=4, pay_time=1794000500000)
        need("PAID" in run("seller", *pay, "--test", "--check"), "a paid invoice is not seen")
    need([r["amount"] for r in till.receipts.values()] == [4500000] and len(till.phones) == 1, "the cash register was not asked for 45 000 so'm once")

    # the second month: money of a work counted before went back, and an old order is claimed again
    table("ish2.csv", head, ("B-1", f"{M2}-02", "100 000", *ali), ("A-1", f"{M2}-03", "450 000", *ali), ("B-2", f"{M2}-04", "100 000", *ali), ("Z-9", f"{M3}-04", "100 000", *ali))
    pays[4] = ("A-5", f"{M1}-20 10:00", "Bekor qilingan", "90000", f"{M2}-15")
    pays += [("B-1", f"{M2}-02 09:00", "To'langan", "100000", ""), ("B-2", f"{M2}-04 09:00", "Bekor qilingan", "100000", f"{M2}-05")]
    table("tolov2.csv", *pays)
    need(f"{M2} comes first" in run("seller", "timesheet", *month(M3, 2), want=1), "a month could be left out")
    said = run("seller", "timesheet", *month(M2, 2))
    need("1 of 3 works confirmed" in said and "went back since  1 x 15 000 UZS" in said and "TO PAY           0 UZS" in said and f"counted in {M1}" in said and "belong to other months" in said and f"A-6 (a person settled it in {M1})" in said, "the second month is not 1 - 1 = 0")
    run("buyer", "timesheet", "sign", *month(M2, 2))  # either side can be first
    run("seller", "timesheet", "sign", *month(M2, 2))

    need(f"{M3} closed more than 31 days ago" in run("seller", "passport", "record", "savdo-boti", "--deal", "deal.json", want=2), "a record without its last month")

    # the third month: more went back than was done, so the rest waits for the next one
    table("ish3.csv", head, ("C-1", f"{M3}-04", "100 000", *ali))
    pays[-2] = ("B-1", f"{M2}-02 09:00", "Bekor qilingan", "100000", f"{M3}-10")
    table("tolov3.csv", *pays)
    said = run("seller", "timesheet", *month(M3, 3), "--last")
    need("0 of 1 works confirmed" in said and "TO PAY           0 UZS" in said and "next month       -15 000 UZS" in said, "what is owed is not carried over")
    run("seller", "timesheet", "sign", *month(M3, 3))
    need("one side only" in run("buyer", "timesheet", "verify", "--month", M3, want=1), "one signature was enough")
    run("buyer", "timesheet", "sign", *month(M3, 3))
    run("buyer", "timesheet", "verify", *month(M3, 3))

    record(vc)

    # the same files, the same file, on any day and on any computer
    kept = {m: Path(f"timesheet-{m}.json").read_bytes() for m in (M1, M2, M3)}
    for m, n in ((M1, 1), (M2, 2), (M3, 3)):
        run("buyer", "timesheet", *month(m, n), "--out", "again.json", *(["--last"] if m == M3 else []))
        need(json.loads(Path("again.json").read_bytes())["core"] == json.loads(kept[m])["core"], f"{m} came out differently")
    # a page with names and numbers in it, though none of them was ever sent
    for lang, words in (("uz", "Tabel"), ("ru", "Табель"), ("en", "Timesheet")):
        run("seller", "timesheet", "page", *month(M1, 1), "--lang", lang)
        page = Path(f"timesheet-{M1}-{lang}.html").read_text("utf-8")
        for x in (words, "Savdo boti", "Payme orqali to&#x27;langan savdo", "Payme kabineti", "A-2"):
            need(x in page, f"the {lang} page does not hold {x}")
        need("[[" not in page and "o_" not in page and "<script" not in page and "Ali" not in page and "998" not in page, f"the {lang} page is not clean")

    # without the network a finished month still verifies; a changed one does not
    with mock.patch("verfy.team._client", side_effect=AssertionError("the network was asked")):
        run("buyer", "timesheet", "verify", "--month", M3)
        bad = json.loads(kept[M1])
        bad["core"]["counts"]["confirmed"] += 1
        Path(f"timesheet-{M1}.json").write_text(json.dumps(bad), "utf-8")
        need("FAILED" in run("buyer", "timesheet", "verify", "--month", M1, want=1), "a changed month verified")
        need("does not hold up" in run("buyer", "timesheet", "verify", "--month", M3, want=1), "a month after a changed one verified")
        Path(f"timesheet-{M1}.json").write_bytes(kept[M1])
        os.remove(f"timesheet-{M2}.json")
        need(f"{M2} comes first" in run("buyer", "timesheet", "verify", "--month", M3, want=1), "a removed month was not missed")
        Path(f"timesheet-{M2}.json").write_bytes(kept[M2])

    # a month that is not over can be counted, and not signed
    shutil.rmtree(HOME / "open", ignore_errors=True)
    (HOME / "open").mkdir()
    os.chdir(HOME / "open")
    run("seller", "timesheet", "deal", "--agent", "Savdo boti", "--customer", "x", "--work", "savdo", "--price", "2 USD", "--sum", "USD", "--evidence-from", "Stripe", "--done", "paid", "--wait-days", "30", "--first", NOW)
    run("buyer", "timesheet", "accept")
    table("ish1.csv", ("order", "day", "amount"), ("1", NOW + "-01", "$10"))
    table("tolov1.csv", ("order", "day", "amount", "status"), ("1", NOW + "-01", "$10", "paid"))
    said = run("seller", "timesheet", *month(NOW, 1))
    need(f"closes on {closes(NOW, 30)}" in said and "the waiting days are not over" in said, "an open month was closed")
    need("count it again after" in run("seller", "timesheet", "sign", *month(NOW, 1), want=1), "an open month was signed")
    need("counted before it closed" in run("seller", "timesheet", *month(next_month(NOW), 1), want=1), "a month was counted on an open one")
    print("E2E OK")


main()
