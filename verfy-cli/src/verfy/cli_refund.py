"""Commands added in 0.84.0: getting the money back for something an agent bought.

    verfy refund keep      what was allowed, what was bought, its price and the shop's return rule, on the day it was bought
    verfy refund start     the three next to each other, and a letter to the shop
    verfy refund sent      a person sent it
    verfy refund check     whether the payment system shows the money back
    verfy refund refused   the shop said no: a page and a signed file for the bank
    verfy refund list      every purchase, its last day and where it stands

Verfy sends nothing to a shop or a bank, and never says that money will come back. It is back when the payment system
says so.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any

from .cli_truth import Stop, _json, _person, _read, _write, show

SOON = 3
CLOUD = " (compared by Verfy Cloud; `verfy team enroll` connects this computer)"
VERDICT = {"outside": "This purchase went beyond what was allowed.", "inside": "This purchase is within what was allowed.", "unclear": "This purchase cannot be judged yet."}
LIMITS = "Whether the money comes back is for the shop and the payment system to decide. Verfy does not know it, and the law where you live may say more than the shop's rule."


def _cloud(op: str, body: dict) -> dict:
    from ._util import verfy_home
    from .team import _client
    return _client(verfy_home()).call("POST", "/api/v1/refund/" + op, body)


def _recorder(of: str) -> Any:
    """The ledger the purchase stands in: this computer's, or that of an agent with a key of its own (`verfy agent
    create`). The steps after it are signed into the same one, so one key answers for the whole case."""
    from ._util import verfy_home
    from .recorder import Recorder
    home = verfy_home()
    mark = f'"id":"{of}"'.encode()
    for folder in (home, *sorted((home / "agents").glob("*"))):
        ledger = folder / "ledger.jsonl"
        if (folder / "key.json").exists() and ledger.exists() and mark in ledger.read_bytes():
            return Recorder("verfy-refund", home=home, key=None if folder == home else folder / "key.json")
    raise Stop(f"there is no receipt {of} on this computer", 1)


def _owner() -> bytes | None:
    from ._util import verfy_home
    from .receipts import Key
    kp = verfy_home() / "key.json"
    return Key.load(kp).public if kp.exists() else None


def _today() -> str:
    return date.today().isoformat()


def _sum(text: str, currency: str) -> str:
    whole, _, rest = text.partition(".")
    return f"{int(whole):,}".replace(",", " ") + (f".{rest}" if rest.strip("0") else "") + " " + currency


def _back(minor: int, currency: str) -> str:
    from .money import Money
    return _sum(Money(minor, currency.lower()).to_major(), currency)


def _money_arg(text: str, what: str) -> tuple[str, str]:
    from .refund import minor
    m = re.fullmatch(r"\s*(\d[\d ]*(?:\.\d+)?)\s*([A-Za-z]{3})\s*", text or "")
    if not m:
        raise Stop(f'{what} is a sum with its currency, such as "650000 UZS"')
    amount, cur = m[1].replace(" ", ""), m[2].upper()
    minor(amount, cur)
    return amount, cur


def _day_arg(text: str | None, what: str) -> str | None:
    from .refund import day
    if text is not None and not day(text):
        raise Stop(f"{what} is a day such as 2027-01-05")
    return text


def _item(text: str, priced: bool) -> list:
    parts = [x.strip() for x in text.split("|")]
    if not 1 <= len(parts) <= (3 if priced else 2) or not parts[0] or (len(parts) > 1 and parts[1] and not parts[1].isdigit()):
        raise Stop('an item is "NAME", "NAME | HOW MANY"' + (' or "NAME | HOW MANY | PRICE OF ONE"' if priced else ""))
    n = int(parts[1]) if len(parts) > 1 and parts[1] else 1
    return [parts[0], n, (parts[2].replace(" ", "") if len(parts) > 2 and parts[2] else None)] if priced else [parts[0], n]


def _rule(args) -> dict | None:
    given = [args.rule_quote, args.rule_source, args.rule_read]
    if args.return_days is None and not args.no_returns:
        if any(given):
            raise Stop("say what the rule allows: --return-days N, or --no-returns")
        return None
    if not all(given):
        raise Stop("a shop's rule needs its own words, its address and the day it was read: --rule-quote, --rule-source, --rule-read")
    return {"days": None if args.no_returns else args.return_days, "from": args.return_from, "quote": args.rule_quote.strip(), "source": args.rule_source.strip(), "read": _day_arg(args.rule_read, "--rule-read")}


# ---------------------------------------------------------------- the paper of a purchase

def cmd_keep(args) -> int:
    from . import refund
    rec = _recorder(_of(args.of))
    if args.file:
        doc = _json(args.file)
        if not isinstance(doc, dict):
            raise Stop(f"{args.file} is not a purchase")
        doc = {**doc, "v": refund.PURCHASE, "salt": refund.new_purchase({"items": []}, {}, None)["salt"]}
    else:
        lost = [n for n, v in (("--shop", args.shop), ("--order", args.order), ("--item", args.item), ("--total", args.total)) if not v]
        if lost:
            raise Stop(f"name what was bought: {', '.join(lost)}")
        total, cur = _money_arg(args.total, "--total")
        if args.mandate:
            if args.max or args.allow_item or args.allow_shop or args.until or args.task:
                raise Stop("a signed mandate says what was allowed; leave out --max, --allow-item, --allow-shop, --until and --task")
            mandate = _json(args.mandate)
            allowed = refund.mandate_terms(mandate)
        else:
            mandate = None
            most = _money_arg(args.max, "--max") if args.max else (None, None)
            allowed = {"task": args.task, "items": [_item(i, False) for i in args.allow_item or []], "max": most[0], "currency": most[1], "shops": args.allow_shop or [], "until": _day_arg(args.until, "--until")}
        pay = None
        if args.payment:
            system, _, ref = args.payment.partition(":")
            pay = {"system": system.strip().lower(), "id": ref.strip() or None}
        paid = _day_arg(args.paid, "--paid") or refund.local_day(rec._find(args.of)["issued_at"])
        doc = refund.new_purchase(allowed, {"shop": args.shop, "order": args.order, "items": [_item(i, True) for i in args.item], "total": total, "currency": cur, "paid": paid, "payment": pay}, _rule(args), mandate)
    r = refund.keep(rec, args.of, doc)
    print(f"Written down for {args.of}; its hash is in {r['id']}, so it stays as it is.")
    _print_paper(doc)
    if doc["returns"] is None:
        print("The shop's return rule is not in it. Find it and give it to `verfy refund start` (--return-days, --rule-quote, --rule-source, --rule-read).")
    _print_deadline(doc, None, None)
    return 0


def _print_paper(p: dict) -> None:
    a, b = p["allowed"], p["bought"]
    limits = [f"at most {_sum(a['max'], a['currency'])}" if a["max"] else "", "only " + ", ".join(f"{show(n, 80)}{f' x{k}' if k > 1 else ''}" for n, k in a["items"]) if a["items"] else "",
              "from " + ", ".join(show(s, 60) for s in a["shops"]) if a["shops"] else "", f"until {a['until']}" if a["until"] else ""]
    print(f"  allowed  {'; '.join(x for x in limits if x) or 'no limit was written down'}" + (f"  ({show(a['task'], 120)})" if a["task"] else ""))
    print("  bought   " + ", ".join(f"{show(n, 80)}{f' x{k}' if k > 1 else ''}" for n, k, _c in b["items"]) + f" for {_sum(b['total'], b['currency'])}, {show(b['shop'], 60)}, order {show(b['order'], 60)}, paid {b['paid']}")


def _left(last: str, today: str) -> int:
    return (date.fromisoformat(last) - date.fromisoformat(today)).days


def _print_deadline(p: dict, delivered: str | None, returns: dict | None) -> None:
    from .refund import last_day
    rule, last = returns or p["returns"], last_day(p, delivered, returns)
    if rule is None:
        return
    if rule["days"] is None:
        print("  RETURNS  the shop's rule allows none.")
    elif last is None:
        print(f"  RETURNS  {rule['days']} days from delivery; give the day with --delivered.")
    else:
        n = _left(last, _today())
        print(f"  RETURNS  until {last}: " + (f"PASSED {-n} day(s) ago; the shop may refuse for that alone." if n < 0 else "TODAY is the last day." if n == 0 else f"{n} day(s) left" + (", hurry." if n <= SOON else ".")))


def _paper(home: Path, of: str) -> dict:
    path = home / "purchases" / f"{of}.json"
    if not path.exists():
        raise Stop(f"nothing is written down about {of}: what was allowed, what was bought and its price. Do it with: verfy refund keep --of {of} --shop ... --order ... --item ... --total ...", 1)
    got = _json(path)
    if not isinstance(got, dict) or got.get("of") != of or not isinstance(got.get("purchase"), dict):
        raise Stop(f"{path} is not what `verfy refund keep` wrote", 1)
    return got


# ---------------------------------------------------------------- cases

def _case_path(home: Path, of: str) -> Path:
    return home / "refunds" / f"{of}.json"


def _of(text: str | None) -> str:
    if not re.fullmatch(r"rcpt_[A-Za-z0-9]{1,64}", text or ""):
        raise Stop("name the purchase by its receipt: rcpt_...")
    return text


def _receipts(rec: Any) -> list[dict]:
    from .receipts import read_ledger
    return [r for r in read_ledger(rec.ledger_path) if isinstance(r, dict) and r.get("kid") == rec.key.kid]


def _load(rec: Any, of: str) -> dict:
    from . import refund
    path = _case_path(rec.home, of)
    if not path.exists():
        raise Stop(f"no return was started for {of}: verfy refund start --of {of}", 1)
    case = _json(path)
    bad = refund.case_problems(case, _receipts(rec), rec.key.public, _owner())
    if bad:
        raise Stop(f"{path} does not hold up: {'; '.join(bad)}", 1)
    return case


def _step(rec: Any, case: dict, what: str, on: str | None = None, **facts: Any) -> dict:
    """One more step, with its receipt. The file is written after the receipt: without it the step did not happen."""
    from . import refund
    from .fileio import FileLock
    path = _case_path(rec.home, case["of"])
    with FileLock(path):
        now = _json(path)
        if now != case:
            raise Stop("the case changed in the meantime; run this again", 1)
        e = refund.new_event(what, on or _today(), **facts)
        bad = refund.event_problems(e)
        if bad:
            raise Stop(bad[0])
        r = refund.note(rec, "refund_" + what, case["of"], e)
        case["events"].append({"event": e, "receipt": r["id"]})
        _write(path, case)
    return e


def _fill(text: str, case: dict, *, page: bool = False) -> str:
    """The words that never left this computer, put in the places the Cloud marked."""
    from .refund import names
    p, s = case["purchase"], case["start"]
    rule = s["returns"] or p["returns"] or {}
    words = {**names(p), "order": p["bought"]["order"], "shop": p["bought"]["shop"], "quote": rule.get("quote", ""), "source": rule.get("source", ""), "said": s["said"] or "", "letter": s["letter"] or ""}
    words.update({f"why:{x['receipt']}": x["event"]["why"] for x in case["events"] if x["event"]["what"] == "refused"})

    def put(m: re.Match) -> str:
        if m[1] not in words:
            raise Stop("Verfy Cloud's answer names something this purchase does not have", 1)
        w = show(words[m[1]], 20_000)
        return html.escape(w) if page else w
    return re.sub(r"\[\[([a-z]+(?::rcpt_[A-Za-z0-9]+)?|n_[0-9a-f]{32})\]\]", put, text)


def _yes(question: str) -> bool | None:
    """A person's yes or no; None for anything else."""
    got = input(question + " (yes/no, Enter if you do not know) ").strip().casefold()
    return True if got in ("yes", "y", "ha", "да") else False if got in ("no", "n", "yo'q", "yoq", "нет") else None


def cmd_start(args) -> int:
    from . import refund
    of = _of(args.of)
    rec, owner = _recorder(of), _owner()
    kept = _paper(rec.home, of)
    p = kept["purchase"]
    path = _case_path(rec.home, of)
    if path.exists() and _load(rec, of)["events"]:
        raise Stop(f"the return of {of} is under way: verfy refund show {of}", 1)
    delivered, returns, today = _day_arg(args.delivered, "--delivered"), _rule(args), _today()
    if returns and p["returns"]:
        raise Stop("the shop's rule is written down with the purchase already")
    bad = refund._rule_problems(returns)
    if bad:
        raise Stop("; ".join(bad))
    said = (args.wrong or "").strip() or None
    if said and not refund._line(said, 1000):
        raise Stop("--wrong is one line of at most 1000 characters")
    person = sys.stdin.isatty() and sys.stdout.isatty()
    print(f"{of}")
    _print_paper(p)
    sure, by = refund.by_mandate(p, owner, rec.key.kid), "mandate"
    if not sure:
        by = "person" if person and any(p["allowed"][k] for k in ("items", "max", "shops", "until")) and _yes("Are these the limits you gave?") else None
        sure = by is not None
    same: dict[str, bool] = {}

    def ask() -> dict:
        return _cloud("compare", refund.request(p, today=today, lang=args.lang, sure=sure, same=same, delivered=delivered, returns=returns, said=bool(said)))
    got = ask()
    words = refund.names(p)
    for f in [f for f in got["findings"] if f["code"] == "item_unknown"] if person else []:
        a = _yes(f"You allowed: {', '.join(show(i[0], 80) for i in p['allowed']['items'])}. Is \"{show(words[f['item']], 80)}\" one of these?")
        if a is not None:
            same[f["item"]] = a
    if same:
        got = ask()
    start = {"day": today, "lang": args.lang, "sure": sure, "sure_by": by, "same": same, "delivered": delivered, "returns": returns, "said": said, "verdict": got["verdict"], "findings": got["findings"], "deadline": got["deadline"], "letter": None, "nonce": refund.new_event("sent", today)["nonce"]}
    case = {"v": refund.CASE, "of": of, "kept": kept["receipt"], "purchase": p, "start": start, "receipt": None, "events": []}
    if got["letter"] is not None:
        start["letter"] = _fill(got["letter"], case)
    if refund.purchase_problems(p):
        raise Stop("the paper of this purchase does not hold up", 1)
    case["receipt"] = refund.note(rec, "refund_start", of, start)["id"]
    bad = refund.case_problems(case, _receipts(rec), rec.key.public, _owner())
    if bad:  # the paper was changed after it was written down
        raise Stop(f"this purchase does not hold up: {'; '.join(bad)}", 1)
    _write(path, case)
    print(f"  {VERDICT[start['verdict']]}")
    for f in start["findings"]:
        print("    - " + _finding(f, p, words))
    _print_deadline(p, delivered, returns)
    if (returns or p["returns"]) is None:
        print("  RETURNS  the shop's rule is not written down. Find it on the shop's own page before you write.")
    if start["letter"] is None:
        print("  No letter: " + ("answer the open questions first (run this at a terminal), or say what is wrong with --wrong." if start["verdict"] == "unclear" else "nothing here went beyond what you allowed. If something else is wrong with it, say so with --wrong."))
        return 1
    out = _write(args.out or f"refund-{of[5:]}.txt", start["letter"])
    print(f"  Letter: {out}")
    print(f"Read it, add your name and send it yourself; Verfy sends nothing. Then: verfy refund sent {of} --how \"email\"")
    print(LIMITS)
    return 0


def _finding(f: dict, p: dict, words: dict[str, str]) -> str:
    a, b = p["allowed"], p["bought"]
    item = show(words.get(f.get("item", ""), "?"), 80)
    return {
        "over_max": lambda: f"it cost {_sum(b['total'], b['currency'])}, over the limit of {_sum(a['max'], a['currency'])}", "other_shop": lambda: f"{show(b['shop'], 60)} is not a shop you allowed",
        "too_late": lambda: f"it was paid on {b['paid']}, after the permission ended on {a['until']}", "other_item": lambda: f"\"{item}\" was not allowed", "too_many": lambda: f"\"{item}\": {f.get('count')} bought, {f.get('allowed')} allowed",
        "other_currency": lambda: f"the limit is in {a['currency']} and the price in {b['currency']}: a person compares them", "item_unknown": lambda: f"\"{item}\" is not on the list in these words: a person says whether it is one of them",
        "shop_unknown": lambda: "the shop is not known", "not_sure": lambda: "no signed mandate, and nobody at a terminal said that these are the limits given", "no_limits": lambda: "no limit was written down, so there is nothing to compare with",
        "extra_charge": lambda: f"{_back(f.get('minor', 0), b['currency'])} more than the items themselves: delivery, a fee, or something not listed", "rule_read_later": lambda: "the shop's rule was read after the purchase; it may have been another one that day",
    }.get(f["code"], lambda: show(f["code"], 40))()


def cmd_sent(args) -> int:
    _person("verfy refund sent")
    rec = _recorder(_of(args.of))
    case = _load(rec, args.of)
    if case["start"]["letter"] is None:
        raise Stop("there is no letter in this case yet: verfy refund start --of " + case["of"], 1)
    on = _day_arg(args.on, "--on")
    if on and not case["purchase"]["bought"]["paid"] <= on <= _today():
        raise Stop("--on is a day between the purchase and today")
    _step(rec, case, "sent", on, how=(args.how or "").strip()[:200])
    print(f"Written down: the letter went out on {on or _today()}. When the shop answers no: verfy refund refused {case['of']} --why \"its words\"")
    print(f"Whether the money is back, ask the payment system: verfy refund check {case['of']} --statement FILE (or --payme, --stripe)")
    return 0


def _used(rec: Any, of: str, by: str, ref: str) -> str | None:
    """Another purchase this same money already stands for."""
    for f in sorted((rec.home / "refunds").glob("rcpt_*.json")):
        if f.stem != of:
            case = _json(f)
            for x in case.get("events") or []:
                e = x.get("event") or {}
                if e.get("what") == "checked" and e.get("by") == by and e.get("ref") == ref and e.get("money") in ("returned", "part"):
                    return f.stem
    return None


def cmd_check(args) -> int:
    from . import outcome, refund
    rec = _recorder(_of(args.of))
    case = _load(rec, args.of)
    p, b = case["purchase"], case["purchase"]["bought"]
    ways = [w for w in ("payme", "stripe", "statement") if getattr(args, w)]
    if len(ways) != 1:
        raise Stop("name who says it: --payme RECEIPT or --stripe ch_... with the shop's own key, or --statement FILE, a table from your bank or wallet")
    way = ways[0]
    if way == "statement":
        _person("verfy refund check --statement")  # a table is a file an agent can write
        rows, last = refund.statement(_read(args.statement), p, columns=dict(_columns(args)))
        got, ref = {"money": "not_back", "back": 0, "why": f"the table goes to {last} and has no such money"}, f"until {last}"
        for r in rows:
            line = f"{r['day']} {_back(r['minor'], b['currency'])} {show(r['text'], 200)}"
            if _yes(f"  {line}\nIs this the money for order {show(b['order'], 60)}?"):
                whole = r["minor"] >= refund.minor(b["total"], b["currency"])
                got, ref = {"money": "returned" if whole else "part", "back": r["minor"], "why": "a person found it in the table: " + line}, line
                break
    else:
        ref = getattr(args, way)
        pay = b["payment"]
        if pay and pay["id"] and (pay["system"], pay["id"]) != (way, ref):
            raise Stop(f"this purchase was paid with {pay['system']} {show(pay['id'], 80)}, not with {way} {show(ref, 80)}", 1)
        options = {"auth_env": args.auth_env or ("PAYME_AUTH" if way == "payme" else "STRIPE_KEY"), **({"test": True} if way == "payme" and args.test else {})}
        got = refund.money(p, (outcome.payme_row if way == "payme" else outcome.stripe_row)(ref, **options))
    if got["money"] in ("returned", "part") and (other := _used(rec, case["of"], way, ref)):
        got = {"money": "unclear", "back": None, "why": f"this money already stands for {other}"}
    if args.test:
        print(f"TEST  {_state_line(got, b)}: {show(got['why'], 400)}. A test cash register moves no money, so nothing was written down.")
        return 0 if got["money"] == "returned" else 1
    _step(rec, case, "checked", by=way, ref=ref[:500], money=got["money"], back=got["back"], why=got["why"][:500])
    print(f"{_state_line(got, b)}: {show(got['why'], 400)}.")
    return 0 if got["money"] == "returned" else 1


def _state_line(e: dict, b: dict) -> str:
    return {"returned": f"RETURNED {_sum(b['total'], b['currency'])}", "part": f"A PART IS BACK, {_back(e['back'] or 0, b['currency'])} of {_sum(b['total'], b['currency'])}", "not_back": "NOT BACK", "unclear": "NOT KNOWN"}[e["money"]]


def _columns(args) -> list[tuple[str, str]]:
    out = []
    for x in args.columns or []:
        k, _, v = x.partition("=")
        if k not in ("day", "in") or not v.strip():
            raise Stop("--columns is day=NAME or in=NAME")
        out.append((k, v.strip()))
    return out


def cmd_refused(args) -> int:
    from .refund import _line
    _person("verfy refund refused")
    rec = _recorder(_of(args.of))
    case = _load(rec, args.of)
    if not any(x["event"]["what"] == "sent" for x in case["events"]):
        raise Stop(f"nothing was sent to the shop yet: verfy refund sent {case['of']}", 1)
    why = (args.why or "").strip()
    if not _line(why, 1000):
        raise Stop("--why is what the shop answered, in one line")
    on = _day_arg(args.on, "--on")
    if on and not case["start"]["day"] <= on <= _today():
        raise Stop("--on is a day between the letter and today")
    _step(rec, case, "refused", on, why=why)
    print("Written down: the shop refused.")
    return _evidence(rec, case, args)


def cmd_evidence(args) -> int:
    rec = _recorder(_of(args.of))
    case = _load(rec, args.of)
    if not any(x["event"]["what"] == "sent" for x in case["events"]):
        raise Stop(f"ask the shop first; a bank looks at that. verfy refund sent {case['of']}", 1)
    return _evidence(rec, case, args)


def _evidence(rec: Any, case: dict, args) -> int:
    """A page a bank's clerk reads, and the signed file behind it (``verfy claim``)."""
    from . import claim, dispute, refund
    receipts = _receipts(rec)
    by_id = {r["id"]: r for r in receipts}
    p, s, words = case["purchase"], case["start"], refund.names(case["purchase"])
    about = refund.request(p, today=s["day"], lang=args.lang or s["lang"], sure=s["sure"], same=s["same"], delivered=s["delivered"], returns=s["returns"], said=bool(s["said"]))
    events = []
    for x in case["events"]:
        e = x["event"]
        if e["what"] != "closed":
            events.append({"what": e["what"], "day": e["day"], "receipt": x["receipt"], **({"by": e["by"], "money": e["money"], "back_minor": e["back"]} if e["what"] == "checked" else {})})
    page = _fill(_cloud("page", {"about": about, "purchase": case["of"], "kept": {"receipt": case["kept"], "day": refund.local_day(by_id[case["kept"]]["issued_at"])}, "events": events})["html"], case, page=True)
    wrong = [_finding(f, p, words) for f in s["findings"] if f["result"] == "outside"] if s["verdict"] == "outside" else []
    text = f"Purchase {show(p['bought']['order'], 60)} from {show(p['bought']['shop'], 60)}: " + "; ".join([*wrong, *([show(s["said"], 500)] if s["said"] else [])]) + "."
    used = {case["kept"], case["receipt"], *(x["receipt"] for x in case["events"])}
    signed = claim.build(dispute.open_dispute(receipts, by_id[case["of"]]["seq"], text, rec.key), receipts, rec.key, refund={**case, "receipts": [r for r in receipts if r["id"] in used]})
    folder = Path(args.out or f"refund-{case['of'][5:]}")
    folder.mkdir(parents=True, exist_ok=True)
    _write(folder / "evidence.html", page)
    _write(folder / "claim.json", signed)
    print(f"For the bank: {folder / 'evidence.html'} to read or print, {folder / 'claim.json'} to check (verfy claim verify). They hold the order and your words; Verfy sent them to nobody.")
    if refund.state(case)[1] is None:
        print(f"Nobody has asked the payment system yet, and the page says so: verfy refund check {case['of']}, then verfy refund evidence {case['of']}")
    print("The bank decides. Ask it how long it accepts a dispute about a card payment: that time runs from the payment or the delivery.")
    return 0


def cmd_close(args) -> int:
    _person("verfy refund close")
    rec = _recorder(_of(args.of))
    case = _load(rec, args.of)
    why = (args.why or "").strip()
    if not why:
        raise Stop("--why says why you stop watching it")
    _step(rec, case, "closed", why=why)
    print("Closed. It is not on the list of open returns any more; what the payment system said stays as it was.")
    return 0


STATE = {"compared": "compared, no letter", "ready": "the letter waits for you to send it", "sent": "sent, no answer yet", "refused": "the shop refused", "closed": "closed by you", "returned": "the money is back"}


def _about(case: dict) -> str:
    from .refund import state
    where, checked = state(case)
    b = case["purchase"]["bought"]
    if where == "returned":
        return f"the money is back: {_sum(b['total'], b['currency'])} ({'a person found it in a statement' if checked['by'] == 'statement' else checked['by'].capitalize() + ' says so'}, {checked['day']})"
    return STATE[where] + (f"; {_state_line(checked, b).lower()} on {checked['day']}" if checked else "; nobody has asked the payment system")


def cmd_list(args) -> int:
    from . import refund
    from ._util import verfy_home
    home, found = verfy_home(), []
    for f in sorted((home / "purchases").glob("rcpt_*.json")):
        kept = _paper(home, f.stem)
        p = kept["purchase"]
        if refund.purchase_problems(p):
            raise Stop(f"{f} does not hold up", 1)
        case = _load(_recorder(f.stem), f.stem) if _case_path(home, f.stem).exists() else None
        s = case["start"] if case else {"delivered": None, "returns": None}
        last = refund.last_day(p, s["delivered"], s["returns"])
        where = refund.state(case)[0] if case else "kept"
        found.append({"of": f.stem, "shop": p["bought"]["shop"], "order": p["bought"]["order"], "total": p["bought"]["total"], "currency": p["bought"]["currency"], "paid": p["bought"]["paid"], "last_day": last, "days_left": None if last is None else _left(last, _today()), "state": where, "about": _about(case) if case else "nothing asked"})
    if args.json:
        print(json.dumps(found, indent=2, ensure_ascii=False))
        return 0
    if not found:
        print("No purchase is written down here. An agent does it with Recorder.record_purchase, you with: verfy refund keep")
    for x in sorted(found, key=lambda x: (x["last_day"] or "9999", x["of"])):
        n, live = x["days_left"], x["state"] in ("kept", "compared", "ready")
        when = "no last day known" if n is None else f"last day {x['last_day']}" + ((", PASSED" if n < 0 else ", TODAY" if n == 0 else f", {n} day(s) left" + (" !" if n <= SOON else "")) if live else "")
        print(f"{x['of']}  {show(x['shop'], 40)} {show(x['order'], 40)}, {_sum(x['total'], x['currency'])}, paid {x['paid']}; {when}; {x['about']}")
    return 0


def cmd_show(args) -> int:
    rec = _recorder(_of(args.of))
    case = _load(rec, args.of)
    if args.json:
        print(json.dumps(case, indent=2, ensure_ascii=False))
        return 0
    s, p = case["start"], case["purchase"]
    from .refund import names
    print(f"{case['of']}: {_about(case)}")
    _print_paper(p)
    print(f"  {VERDICT[s['verdict']]}")
    for f in s["findings"]:
        print("    - " + _finding(f, p, names(p)))
    _print_deadline(p, s["delivered"], s["returns"])
    for x in case["events"]:
        e = x["event"]
        print(f"  {e['day']}  {e['what']}" + (f" ({show(e['how'], 60)})" if e.get("how") else "") + (f": {_state_line(e, p['bought'])}" if e["what"] == "checked" else "") + (f": {show(e['why'], 300)}" if e.get("why") else "") + f"  {x['receipt']}")
    return 0


# ---------------------------------------------------------------- the parser

def _wrap(fn, what: str):
    def run(args) -> int:
        from .recorder import RecordError
        from .team import TeamError
        name = f"verfy refund {what}"
        try:
            return fn(args)
        except Stop as e:
            print(f"{name}: {e}", file=sys.stderr)
            return e.code
        except TeamError as e:
            print(f"{name}: {e}" + (CLOUD if "not enrolled" in str(e) else ""), file=sys.stderr)
            return 3
        except (RecordError, ValueError, OSError) as e:
            print(f"{name}: {e}", file=sys.stderr)
            return 1
        except (KeyboardInterrupt, EOFError):
            print("", file=sys.stderr)
            return 130
    return run


def register(sub) -> None:
    p = sub.add_parser("refund", help="0.84.0: an agent bought the wrong thing: what was allowed next to what was bought, a letter to the shop, and the money watched until it is back", description=__doc__.split("\n", 2)[2], formatter_class=argparse.RawDescriptionHelpFormatter)
    t = p.add_subparsers(dest="refund_cmd", metavar="subcommand", required=True)

    def rule(x: argparse.ArgumentParser) -> None:
        x.add_argument("--return-days", type=int, metavar="N", help="the shop's rule: how many days a return is taken")
        x.add_argument("--no-returns", action="store_true", help="the shop's rule: no returns")
        x.add_argument("--return-from", choices=("delivery", "payment"), default="delivery", help="what the days count from (default: delivery)")
        x.add_argument("--rule-quote", metavar="TEXT", help="the rule in the shop's own words")
        x.add_argument("--rule-source", metavar="URL", help="where it stands")
        x.add_argument("--rule-read", metavar="DAY", help="the day it was read there, such as 2027-01-05")

    k = t.add_parser("keep", help="write down a purchase: what was allowed, what was bought, its price, the return rule")
    k.add_argument("file", nargs="?", help=f"the whole paper as JSON (verfy.purchase/1), in place of the options")
    k.add_argument("--of", required=True, metavar="rcpt_...", help="the receipt of the purchase")
    k.add_argument("--shop")
    k.add_argument("--order", help="the shop's order number")
    k.add_argument("--item", action="append", metavar='"NAME | HOW MANY | PRICE"', help="what was bought (can be given again)")
    k.add_argument("--total", metavar='"650000 UZS"', help="what was paid in all")
    k.add_argument("--paid", metavar="DAY", help="default: the day of the receipt")
    k.add_argument("--payment", metavar="SYSTEM:ID", help="payme, stripe, click, card or other, and the payment's id there")
    k.add_argument("--mandate", metavar="FILE", help="what was allowed, as you signed it with `verfy mandate issue`")
    k.add_argument("--task", help="or in words: what the agent was to buy")
    k.add_argument("--max", metavar='"600000 UZS"', help="the most it was allowed to pay")
    k.add_argument("--allow-item", action="append", metavar='"NAME | HOW MANY"', help="what it was allowed to buy (can be given again)")
    k.add_argument("--allow-shop", action="append", metavar="SHOP", help="where (can be given again)")
    k.add_argument("--until", metavar="DAY", help="the last day it was allowed")
    rule(k)
    k.set_defaults(fn=_wrap(cmd_keep, "keep"))

    s = t.add_parser("start", help="compare, and write the letter a person sends")
    s.add_argument("--of", required=True, metavar="rcpt_...", help="the receipt of the purchase")
    s.add_argument("--delivered", metavar="DAY", help="when it was delivered, if the shop's days count from that")
    s.add_argument("--wrong", metavar="TEXT", help="something else that is wrong with it, in your own words (broken, another size)")
    s.add_argument("--lang", choices=("uz", "ru", "en"), default="uz", help="the letter's language (default: uz)")
    s.add_argument("--out", metavar="FILE", help="default: refund-ID.txt")
    rule(s)
    s.set_defaults(fn=_wrap(cmd_start, "start"))

    n = t.add_parser("sent", help="you sent the letter (only a person)")
    n.add_argument("of", metavar="rcpt_...")
    n.add_argument("--how", help="email, chat, in the shop")
    n.add_argument("--on", metavar="DAY", help="default: today")
    n.set_defaults(fn=_wrap(cmd_sent, "sent"))

    c = t.add_parser("check", help="ask the payment system whether the money is back")
    c.add_argument("of", metavar="rcpt_...")
    c.add_argument("--statement", metavar="FILE", help="a CSV from your bank or wallet; a person says which row it is")
    c.add_argument("--columns", action="append", metavar="day=NAME", help="when a column has a name of its own: day=, in= (money that came in)")
    c.add_argument("--payme", metavar="RECEIPT", help="ask Payme (the cash register's own key in PAYME_AUTH)")
    c.add_argument("--stripe", metavar="ch_...", help="ask Stripe (the account's own key in STRIPE_KEY)")
    c.add_argument("--auth-env", metavar="NAME", help="another environment variable that holds the key")
    c.add_argument("--test", action="store_true", help="payme: the test cash register; nothing is written down")
    c.set_defaults(fn=_wrap(cmd_check, "check"))

    r = t.add_parser("refused", help="the shop said no: write down its words and make the bank's page (only a person)")
    r.add_argument("of", metavar="rcpt_...")
    r.add_argument("--why", metavar="TEXT", help="the shop's answer, in its words")
    r.add_argument("--on", metavar="DAY", help="default: today")
    e = t.add_parser("evidence", help="the bank's page and the signed file again, with what is known now")
    e.add_argument("of", metavar="rcpt_...")
    for x in (r, e):
        x.add_argument("--lang", choices=("uz", "ru", "en"), help="the page's language (default: the letter's)")
        x.add_argument("--out", metavar="FOLDER", help="default: refund-ID")
    r.set_defaults(fn=_wrap(cmd_refused, "refused"))
    e.set_defaults(fn=_wrap(cmd_evidence, "evidence"))

    d = t.add_parser("close", help="stop watching it (only a person)")
    d.add_argument("of", metavar="rcpt_...")
    d.add_argument("--why", metavar="TEXT")
    d.set_defaults(fn=_wrap(cmd_close, "close"))

    w = t.add_parser("list", help="every purchase, its last day and where it stands")
    w.add_argument("--json", action="store_true")
    w.set_defaults(fn=_wrap(cmd_list, "list"))
    h = t.add_parser("show", help="one return, step by step")
    h.add_argument("of", metavar="rcpt_...")
    h.add_argument("--json", action="store_true")
    h.set_defaults(fn=_wrap(cmd_show, "show"))
