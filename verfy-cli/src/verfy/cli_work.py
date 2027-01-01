"""Commands added in 0.84.0: how many works an agent really did, and what is due for them.

    verfy timesheet deal | accept            what one work costs and what counts as done, signed by both sides
    verfy timesheet evidence payme | stripe  what the payment system itself says about each claimed work
    verfy timesheet                          the month counted from both lists
    verfy timesheet decide                   a person's answer where the rules have none
    verfy timesheet sign | verify | page     one number both sides sign, checked again, and a page to read
    verfy timesheet pay                      an invoice for exactly that number, from the seller's own cash register

The tables stay on this computer. Verfy Cloud gets hashed order numbers, days and sums, answers with the count and keeps
nothing of it.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .cli_truth import Stop, _json, _new, _person, _read, _write, show

WHY = {
    "ok": "the money is there and the waiting days are over", "no_evidence": "the evidence has no such order", "still_time": "the waiting days are not over",
    "waiting": "the money has not come yet", "went_back": "the money went back", "twice": "this order is on the list twice", "counted_before": "counted in {since}",
    "same_proof": "this payment already stands for another work", "sum": "the evidence has {saw}", "part_back": "part of the money went back",
    "status": "the evidence has a status the deal does not name", "row": "the row could not be read", "currency": "the sum is in another currency",
    "before_deal": "paid before the deal began", "disputed": "one side does not agree", "person": "a person decided",
}
TITLE = {"confirmed": "confirmed", "not_found": "not found", "refunded": "refunded", "duplicate": "repeated", "wrong_amount": "another sum", "pending": "waiting", "unclear": "a person looks"}


def _cloud(op: str, body: dict) -> dict:
    from ._util import verfy_home
    from .team import _client
    return _client(verfy_home()).call("POST", "/api/v1/timesheet/" + op, body)


def _recorder() -> Any:
    from ._util import verfy_home
    from .recorder import Recorder
    return Recorder("verfy-timesheet", home=verfy_home())


def _sum(minor: int, currency: str) -> str:
    from .money import Money
    whole, _, rest = Money(minor, currency.lower()).to_major().partition(".")
    sign, digits = ("-", whole[1:]) if whole.startswith("-") else ("", whole)
    return f"{sign}{int(digits):,}".replace(",", " ") + (f".{rest}" if rest.strip("0") else "") + f" {currency.upper()}"


def _deal(args, *, signed: bool = True) -> dict:
    from . import timesheet
    return timesheet.read_deal(_json(args.deal, "Make one with: verfy timesheet deal"), signed=signed)


def _month(args) -> str:
    from . import timesheet
    if not timesheet.MONTH.fullmatch(args.month or ""):
        raise Stop("name the month: --month 2026-12")
    return args.month


def _sheet_file(args, month: str) -> Path:
    return Path(args.deal).resolve().parent / f"timesheet-{month}.json"


def _load(path: Path, deal: dict) -> dict:
    from . import timesheet
    doc = _json(path)
    bad = timesheet.problems(doc, deal)
    if bad:
        raise Stop(f"{path} does not hold up: {'; '.join(bad)}", 1)
    return doc


def _before(args, deal: dict, month: str) -> list[dict]:
    """The sheets of the months before, from the first one on. A month is never skipped: a refund and a repeated order
    show only next to the months they belong to."""
    from . import timesheet
    out, m = [], deal["terms"]["from"]
    while m < month:
        path = _sheet_file(args, m)
        if not path.exists():
            raise Stop(f"{m} comes first, and {path.name} is not next to the deal. Count it: verfy timesheet --month {m}", 1)
        s = _load(path, deal)
        if not s["final"]:
            raise Stop(f"{m} was counted before it closed ({s['core']['closes']}). Count it again first: verfy timesheet --month {m}", 1)
        out.append(s)
        m = timesheet.next_month(m)
    bad = timesheet.chain_problems([s["core"] for s in out], deal["terms"]["from"])
    if bad:
        raise Stop(f"the months before do not follow each other: {bad[0]}", 1)
    return out


def finished(deal_file: str) -> tuple[dict, list[dict]]:
    """A deal and its months for a work record. The newest months may still wait for a signature; the record says until
    when they may."""
    from . import timesheet
    deal = timesheet.read_deal(_json(deal_file))
    out, m, folder = [], deal["terms"]["from"], Path(deal_file).resolve().parent
    while (path := folder / f"timesheet-{m}.json").exists():
        out.append(_load(path, deal))
        m = timesheet.next_month(m)
    while out and len(timesheet.signed_by(out[-1])[0]) < 2:
        out.pop()
    return deal, out


def _columns(args, what: str) -> dict[str, str]:
    out = {}
    for x in args.columns or []:
        m = re.fullmatch(r"(claims|evidence)\.([a-z_]+)=(.+)", x)
        if not m:
            raise Stop("--columns is claims.order=NAME or evidence.status=NAME")
        if m[1] == what:
            out[m[2]] = m[3].strip()
    return out


def _decisions(args, month: str) -> dict[str, dict]:
    from . import timesheet
    path = Path(args.deal).resolve().parent / f"timesheet-{month}.decisions.json"
    if not path.exists():
        return {}
    doc = _json(path)
    got = doc.get("decisions") if isinstance(doc, dict) and doc.get("v") == timesheet.DECISIONS and doc.get("month") == month else None
    if not isinstance(got, dict) or not all(re.fullmatch(r"o_[0-9a-f]{32}", k) and isinstance(d, dict) and d.get("result") in ("confirmed", "not_found", "refunded", "disputed")
                                            and all(isinstance(d.get(f), str) for f in ("by", "note")) for k, d in got.items()):
        raise Stop(f"{path} is not what `verfy timesheet decide` wrote")
    return got


def _today(zone: str) -> str:
    sign = -1 if zone[0] == "-" else 1
    return datetime.now(timezone(sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[4:])))).date().isoformat()


def _count(args, deal: dict, month: str, last: bool = False) -> tuple[dict, dict]:
    """The month counted from the files, and what only this computer knows: the order numbers and what was odd."""
    from . import timesheet
    from .canonical import digest
    if not args.claims or not args.evidence:
        raise Stop("give both lists: --claims the seller's works, --evidence what the payment system, shop or CRM says")
    before = _before(args, deal, month)
    raw = {"claims": _read(args.claims), "evidence": _read(args.evidence)}
    if raw["claims"] == raw["evidence"]:
        raise Stop("the claims and the evidence are the same file. The evidence comes from the payment system, the shop or the CRM, never from the agent", 1)
    unread, rows = {}, {}
    for what, data in raw.items():
        rows[what], unread[what] = timesheet.read_table(data, what, deal["terms"]["sum"] is not None, _columns(args, what))
    claims, names = timesheet.claims_of(rows["claims"], deal, args.dates)
    evidence, strange = timesheet.evidence_of(rows["evidence"], deal, args.dates)
    decisions = _decisions(args, month)
    got = _cloud("count", timesheet.request(deal, month, _today(deal["terms"]["zone"]), claims, evidence, before, decisions))
    inputs = {k + "_sha256": "sha256:" + hashlib.sha256(v).hexdigest() for k, v in raw.items()} | ({"decisions_sha256": digest(decisions)} if decisions else {})
    sheet = timesheet.build(deal, got, before, inputs, decisions, last)
    bad = timesheet.problems(sheet, deal)
    if bad:
        raise Stop(f"the count that came back does not hold up: {'; '.join(bad)}", 1)
    for r in rows["evidence"]:
        if r["order"]:
            names.setdefault(timesheet.order_key(deal["salt"], r["order"]), r["order"])
    seen = {timesheet.order_key(deal["salt"], r["order"]) for r in rows["evidence"] if r["order"]}
    past = [r["order"] for s in before[-1:] for r in s["details"]["rows"] if r["result"] == "confirmed"]
    settled = {r["order"] for s in before for r in s["details"]["rows"] if r.get("decided")}
    return sheet, {"settled": settled, "names": names, "unread": unread, "strange": strange, "unused": got.get("unused_decisions") or [], "unseen": sum(k not in seen for k in past), "past": len(past), "unsigned": [s["core"]["month"] for s in before if len(timesheet.signed_by(s)[0]) < 2]}


def _print(sheet: dict, about: dict, all_rows: bool) -> None:
    c, d = sheet["core"], sheet["details"]
    b, terms, names = d["bill"], d["terms"], about["names"]
    print(f"{show(c['agent'])}, {c['month']}: {c['counts']['confirmed']} of {c['claimed']} works confirmed")
    for k in TITLE:
        if c["counts"][k]:
            print(f"  {TITLE[k]:<16}{c['counts'][k]:>6}")
    price, cur = b["price_minor"], b["currency"]
    print(f"\n  confirmed        {c['counts']['confirmed']} x {_sum(price, cur)} = {_sum(b['confirmed_minor'], cur)}")
    if d["taken_back"]:
        print(f"  went back since  {len(d['taken_back'])} x {_sum(price, cur)} = {_sum(-b['taken_back_minor'], cur)}")
    if b["carried_in_minor"]:
        print(f"  from last month  {_sum(b['carried_in_minor'], cur)}")
    print(f"  TO PAY           {_sum(b['due_minor'], cur)}")
    if b["carried_out_minor"]:
        print(f"  next month       {_sum(b['carried_out_minor'], cur)}")
    print(f"  the seller's own count: {c['claimed']} work{'' if c['claimed'] == 1 else 's'}, {_sum(b['sellers_own_minor'], cur)}; the difference is {_sum(b['difference_minor'], cur)}")
    odd = [r for r in d["rows"] if r["result"] != "confirmed"]
    if odd:
        print("\nNot counted:")
    for r in odd if all_rows else odd[:15]:
        saw = _sum(r["saw"], terms["sum"]) if "saw" in r and terms["sum"] else "another sum"
        order = names.get(r["order"] or "", (r["order"] or "-")[:12])
        by = f" ({show(r['decision']['by'], 60)}: {show(r['decision']['note'], 200)})" if r.get("decision") else ""
        print(f"  {show(order, 40):<20} {r['day'] or '-':<11} {TITLE[r['result']]}: {WHY[r['why']].format(since=r.get('since', 'this month'), saw=saw)}{by}")
    if len(odd) > 15 and not all_rows:
        print(f"  ... and {len(odd) - 15} more; see them with --all")
    notes = []
    if d["watch"]:
        look = ", ".join(show(names.get(x["order"], x["order"][:12]), 40) + (f" (a person settled it in {x['month']})" if x["order"] in about["settled"] else "") for x in d["watch"][:5])
        notes.append(f"{len(d['watch'])} work(s) counted earlier where the evidence now says something the rules cannot settle: {look}")
    for w, n in list(about["strange"].items())[:5]:
        notes.append(f"the evidence has the status {show(w or '(empty)', 60)!r} {n} time(s) and the deal does not say what it means")
    if d["other_month"]:
        notes.append(f"{d['other_month']} row(s) of the claims belong to other months and were not counted here")
    if about["unseen"]:
        notes.append(f"{about['unseen']} of last month's {about['past']} counted works are not in this evidence, so a refund of them cannot be seen; export the evidence from an earlier day")
    if about["unused"]:
        notes.append(f"{len(about['unused'])} decision(s) changed nothing: a person decides only where the rules could not, and never against missing money")
    if about["unsigned"]:
        notes.append(f"not signed by both sides yet: {', '.join(about['unsigned'])}")
    unread = sorted({x for v in about["unread"].values() for x in v})
    if unread:
        notes.append(f"columns not read: {show(', '.join(unread), 200)}")
    if notes:
        print("\n" + "\n".join(f"- {n}" for n in notes))


def cmd_count(args) -> int:
    deal, month = _deal(args), _month(args)
    sheet, about = _count(args, deal, month, args.last)
    out = Path(args.out) if args.out else _sheet_file(args, month)
    if out.exists():
        old = _json(out)
        if isinstance(old, dict) and old.get("signed"):
            if old.get("core") != sheet["core"]:
                raise Stop(f"{out} is signed, and these files give another count. A signed month does not change; what came later is settled in the next month", 1)
            sheet = old
    _write(out, sheet)
    if args.json:
        import json
        print(json.dumps(sheet, indent=2, ensure_ascii=False))
        return 0
    _print(sheet, about, args.all)
    files = f"--deal {args.deal} --claims {args.claims} --evidence {args.evidence}"
    if not sheet["final"]:
        print(f"\nThe month closes on {sheet['core']['closes']}: until then this can change, and it cannot be signed. Wrote {out}.")
    elif not sheet["signed"]:
        print(f"\nWrote {out}. Both sides count the same files and sign the same number:\n  verfy timesheet sign --month {month} {files}")
    else:
        from . import timesheet
        print(f"\n{out} is signed by {len(timesheet.signed_by(sheet)[0])} of 2 sides, and these files give the same count.")
    return 0


# ---------------------------------------------------------------- the deal

def _words(text: str | None) -> list[str]:
    return [x.strip() for x in (text or "").split(",") if x.strip()]


def cmd_deal(args) -> int:
    from . import timesheet
    m = re.fullmatch(r"(.+?)\s*([A-Za-z]{3})", args.price.strip())
    if not m:
        raise Stop('--price is a sum with its currency, such as "15000 UZS"')
    from .money import Money
    try:
        price = Money(timesheet.minor_of(m[1], m[2].lower()), m[2].lower())
    except ValueError as e:
        raise Stop(f"--price: {e}") from None
    terms: dict[str, Any] = {"v": timesheet.WORK, "agent": args.agent, "work": args.work, "price": {"amount": price.to_major(), "currency": price.currency.upper()}, "sum": None if args.no_sum else args.sum.upper(),
                             "wait_days": args.wait_days, "evidence": args.evidence_from, "status": {k: v for k, v in (("done", _words(args.done)), ("returned", _words(args.returned)), ("waiting", _words(args.waiting))) if v},
                             "from": args.first, "zone": args.zone, "salt": secrets.token_hex(16)}
    if args.passport:
        from . import passport
        vc = passport.load_json(args.passport)
        res = passport.check(vc)
        if not res["ok"]:
            raise Stop(f"{args.passport} does not hold up: {res['problems'][0]}", 1)
        terms["agent_did"] = res["subject"]
    bad = timesheet.terms_problems(terms)
    if bad:
        raise Stop("; ".join(bad))
    out = _new(args.out)
    _person("timesheet deal")
    _write(out, _recorder().offer("timesheet-deal", counterparty=args.customer, terms=terms, system="verfy"))
    print(f"Wrote {out}, signed as the seller:\n{_terms_text(terms)}\nSend it to {show(args.customer, 80)}, who reads and signs it: verfy timesheet accept {out}")
    return 0


def _terms_text(t: dict) -> str:
    s = t["status"]
    return "\n".join((
        f"  agent       {show(t['agent'])}", f"  one work    {show(t['work'])}", f"  its price   {t['price']['amount']} {t['price']['currency']}",
        f"  counts when the evidence ({show(t['evidence'])}) says: {show(', '.join(s['done']))}" + (f"; and the sum is the same, in {t['sum']}" if t["sum"] else "; no sum is compared"),
        f"  not when    {show(', '.join(s.get('returned', [])) or 'nothing is named as returned')}" + (f"; waits on: {show(', '.join(s['waiting']))}" if s.get("waiting") else ""),
        f"  waits       {t['wait_days']} day(s) for the money to go back", f"  from        {t['from']}, days by the clock of {t['zone']}",
        *(["  record      each month's counts may be shown to others in the agent's work record: no names, orders or prices"] if t.get("agent_did") else [])))


def cmd_accept(args) -> int:
    from . import timesheet
    doc = _json(args.file)
    timesheet.read_deal(doc, signed=False)
    if doc.get("accept") is not None:
        raise Stop(f"{args.file} is already signed by both sides", 1)
    print(_terms_text(doc["terms"]))
    _person("timesheet accept")
    if input("Sign these terms as the customer? Write yes: ").strip().lower() not in ("yes", "ha", "да"):
        print("Not signed.")
        return 1
    signed = _recorder().accept(doc)
    timesheet.read_deal(signed)
    _write(args.file, signed)
    print(f"Signed. {args.file} now has both signatures; both sides keep a copy.")
    return 0


# ---------------------------------------------------------------- a person decides, both sides sign

def cmd_decide(args) -> int:
    from . import timesheet
    deal, month = _deal(args), _month(args)
    if not args.note.strip():
        raise Stop("say why with --note: both sides read it before they sign")
    path = Path(args.deal).resolve().parent / f"timesheet-{month}.decisions.json"
    got = _decisions(args, month)
    sheet = _sheet_file(args, month)
    if sheet.exists() and isinstance(old := _json(sheet), dict) and old.get("signed"):
        raise Stop(f"{sheet} is signed; a signed month does not change", 1)
    _person("timesheet decide")
    got[timesheet.order_key(deal["salt"], args.order)] = {"result": args.result, "by": args.by.strip(), "note": args.note.strip()}
    _write(path, {"v": timesheet.DECISIONS, "month": month, "decisions": got})
    print(f"Wrote {path}. Give it to the other side too, and count again: verfy timesheet --month {month}")
    return 0


def cmd_sign(args) -> int:
    """Nobody signs a number they did not count: the month is counted again from this side's own copies first."""
    from . import timesheet
    deal, month = _deal(args), _month(args)
    path = _sheet_file(args, month)
    sheet = _load(path, deal)
    if not sheet["final"]:
        raise Stop(f"the month closes on {sheet['core']['closes']}; count it again after that day", 1)
    fresh, about = _count(args, deal, month, sheet["core"]["last"])
    if fresh["core"] != sheet["core"]:
        raise Stop(f"counted from these files the month is different: {fresh['core']['counts']['confirmed']} confirmed, not {sheet['core']['counts']['confirmed']}. Compare the files with the other side first", 1)
    kids, _ = timesheet.signed_by(sheet)
    rec = _recorder()
    if rec.kid not in (deal["seller"], deal["buyer"]):
        raise Stop(f"this computer's key ({rec.kid}) is not a side of this deal", 1)
    if rec.kid in kids:
        print(f"You have signed {month} already." + ("" if len(kids) == 2 else f" Send {path} to the other side."))
        return 0
    _person("timesheet sign")
    _print(sheet, about, False)
    if input(f"\nSign {month}? Write yes: ").strip().lower() not in ("yes", "ha", "да"):
        print("Not signed.")
        return 1
    other = deal["buyer"] if rec.kid == deal["seller"] else deal["seller"]
    sheet["signed"] = rec.accept(sheet["signed"]) if sheet["signed"] else rec.offer("timesheet", counterparty=other, terms=sheet["core"], system="verfy")
    _write(path, sheet)
    print(f"Signed. {path} has {'both signatures' if len(kids) else 'one signature; send it to the other side'}.")
    return 0


def cmd_verify(args) -> int:
    from . import timesheet
    deal = _deal(args)
    month = _month(args)
    path = _sheet_file(args, month)
    sheet = _json(path)
    bad = timesheet.problems(sheet, deal)
    if not bad:
        before = _before(args, deal, month)
        bad = timesheet.chain_problems([s["core"] for s in [*before, sheet]], deal["terms"]["from"])
    counted = False
    if not bad and args.claims and args.evidence:
        if _count(args, deal, month, sheet["core"]["last"])[0]["core"] != sheet["core"]:
            bad = ["counted again from these files the month is different"]
        counted = True
    if bad:
        print(f"FAILED  {path}: {'; '.join(bad)}")
        return 1
    kids = timesheet.signed_by(sheet)[0]
    state = "signed by both sides" if len(kids) == 2 else "signed by one side only" if kids else "not signed"
    print(f"{'VERIFIED' if len(kids) == 2 else 'WHOLE'}  {show(sheet['core']['agent'])}, {month}: {sheet['core']['counts']['confirmed']} confirmed of {sheet['core']['claimed']}, {state}"
          + ("; the files give the same count" if counted else "; the files were not counted again (give --claims and --evidence)"))
    return 0 if len(kids) == 2 or args.unsigned else 1


def cmd_page(args) -> int:
    from . import timesheet
    deal, month = _deal(args), _month(args)
    sheet = _load(_sheet_file(args, month), deal)
    c, d = sheet["core"], sheet["details"]
    names: dict[str, str] = {}
    for what, path in (("claims", args.claims), ("evidence", args.evidence)):
        if path:
            for r in timesheet.read_table(_read(path), what, deal["terms"]["sum"] is not None, _columns(args, what))[0]:
                if r["order"]:
                    names.setdefault(timesheet.order_key(deal["salt"], r["order"]), r["order"])
    doc = sheet["signed"] or {}
    by = {r["kid"]: r["id"] for r in (doc.get("offer"), doc.get("accept")) if r}
    body = {"lang": args.lang, "month": c["month"], "closes": c["closes"], "as_of": d["as_of"], "final": sheet["final"], "claimed": c["claimed"], "other_month": d["other_month"], "wait_days": d["terms"]["wait_days"],
            "sum_currency": d["terms"]["sum"].lower() if d["terms"]["sum"] else None, "counts": c["counts"], "rows": [{k: v for k, v in r.items() if k not in ("proof", "decision")} for r in d["rows"]],
            "taken_back": d["taken_back"], "bill": d["bill"], "signed": {"seller": c["seller"], "buyer": c["buyer"], "seller_receipt": by.get(c["seller"]), "buyer_receipt": by.get(c["buyer"])} if by else None}
    page = _cloud("page", body)["html"]
    # who, what and which order: these words never left this computer
    words = {"agent": c["agent"], "work": d["terms"]["work"], "source": d["terms"]["evidence"]}
    page = re.sub(r"\[\[(agent|work|source)\]\]|o_[0-9a-f]{32}", lambda m: html.escape(show(words[m[1]] if m[1] else names.get(m[0], m[0][:12]), 300)), page)
    out = _write(args.out or _sheet_file(args, month).with_name(f"timesheet-{month}-{args.lang}.html"), page)
    print(f"Wrote {out}" + ("" if names else ". It shows shortened marks in place of order numbers; give --claims to show the numbers"))
    return 0


# ---------------------------------------------------------------- the evidence, asked of the payment system

def cmd_evidence(args) -> int:
    """The claims name a payment; what is written down is what the payment system says about it."""
    from . import outcome, timesheet
    rows, _ = timesheet.read_table(_read(args.claims), "claims", False, _columns(args, "claims"))
    if not any(r.get("proof") for r in rows):
        raise Stop("the claims have no column with the payment's id (receipt, payment id). Name it with --columns claims.proof=NAME")
    out = _new(args.out)
    ask = outcome.payme_row if args.system == "payme" else outcome.stripe_row
    options = {"auth_env": args.auth_env or ("PAYME_AUTH" if args.system == "payme" else "STRIPE_KEY"), **({"test": True} if args.system == "payme" and args.test else {})}
    import csv
    import io
    text = io.StringIO()
    w = csv.writer(text, lineterminator="\n")
    w.writerow(["order", "status", "date", "amount", "currency", "returned_at", "returned", "payment"])
    asked: dict[str, dict] = {}
    silent = 0
    for r in rows:
        if not r["order"] or not r.get("proof"):
            continue
        ref = r["proof"]
        if ref not in asked:
            asked[ref] = ask(ref, **options)
        a = asked[ref]
        if a.get("problem"):
            silent += 1
            print(f"  {show(r['order'], 40)}: {a['problem']}", file=sys.stderr)
            if a.get("stop"):
                raise Stop(a["problem"], 3)
            if a.get("unknown"):
                continue  # the payment system does not know it: no row, so the work is not found
        w.writerow([r["order"], a.get("status", "no answer"), a.get("at", ""), a.get("amount", ""), a.get("currency", ""), a.get("returned_at", ""), a.get("returned", ""), ref])
    _write(out, text.getvalue())
    print(f"Wrote {out}: {len(asked)} payment(s) asked of {'Payme' if args.system == 'payme' else 'Stripe'}" + (f", {silent} without an answer to count by" if silent else "") + ".")
    print("Its status words are: paid, returned, waiting" + ("" if not silent else ", no answer") + ". The deal names what they mean (--done paid --returned returned --waiting waiting).")
    return 0


# ---------------------------------------------------------------- an invoice for exactly that sum

NO_CLICK = ("Click does not say whether an invoice's amount is in so'm or in tiyin, and has no test cash register to find out in, so Verfy does not make invoices there. "
            "Make this one by hand in Click's cabinet, from the signed page")


def _stores() -> dict:
    from .invoice import PaymeInvoices, StripeInvoices
    return {"payme": PaymeInvoices, "stripe": StripeInvoices}


def cmd_pay(args) -> int:
    """The seller's own cash register asks the customer for the sheet's sum. Verfy holds no money and sees no card."""
    from . import invoice, timesheet
    from .canonical import digest
    from .money import Money
    from .payments import ProviderRefused, ProviderUnknown
    if args.provider == "click":
        raise Stop(NO_CLICK, 1)
    deal, month = _deal(args), _month(args)
    sheet = _load(_sheet_file(args, month), deal)
    if len(timesheet.signed_by(sheet)[0]) < 2:
        raise Stop(f"{month} is not signed by both sides yet; an invoice is made only for a number both agreed on", 1)
    bad = timesheet.chain_problems([s["core"] for s in [*_before(args, deal, month), sheet]], deal["terms"]["from"])
    if bad:
        raise Stop(f"the months do not follow each other: {bad[0]}", 1)
    bill = sheet["details"]["bill"]
    due = Money(bill["due_minor"], bill["currency"])
    if args.sum:
        m = re.fullmatch(r"(.+?)\s*([A-Za-z]{3})?", args.sum.strip())
        asked = Money(timesheet.minor_of(m[1], (m[2] or due.currency).lower()), (m[2] or due.currency).lower())
        if asked != due:
            more = asked.currency == due.currency and asked > due
            raise Stop(f"{asked} is {'more than' if more else 'not'} what the timesheet says: {due}. An invoice is for the sheet's sum and nothing else", 1)
    if not due.minor:
        print(f"{month}: nothing to pay" + (f"; {_sum(bill['carried_out_minor'], due.currency)} goes to the next month" if bill["carried_out_minor"] else "") + ".")
        return 0
    if args.provider == "payme" and due.currency != "uzs":
        raise Stop("Payme takes so'm, and this deal's price is in " + due.currency.upper(), 1)
    env = args.auth_env or ("PAYME_AUTH" if args.provider == "payme" else "STRIPE_KEY")
    more = {"account": args.account} if args.provider == "payme" else {"customer": args.customer, "days": args.days}
    client = _stores()[args.provider](auth_env=env, test=args.test, **more)
    sha = digest(sheet["core"])
    ref = invoice.reference(sha, month)
    path = Path(args.deal).resolve().parent / f"timesheet-{month}.invoice{'-test' if args.test else ''}.json"
    note = _json(path) if path.exists() else None
    if note is not None and (not isinstance(note, dict) or note.get("v") != "verfy.timesheet-invoice/1" or note.get("sheet_sha256") != sha or note.get("provider") != args.provider):
        raise Stop(f"{path} is about another invoice; a person looks before a second one is made", 1)
    where = {"payme": "Payme", "stripe": "Stripe"}[args.provider] + (" (test)" if args.test else "")
    rec = _recorder()
    facts = {"month": month, "sheet_sha256": sha, "reference": ref, "amount_minor": due.minor, "currency": due.currency, "test": args.test}
    try:
        if args.check:
            if not note or not note.get("invoice"):
                raise Stop(f"no invoice was made for {month}", 1)
            got = invoice.paid(client, env, note["invoice"], due)
            r = rec.record("timesheet-paid", system=args.provider, kind="read", args={**facts, "invoice": note["invoice"]}, result=got, status="ok" if got["paid"] else "error", include_args=True)
            print(f"{'PAID' if got['paid'] else 'NOT PAID'}  {month}, {due}, {where}: {got['said']}. Receipt {r['id']}.")
            return 0 if got["paid"] else 1
        if rec.kid != deal["seller"]:
            raise Stop("the invoice is made by the seller, on the seller's computer", 1)
        if note and note.get("sent") is True:
            print(f"The invoice for {month} was sent already ({note['invoice']}, {where}). Nothing was done. Has the money come: verfy timesheet pay --check")
            return 0
        if note and note.get("sent") == "asked" and not args.send_again:
            raise Stop(f"the invoice {note['invoice']} may have been sent already: the answer never came. Look in {where}; if it was not, --send-again sends that same one", 1)
        if note and not note.get("invoice") and invoice.fresh(note["started"]):
            raise Stop("an attempt a moment ago got no answer, and may still be on its way. Try again in two minutes: it is looked for first", 1)
        if not args.test:
            _cloud("pay", {"provider": args.provider, "sheet_sha256": sha})
        _person("timesheet pay")
        print(f"{show(sheet['core']['agent'])}, {month}: {sheet['core']['counts']['confirmed']} works, {due}, as both sides signed.\n{where} sends the customer an invoice from your own cash register. Verfy holds no money and sees no card.")
        to = None
        if args.provider == "payme":
            to = re.sub(r"[\s()+-]", "", input("The customer's phone (only Payme gets it): "))
            if not re.fullmatch(r"998\d{9}", to):
                raise Stop("a phone number is 998 and nine digits")
        if input(f"Send an invoice for {due}? Write yes: ").strip().lower() not in ("yes", "ha", "да"):
            print("Nothing was made.")
            return 1
        if not note:
            note = {"v": "verfy.timesheet-invoice/1", "month": month, "sheet_sha256": sha, "provider": args.provider, "test": args.test, "reference": ref, "amount_minor": due.minor, "currency": due.currency,
                    "started": datetime.now(timezone.utc).isoformat(timespec="seconds"), "invoice": None, "url": None, "sent": False}
            try:
                with open(path, "x", encoding="utf-8"):
                    pass
            except FileExistsError:
                raise Stop("another run is making this invoice right now", 1) from None
        note["started"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        _write(path, note)
        if not note["invoice"]:
            rec.record("timesheet-invoice", system=args.provider, args=facts, include_args=True)  # written before anything is sent
            text = f"{sheet['core']['agent']}, {month}: {sheet['core']['counts']['confirmed']} x {_sum(bill['price_minor'], due.currency)}"
            made = client.find(ref, due, sheet["core"]["closes"]) or client.make(ref, due, text)
            note |= {"invoice": made["id"], "url": made["url"]}
            _write(path, note)
            if made["paid"]:
                print(f"This invoice was made before and is paid already: {made['id']}. Nothing was sent.")
                note["sent"] = True
                _write(path, note)
                return 0
        note["sent"] = "asked"
        _write(path, note)
        try:
            client.send(note["invoice"], to)
        except ProviderRefused:  # a definite no: it was not sent
            note["sent"] = False
            _write(path, note)
            raise
        note["sent"] = True
        _write(path, note)
        r = rec.record("timesheet-invoice-sent", system=args.provider, args={**facts, "invoice": note["invoice"]}, include_args=True)
    except ProviderRefused as e:
        raise Stop(str(e), 1) from None
    except ProviderUnknown as e:
        raise Stop(f"{e}. The invoice may exist: run this again, it is looked for first and never made twice", 3) from None
    print(f"Sent: {note['invoice']}, {due}, {where}. Receipt {r['id']}.")
    if note["url"]:
        print(f"The customer can also open it here: {note['url']}")
    print("Has the money come: verfy timesheet pay --check with the same options")
    return 0


# ---------------------------------------------------------------- the parser

ABOUT = """One number for the seller of an agent and for its customer:

  verfy timesheet deal --agent sales-bot --customer "Shop" --work "a sale paid through Payme" --price "15000 UZS" \\
      --evidence-from "Payme cabinet" --done paid --returned returned --waiting waiting --wait-days 3 --first 2026-12
  verfy timesheet accept deal.json                                          the customer reads and signs
  verfy timesheet --deal deal.json --claims works.csv --evidence payments.csv --month 2026-12
  verfy timesheet sign --month 2026-12 --claims works.csv --evidence payments.csv      each side, on its own computer
  verfy timesheet page --month 2026-12 --claims works.csv --lang uz

A work counts when the evidence has its order, the sum is the same, and the money did not go back within the waiting days.
Repeated, unpaid, refunded and different works do not count. If money for a counted work goes back later, the work is
taken off the next month. Rules decide, not an AI model: the same files give both sides the same number.
"""


def _wrap(fn, what: str):
    def run(args) -> int:
        from .money import MoneyError
        from .recorder import RecordError
        from .team import TeamError
        from .timesheet import TimesheetError
        name = "verfy timesheet" + (" " + what if what else "")
        try:
            return fn(args)
        except Stop as e:
            print(f"{name}: {e}", file=sys.stderr)
            return e.code
        except TeamError as e:
            print(f"{name}: {e}" + (" (counted by Verfy Cloud; `verfy team enroll` connects this computer)" if "not enrolled" in str(e) else ""), file=sys.stderr)
            return 3
        except (TimesheetError, MoneyError, RecordError, ValueError) as e:
            print(f"{name}: {e}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            print("", file=sys.stderr)
            return 130
    return run


def register(sub) -> None:
    raw = argparse.RawDescriptionHelpFormatter
    p = sub.add_parser("timesheet", help="0.84.0: how many works an agent really did in a month, one number both sides sign", description=ABOUT, formatter_class=raw)

    def files(x: argparse.ArgumentParser, *, tables: bool = True) -> None:
        # `verfy timesheet --deal A.json sign` and `... sign --deal A.json` are the same: a subcommand sets only what it was given
        no = {"default": argparse.SUPPRESS} if x is not p else {}
        x.add_argument("--deal", **(no or {"default": "deal.json"}), metavar="FILE", help="the deal both sides signed; the months' sheets stand next to it (default: deal.json)")
        x.add_argument("--month", **no, metavar="YYYY-MM")
        if not tables:
            return
        x.add_argument("--claims", **no, metavar="FILE", help="the seller's works, a CSV with the order, the day and the sum")
        x.add_argument("--evidence", **no, metavar="FILE", help="a CSV from the payment system, the shop or the CRM: the order, the status, the day, the sum")
        x.add_argument("--columns", **no, action="append", metavar="claims.order=NAME", help="when a column has a name of its own (can be given again)")
        x.add_argument("--dates", **no, choices=("dmy", "mdy"), help="how 03/04/2026 is read, when the table does not show it")

    files(p)
    p.add_argument("--out", metavar="FILE", help="default: timesheet-MONTH.json next to the deal")
    p.add_argument("--last", action="store_true", help="the deal ends with this month")
    p.add_argument("--all", action="store_true", help="print every work that was not counted")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=_wrap(cmd_count, ""))
    t = p.add_subparsers(dest="timesheet_cmd", metavar="subcommand")

    def add(name: str, fn, text: str, **kw: Any) -> argparse.ArgumentParser:
        x = t.add_parser(name, help=text, description=text[:1].upper() + text[1:] + ".", formatter_class=raw, **kw)
        x.set_defaults(fn=_wrap(fn, name))
        return x

    x = add("deal", cmd_deal, "write down what one work costs and what counts as done, and sign it as the seller")
    x.add_argument("--agent", required=True, metavar="NAME")
    x.add_argument("--customer", required=True, metavar="NAME", help="who pays for the works")
    x.add_argument("--work", required=True, metavar="TEXT", help='one work in words, such as "a sale paid through Payme"')
    x.add_argument("--price", required=True, metavar="SUM", help='for one work, such as "15000 UZS"')
    x.add_argument("--sum", default="UZS", metavar="CODE", help="the currency of the works' own sums, which must be the same on both lists (default: UZS)")
    x.add_argument("--no-sum", action="store_true", help="the works have no sum of their own, such as booked meetings")
    x.add_argument("--evidence-from", required=True, metavar="TEXT", help='where the evidence comes from, such as "Payme cabinet"')
    x.add_argument("--done", required=True, metavar="WORDS", help="the status words that mean done, divided by commas")
    x.add_argument("--returned", metavar="WORDS", help="the ones that mean the money went back")
    x.add_argument("--waiting", metavar="WORDS", help="the ones that mean not yet")
    x.add_argument("--wait-days", type=int, required=True, metavar="N", help="how many days money can still go back before a work counts")
    x.add_argument("--first", required=True, metavar="YYYY-MM", help="the first month")
    x.add_argument("--zone", default="+05:00", metavar="+HH:MM", help="the clock both sides count days by (default: +05:00)")
    x.add_argument("--passport", metavar="FILE", help="the agent's Verfy Passport, when its record is to be shown to others")
    x.add_argument("--out", default="deal.json", metavar="FILE")
    x = add("accept", cmd_accept, "read the deal and sign it as the customer")
    x.add_argument("file", nargs="?", default="deal.json")
    x = add("evidence", cmd_evidence, "ask the payment system about each payment the claims name (reads only)")
    x.add_argument("system", choices=("payme", "stripe"))
    x.add_argument("--claims", required=True, metavar="FILE")
    x.add_argument("--auth-env", metavar="NAME", help="the environment variable with the business's own key (PAYME_AUTH as ID:KEY, or STRIPE_KEY)")
    x.add_argument("--test", action="store_true", help="Payme's test cash register")
    x.add_argument("--columns", action="append", metavar="claims.proof=NAME")
    x.add_argument("--out", default="payments.csv", metavar="FILE")
    x = add("decide", cmd_decide, "a person's answer where the rules have none, or a dispute")
    files(x, tables=False)
    x.add_argument("--order", required=True, metavar="NUMBER")
    x.add_argument("--result", required=True, choices=("confirmed", "not_found", "refunded", "disputed"))
    x.add_argument("--by", required=True, metavar="NAME")
    x.add_argument("--note", required=True, metavar="TEXT")
    files(add("sign", cmd_sign, "count the month again from your own copies and sign the number"))
    x = add("verify", cmd_verify, "check a month: the rows, the months before, both signatures, and the count itself when the files are given (exit 1)")
    files(x)
    x.add_argument("--unsigned", action="store_true", help="exit 0 also when a signature is missing")
    x = add("pay", cmd_pay, "send the customer an invoice for exactly the signed sum, from your own cash register")
    files(x, tables=False)
    x.add_argument("--provider", required=True, choices=("payme", "stripe", "click"))
    x.add_argument("--auth-env", metavar="NAME", help="the environment variable with your own key (PAYME_AUTH as ID:KEY, or STRIPE_KEY)")
    x.add_argument("--test", action="store_true", help="the payment system's test mode; the only one until real invoices are switched on in Verfy Cloud")
    x.add_argument("--sum", metavar="SUM", help="the sum you expect; anything but the sheet's sum is refused")
    x.add_argument("--customer", metavar="cus_...", help="stripe: who pays")
    x.add_argument("--days", type=int, default=7, metavar="N", help="stripe: days to pay (default: 7)")
    x.add_argument("--account", default="order_id", metavar="FIELD", help="payme: the account field of your cash register (default: order_id)")
    x.add_argument("--check", action="store_true", help="ask the payment system whether the money has come (exit 1 when not)")
    x.add_argument("--send-again", action="store_true", help="send the same invoice again when it is not known whether it went out")
    x = add("page", cmd_page, "one page to read and print, in Uzbek, Russian or English")
    files(x)
    x.add_argument("--lang", choices=("uz", "ru", "en"), default="uz")
    x.add_argument("--out", metavar="FILE")
