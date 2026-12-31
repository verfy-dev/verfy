"""Something an agent bought, and getting the money back for it (0.84.0).

For every purchase one paper is kept (``verfy.purchase/1``): what was allowed, what was bought, its price, and the shop's
own return rule with its words, its address and the day it was read. Its hash is in a signed receipt from that moment on,
so neither the agent nor its owner can write it anew afterwards.

``verfy refund start`` puts the three next to each other. Rules in Verfy Cloud do it: they get sums, days and hashed
names. The order number, the names and a person's own words stay on this computer. What comes back is a letter; a person
reads it and sends it. The case (``verfy.refund/1``) then holds what happened, each step with its receipt.

The money is back when the payment system says so (``money``), and not before: not when the shop promises it, and not when
an agent says it.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import date, datetime, timedelta
from typing import Any

from .canonical import digest
from .money import Money, MoneyError, currency_code
from .receipts import key_id, record_problems, verify_receipt
from .timesheet import _line, word

PURCHASE = "verfy.purchase/1"
CASE = "verfy.refund/1"
SYSTEMS = ("payme", "stripe", "click", "card", "other")
MONEY = ("returned", "part", "not_back", "unclear")
BY = ("payme", "stripe", "statement")
STEPS = ("sent", "refused", "checked", "closed")


class RefundError(ValueError):
    """A purchase or a case that cannot be used, in one sentence."""


def day(v: Any) -> bool:
    try:
        return isinstance(v, str) and re.fullmatch(r"20\d\d-\d\d-\d\d", v) is not None and date.fromisoformat(v).isoformat() == v
    except ValueError:
        return False


def minor(text: Any, currency: str) -> int:
    try:
        n = Money.major(text, currency).minor
    except MoneyError as e:
        raise RefundError(str(e)) from None
    if n < 0:
        raise RefundError(f"{text} is less than nothing")
    return n


def _code(c: Any) -> bool:
    try:
        return currency_code(c).upper() == c
    except MoneyError:
        return False


def _rule_problems(r: Any) -> list[str]:
    """The shop's rule: its words, where they stand, and the day somebody read them there."""
    if r is None:
        return []
    if not isinstance(r, dict) or set(r) != {"days", "from", "quote", "source", "read"}:
        return ["the return rule needs days, from, quote, source and read"]
    out = []
    if not (r["days"] is None or (isinstance(r["days"], int) and not isinstance(r["days"], bool) and 0 <= r["days"] <= 3650)):
        out.append("the days of the return rule are a number, or null when it allows no return")
    if r["from"] not in ("delivery", "payment"):
        out.append("the return rule counts from delivery or from payment")
    if not _line(r["quote"], 1000):
        out.append("the return rule needs its own words (quote)")
    if not _line(r["source"], 500):
        out.append("the return rule needs the address it was read at (source)")
    if not day(r["read"]):
        out.append("the return rule needs the day it was read, such as 2027-01-05")
    return out


def _items_ok(v: Any, priced: bool) -> bool:
    def ok(i: Any) -> bool:
        return (isinstance(i, list) and len(i) == (3 if priced else 2) and _line(i[0], 300) and isinstance(i[1], int) and not isinstance(i[1], bool) and 1 <= i[1] <= 10_000
                and (not priced or i[2] is None or isinstance(i[2], str)))
    return isinstance(v, list) and len(v) <= 50 and all(ok(i) for i in v)


def purchase_problems(p: Any) -> list[str]:
    if not isinstance(p, dict) or p.get("v") != PURCHASE or not {"v", "salt", "allowed", "bought", "returns"} <= set(p) <= {"v", "salt", "allowed", "bought", "returns", "mandate"}:
        return [f"not a {PURCHASE}"]
    out, a, b = [], p["allowed"], p["bought"]
    if not isinstance(p["salt"], str) or not re.fullmatch(r"[0-9a-f]{32}", p["salt"]):
        out.append("its secret number is missing")
    if not isinstance(a, dict) or set(a) != {"task", "items", "max", "currency", "shops", "until"}:
        out.append("allowed needs task, items, max, currency, shops and until")
    else:
        if not (a["task"] is None or _line(a["task"], 500)) or not _items_ok(a["items"], False) or not (isinstance(a["shops"], list) and len(a["shops"]) <= 50 and all(_line(s, 200) for s in a["shops"])) or not (a["until"] is None or day(a["until"])):
            out.append("what was allowed is not whole")
        if (a["max"] is None) != (a["currency"] is None) or (a["currency"] is not None and not _code(a["currency"])):
            out.append("a limit is a sum with its currency")
        elif a["max"] is not None:
            out += _sum_ok(a["max"], a["currency"], "the limit")
    if not isinstance(b, dict) or set(b) != {"shop", "order", "items", "total", "currency", "paid", "payment"}:
        out.append("bought needs shop, order, items, total, currency, paid and payment")
    else:
        if not _line(b["shop"]) or not _line(b["order"], 100) or not _items_ok(b["items"], True) or not b["items"]:
            out.append("what was bought is not whole: the shop, the order and at least one item")
        if not day(b["paid"]):
            out.append("the day it was paid is a day such as 2027-01-05")
        pay = b["payment"]
        if not (pay is None or (isinstance(pay, dict) and set(pay) == {"system", "id"} and pay["system"] in SYSTEMS and (pay["id"] is None or _line(pay["id"], 200)))):
            out.append(f"the payment names its system ({', '.join(SYSTEMS)}) and its id")
        if not _code(b["currency"]):
            out.append("the price needs its currency, such as UZS")
        else:
            out += _sum_ok(b["total"], b["currency"], "the price", zero=False)
            for i in b["items"] if _items_ok(b["items"], True) else []:
                out += _sum_ok(i[2], b["currency"], f"the price of {i[0][:40]}") if i[2] is not None else []
    return out + _rule_problems(p["returns"])


def new_purchase(allowed: dict, bought: dict, returns: dict | None, mandate: dict | None = None) -> dict:
    return {"v": PURCHASE, "salt": secrets.token_hex(16), "allowed": {**allowed, "items": [list(i) for i in allowed["items"]]}, "bought": bought, "returns": returns, **({"mandate": mandate} if mandate is not None else {})}


def _sum_ok(text: Any, currency: str, what: str, zero: bool = True) -> list[str]:
    try:
        n = minor(text, currency)
    except RefundError as e:
        return [f"{what}: {e}"]
    return [] if n or zero else [f"{what} is nothing"]


def _some_day(at: str, hours: int) -> str:
    """The day of a moment in a place that many hours from UTC."""
    return (datetime.fromisoformat(at.replace("Z", "+00:00")) + timedelta(hours=hours)).date().isoformat()


def local_day(at: str) -> str:
    """The day of a receipt's time where this computer is: the receipt has it in UTC."""
    return datetime.fromisoformat(at.replace("Z", "+00:00")).astimezone().date().isoformat()


def mandate_terms(m: Any) -> dict:
    """What a signed task mandate (``verfy mandate issue``) allows a purchase to be. A purchase has a day and no zone, so
    the last day is the latest one it can be anywhere: midnight in Tashkent makes no purchase late."""
    terms = m.get("mandate") if isinstance(m, dict) else None
    if not isinstance(terms, dict) or not isinstance(m.get("expires_at"), str):
        raise RefundError("this is not a mandate of `verfy mandate issue`")
    budget, cur = terms.get("budget"), terms.get("currency")
    text = None if budget is None else format(budget, "f").rstrip("0").rstrip(".") if isinstance(budget, float) else str(budget)
    return {"task": terms.get("task"), "items": [], "max": text if cur else None, "currency": cur if text is not None else None, "shops": list(terms.get("merchants") or []), "until": _some_day(m["expires_at"], 14)}


def by_mandate(p: dict, owner: bytes | None, agent_kid: str) -> bool:
    """The limits are exactly those of a mandate ``owner`` signed for the key that made the purchase, given before it. One
    that had ended by then still counts: that is a difference, not a doubt. Without ``owner`` (a claim in other hands) the
    mandate itself shows who signed it."""
    from . import identity
    m = p.get("mandate")
    if m is None:
        return False
    try:
        return identity.verify_chain([m], owner_public=owner)["ok"] and agent_kid in (m["to_kid"], m["from_kid"]) and mandate_terms(m) == p["allowed"] and _some_day(m["issued_at"], -12) <= p["bought"]["paid"]
    except (KeyError, TypeError, AttributeError, ValueError):
        return False


# ---------------------------------------------------------------- hidden names

def _place(text: str) -> str:
    """A shop as it is compared: its name, or its address without https:// and www."""
    return re.sub(r"/+$", "", re.sub(r"^(?:https?://)?(?:www\.)?", "", word(text)))


def hidden(salt: str, text: str, shop: bool = False) -> str:
    return "n_" + hashlib.sha256(f"{salt}|{'shop' if shop else 'item'}|{_place(text) if shop else word(text)}".encode()).hexdigest()[:32]


def names(p: dict) -> dict[str, str]:
    """The marks of a letter or a page, and the words they stand for."""
    out = {hidden(p["salt"], i[0]): i[0] for i in [*p["allowed"]["items"], *p["bought"]["items"]]}
    return {**out, **{hidden(p["salt"], s, True): s for s in [*p["allowed"]["shops"], p["bought"]["shop"]]}}


def request(p: dict, *, today: str, lang: str, sure: bool, same: dict[str, bool], delivered: str | None, returns: dict | None, said: bool) -> dict:
    """What Verfy Cloud gets to compare: sums, days and hashed names."""
    a, b, s = p["allowed"], p["bought"], p["salt"]
    rule = returns or p["returns"]
    return {
        "lang": lang, "today": today,
        "allowed": {"sure": sure, "items": [[hidden(s, n), k] for n, k in a["items"]], "max_minor": None if a["max"] is None else minor(a["max"], a["currency"]), "currency": a["currency"].lower() if a["currency"] else None,
                    "shops": [hidden(s, x, True) for x in a["shops"]], "until": a["until"]},
        "bought": {"items": [[hidden(s, n), k, None if c is None else minor(c, b["currency"])] for n, k, c in b["items"]], "total_minor": minor(b["total"], b["currency"]), "currency": b["currency"].lower(),
                   "shop": hidden(s, b["shop"], True), "paid": b["paid"], "delivered": delivered},
        "returns": None if rule is None else {"days": rule["days"], "from": rule["from"], "read": rule["read"]},
        "same": [[k, v] for k, v in sorted(same.items())], "said": said,
    }


def last_day(p: dict, delivered: str | None = None, returns: dict | None = None) -> str | None:
    """The last day by the shop's rule, or None when it is not known or the rule allows no return."""
    rule = returns or p["returns"]
    if rule is None or rule["days"] is None:
        return None
    start = p["bought"]["paid"] if rule["from"] == "payment" else delivered
    return (date.fromisoformat(start) + timedelta(days=rule["days"])).isoformat() if start else None


# ---------------------------------------------------------------- what the payment system says

def money(p: dict, row: dict) -> dict:
    """``row`` is what the payment system said about one payment (``outcome.payme_row``, ``outcome.stripe_row``). ``returned``
    only when it says that the whole price of this purchase went back."""
    b = p["bought"]
    total = minor(b["total"], b["currency"])

    def say(state: str, why: str, back: int | None = None) -> dict:
        return {"money": state, "back": back, "why": why}
    if row.get("problem"):
        return say("unclear", str(row["problem"])[:300])
    if row.get("currency") != b["currency"] or minor(row.get("amount"), b["currency"]) != total:
        return say("unclear", f"this payment is for {row.get('amount')} {row.get('currency')}, and the purchase cost {b['total']} {b['currency']}: it is another payment")
    at = str(row.get("at") or "")[:10]
    if not day(at) or abs((date.fromisoformat(at) - date.fromisoformat(b["paid"])).days) > 1:
        return say("unclear", f"this payment was made on {at or 'a day it does not name'}, and the purchase was paid on {b['paid']}")
    if row.get("status") == "returned":
        return say("returned", "the whole sum went back", total)
    if row.get("status") == "paid":
        back = minor(row["returned"], b["currency"]) if row.get("returned") else 0
        return say("returned", "the whole sum went back", total) if back >= total else say("part", "a part of the sum went back", back) if back else say("not_back", "the payment system still shows it as paid", 0)
    return say("unclear", f"the payment system shows it as {row.get('status')}")


_IN = "credit|incoming|money in|paid in|deposit|kirim|tushum|приход|зачислено|зачисление|поступление|кредит"
_ANY = "amount|sum|summa|сумма|сумма операции"
_DAY = "date|day|time|sana|kun|vaqt|дата|дата операции|дата проводки"


def statement(data: bytes, p: dict, *, columns: dict[str, str] | None = None) -> tuple[list[dict], str]:
    """The rows of a bank's or a wallet's own table that could be this money coming back, and the last day the table has.
    Which of them it is, a person says."""
    from .timesheet import OtherCurrency, day_of, day_order, minor_of, table_rows
    b, columns = p["bought"], columns or {}
    rows = table_rows(data)
    head = [word(h) for h in rows[0]]

    def find(names_: str, given: str | None) -> int | None:
        wanted = [word(given)] if given else names_.split("|")
        at = [i for i, h in enumerate(head) if h in wanted]
        if given and not at:
            raise RefundError(f"there is no column {given!r}; the first row has {', '.join(rows[0])[:300]}")
        if len(at) > 1:
            raise RefundError(f"two columns could be meant: {rows[0][at[0]]!r} and {rows[0][at[1]]!r}. Name one with --columns")
        return at[0] if at else None
    when, came = find(_DAY, columns.get("day")), find(_IN, columns.get("in"))
    signed = came is None
    if signed:
        came = find(_ANY, None)
    if when is None or came is None:
        raise RefundError(f"no column for the {'day' if when is None else 'money that came in'}; the first row has {', '.join(rows[0])[:300]}. Name it with --columns {'day' if when is None else 'in'}=NAME")
    body = [[c.strip() for c in r] + [""] * (len(head) - len(r)) for r in rows[1:]]
    order = day_order([r[when] for r in body])
    if not order:
        raise RefundError("the days can be read two ways (03/04/2027); save the table with days such as 2027-04-03")
    total, got, last, minus = minor(b["total"], b["currency"]), [], "", False
    for n, r in enumerate(body, 2):
        if not r[when] or not r[came]:
            continue
        try:
            d, m = day_of(r[when], "+00:00", order), minor_of(r[came], b["currency"].lower())
        except OtherCurrency:
            continue
        except ValueError as e:
            raise RefundError(f"row {n}: {e}") from None
        last, minus = max(last, d), minus or m < 0
        if 0 < m <= total and d >= b["paid"]:
            got.append({"day": d, "minor": m, "text": " | ".join(c for i, c in enumerate(r) if c and i not in (when, came))[:300]})
    if signed and not minus:
        raise RefundError("this table does not show which money came in and which went out: no sum has a minus. Name the column of incoming money with --columns in=NAME")
    if not last:
        raise RefundError("the table has no row with a day and a sum")
    known = [_place(b["shop"]), word(b["order"])]
    # a whole price first; a smaller sum only when the row names the shop or the order
    return [g for g in got if g["minor"] == total] + [g for g in got if g["minor"] < total and any(k in word(g["text"]) for k in known)], last


# ---------------------------------------------------------------- the case

def new_event(what: str, today: str, **facts: Any) -> dict:
    return {"what": what, "day": today, **facts, "nonce": secrets.token_hex(16)}


def event_problems(e: Any) -> list[str]:
    if not isinstance(e, dict) or e.get("what") not in STEPS or not day(e.get("day")) or not isinstance(e.get("nonce"), str):
        return ["a step is not whole"]
    if e["what"] == "checked" and not (e.get("money") in MONEY and e.get("by") in BY and isinstance(e.get("ref"), str) and (e.get("back") is None or (isinstance(e["back"], int) and not isinstance(e["back"], bool) and e["back"] >= 0))):
        return ["a check of the money is not whole"]
    if e["what"] in ("refused", "closed") and not _line(e.get("why"), 1000):
        return [f"{e['what']} needs the words why"]
    return []


def facts(of: str, doc: Any) -> dict:
    """What a receipt says about a paper of a purchase: one hash, which only the paper itself explains (each has a secret
    number in it)."""
    return {"details_sha256": digest({"of": of, "paper": doc})}


def note(rec: Any, tool: str, of: str, doc: Any) -> dict:
    """The receipt of a paper. It names the purchase only inside the hash: it is no answer about how that call ended."""
    r = rec._write(tool, system="verfy", kind="other", args=facts(of, doc), result=None, status="ok", session="refund", approved_by=None, include_args=True)
    rec._after_write()
    return r


def keep(rec: Any, of: str, doc: dict) -> dict:
    """Write down a purchase next to its receipt. Once: what was allowed cannot be written anew after the purchase."""
    from .fileio import FileLock, atomic_write
    bad = purchase_problems(doc)
    if bad:
        raise RefundError("; ".join(bad))
    rec._find(of)
    path = rec.home / "purchases" / f"{of}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(path):
        if path.exists():
            raise RefundError(f"{of} is written down already, and that paper stays as it is: {path}")
        r = note(rec, "refund_keep", of, doc)
        atomic_write(path, json.dumps({"of": of, "receipt": r["id"], "purchase": doc}, indent=2, ensure_ascii=False) + "\n")
    return r


def case_problems(case: Any, receipts: list[dict], public: bytes, owner: bytes | None = None) -> list[str]:
    """Every part of a case next to the receipt that was signed when it was written."""
    if not isinstance(case, dict) or case.get("v") != CASE or not isinstance(case.get("of"), str) or not isinstance(case.get("start"), dict) or not isinstance(case.get("events"), list):
        return [f"not a {CASE}"]
    bad = purchase_problems(case.get("purchase"))
    if bad:
        return bad
    by_id = {r["id"]: r for r in receipts if isinstance(r, dict) and isinstance(r.get("id"), str)}

    def signed(rid: Any, tool: str, doc: Any) -> int | None:
        r = by_id.get(rid) if isinstance(rid, str) else None
        if r is None or record_problems(r) or not verify_receipt(r, public):
            bad.append(f"{tool}: its receipt is missing or is not signed with this key")
            return None
        act = r["action"]
        if act["tool"] != tool or act.get("args") != facts(case["of"], doc):
            bad.append(f"{tool}: it is not what was written down then")
            return None
        return r["seq"]
    order = [signed(case.get("kept"), "refund_keep", case["purchase"]), signed(case.get("receipt"), "refund_start", case["start"])]
    for x in case["events"]:
        if not isinstance(x, dict) or event_problems(x.get("event")):
            bad.append("a step is not whole")
            continue
        order.append(signed(x.get("receipt"), "refund_" + x["event"]["what"], x["event"]))
    if not bad and order != sorted(order):
        bad.append("the steps are not in the order they were signed in")
    start = case["start"]
    if not bad:
        if not isinstance(start.get("sure"), bool) or not (start.get("letter") is None or isinstance(start["letter"], str)) or start.get("verdict") not in ("outside", "inside", "unclear") or not isinstance(start.get("same"), dict):
            bad.append("the comparison is not whole")
        elif start.get("sure_by") == "mandate" and not by_mandate(case["purchase"], owner, key_id(public)):
            bad.append("the limits are not those of a mandate its owner signed")
        bad += _rule_problems(start.get("returns"))
    return bad


def state(case: dict) -> tuple[str, dict | None]:
    """Where a case stands, and the last answer about the money. Only that answer can say the money is back."""
    events = [x["event"] for x in case["events"]]
    checked = next((e for e in reversed(events) if e["what"] == "checked"), None)
    if checked and checked["money"] == "returned":
        return "returned", checked
    for what in ("closed", "refused", "sent"):
        if any(e["what"] == what for e in events):
            return what, checked
    return "ready" if case["start"]["letter"] else "compared", checked
