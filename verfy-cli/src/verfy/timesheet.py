"""A month's works of an agent, counted from both sides (0.84.0).

An agent's seller says "120 sales". The business's own payment system, shop or CRM has money for 87 of them. A timesheet
is the number both sides sign::

    verfy.work/1            the deal: one kind of work, its price, what counts as done, how many days money can still go
                            back; signed by both sides as a ``verfy.deal/1``
    claims                  the seller's list (order, day, sum), a table
    evidence                the business's list (order, status, day, sum), a table; never taken from the agent
    verfy.timesheet/1       the month: how many of each result, what is due; signed by both sides again

This module reads the tables, hides the order numbers, and checks finished sheets. Which work counts is decided by rules
in Verfy Cloud, which gets hashed order numbers, days, sums and three status words, and keeps nothing. Everything about a
sheet that can be checked without it (signatures, the chain of months, the arithmetic) is checked here, offline.

An order number is short and easy to guess, so its hash is salted with a random number that stands in the deal's terms.
Only the two sides have it: receipts and Verfy Cloud see the hash of the terms, never the terms.
"""

from __future__ import annotations

import csv
import io
import re
import unicodedata
from datetime import date, datetime, timedelta, timezone
from typing import Any

from .canonical import digest
from .deals import DealError, check_offer, verify_deal
from .money import Money, MoneyError, currency_code

WORK = "verfy.work/1"
SHEET = "verfy.timesheet/1"
FILE = "verfy.timesheet-file/1"
DECISIONS = "verfy.timesheet-decisions/1"
RESULTS = ("confirmed", "not_found", "refunded", "duplicate", "wrong_amount", "pending", "unclear")
KINDS = ("done", "returned", "waiting")
MONTH = re.compile(r"20\d\d-(?:0[1-9]|1[0-2])")
MAX_ROWS = {"claims": 10_000, "evidence": 200_000}
MAX_SENT = 20_000


class TimesheetError(ValueError):
    """A deal, a table or a sheet that cannot be used, in one sentence."""


# ---------------------------------------------------------------- the deal

_TERMS = {"v", "agent", "agent_did", "work", "price", "sum", "wait_days", "status", "evidence", "from", "zone", "salt"}


def word(text: Any) -> str:
    """A status or a column name as it is compared: the case, the kind of apostrophe and extra spaces do not matter."""
    t = unicodedata.normalize("NFKC", str(text)).casefold()
    return " ".join(re.sub(r"[\"'`´ʻʼ‘’]", "", t).split())


def _line(v: Any, most: int = 200) -> bool:
    return isinstance(v, str) and 0 < len(v.strip()) <= most and not any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in v)


def terms_problems(t: Any) -> list[str]:
    """What keeps these terms from being a deal two sides can count by; an empty list when they are whole."""
    if not isinstance(t, dict) or t.get("v") != WORK:
        return [f"the terms are not {WORK}"]
    bad = [f"{k} is not a field of {WORK}" for k in t if k not in _TERMS]
    bad += [f"{k} is a short text" for k in ("agent", "work", "evidence") if not _line(t.get(k))]
    if "agent_did" in t and not (_line(t["agent_did"]) and t["agent_did"].startswith("did:key:z")):
        bad.append("agent_did is the did:key of the agent's passport")
    p = t.get("price")
    try:
        if not isinstance(p, dict) or set(p) != {"amount", "currency"} or Money.major(p["amount"], p["currency"]).minor <= 0 or p["currency"] != p["currency"].upper():
            raise MoneyError("")
    except (MoneyError, AttributeError):
        bad.append('price is {"amount": "15000", "currency": "UZS"}, above 0')
    if "sum" not in t:
        bad.append("sum is the currency of the works' sums, or null when they have none")
    elif t["sum"] is not None:
        try:
            if t["sum"] != currency_code(t["sum"]).upper():
                raise MoneyError("")
        except MoneyError:
            bad.append("sum is a currency such as UZS, or null")
    w = t.get("wait_days")
    if isinstance(w, bool) or not isinstance(w, int) or not 0 <= w <= 120:
        bad.append("wait_days is a number of days from 0 to 120")
    if not isinstance(t.get("from"), str) or not MONTH.fullmatch(t["from"]):
        bad.append("from is the first month, such as 2026-12")
    if not isinstance(t.get("zone"), str) or not re.fullmatch(r"[+-](?:0\d|1[0-4]):[0-5]\d", t["zone"]):
        bad.append("zone is the clock of both sides, such as +05:00")
    if not isinstance(t.get("salt"), str) or not re.fullmatch(r"[0-9a-f]{32}", t["salt"]):
        bad.append("salt is 32 random hex digits; `verfy timesheet deal` makes it")
    s = t.get("status")
    if not isinstance(s, dict) or not set(s) <= set(KINDS) or not s.get("done") or not all(isinstance(v, list) and len(v) <= 40 and all(_line(x, 80) for x in v) for v in s.values()):
        bad.append('status says which words in the evidence mean done, returned and waiting: {"done": ["paid"], "returned": ["refunded"]}')
    else:
        words = [word(x) for v in s.values() for x in v]
        if len(set(words)) != len(words):
            bad.append("status: one word stands for two things")
    return bad


def read_deal(doc: Any, *, signed: bool = True) -> dict:
    """``{"id", "terms", "seller", "buyer", "sha256"}`` of a deal both sides signed. The one who offered is the seller."""
    try:
        offer = check_offer(doc)
    except DealError as e:
        raise TimesheetError(f"the deal does not hold up: {e}") from None
    bad = terms_problems(doc["terms"])
    if bad:
        raise TimesheetError(f"the deal is not one for counting works: {bad[0]}")
    buyer = None
    if doc.get("accept") is not None or signed:
        res = verify_deal(doc)
        if not res["ok"]:
            why = res["errors"][0]
            raise TimesheetError("the customer has not signed the deal yet: verfy timesheet accept" if "nobody has accepted" in why else f"the deal does not hold up: {why}")
        buyer = res["accept_kid"]
    return {"id": doc["deal"], "salt": doc["terms"]["salt"], "terms": doc["terms"], "seller": offer["kid"], "buyer": buyer, "sha256": digest({"deal": doc["deal"]})}


# ---------------------------------------------------------------- one cell

def _hidden(salt: str, what: str, text: str) -> str:
    t = unicodedata.normalize("NFKC", text).casefold()
    t = re.sub(r"\s+", "", t).lstrip("#№")
    return ("o_" if what == "order" else "p_") + digest({"salt": salt, what: t}).split(":")[1][:32]


def order_key(salt: str, order: str) -> str:
    """The order's number as it goes into a sheet and to Verfy Cloud: "#A-1043" and "a-1043" are one order."""
    return _hidden(salt, "order", order)


SIGNS = {"uzs": ("uzs", "som", "sum", "сум", "сўм"), "usd": ("usd", "$", "us$", "dollar", "долл"), "eur": ("eur", "€", "euro", "евро"),
         "rub": ("rub", "₽", "руб", "р"), "gbp": ("gbp", "£"), "kzt": ("kzt", "₸", "тг"), "try": ("try", "₺")}
_SIGN = {word(s): c for c, ss in SIGNS.items() for s in ss} | {c: c for c in "aed amd azn byn cad chf cny czk gel inr jpy kgs krw kwd pln tjs tmt uah".split()}


class OtherCurrency(ValueError):
    pass


def minor_of(text: str, currency: str) -> int:
    """A sum as an accountant's table writes it, in the smallest unit. ``4 500 000 so'm``, ``4,500,000.00``, ``1.234,56``.
    A sum that can be read two ways, or holds a word such as "mln", is refused rather than guessed."""
    from .money import exponent
    t = unicodedata.normalize("NFKC", str(text)).strip()
    t = re.sub(r"(?i)\bso['’‘ʻʼ`´]m\b", " uzs", t)
    for w in re.sub(r"[\d.,+()\s'’‘ʻʼ`´−–-]+", " ", t).casefold().split():
        named = _SIGN.get(w)
        if named is None:
            raise ValueError(f"{t[:40]!r} is not a sum")
        if named != currency:
            raise OtherCurrency(f"{t[:40]!r} is not in {currency.upper()}")
    n = "".join(c for c in t if c.isdigit() or c in ".,-−+()")
    if re.search(r"\d\s+-|\d-\d", t):
        raise ValueError(f"{t[:40]!r} is not one sum")
    minus = n.startswith(("-", "−")) or (n.startswith("(") and n.endswith(")"))
    n = n.strip("+-−()").strip(".,") if n.strip("+-−()")[-1:] in ".," else n.strip("+-−()")
    if not re.fullmatch(r"\d[\d.,]*", n):
        raise ValueError(f"{t[:40]!r} is not a sum")
    e, whole, rest = exponent(currency), n, ""
    marks = [c for c in n if c in ".,"]
    if marks:
        last = n.rfind(marks[-1])
        tail = n[last + 1:]
        if len(set(marks)) == 2 or (len(marks) == 1 and len(tail) != 3):
            whole, rest = n[:last], tail  # the last mark divides the small money
        elif len(marks) == 1 and e == 3:
            raise ValueError(f"{t[:40]!r} can be read two ways")
        groups = re.split(r"[.,]", whole)
        if len(groups) > 1 and not (1 <= len(groups[0]) <= 3 and all(len(g) == 3 for g in groups[1:])):
            raise ValueError(f"{t[:40]!r} is not a sum")
        whole = "".join(groups)
    try:
        got = Money.major(whole + ("." + rest if rest else ""), currency).minor
    except MoneyError as err:
        raise ValueError(str(err)) from None
    return -got if minus else got


def day_order(cells: list[str]) -> str:
    """Whether ``03/04/2026`` is a day first or a month first, told from the whole column; "" when nothing there tells."""
    pairs = [(int(m[1]), int(m[2])) for c in cells if (m := re.match(r"\s*(\d{1,2})/(\d{1,2})/\d{4}", c))]
    if not pairs:
        return "dmy"
    first, second = any(a > 12 for a, _ in pairs), any(b > 12 for _, b in pairs)
    return "" if first == second else "dmy" if first else "mdy"


def day_of(text: str, zone: str, order: str = "dmy") -> str:
    """The day in the deal's zone. A time without a zone of its own is taken as the deal's."""
    t = unicodedata.normalize("NFKC", str(text)).strip()
    sign, h, m = -1 if zone[0] == "-" else 1, int(zone[1:3]), int(zone[4:])
    tz = timezone(sign * timedelta(hours=h, minutes=m))
    if g := re.fullmatch(r"(\d{1,2})([./])(\d{1,2})\2(\d{4})(?:[ ,]+(\d{1,2}):(\d\d)(?::\d\d)?)?", t):
        a, b = int(g[1]), int(g[3])
        d, mon = (a, b) if g[2] == "." or order == "dmy" else (b, a)
        return date(int(g[4]), mon, d).isoformat()
    if re.fullmatch(r"\d{4}-\d\d-\d\d", t):
        return date.fromisoformat(t).isoformat()
    try:
        when = datetime.fromisoformat(re.sub(r"\s*(?:UTC|Z)$", "+00:00", t.replace(" ", "T", 1) if re.match(r"\d{4}-\d\d-\d\d \d", t) else t))
    except ValueError:
        raise ValueError(f"{t[:40]!r} is not a day such as 2026-12-31 or 31.12.2026") from None
    if not re.match(r"\d{4}-\d\d-\d\d", t):
        raise ValueError(f"{t[:40]!r} is not a day such as 2026-12-31")
    return (when.astimezone(tz) if when.tzinfo else when).date().isoformat()


# ---------------------------------------------------------------- a table

NAMES = {
    "order": "order|order id|order number|order no|order_id|buyurtma|buyurtma raqami|buyurtma №|buyurtma id|заказ|номер заказа|№ заказа|id заказа|zakaz|merchant trans id",
    "amount": "amount|sum|total|price|summa|narx|narxi|jami|сумма|сумма заказа|цена|итого",
    "currency": "currency|valyuta|валюта",
    "at": "at|day|date|time|created|created at|created (utc)|paid at|kun|sana|vaqt|sanasi|дата|время|дата оплаты|дата создания",
    "status": "status|state|payment status|holat|holati|статус|состояние",
    "returned_at": "returned at|refunded at|cancelled at|refunded date (utc)|qaytarilgan sana|qaytgan sana|дата возврата",
    "returned": "returned|refunded|refunded amount|amount refunded|qaytarilgan|qaytarilgan summa|qaytgan summa|возвращено|сумма возврата",
    "proof": "proof|payment|payment id|transaction|transaction id|receipt|receipt id|charge id|tolov|tolov raqami|tranzaksiya|chek|chek raqami|kvitansiya|платеж|платёж|id платежа|номер платежа|транзакция|чек",
}
_NAMES = {word(re.sub(r"[_.]+", " ", n)): k for k, v in NAMES.items() for n in v.split("|")}
NEED = {"claims": ("order", "at"), "evidence": ("order", "at", "status")}


def table_rows(data: bytes) -> list[list[str]]:
    """A CSV as rows of cells, the first one being the names of the columns."""
    if data[:4] == b"PK\x03\x04" or data[:4] == b"\xd0\xcf\x11\xe0":
        raise TimesheetError("this is an Excel file; in Excel choose Save As > CSV UTF-8")
    for enc in ("utf-8-sig", "cp1251"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise TimesheetError("the file is not text; in Excel choose Save As > CSV UTF-8")
    first = next((ln for ln in text.splitlines() if ln.strip()), "")
    try:
        rows = [r for r in csv.reader(io.StringIO(text, newline=""), delimiter=max(",;\t", key=first.count), strict=True) if any(c.strip() for c in r)]
    except csv.Error as e:
        raise TimesheetError(f"not a table: {e}") from None
    if not rows:
        raise TimesheetError("the table is empty")
    return rows


def read_table(data: bytes, what: str, need_sum: bool, columns: dict[str, str] | None = None) -> tuple[list[dict[str, str]], list[str]]:
    """The rows of a CSV as ``{field: text}``, and the names of the columns that were not read (they stay unread: a
    customer's name or phone is not needed to count works)."""
    rows = table_rows(data)
    head = [c.strip() for c in rows[0]]
    chosen = {word(v): k for k, v in (columns or {}).items()}
    for name in columns or {}:
        if name not in NAMES:
            raise TimesheetError(f"{name} is not a column Verfy reads; it reads {', '.join(NAMES)}")
    missing = [v for v in (columns or {}).values() if word(v) not in {word(h) for h in head}]
    if missing:
        raise TimesheetError(f"there is no column {missing[0]!r}; the first row has {', '.join(head)[:300]}")
    where: dict[str, int] = {}
    for i, h in enumerate(head):
        field = chosen.get(word(h)) or (None if columns and _NAMES.get(word(re.sub(r"[_.]+", " ", h))) in columns else _NAMES.get(word(re.sub(r"[_.]+", " ", h))))
        if field is None:
            continue
        if field in where:
            raise TimesheetError(f"two columns could be the {field}: {head[where[field]]!r} and {h!r}. Say which with --columns {what}.{field}=NAME")
        where[field] = i
    lost = [f for f in (*NEED[what], *(("amount",) if need_sum else ())) if f not in where]
    if lost:
        raise TimesheetError(f"no column for the {lost[0]}; the first row has {', '.join(head)[:300]}. Name it with --columns {what}.{lost[0]}=NAME")
    if len(rows) - 1 > MAX_ROWS[what]:
        raise TimesheetError(f"more than {MAX_ROWS[what]} rows; give one month")
    out = []
    for n, r in enumerate(rows[1:], 2):
        if len(r) > len(head) and any(c.strip() for c in r[len(head):]):
            raise TimesheetError(f"row {n} has more cells than there are columns; a cell with the dividing mark in it goes between \" marks")
        out.append({f: (r[i].strip() if i < len(r) else "") for f, i in where.items()})
    return out, [h for i, h in enumerate(head) if i not in where.values() and h]


def _dates(rows: list[dict[str, str]], what: str, order: str | None) -> str:
    got = order or day_order([r.get(k, "") for r in rows for k in ("at", "returned_at")])
    if not got:
        raise TimesheetError(f"{what}: 03/04/2026 can be 3 April or 4 March here. Say which with --dates dmy or --dates mdy")
    return got


def _cells(r: dict[str, str], terms: dict, order: str) -> tuple[str | None, int | None, str]:
    """``(day, sum, issue)``: the first thing in the row that could not be read is its issue."""
    day, amount, issue = None, None, ""
    try:
        day = day_of(r["at"], terms["zone"], order)
    except ValueError:
        issue = "day"
    if terms["sum"] is not None and r.get("amount"):
        cur = terms["sum"].lower()
        try:
            if r.get("currency") and _SIGN.get(word(r["currency"]), word(r["currency"])) != cur:
                raise OtherCurrency("")
            amount = minor_of(r["amount"], cur)
        except OtherCurrency:
            issue = issue or "currency"
        except ValueError:
            issue = issue or "sum"
    return day, amount, issue


def claims_of(rows: list[dict[str, str]], deal: dict, order: str | None = None) -> tuple[list[list], dict[str, str]]:
    """The seller's rows as they are sent, and the order numbers by their hashes, which stay here."""
    names: dict[str, str] = {}
    out = []
    dates = _dates(rows, "claims", order)
    for r in rows:
        day, amount, issue = _cells(r, deal["terms"], dates)
        key = order_key(deal["salt"], r["order"]) if r["order"] else None
        if key:
            names.setdefault(key, r["order"])
        if amount is not None and amount <= 0:
            amount, issue = None, issue or "sum"
        out.append([key, day, amount, issue or ("" if key else "order")])
    return out, names


def evidence_of(rows: list[dict[str, str]], deal: dict, order: str | None = None) -> tuple[list[list], dict[str, int]]:
    """The business's rows as they are sent, and how often each status word the deal does not name was met."""
    terms = deal["terms"]
    kinds = {word(w): k for k, ws in terms["status"].items() for w in ws}
    dates, strange, out = _dates(rows, "evidence", order), {}, []
    for r in rows:
        if not r["order"]:
            continue
        kind = kinds.get(word(r["status"]), "unknown")
        if kind == "unknown":
            strange[r["status"]] = strange.get(r["status"], 0) + 1
        day, amount, issue = _cells(r, terms, dates)
        if terms["sum"] is not None and amount is None and not issue and kind == "done":
            issue = "sum"
        back_day = back = None
        try:
            back_day = day_of(r["returned_at"], terms["zone"], dates) if r.get("returned_at") else None
            if terms["sum"] is not None and r.get("returned"):
                back = abs(minor_of(r["returned"], terms["sum"].lower())) or None
        except ValueError:
            issue = issue or "sum"
        proof = _hidden(deal["salt"], "proof", r["proof"]) if r.get("proof") else None
        out.append([order_key(deal["salt"], r["order"]), kind, day, amount, back_day, back, issue, proof])
    return out, strange


# ---------------------------------------------------------------- the month's sheet

def next_month(m: str) -> str:
    return (date.fromisoformat(m + "-28") + timedelta(days=4)).isoformat()[:7]


def closes(month: str, wait_days: int) -> str:
    """The day the month's sheet is settled; it can be signed from the next day on."""
    return (date.fromisoformat(next_month(month) + "-01") + timedelta(days=wait_days - 1)).isoformat()


def _confirmed(sheet: dict) -> list[dict]:
    return [r for r in sheet["details"]["rows"] if r["result"] == "confirmed"]


def earlier_of(sheets: list[dict]) -> dict | None:
    """What the months before say about this one: the works already counted, those still open, and what is left over."""
    if not sheets:
        return None
    counted: dict[str, str] = {}
    proofs: dict[str, str] = {}
    for s in sheets:
        m = s["core"]["month"]
        for r in _confirmed(s):
            counted[r["order"]] = m
            proofs.update(dict.fromkeys(r.get("proof") or [], m))
        for x in s["details"]["taken_back"]:
            counted.pop(x["order"], None)
    last = sheets[-1]
    return {"month": last["core"]["month"], "counted": counted, "proofs": proofs, "carry_minor": last["details"]["bill"]["carried_out_minor"],
            "pending": [[r["order"], r["day"], r["sum"], r.get("since", last["core"]["month"])] for r in last["details"]["rows"] if r["result"] == "pending"]}


def request(deal: dict, month: str, today: str, claims: list[list], evidence: list[list], sheets: list[dict], decisions: dict[str, dict] | None = None) -> dict:
    """What Verfy Cloud gets: nothing in it says who the customers are. Rows that no work asks about are not sent."""
    before = earlier_of(sheets)
    asked = {c[0] for c in claims if c[0]} | {p[0] for p in (before or {}).get("pending", [])} | set((before or {}).get("counted", {}))
    rows = [e for e in evidence if e[0] in asked]
    if len(rows) > MAX_SENT:
        raise TimesheetError(f"more than {MAX_SENT} rows of evidence for this month's works")
    here = {c[0] for c in claims} | {e[0] for e in rows}
    papers = {e[7] for e in rows if e[7]}
    price = Money.major(deal["terms"]["price"]["amount"], deal["terms"]["price"]["currency"])
    return {
        "terms": {"price_minor": price.minor, "currency": price.currency, "wait_days": deal["terms"]["wait_days"], "compare_sum": deal["terms"]["sum"] is not None, "from": deal["terms"]["from"]},
        "month": month, "today": today, "claims": claims, "evidence": rows,
        "earlier": None if before is None else {"month": before["month"], "pending": before["pending"], "carry_minor": before["carry_minor"],
                                                "counted": sorted([k, m] for k, m in before["counted"].items() if k in here), "proofs": sorted([k, m] for k, m in before["proofs"].items() if k in papers)},
        "decisions": sorted([k, d["result"]] for k, d in (decisions or {}).items()),
    }


def build(deal: dict, got: dict, sheets: list[dict], inputs: dict[str, str], decisions: dict[str, dict] | None = None, last: bool = False) -> dict:
    """The sheet's file from the Cloud's answer. No clock is read: the same files make the same file."""
    rows = []
    for r in got["rows"]:
        d = (decisions or {}).get(r["order"] or "")
        rows.append({**r, "decision": {"by": d["by"], "note": d["note"]}} if d and (r.get("decided") or r.get("disputed")) else r)
    details = {"terms": deal["terms"], "as_of": got["as_of"], "rows": rows, "taken_back": got["taken_back"], "watch": got["watch"], "other_month": got["other_month"], "bill": got["bill"], "inputs": inputs}
    core = {"v": SHEET, "deal_sha256": deal["sha256"], "agent": deal["terms"]["agent"], "agent_did": deal["terms"].get("agent_did"), "month": got["month"], "closes": got["closes"], "seller": deal["seller"], "buyer": deal["buyer"],
            "claimed": got["claimed"], "counts": got["counts"], "disputed": got["disputed"], "taken_back": len(got["taken_back"]), "last": last,
            "previous": digest(sheets[-1]["core"]) if sheets else None, "details_sha256": digest({"salt": deal["salt"], "details": details})}
    return {"v": FILE, "final": got["final"], "core": core, "details": details, "signed": None}


_CORE = {"v", "deal_sha256", "agent", "agent_did", "month", "closes", "seller", "buyer", "claimed", "counts", "disputed", "taken_back", "last", "previous", "details_sha256"}


def core_problems(c: Any) -> list[str]:
    """Whether a month's figures are whole. They are what both sides sign and what a work record shows."""
    count = lambda v: isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 100_000  # noqa: E731
    if not isinstance(c, dict) or c.get("v") != SHEET or set(c) != _CORE:
        return [f"not a {SHEET}"]
    if not isinstance(c["month"], str) or not MONTH.fullmatch(c["month"]) or not isinstance(c["counts"], dict) or set(c["counts"]) != set(RESULTS) \
            or not all(count(v) for v in (*c["counts"].values(), c["claimed"], c["disputed"], c["taken_back"])) or not isinstance(c["last"], bool) or not _line(c["agent"]) or not (c["agent_did"] is None or isinstance(c["agent_did"], str)) \
            or not all(isinstance(c[k], str) for k in ("deal_sha256", "closes", "seller", "buyer", "details_sha256")) or not (c["previous"] is None or isinstance(c["previous"], str)):
        return ["the figures are not whole"]
    out = []
    if sum(c["counts"].values()) < c["claimed"]:
        out.append("fewer results than works")
    if c["disputed"] > c["counts"]["unclear"]:
        out.append("more disputes than unclear works")
    return out


def signed_by(sheet: dict) -> tuple[list[str], list[str]]:
    """``(key ids that signed this month's figures, what is wrong with the signatures)``."""
    doc, core = sheet.get("signed"), sheet["core"]
    if doc is None:
        return [], []
    try:
        offer = check_offer(doc)
    except DealError as e:
        return [], [f"the signature does not hold up: {e}"]
    if digest(doc["terms"]) != digest(core):
        return [], ["the signatures are for other figures"]
    kids = [offer["kid"]]
    if doc.get("accept") is not None:
        res = verify_deal(doc)
        if not res["ok"]:
            return [], [f"the second signature does not hold up: {res['errors'][0]}"]
        kids.append(res["accept_kid"])
    odd = [k for k in kids if k not in (core["seller"], core["buyer"])]
    return kids, ([f"signed by {odd[0]}, which is not a side of this deal"] if odd else [])


def problems(sheet: Any, deal: dict) -> list[str]:
    """Everything about a sheet that can be checked without the files it was counted from."""
    if not isinstance(sheet, dict) or sheet.get("v") != FILE or not isinstance(sheet.get("details"), dict):
        return ["not a file `verfy timesheet` wrote"]
    c, d = sheet.get("core"), sheet["details"]
    out = core_problems(c)
    if out:
        return out
    if c["deal_sha256"] != deal["sha256"] or (c["seller"], c["buyer"], c["agent"], c["agent_did"]) != (deal["seller"], deal["buyer"], deal["terms"]["agent"], deal["terms"].get("agent_did")) or d.get("terms") != deal["terms"]:
        out.append("it belongs to another deal")
    if c["details_sha256"] != digest({"salt": deal["salt"], "details": d}):
        out.append("the rows were changed after the month was counted")
        return out
    if c["closes"] != closes(c["month"], deal["terms"]["wait_days"]):
        out.append("the closing day is not the deal's")
    try:
        rows, b, one = d["rows"], d["bill"], Money.major(deal["terms"]["price"]["amount"], deal["terms"]["price"]["currency"])
        price, own = one.minor, one.minor * c["claimed"]
        counts = {r: sum(x["result"] == r for x in rows) for r in RESULTS}
        done, back = counts["confirmed"] * price, len(d["taken_back"]) * price
        total = done - back + b["carried_in_minor"]
        keys = [r["order"] for r in rows if r["result"] == "confirmed"]
        if counts != c["counts"] or len(d["taken_back"]) != c["taken_back"] or sum(r["line"] is not None for r in rows) != c["claimed"] or len(set(keys)) != len(keys) \
                or (b["currency"], b["price_minor"], b["confirmed_minor"], b["taken_back_minor"], b["due_minor"], b["carried_out_minor"], b["sellers_own_minor"], b["difference_minor"]) \
                != (one.currency, price, done, back, max(0, total), min(0, total), own, own - done):
            out.append("the figures do not add up")
    except (KeyError, TypeError):
        out.append("the rows are not whole")
    return out + signed_by(sheet)[1]


def chain_problems(cores: list[dict], first: str) -> list[str]:
    """Whether these are the deal's months from the first one on, with none left out, changed or put in."""
    out, want, before = [], first, None
    for c in cores:
        if c["month"] != want:
            out.append(f"{want} is missing" if c["month"] > want else f"{c['month']} is out of place")
            return out
        if c["previous"] != (digest(before) if before else None):
            out.append(f"{c['month']} was signed after another {before['month']}" if before else f"{c['month']} names a month before it")
        if before and before["last"]:
            out.append(f"{before['month']} was signed as the last month")
        if before and c["deal_sha256"] != before["deal_sha256"]:
            out.append(f"{c['month']} belongs to another deal")
        want, before = next_month(want), c
    return out
