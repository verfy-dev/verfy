"""The truth file (``verfy.truth/1``): what a business really charges, how long it really takes and what its rules are.

An AI's answer is compared with this file, so nothing is a truth here without the place it was read, the words that stand
there and the day they were read. A file that lacks one of the three is refused, and nothing is filled in for you.

    problems(truth)     everything that is wrong with a file, in words; an empty list means it can be used
    stale(truth)        facts read longer ago than ``valid_days``: they are not compared, they are read again
    from_csv(data)      the same facts from a table
    form(business)      an empty form to fill in; it does not pass until it is filled in
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import unicodedata
from datetime import date, timedelta
from typing import Any

V = "verfy.truth/1"
VALID_DAYS = 30
CURRENCIES = ("UZS", "USD", "EUR", "GBP", "RUB")
CHOICES = {
    "kind": ("money", "duration", "policy"),
    "currency": CURRENCIES,
    "qualifier": ("exact", "from", "up_to"),
    "per": ("once", "hour", "day", "week", "month", "year"),
    "unit": ("minute", "hour", "day", "week", "month", "year"),
    "topic": ("refund", "discount", "exists", "done"),
}
ANSWERS = ("yes", "no", "unknown")
FIELDS = {"money": ("value", "max", "currency", "qualifier", "per"), "duration": ("min", "max", "unit"), "policy": ("topic", "value")}
SOURCE = ("where", "quote", "at")
COLUMNS = ("id", "kind", "value", "currency", "qualifier", "per", "min", "max", "unit", "topic", "label", "words", *SOURCE)
# What `verfy truth draft` writes besides plain words: a word that must begin here (\\b), "- or space" and the endings of a
# short word. Nothing else of a regular expression is allowed, so a file cannot make a comparison run for ever.
ENDINGS = r"(?:n?ing|ni|ga|dan|da|lar\w*|i|im\w*|si|mi|chi)?\b"
_WORD = re.compile(r"(?:\\b)?(?:[^\\^$.|?*+()\[\]{}\n]|\\[^\w\s]|\[- \])+(?:" + re.escape(ENDINGS) + ")?")

_APOSTROPHES = "ʻʼ’‘`´′ʹ‛"
_NEW_LATIN = {"ö": "o'", "ğ": "g'", "ş": "sh", "ç": "ch"}
_CYRILLIC = dict(zip("абвгдежзийклмнопрстуфхыэқҳ", "abvgdejziyklmnoprstufxieqh")) | {
    "ё": "yo", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "sh", "ъ": "'", "ь": "", "ю": "yu", "я": "ya", "ў": "o'", "ғ": "g'"}


class TruthError(ValueError):
    pass


def plain(text: str) -> str:
    """Old Latin, new Latin and Cyrillic in one spelling: small old-Latin letters. Only for comparing, never for showing."""
    s = unicodedata.normalize("NFKC", text)
    for a in _APOSTROPHES:
        s = s.replace(a, "'")
    s = s.replace("–", "-").replace("—", "-").replace("−", "-").lower()
    s = re.sub(r"\*\*|__|`|(?<!\d)\*|\*(?!\d)", "", s)
    s = re.sub(r"\bе", "yе", s)  # a word that begins with a Cyrillic "е": "етказиб" is "yetkazib"
    return re.sub(r"[ \t\u00a0\u2009\u202f]+", " ", "".join(_NEW_LATIN.get(c) or _CYRILLIC.get(c, c) for c in s))


# ---------------------------------------------------------------- checking

def _text(x: Any) -> bool:
    return isinstance(x, str) and bool(x.strip())


def _number(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _choice(f: dict, key: str) -> list[str]:
    return [] if f.get(key) in CHOICES[key] else [f"{key} is one of {', '.join(CHOICES[key])}"]


def _day(x: Any) -> date | None:
    if not isinstance(x, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", x):
        return None
    try:
        return date.fromisoformat(x)
    except ValueError:
        return None


def _source(src: Any, today: date) -> list[str]:
    if not isinstance(src, dict):
        return ["source is needed: where it was read, the quote (the words that stand there) and at (the day, 2026-12-28)"]
    out = [f"source: {k} is not a field here" for k in src if k not in SOURCE]
    gone = [k for k in ("where", "quote") if not _text(src.get(k))]
    if src.get("at") in (None, ""):
        gone.append("at")
    if gone:
        out.append(f"source: {', '.join(gone)} missing; a fact needs where it was read, the quote and the day (at)")
    if "at" not in gone:
        day = _day(src["at"])
        if day is None:
            out.append(f"source: at is a day such as 2026-12-28, not {src['at']!r}")
        elif day > today + timedelta(days=1):  # one day more: it is already tomorrow somewhere
            out.append(f"source: at is a day that has not come yet ({src['at']})")
    return out


def _words(words: Any) -> list[str]:
    if not isinstance(words, list) or not words:
        return ["words is needed: a list of words an answer uses for this thing, such as [\"divan\"]; they tell which price is whose"]
    out = []
    for w in words:
        if not isinstance(w, str) or len(w.strip()) < 2:
            out.append(f"words: {w!r} is not a word of two letters or more")
        elif len(w) > 160 or not _WORD.fullmatch(w):
            out.append(f"words: {w!r} holds a sign; write letters, digits, spaces, ' and - only")
        elif "\\" not in w and "[" not in w and plain(w).strip() != w:
            out.append(f"words: write {plain(w).strip()!r} instead of {w!r}; answers are compared in small old-Latin letters")
    return out


def fact_problems(f: Any, today: date) -> list[str]:
    if not isinstance(f, dict):
        return ["not an object"]
    out = []
    if not isinstance(f.get("id"), str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", f["id"]):
        out.append("id is needed: 1 to 48 letters (a-z), digits, - and _")
    kind = f.get("kind")
    if kind not in CHOICES["kind"]:
        return out + _choice(f, "kind")
    out += [f"{k} is not a field of a {kind} fact" for k in f if k not in ("id", "kind", "label", "words", "source", *FIELDS[kind])]
    if kind == "money":
        if not _number(f.get("value")) or f["value"] < 0:
            out.append("value is the price, a number such as 4500000")
        elif "max" in f and (not _number(f["max"]) or f["max"] <= f["value"] or f.get("qualifier") != "from"):
            out.append("max is the highest price of a range: a number above value, with the qualifier from")
        out += _choice(f, "currency") + _choice(f, "qualifier") + _choice(f, "per")
    elif kind == "duration":
        if not _number(f.get("min")) or f["min"] <= 0:
            out.append("min is a number above 0")
        elif "max" in f and (not _number(f["max"]) or f["max"] < f["min"]):
            out.append("max is a number, min or above it")
        out += _choice(f, "unit")
    else:
        out += _choice(f, "topic")
        if f.get("value") not in ANSWERS:
            out.append(f"value is one of {', '.join(ANSWERS)} (unknown: the source says nothing about it)")
    if "label" in f and not isinstance(f["label"], str):
        out.append("label is text")
    if kind == "money" or "words" in f:
        out += _words(f.get("words"))
    return out + _source(f.get("source"), today)


def problems(truth: Any, today: date | None = None, *, names: list[str] | None = None) -> list[str]:
    """Everything that is wrong with the file. ``names``: what to call each fact (its row in a table); its id otherwise."""
    today = today or date.today()
    if not isinstance(truth, dict):
        return ["the file is not an object"]
    try:
        json.dumps(truth, ensure_ascii=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):
        return ["the file holds a broken character or something that is not JSON; it could not be signed later"]
    if truth.get("draft"):
        return ["this is a draft: the owner of the business reads it and confirms it first (verfy truth accept)"]
    out = [f"{k} is not a field here" for k in truth if k not in ("v", "business", "valid_days", "lang", "facts", "confirmed")]
    yes = truth.get("confirmed")
    if yes is not None and not (isinstance(yes, dict) and set(yes) == {"by", "at"} and _text(yes["by"]) and _day(yes["at"])):
        out.append("confirmed says who confirmed the facts and when: {\"by\": NAME, \"at\": \"2026-12-28\"}")
    if truth.get("v") != V:
        out.append(f"v is {V}")
    if not _text(truth.get("business")):
        out.append("business is needed: the name of the business")
    days = truth.get("valid_days", VALID_DAYS)
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 366:
        out.append("valid_days is a number of days from 1 to 366")
    if truth.get("lang", "uz") not in ("uz", "en"):
        out.append("lang is uz or en")
    facts = truth.get("facts")
    if not isinstance(facts, list) or not facts:
        return out + ["facts is needed: a list with at least one fact"]
    seen: dict[str, str] = {}
    for i, f in enumerate(facts):
        fid = f.get("id") if isinstance(f, dict) and isinstance(f.get("id"), str) else ""
        name = names[i] if names else fid or f"fact {i + 1}"
        out += [f"{name}: {p}" for p in fact_problems(f, today)]
        if fid and fid in seen:
            out.append(f"{name}: the id {fid} is used twice")
        seen.setdefault(fid, name)
    return out


def check(truth: Any, today: date | None = None) -> None:
    wrong = problems(truth, today)
    if wrong:
        raise TruthError("; ".join(wrong[:5]) + (f"; and {len(wrong) - 5} more" if len(wrong) > 5 else ""))


def stale(truth: dict, today: date | None = None) -> list[str]:
    """Ids of the facts that were read longer ago than ``valid_days``. The file must have passed ``problems``."""
    today, days = today or date.today(), timedelta(days=truth.get("valid_days", VALID_DAYS))
    return [f["id"] for f in truth["facts"] if date.fromisoformat(f["source"]["at"]) + days < today]


# ---------------------------------------------------------------- making one

def form(business: str) -> dict:
    """One empty fact of each sort. Nothing in it passes ``problems``: an example that was left in is not a price."""
    src = {"where": "", "quote": "", "at": ""}

    def money(i, per):
        return {"id": i, "kind": "money", "value": None, "currency": "UZS", "qualifier": "", "per": per, "label": "", "words": [], "source": dict(src)}

    def policy(i, topic):
        return {"id": i, "kind": "policy", "topic": topic, "value": "", "label": "", "source": dict(src)}
    return {"v": V, "business": business, "valid_days": VALID_DAYS, "facts": [
        money("price", "once"), money("monthly", "month"), {"id": "delivery", "kind": "duration", "min": None, "max": None, "unit": "day", "label": "", "source": dict(src)},
        policy("refund", "refund"), policy("discount", "discount"), policy("not-sold", "exists"), policy("no-such-order", "done")]}


def number(text: str) -> int | float:
    """``4 500 000``, ``4.500.000`` and ``1,299.50`` as numbers. What could be read in two ways (``4.500``) is refused."""
    t = re.sub(r"[ \u00a0\u2009\u202f]", " ", text.strip())
    m = re.fullmatch(r"([0-9]{1,3}(?:([ .,'])[0-9]{3})(?:\2[0-9]{3})*|[0-9]+)(?:([.,])([0-9]{1,2}))?", t)
    if not m or m.group(3) and m.group(3) == m.group(2):
        raise ValueError(f"{text!r} is not a number such as 4500000 or 1299.50")
    whole, sign, cents = m.group(1), m.group(2), m.group(4)
    if sign in (".", ",") and whole.count(sign) == 1 and not cents:
        raise ValueError(f"{text!r} can be read in two ways; write {whole.replace(sign, '')} or {whole.replace(',', '.').rstrip('0').rstrip('.')}")
    n = int(re.sub(r"[ .,']", "", whole))
    return n + int(cents) / 10 ** len(cents) if cents and int(cents) else n


def _slug(label: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", plain(label).replace("'", "")).strip("-")[:40].strip("-")


def _cells(cells: dict[str, str], n: int) -> tuple[dict, list[str]]:
    """One row of the table as a fact, and what could not be read in it."""
    f: dict[str, Any] = {"id": cells.get("id") or _slug(cells.get("label", "")) or f"row{n}"}
    src: dict[str, str] = {}
    wrong = []
    for k in COLUMNS[1:]:
        text = cells.get(k, "")
        if not text:
            continue
        if k in ("min", "max") or k == "value" and cells.get("kind", "").lower() == "money":
            try:
                f[k] = number(text)
            except ValueError as e:
                wrong.append(f"{k}: {e}")
        elif k == "words":
            f[k] = list(dict.fromkeys(w for w in (plain(x).strip() for x in text.split("|")) if w))
        elif k == "at":
            m = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{4})", text)  # what a spreadsheet makes of 2026-12-28
            src[k] = f"{m[3]}-{int(m[2]):02d}-{int(m[1]):02d}" if m else text
        elif k in SOURCE:
            src[k] = text
        else:
            f[k] = text if k == "label" else text.upper() if k == "currency" else text.lower()
    if src:
        f["source"] = src
    return f, wrong


def from_csv(data: bytes, business: str = "", today: date | None = None) -> tuple[dict | None, list[str]]:
    """A truth file from a table, and what is wrong with the table. One wrong row means no file: half a price list is worse
    than none. The words of one fact are divided by ``|``. A missing business name is left for ``problems``."""
    today = today or date.today()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, ["not UTF-8 text; in Excel choose Save As > CSV UTF-8"]
    first = next((line for line in text.splitlines() if line.strip()), "")
    comma = max(",;\t", key=first.count)
    try:
        rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=comma, strict=True))
    except csv.Error as e:
        return None, [f"not a table: {e}"]
    start = next((i for i, r in enumerate(rows) if any(c.strip() for c in r)), len(rows))
    head = [c.strip().lower() for c in rows[start]] if start < len(rows) else []
    odd = [c or "(no name)" for c in head if c not in COLUMNS]
    if not head or odd or len(set(head)) != len(head) or "kind" not in head:
        return None, [f"the first row names the columns: {', '.join(COLUMNS)}" + (f"; not known: {', '.join(odd)}" if odd else "")]
    facts, names, wrong = [], [], []
    for n, r in enumerate(rows[start + 1:], start + 2):
        if not any(c.strip() for c in r):
            continue
        if any(c.strip() for c in r[len(head):]):
            wrong.append(f"row {n}: more cells than columns; a cell with a {comma!r} in it goes between \" marks")
            continue
        fact, unread = _cells({k: c.strip() for k, c in zip(head, r)}, n)
        if unread:
            wrong += [f"row {n}: {u}" for u in unread]
            continue
        facts.append(fact)
        names.append(f"row {n}")
    if not facts and not wrong:
        return None, ["the table has no facts, only the names of the columns"]
    truth = {"v": V, "business": business, "valid_days": VALID_DAYS, "facts": facts}
    if facts:
        wrong += [p for p in problems({**truth, "business": business or "-"}, today, names=names)]
    return (None, wrong) if wrong else (truth, [])
