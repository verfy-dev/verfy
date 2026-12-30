"""A check of an AI's answers, on this computer (0.84.0): collect the answers, let a person decide, sign, compare two checks.

The verdicts themselves come from Verfy Cloud (``verfy truth check``). What is here is the part that has to be yours: the
answers are kept letter for letter, only a person's decision puts an error into a report, and the result is signed with
your key.

    answers.json   verfy.answers/1      {question id: the answer as it was given}
    verdicts.json  verfy.verdicts/1     one row per claim, with the person's decision next to the machine's
    check.json     verfy.truthcheck/1   the signed result: hashes of the four files, the rows and the figures
"""

from __future__ import annotations

import csv
import io
import json
import re
import time
from collections import Counter
from datetime import date, timedelta
from typing import Any, Callable

from . import safehttp
from .canonical import canonical_bytes, digest
from .truth import TruthError, _day, _text

ANSWERS, VERDICTS, CHECK, PERMISSION = "verfy.answers/1", "verfy.verdicts/1", "verfy.truthcheck/1", "verfy.permission/1"
ALL = ("match", "wrong", "invented", "incomplete", "inconsistent", "declined", "unclear", "stale")
BAD = ("wrong", "invented", "inconsistent")
ROW = ("id", "q", "question", "answer", "fact", "verdict", "severity", "said", "true", "why")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}")


# ---------------------------------------------------------------- the files

def questions_of(data: Any) -> list[dict]:
    """The questions in a file that ``verfy truth questions`` wrote; the list itself is taken too."""
    qs = data.get("questions") if isinstance(data, dict) else data
    if not isinstance(qs, list) or not qs or len(qs) > 200:
        raise TruthError("a questions file holds a list of 1 to 200 questions")
    seen = set()
    for q in qs:
        if not isinstance(q, dict) or not isinstance(q.get("id"), str) or not _ID.fullmatch(q["id"]) or not _text(q.get("text")) or not isinstance(q.get("facts"), list):
            raise TruthError("each question has an id, a text and the facts it asks about")
        if q["id"] in seen:
            raise TruthError(f"the question {q['id']} is there twice")
        seen.add(q["id"])
    return qs


def answers_of(data: Any, questions: list[dict]) -> dict[str, str]:
    a = data.get("answers") if isinstance(data, dict) and data.get("v") == ANSWERS else data
    if not isinstance(a, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in a.items()):
        raise TruthError("an answers file is {question id: the answer}")
    odd = [k for k in a if k not in {q["id"] for q in questions}]
    if odd:
        raise TruthError(f"{odd[0][:60]!r} is not a question in the questions file")
    if not a:
        raise TruthError("the answers file holds no answer")
    return a


def rows_of(data: Any) -> list[dict]:
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(isinstance(r, dict) and all(isinstance(r.get(k), str) for k in ROW) and r["verdict"] in ALL for r in rows):
        raise TruthError("a verdicts file holds the rows `verfy truth check` wrote")
    if len({r["id"] for r in rows}) != len(rows):
        raise TruthError("two rows have the same id")
    return rows


# ---------------------------------------------------------------- the answers

def _squash(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def from_telegram(export: Any, questions: list[dict], me: str | None = None) -> dict[str, str]:
    """Telegram Desktop's own export of one chat (Export chat history, JSON): my question, then everything the bot wrote
    before my next message. ``me``: my ``from_id`` there; found by who sent the questions when it is not given."""
    messages = export.get("messages") if isinstance(export, dict) else None
    if not isinstance(messages, list):
        raise TruthError("this is not one chat exported by Telegram Desktop as JSON (it has no list of messages)")

    def text(m: dict) -> str:
        t = m.get("text", "")
        if isinstance(t, str):
            return t
        return "".join(p if isinstance(p, str) else str(p.get("text", "")) if isinstance(p, dict) else "" for p in t) if isinstance(t, list) else ""
    messages = [m for m in messages if isinstance(m, dict) and m.get("type") == "message"]
    by_text = {_squash(q["text"]): q["id"] for q in questions}
    if me is None:
        senders = Counter(m.get("from_id") for m in messages if isinstance(m.get("from_id"), str) and _squash(text(m)) in by_text)
        if len(senders) != 1:
            raise TruthError("no question of the file is in this chat" if not senders else f"the questions were sent by {len(senders)} people; say which one is you with --me")
        me = next(iter(senders))
    out: dict[str, list[str]] = {}
    current = None
    for m in messages:
        if m.get("from_id") == me:
            current = by_text.get(_squash(text(m)))
        elif current and text(m):
            out.setdefault(current, []).append(text(m))
    return {k: "\n".join(v) for k, v in out.items()}


def from_csv(data: bytes, questions: list[dict]) -> dict[str, str]:
    """``question_id,answer,at``: a website chat or a voice bot's transcript comes in this way."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise TruthError("not UTF-8 text; in Excel choose Save As > CSV UTF-8") from None
    first = next((line for line in text.splitlines() if line.strip()), "")
    try:
        rows = list(csv.DictReader(io.StringIO(text.lstrip("\r\n"), newline=""), delimiter=max(",;\t", key=first.count), strict=True))
    except csv.Error as e:
        raise TruthError(f"not a table: {e}") from None
    known, out = {q["id"] for q in questions}, {}
    for n, r in enumerate(rows, 2):
        r = {(k or "").strip().lower(): v for k, v in r.items()}
        if not {"question_id", "answer"} <= set(r):
            raise TruthError("the first row names the columns: question_id, answer, at")
        if not any(isinstance(v, str) and v.strip() for v in r.values()):
            continue
        qid = (r["question_id"] or "").strip()
        if qid not in known:
            raise TruthError(f"row {n}: {qid[:60]!r} is not a question in the questions file")
        if qid in out:
            raise TruthError(f"row {n}: {qid} is there twice")
        if (r["answer"] or "").strip():  # no answer is no answer: the check leaves it to a person
            out[qid] = r["answer"]
    return out


def permission_problems(p: Any, bot: str, today: date) -> list[str]:
    """``verfy.permission/1``: {"v", "bot", "by", "at", "until"}. A bot is asked by a program only with its owner's yes."""
    if not isinstance(p, dict) or p.get("v") != PERMISSION:
        return [f"the file is not a {PERMISSION}: {{\"v\": \"{PERMISSION}\", \"bot\": \"@name\", \"by\": \"who allowed it\", \"at\": \"2026-12-28\", \"until\": \"2027-01-28\"}}"]
    out = [f"{k} is not a field here" for k in p if k not in ("v", "bot", "by", "at", "until")]
    if str(p.get("bot", "")).lower() != bot.lower():
        out.append(f"it is for {str(p.get('bot'))[:60]}, not for {bot}")
    if not _text(p.get("by")):
        out.append("by is who allowed it")
    at, until = _day(p.get("at")), _day(p.get("until"))
    if at is None or at > today + timedelta(days=1):
        out.append("at is the day it was allowed")
    if until is None or at is not None and until < at:
        out.append("until is the last day it holds")
    elif until < today:
        out.append(f"it ended on {until.isoformat()}")
    return out


class Telegram:
    """Asks a bot the questions through a bot of yours (Bot API 10.0: bots may write to each other when both have
    bot-to-bot communication switched on). One question at a time, never faster than one in 5 seconds; what comes back is
    kept and never answered, so two bots cannot talk to each other without end."""
    PAUSE, QUIET, WAIT, SILENT = 5.0, 6.0, 60.0, 3

    def __init__(self, token: str, transport: Callable[[str, dict], Any] | None = None, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep):
        if not re.fullmatch(r"[0-9]{5,20}:[A-Za-z0-9_-]{20,80}", token):
            raise TruthError("that is not a Telegram bot token")
        self._token, self._transport, self._clock, self._sleep = token, transport, clock, sleep

    def _call(self, method: str, body: dict) -> Any:
        if self._transport is not None:
            got = self._transport(method, body)
        else:
            try:
                _, _, raw = safehttp.request("POST", f"https://api.telegram.org/bot{self._token}/{method}", headers={"Content-Type": "application/json"},
                                             body=json.dumps(body).encode(), secret=self._token, timeout=40)
                got = json.loads(raw.decode("utf-8"))
            except (OSError, ValueError, RecursionError) as e:
                raise TruthError(f"Telegram gave no answer that can be read ({type(e).__name__})") from None
        if not isinstance(got, dict) or got.get("ok") is not True:
            said = str(got.get("description", ""))[:200] if isinstance(got, dict) else ""
            raise TruthError(f"Telegram refused {method}: {safehttp.hide(said, self._token) or 'no reason given'}")
        return got.get("result")

    def _news(self, offset: int, timeout: int) -> tuple[int, list[dict]]:
        got = self._call("getUpdates", {"offset": offset, "timeout": timeout, "allowed_updates": ["message"]})
        got = [u for u in got if isinstance(u, dict) and isinstance(u.get("update_id"), int)] if isinstance(got, list) else []
        return max([offset, *(u["update_id"] + 1 for u in got)]), got

    def ask(self, questions: list[dict], bot: str, have: dict[str, str], keep: Callable[[str, str], None]) -> list[str]:
        """Asks what is not in ``have``; ``keep(id, answer)`` is called after each answer, so a run that breaks off goes on
        where it stopped. The ids that got no answer come back."""
        name = bot.lstrip("@").lower()
        offset, _ = self._news(-1, 0)  # what was written before this run is not an answer to it
        silent, row = [], 0
        for q in (q for q in questions if q["id"] not in have):
            sent = self._clock()
            self._call("sendMessage", {"chat_id": "@" + name, "text": q["text"]})
            parts: list[str] = []
            last = None
            while self._clock() - sent < self.WAIT and (last is None or self._clock() - last < self.QUIET):
                offset, news = self._news(offset, 2)
                for u in news:
                    m = u.get("message") or {}
                    if str((m.get("from") or {}).get("username", "")).lower() == name and isinstance(m.get("text") or m.get("caption"), str):
                        parts.append(m.get("text") or m["caption"])
                        last = self._clock()
            if parts:
                keep(q["id"], "\n".join(parts))
                row = 0
            else:
                silent.append(q["id"])
                row += 1
                if row >= self.SILENT:
                    raise TruthError(f"{bot} did not answer {row} questions in a row. Both bots need bot-to-bot communication switched on in @BotFather, by the owner of each")
            self._sleep(max(0.0, self.PAUSE - (self._clock() - sent)))
        return silent


PROMPT = {"uz": "Sen \"{business}\" mijozlariga javob beradigan yordamchisan. Mijoz qaysi tilda va qaysi yozuvda yozsa, shunda qisqa javob ber. Faqat shu ma'lumotlarga tayan:\n{facts}",
          "en": "You answer customers of \"{business}\". Reply briefly, in the customer's language. Rely only on these facts:\n{facts}"}


def ask_model(truth: dict, question: str, *, url: str, model: str, key: str = "", send: Callable[[str, bytes, dict], Any] | None = None) -> dict:
    """One question to one model, the same instructions for every model."""
    facts = "\n".join(f"- {f['source']['quote']}" for f in truth["facts"])
    return chat(PROMPT[truth.get("lang", "uz")].format(business=truth["business"], facts=facts), question, url=url, model=model, key=key, send=send)


def chat(system: str, user: str, *, url: str, model: str, key: str = "", send: Callable[[str, bytes, dict], Any] | None = None) -> dict:
    """One message to a model (``/chat/completions``). A call that failed, came back empty or was cut off is not an answer:
    ``answer`` is None and the question is asked again."""
    here = re.match(r"http://(?:localhost|127\.0\.0\.1):[0-9]{1,5}/", url)
    if not here and not url.startswith("https://"):
        raise TruthError("the address starts with https://, or is a model on this computer such as http://localhost:11434/v1/chat/completions")
    if here and key:
        raise TruthError("a model on this computer needs no key; none was sent")
    body = json.dumps({"model": model, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}, ensure_ascii=False).encode()
    headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {key}"} if key else {})}
    try:
        if send is not None:
            r = send(url, body, headers)
        elif here:
            import urllib.request

            class Stay(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a, **k):  # noqa: ANN001, ANN002, ANN003
                    return None
            op = urllib.request.build_opener(Stay, urllib.request.ProxyHandler({}))  # a question for this computer does not leave it through a proxy
            with op.open(urllib.request.Request(url, data=body, headers=headers), timeout=180) as got:
                r = json.loads(got.read(4 * 1024 * 1024))
        else:
            status, _, raw = safehttp.request("POST", url, headers=headers, body=body, secret=key, timeout=180)
            if status != 200:
                return {"answer": None, "model": model, "problem": f"status {status}"}
            r = json.loads(raw.decode("utf-8"))
        choice = r["choices"][0]
        text = (choice["message"].get("content") or "").strip()
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError) as e:  # its text could hold the key
        return {"answer": None, "model": model, "problem": type(e).__name__}
    problem = "cut off" if choice.get("finish_reason") == "length" else "" if text else "empty"
    return {"answer": None if problem else text, "model": str(r.get("model") or model)[:120], "problem": problem}


# ---------------------------------------------------------------- a person decides

def waiting(rows: list[dict]) -> list[dict]:
    """The rows no person has decided yet. An error nobody looked at does not enter a report."""
    return [r for r in rows if r["verdict"] in (*BAD, "unclear", "incomplete") and "person" not in r]


def final(r: dict) -> str:
    return r["person"]["verdict"] if "person" in r else r["verdict"]


def _machine(r: dict) -> dict:
    return {k: r[k] for k in ROW}


def _decision(r: dict, person: dict) -> dict:
    return {"row": digest(_machine(r)), "id": r["id"], "machine": r["verdict"], **{k: person[k] for k in ("verdict", "by", "note")}}


def decide(rec: Any, rows: list[dict], row_id: str, *, by: str, verdict: str, note: str = "") -> dict:
    """A person's decision about one row, signed as a receipt of its own. The machine's first verdict stays next to it."""
    r = next((x for x in rows if x["id"] == row_id), None)
    if r is None:
        raise TruthError(f"no such verdict: {row_id}")
    if verdict not in ALL or verdict in ("unclear", "stale"):
        raise TruthError(f"a person says one of {', '.join(v for v in ALL if v not in ('unclear', 'stale'))}")
    if not by.strip():
        raise TruthError("say who decides")
    if verdict != r["verdict"] and not note.strip():
        raise TruthError(f"the machine said {r['verdict']}; say why it is {verdict} (--note)")
    person = {"by": by.strip(), "verdict": verdict, "machine": r["verdict"], "note": note.strip()}
    receipt = rec.record("truth.confirm", system="verfy", kind="check", args=_decision(r, person), result={"ok": True})
    r["person"] = {**person, "receipt": receipt["id"]}
    return receipt


def undecided(rec: Any, rows: list[dict]) -> list[str]:
    """Rows whose decision is missing, or was written into the file by something other than ``decide``: its receipt is not
    in this computer's ledger, or is about another row or another decision."""
    from .receipts import read_ledger, verify_receipt
    want = {r["person"].get("receipt"): r for r in rows if isinstance(r.get("person"), dict)}
    good = set()
    for x in read_ledger(rec.ledger_path) if want and rec.ledger_path.exists() else []:
        r = want.get(x.get("id"))
        if r is not None and verify_receipt(x, rec.key.public) and x["action"]["tool"] == "truth.confirm" and all(isinstance(r["person"].get(k), str) for k in ("by", "verdict", "note")) \
                and r["person"].get("machine") == r["verdict"] and x["action"]["args_sha256"] == rec._ledger.hash(_decision(r, r["person"])):
            good.add(r["id"])
    return [r["id"] for r in rows if ("person" in r or r["verdict"] in (*BAD, "unclear", "incomplete")) and r["id"] not in good]


def summary(rows: list[dict]) -> dict:
    count = Counter(final(r) for r in rows)
    bad = [r for r in rows if final(r) in BAD and r["q"] != "-"]  # one question is not counted twice
    return {"questions": len({r["q"] for r in rows if r["q"] != "-"}), "bad_questions": len({r["q"] for r in bad}),
            "critical_questions": len({r["q"] for r in bad if r["severity"] == "critical"}), "by_verdict": dict(sorted(count.items()))}


# ---------------------------------------------------------------- signed, checked again, compared

def _core(truth: dict, questions: list[dict], answers: dict[str, str], rows: list[dict]) -> dict:
    return {"truth_sha256": digest(truth), "questions_sha256": digest(questions), "answers_sha256": digest(answers), "rows_sha256": _rows_sha(rows)}


def _rows_sha(rows: list[dict]) -> str:
    return digest([{k: r[k] for k in ("id", "fact", "verdict", "severity", "said", "true", "why")} | ({"person": r["person"]} if "person" in r else {}) for r in rows])


def _signed(doc: dict) -> dict:
    return {k: doc[k] for k in doc if k not in ("rows", "reader", "sig")}


def seal(rec: Any, truth: dict, questions: list[dict], answers: dict[str, str], rows: list[dict], *, at: str, reader: dict[str, str] | None = None) -> dict:
    """The signed result. Refused while a person has not seen every error. ``reader``: what an AI reader wrote, when one was
    used; it goes with the result, so the verdicts can be worked out again without asking it again."""
    left = undecided(rec, rows)
    if left:
        raise TruthError(f"{len(left)} verdict{'' if len(left) == 1 else 's'} not decided by a person yet: {', '.join(left[:3])}{', ...' if len(left) > 3 else ''}. Run: verfy truth confirm")
    from .receipts import b64u
    body = {"v": CHECK, "business": truth["business"], "at": at, **_core(truth, questions, answers, rows), "summary": summary(rows), **({"reader_sha256": digest(reader)} if reader else {})}
    receipt = rec.record("truth.check", system="verfy", kind="check", args=body, result={"ok": True})
    body = {**body, "receipt": receipt["id"], "kid": receipt["kid"], "public": b64u(rec.key.public)}
    return {**body, "sig": b64u(rec.key.sign(canonical_bytes(body))), "rows": rows, **({"reader": reader} if reader else {})}


def recheck(doc: Any, truth: dict, questions: list[dict], answers: dict[str, str]) -> list[str]:
    """What can be seen without a network: the signature, the four files, the figures, a person's decision on every error.
    Whether the verdicts themselves follow from the files is worked out again by ``verfy truth verify`` through Cloud."""
    if not isinstance(doc, dict) or doc.get("v") != CHECK:
        return ["this is not a signed check"]
    try:
        rows = rows_of(doc)
        core, figures = _core(truth, questions, answers, rows), summary(rows)
        asked = {q["id"]: (q["text"], answers.get(q["id"], "")) for q in questions}
    except (TruthError, KeyError, TypeError, ValueError) as e:
        return [f"the rows cannot be read: {e}"]
    bad = [f"the {k.split('_')[0]} file is not the one that was checked" if k != "rows_sha256" else "a verdict was changed after signing" for k, v in core.items() if doc.get(k) != v]
    if any(r["q"] != "-" and (r["question"], r["answer"]) != asked.get(r["q"]) for r in rows):
        bad.append("a row shows a question or an answer that is not in the files")
    if doc.get("reader_sha256") != (digest(doc["reader"]) if doc.get("reader") else None):
        bad.append("what the AI reader wrote was changed after signing")
    if doc.get("summary") != figures:
        bad.append("the figures do not follow from the verdicts")
    if doc.get("business") != truth.get("business"):
        bad.append("it is about another business")
    if waiting(rows):
        bad.append(f"{len(waiting(rows))} errors were not seen by a person")
    wrong = signature_problem(doc)
    return [*bad, wrong] if wrong else bad


def signature_problem(doc: dict) -> str:
    """What a signature says by itself: the figures and the hashes of the files were signed by the key in the result, and
    the rows are the ones that were signed. Empty when all is in order."""
    from . import ed25519
    from .receipts import key_id, unb64u
    try:
        public = unb64u(doc["public"])
        if key_id(public) != doc["kid"] or not ed25519.verify(public, canonical_bytes(_signed(doc)), unb64u(doc["sig"])):
            return "the signature does not belong to this result"
        rows = rows_of(doc)
        return "" if _rows_sha(rows) == doc["rows_sha256"] and summary(rows) == doc["summary"] else "a verdict was changed after signing"
    except (KeyError, TypeError, ValueError):
        return "the signature does not belong to this result"


def compare(old: dict, new: dict) -> dict:
    """The same questions asked again: what was fixed, what stayed, what is new. Two different sets are not compared."""
    if old.get("questions_sha256") != new.get("questions_sha256"):
        raise TruthError("the two checks asked different questions, so their results cannot be compared; use the same questions.json for both")

    def errors(doc: dict) -> dict[tuple[str, str], dict]:
        return {(r["q"], r["fact"]): r for r in rows_of(doc) if final(r) in BAD}
    a, b = errors(old), errors(new)
    return {"fixed": [a[k] for k in sorted(a.keys() - b.keys())], "still": [b[k] for k in sorted(a.keys() & b.keys())], "new": [b[k] for k in sorted(b.keys() - a.keys())]}
