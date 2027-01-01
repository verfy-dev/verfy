"""An agent's work record (0.84.0): what it did, month by month, in numbers both sides signed.

A passport says who an agent is. A work record says what came of its work: how many works were confirmed, not found,
returned or disputed, in which months. A shop or a bank reads it and decides for itself; there is no score in it.

It is a W3C Verifiable Credential (the same proof as a passport's) whose subject is the agent's ``did:key`` and whose
parts are the signed months of ``verfy timesheet`` as they are: the figures, the seller's signature and the customer's.
So the agent and its owner cannot write a number into it, and:

* every month names the hash of the month before, and the first one names none: a month left out, changed or put in
  shows, and so does a bad month at the end, because the record stops being valid a month after the next sheet closed;
* the months are for one agent key, which both sides signed: the months of one agent do not fit another.

What it cannot show: a deal its owner left out entirely, and who holds a customer's key. ``check`` says both, always.
No customer, order or price is in it, and the customer agreed to it by signing a deal that names the agent's key.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

from . import passport, timesheet
from .identity import did_key, public_from_did
from .receipts import Key, key_id

TYPE = "VerfyWorkRecord"
#: how long after a month closes its signed sheet may still be missing
GRACE = 31
MAX_BYTES = 2 * 1024 * 1024
MAX_MONTHS = 240
COUNTS = (*timesheet.RESULTS, "claimed", "disputed", "taken_back")


class RecordRefused(ValueError):
    """Why there is no record, in one sentence."""


def totals(cores: list[dict]) -> dict[str, int]:
    """The months added up. A waiting work moves to the next month by itself, so only the last month's are waiting."""
    out = {k: sum(c["counts"][k] for c in cores) for k in timesheet.RESULTS} | {k: sum(c[k] for c in cores) for k in ("claimed", "disputed", "taken_back")}
    return out | {"pending": cores[-1]["counts"]["pending"], "months": len(cores)}


def _add(parts: list[dict[str, int]]) -> dict[str, int]:
    return {k: sum(p[k] for p in parts) for k in (*COUNTS, "months")}


def due_by(core: dict) -> date | None:
    """The day by which the month after this one has to be in the record; None when the deal ended with this month."""
    if core["last"]:
        return None
    first = date.fromisoformat(timesheet.next_month(core["month"]) + "-01")
    wait = (date.fromisoformat(core["closes"]) - (first - timedelta(days=1))).days
    return date.fromisoformat(timesheet.closes(timesheet.next_month(core["month"]), wait)) + timedelta(days=GRACE)


def _end(cores: list[list[dict]], start: datetime) -> datetime:
    days = [d for c in cores if (d := due_by(c[-1])) is not None]
    end = datetime.combine(min(days), datetime.min.time(), timezone.utc) + timedelta(days=1) if days else start + timedelta(days=365)
    return min(end, start + timedelta(days=365))


def build(owner: Key, deals: list[tuple[dict, list[dict]]]) -> dict:
    """The record of one agent from every deal it works under: ``[(deal, its sheets in order), ...]``."""
    if not deals:
        raise RecordRefused("name the deals: --deal deal.json (every deal the agent works under)")
    names = {d["terms"].get("agent_did") for d, _ in deals}
    if None in names:
        raise RecordRefused("the customer did not agree to a record: the deal does not name the agent's key. Make the deal with --passport, and the customer signs that too")
    if len(names) > 1:
        raise RecordRefused("these deals are about different agents; a record is of one")
    if any(d["seller"] != owner.kid for d, _ in deals):
        raise RecordRefused("this computer's key is not the seller of every one of these deals")
    start = passport._now()
    parts = []
    for d, sheets in deals:
        if not sheets:
            raise RecordRefused("a deal has no signed month yet")
        for s in sheets:
            if len(timesheet.signed_by(s)[0]) < 2:
                raise RecordRefused(f"{s['core']['month']} is not signed by both sides. A record holds every month or there is no record")
        parts.append([s["core"] for s in sheets])
    end = _end(parts, start)
    if end <= start:
        late = next(c[-1] for c in parts if (d := due_by(c[-1])) is not None and d < start.date())
        raise RecordRefused(f"{timesheet.next_month(late['month'])} closed more than {GRACE} days ago and is not signed. A record holds every month or there is no record")
    subject = {"id": names.pop(), "name": deals[0][0]["terms"]["agent"], "totals": _add([totals(c) for c in parts]), "deals": [{"months": [s["signed"] for s in sheets]} for _d, sheets in deals]}
    vc = {"@context": [passport.CONTEXT], "id": "urn:uuid:" + passport._uuid4(), "type": ["VerifiableCredential", TYPE], "issuer": did_key(owner.public),
          "validFrom": passport._iso(start), "validUntil": passport._iso(end), "credentialSubject": subject}
    out = passport.sign(vc, owner)
    bad = check(out)["problems"]
    if bad:
        raise RecordRefused(f"the record does not hold up: {bad[0]}")
    return out


def is_record(doc: Any) -> bool:
    return isinstance(doc, dict) and TYPE in (doc.get("type") if isinstance(doc.get("type"), list) else [])


def _deal(months: Any, subject: str, seller: str) -> tuple[list[dict], list[str]]:
    if not isinstance(months, list) or not 0 < len(months) <= MAX_MONTHS:
        return [], ["a deal with no months in it"]
    cores: list[dict] = []
    for m in months:
        core = m.get("terms") if isinstance(m, dict) else None
        bad = timesheet.core_problems(core)
        if bad:
            return [], [f"a month is not whole: {bad[0]}"]
        kids, odd = timesheet.signed_by({"signed": m, "core": core})
        if odd or len(kids) < 2:
            return [], [f"{core['month']}: {odd[0] if odd else 'only one side signed it'}"]
        cores.append(core)
    out = timesheet.chain_problems(cores, cores[0]["month"])
    for c in cores:
        if c["seller"] != seller:
            out.append(f"{c['month']} is another seller's")
        if c["agent_did"] != subject:
            out.append(f"{c['month']} is another agent's work")
        if c["buyer"] != cores[0]["buyer"]:
            out.append(f"{c['month']} was signed by another customer")
    return cores, out


def check(doc: Any, at: str | None = None) -> dict:
    """Everything about a record that can be told without a network. ``notes`` is what it cannot show, never empty."""
    res = passport.verify(doc)
    bad = list(res["problems"])
    out: dict[str, Any] = {"ok": False, "problems": bad, "notes": [], "agent": None, "subject": None, "issuer": None, "valid_until": None, "deals": [], "totals": None}
    if not isinstance(doc, dict):
        return out
    if not is_record(doc) or "VerifiableCredential" not in doc["type"]:
        bad.append("not a Verfy work record")
        return out
    if res["signer"] and doc.get("issuer") != res["signer"]:
        bad.append("signed by a key other than its issuer's")
    s = doc.get("credentialSubject")
    s = s if isinstance(s, dict) else {}
    out |= {"issuer": doc.get("issuer"), "valid_until": doc.get("validUntil"), "subject": s.get("id"), "agent": s.get("name")}
    try:
        public_from_did(str(s.get("id")))
        seller = key_id(public_from_did(str(doc.get("issuer"))))
    except ValueError:
        bad.append("the agent or the issuer is not an Ed25519 did:key")
        return out
    deals = s.get("deals")
    if not isinstance(deals, list) or not 0 < len(deals) <= 200:
        bad.append("no months in it")
        return out
    parts, seen = [], set()
    for d in deals:
        cores, odd = _deal(d.get("months") if isinstance(d, dict) else None, str(s["id"]), seller)
        bad += odd
        if not cores:
            continue
        if cores[0]["deal_sha256"] in seen:
            bad.append("one deal is in it twice")
        if cores[-1]["agent"] != s.get("name"):
            bad.append("the agent's name is not the one both sides signed")
        seen.add(cores[0]["deal_sha256"])
        parts.append(cores)
        out["deals"].append({"customer": cores[0]["buyer"], "ended": cores[-1]["last"], "months": [{"month": c["month"], "claimed": c["claimed"], "disputed": c["disputed"], "taken_back": c["taken_back"], **c["counts"]} for c in cores]})
    start, end, now = passport._time(doc.get("validFrom")), passport._time(doc.get("validUntil")), passport._time(at) if at else passport._now()
    if start is None or end is None or now is None:
        bad.append("validFrom or validUntil is missing")
    elif parts and not bad:
        if end > _end(parts, start):
            late = min((c[-1] for c in parts if due_by(c[-1])), key=due_by, default=None)
            bad.append(f"{timesheet.next_month(late['month'])} should be in it by then, and is not" if late else "it is valid for more than a year")
        elif now < start:
            bad.append("not valid yet")
        elif now > end:
            bad.append(f"out of date since {doc['validUntil'][:10]}: a newer month should be in it by now")
    if parts and not bad:
        out["totals"] = _add([totals(c) for c in parts])
        if s.get("totals") != out["totals"]:
            bad.append("its totals are not the sum of its months")
    n, who = len(parts), len({c[0]["buyer"] for c in parts})
    out["notes"] = [f"it holds {n} deal{'' if n == 1 else 's'}; one the owner left out cannot be seen from here, so ask",
                    f"{who} customer key{'' if who == 1 else 's'} signed it; a key does not say who holds it"]
    out["ok"] = not bad
    return out


def table(res: dict) -> str:
    """The record in words and numbers, for a terminal."""
    t = res["totals"]
    head = f"{'month':<9}{'claimed':>9}{'confirmed':>11}{'not found':>11}{'returned':>10}{'repeated':>10}{'other sum':>11}{'waiting':>9}{'unclear':>9}{'disputed':>10}{'back later':>12}"
    lines = []
    for i, d in enumerate(res["deals"], 1):
        lines += [f"Deal {i}, customer {d['customer']}" + (" (ended)" if d["ended"] else ""), head]
        for m in d["months"]:
            lines.append(f"{m['month']:<9}{m['claimed']:>9}{m['confirmed']:>11}{m['not_found']:>11}{m['refunded']:>10}{m['duplicate']:>10}{m['wrong_amount']:>11}{m['pending']:>9}{m['unclear']:>9}{m['disputed']:>10}{m['taken_back']:>12}")
    if t:
        lines.append(f"In all: {t['confirmed']} of {t['claimed']} claimed works confirmed, from {t['months']} signed monthly sheet(s); the money of {t['taken_back']} of them went back later; {t['not_found']} not found, {t['disputed']} disputed.")
    return "\n".join(lines)
