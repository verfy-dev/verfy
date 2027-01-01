"""``Recorder.pay()`` (0.84.0): a signed receipt before the money moves, and another after it.

Until 0.83.0 a payment was recorded when it had ended. A process that died in between left money gone and nothing
written; a full disk did the same, quietly. Here the order is turned around::

    1. a receipt with ``outcome.status`` "pending" is signed and written to disk; if that fails, nothing is sent
    2. its id goes to the payment system twice: as the idempotency key, and inside the refund (Stripe's
       ``metadata.verfy_receipt``, Shopify's ``note``), so the payment system's own record names our receipt
    3. the answer is written as a second receipt whose ``outcome.of`` is the first one's id

Calling ``pay()`` again with the same payment never starts a second one. It finds the open receipt in the ledger, asks
the payment system whether a refund already names it, and only when none does sends the request again, under the same
key. So a crash at any point ends in one of two ways: the payment was made once and is on record, or it was not made.

What the receipts hold in the open: the order, the charge, the amount and currency, and the ids and quantities of the
lines. Never a name, an email address or a card: an id with an ``@`` or a space in it is refused.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from .fileio import FileLock
from .money import Money

log = logging.getLogger("verfy")

#: how long a request may still be on its way: until then an open payment is not declared dead
IN_FLIGHT = timedelta(minutes=10)
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/#=-]{0,199}")
LINES_MAX = 100
#: the arguments a payment receipt may hold; ``verfy sync`` uploads these without --allow-args
FACTS = frozenset({"order", "charge", "amount_minor", "currency", "lines", "request", "cover", "provider_ref", "provider_status"})


class PaymentError(Exception):
    """The payment did not go as asked. ``intent`` is the receipt written before it, when there is one."""

    def __init__(self, message: str, *, intent: dict | None = None, result: dict | None = None):
        super().__init__(message)
        self.intent, self.result = intent, result


class PaymentRefused(PaymentError):
    """The payment system said no: no money moved. The refusal is on record."""


class PaymentUnknown(PaymentError):
    """The payment system did not say whether the money moved. Call ``pay()`` again with the same payment."""


class NotCovered(PaymentError):
    """A certificate was asked for and the answer was no, or could not be had. Nothing was sent."""


class ProviderRefused(Exception):
    """Raised by a payment client: the payment system definitely did not make the payment."""


class ProviderUnknown(Exception):
    """Raised by a payment client: it cannot tell."""


@dataclass(frozen=True)
class Refund:
    """One refund as the payment system shows it. ``status``: succeeded, pending, failed or canceled."""
    id: str
    status: str
    amount: Money | None = None
    body_sha256: str | None = None
    api: str | None = None


@dataclass(frozen=True)
class Payment:
    """What ``pay()`` returns. ``recovered``: an earlier, interrupted attempt had already made it."""
    intent: dict
    result: dict
    refund: Refund
    recovered: bool = False


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _when(text: Any) -> datetime:
    return datetime.fromisoformat(str(text).replace("Z", "+00:00"))


def check_facts(*, order: Any, charge: Any, amount: Any, lines: Any, request: Any) -> dict:
    """The payment as its receipt will hold it, or ValueError: ids only, and a whole amount."""
    if not isinstance(amount, Money):
        raise ValueError('the amount is Money: Money(4999, "usd") or Money.major("49.99", "USD")')
    if amount.minor <= 0:
        raise ValueError("the amount must be above 0")
    out: dict[str, Any] = {}
    for name, v in (("order", order), ("charge", charge), ("request", request)):
        if v is None and name != "order":
            continue
        if not isinstance(v, str) or not _ID.fullmatch(v):
            raise ValueError(f"{name} is an id: letters, digits and . _ : / # = - up to 200 characters, never a name or an email address")
        out[name] = v
    out.update({"amount_minor": amount.minor, "currency": amount.currency})
    if lines is not None:
        if not isinstance(lines, (list, tuple)) or len(lines) > LINES_MAX:
            raise ValueError(f"lines is a list of at most {LINES_MAX} items")
        got: dict[str, int] = {}
        for ln in lines:
            if not isinstance(ln, dict) or set(ln) != {"id", "qty"} or not isinstance(ln["id"], str) or not _ID.fullmatch(ln["id"]) \
                    or isinstance(ln["qty"], bool) or not isinstance(ln["qty"], int) or not 0 < ln["qty"] <= 1_000_000:
                raise ValueError('each line is {"id": "...", "qty": 1}')
            got[ln["id"]] = got.get(ln["id"], 0) + ln["qty"]
        out["lines"] = [{"id": k, "qty": got[k]} for k in sorted(got)]
    from ._util import redact_value
    if redact_value(out) != out:
        raise ValueError("one of the ids looks like a secret key; a receipt is not the place for it")
    return out


def is_payment_facts(args: Any) -> bool:
    """True for receipt arguments that hold a payment's facts and nothing else (``verfy sync`` uploads them)."""
    if not isinstance(args, dict) or not {"order", "amount_minor", "currency"} <= set(args) <= FACTS:
        return False
    try:
        check_facts(order=args["order"], charge=args.get("charge"), amount=Money(args["amount_minor"], args["currency"]),
                    lines=args.get("lines"), request=args.get("request"))
    except (ValueError, TypeError):
        return False
    return all(args.get(k) is None or (isinstance(args[k], str) and _ID.fullmatch(args[k])) for k in ("cover", "provider_ref", "provider_status"))


class OpenPayments:
    """The payments in a ledger that were begun and have no answer yet. Reads only what was added since the last look."""

    def __init__(self, path: Any, kid: str):
        self.path, self.kid = path, kid
        self._reset()

    def _reset(self) -> None:
        self.offset = 0
        self.open: dict[str, dict] = {}
        self.closed: dict[str, dict] = {}

    def refresh(self) -> "OpenPayments":
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            self._reset()
            return self
        if size < self.offset:  # another file in its place
            self._reset()
        if size == self.offset:
            return self
        with open(self.path, "rb") as f:
            if self.offset:
                f.seek(self.offset - 1)
                if f.read(1) != b"\n":
                    self._reset()
                    f.seek(0)
            data = f.read()
        end = data.rfind(b"\n") + 1
        for line in data[:end].splitlines():
            if b'"amount_minor"' not in line:
                continue
            try:
                self._take(json.loads(line))
            except (ValueError, KeyError, TypeError, AttributeError):
                continue  # not a receipt; `verfy ledger verify` names it
        self.offset += end
        return self

    def _take(self, r: dict) -> None:
        if r.get("kid") != self.kid or r["action"].get("kind") != "payment":
            return
        out = r["outcome"]
        if out.get("of"):  # "pending" too: the payment system has the refund, and tells later how it ended
            self.open.pop(out["of"], None)
            self.closed[out["of"]] = r
        elif out["status"] == "pending":
            self.open[r["id"]] = r


def _same(intent: dict, action: str, system: str, facts: dict) -> bool:
    act = intent["action"]
    return act["tool"] == action and act["server"] == system and {k: v for k, v in act["args"].items() if k != "cover"} == facts


def _covers(cert: Any, *, kid: str, amount: Money, now: datetime) -> str | None:
    """Why a certificate does not cover this payment, or None."""
    from .guarantee import COVERAGE
    if not isinstance(cert, dict) or cert.get("v") != COVERAGE:
        return "that is not a coverage certificate (verfy.coverage/1)"
    if cert.get("covered") is not True:
        return f"not covered: {cert.get('why') or 'no reason given'}"
    if cert.get("agent_kid") != kid:
        return "the certificate is for another agent"
    if cert.get("currency") != amount.currency or not isinstance(cert.get("amount"), int) or cert["amount"] < amount.minor:
        return f"the certificate does not cover {amount}"
    try:
        good = _when(cert["at"]) - timedelta(seconds=60) <= now < _when(cert["until"])
    except (KeyError, ValueError, TypeError):
        good = False
    return None if good else "the certificate is not in force now"


def pay(rec: Any, provider: Any, *, order: str, amount: Money, charge: str | None = None, lines: list[dict] | None = None, request: str | None = None,
        cover: Any = None, due: dict | None = None, action: str = "refund", session: str | None = None, options: dict | None = None) -> Payment:
    """Make one refund through ``provider``, once.

    ``order``, ``charge``    their ids in the shop and the payment system
    ``amount``               ``Money``; never a float
    ``lines``                what it is for: ``[{"id": line id, "qty": 1}]``
    ``request``              the customer's return or ticket id. Two equal refunds of one order that are both right (one
                             unit now, another later) need different ``request`` ids when the first has no answer yet
    ``cover``                a certificate (``verfy.coverage/1``), or ``verfy.guarantee.Coverage``, which asks for one just
                             before the receipt is written and says afterwards whether it was used
    ``due``                  ``{"due_min", "due_max"}`` from the refund policy. When the shop's own calculation
                             (Shopify's ``suggestedRefund``) says something else, a person decides (``on_ask``)
    ``options``              the payment client's own (``reason``, ``restock``, ``location``, ``shipping``)

    Raises ``ActionDenied`` when a rule, a person or a stop says no, ``PaymentRefused`` when the payment system does,
    ``PaymentUnknown`` when it does not answer (call again), ``NotCovered`` when a certificate was asked for and denied."""
    from .recorder import RecordError
    if getattr(rec, "on_error", None) != "raise":
        raise RecordError("a payment needs Recorder(on_error='raise'): no receipt, no payment")
    try:
        facts = check_facts(order=order, charge=charge, amount=amount, lines=lines, request=request)
    except ValueError as e:
        raise RecordError(str(e)) from None
    name, options = str(provider.name), dict(options or {})
    book = getattr(rec, "_open_payments", None)
    if book is None:
        book = rec._open_payments = OpenPayments(rec.ledger_path, rec.key.kid)
    lock = rec.ledger_path.with_name("payments")
    guarded = {**facts, "amount": amount.to_major()}  # what the rules and the policy read

    def earlier() -> dict | None:
        found = [r for r in book.refresh().open.values() if _same(r, action, name, facts)]
        return found[-1] if found else None

    with FileLock(lock, timeout=30.0):
        intent = earlier()
    if intent is not None:
        done = _resume(rec, provider, intent, book, lock, amount, facts, cover, action, session, options)
        if done is not None:
            return done

    decision = rec._guard(action, system=name, kind="payment", args=guarded, session=session) if rec.guards() else _only_stops(rec, action, name, guarded, session)
    try:
        prepared = provider.prepare(facts, amount, options)
    except ProviderRefused as e:
        raise PaymentRefused(f"{name}: {e}. Nothing was sent.") from None
    except ProviderUnknown as e:
        raise PaymentUnknown(f"{name}: {e}. Nothing was sent yet.") from None
    decision = _second_count(rec, provider, facts, amount, due, options, action, name, guarded, session, decision)
    cert, client = _certificate(rec, cover, amount, facts)
    args = {**facts, **({"cover": cert["id"]} if cert else {})}
    try:
        with FileLock(lock, timeout=30.0):
            other = earlier()
            if other is None:
                verdict, rules, sha = rec._decision_fields(decision)
                intent = rec._write(action, system=name, kind="payment", args=args, result=None, status="pending", session=session,
                                    approved_by=(decision or {}).get("approved_by"), include_args=True, verdict=verdict, rules=rules,
                                    policy_sha=sha, approval=(decision or {}).get("approval"))
    except BaseException:
        _give_back(client, cert)
        raise
    if other is not None:  # another process began the same payment while this one was being checked
        _give_back(client, cert)
        done = _resume(rec, provider, other, book, lock, amount, facts, client, action, session, options)
        if done is None:
            raise PaymentUnknown("another process is making this payment", intent=other)
        return done
    return _send(rec, provider, intent, book, lock, amount, args, prepared, action, session, options, client)


def _only_stops(rec: Any, action: str, system: str, args: dict, session: str | None) -> dict | None:
    """With no rules there is nothing to count, but ``verfy stop`` and a hand-over still hold."""
    why, rule = rec._held_back(action, "payment", args)
    if why:
        rec._refuse(action, system=system, kind="payment", args=args, session=session, verdict="deny",
                    findings=[{"rule": rule, "verdict": "deny", "message": why}], status="blocked", why=why)
    return None


def _second_count(rec: Any, provider: Any, facts: dict, amount: Money, due: dict | None, options: dict, action: str, system: str,
                  args: dict, session: str | None, decision: dict | None) -> dict | None:
    """The refund counted twice: by the policy (``due``) and by the shop itself. When they differ a person decides."""
    findings = []
    if due is not None:
        least, most = due.get("due_min"), due.get("due_max")
        if not all(isinstance(x, int) and not isinstance(x, bool) for x in (least, most)):
            raise ValueError("due is {'due_min': ..., 'due_max': ...} in the currency's smallest unit")
        if amount.minor > most:
            findings.append({"rule": "VFY-DUE-001", "verdict": "ask", "message": f"{amount} is more than the refund policy allows ({Money(most, amount.currency)})"})
        elif amount.minor < least:
            findings.append({"rule": "VFY-DUE-002", "verdict": "ask", "message": f"{amount} is less than the customer is owed ({Money(least, amount.currency)})"})
    if hasattr(provider, "suggested"):
        try:
            shop = provider.suggested(facts, options)
        except (ProviderRefused, ProviderUnknown) as e:
            shop, said = None, str(e)
        else:
            said = "it gave no amount"
        least, most = (due["due_min"], due["due_max"]) if due is not None else (amount.minor, amount.minor)
        if shop is None:
            findings.append({"rule": "VFY-DUE-003", "verdict": "ask", "message": f"{system}'s own calculation could not be read ({said})"})
        elif shop.currency != amount.currency or not least <= shop.minor <= most:
            findings.append({"rule": "VFY-DUE-003", "verdict": "ask", "message": f"{system} itself suggests {shop}, not {amount}"})
    if not findings:
        return decision
    approver, why, approval = rec._ask(action, system=system, kind="payment", args=args, findings=findings)
    if not approver:
        rec._refuse(action, system=system, kind="payment", args=args, session=session, verdict="ask", findings=findings, status="declined", why=why)
    before = (decision or {}).get("findings") or []
    return {"verdict": "ask", "findings": [*before, *findings], "approved_by": str(approver)[:100], **({"approval": approval} if approval else {})}


def _certificate(rec: Any, cover: Any, amount: Money, facts: dict) -> tuple[dict | None, Any]:
    if cover is None:
        return None, None
    client = None
    if not isinstance(cover, dict):
        client = cover
        cover = client.ask(agent_kid=rec.key.kid, amount=amount, facts=facts)
    why = _covers(cover, kid=rec.key.kid, amount=amount, now=_now())
    if why:
        _give_back(client, cover)
        raise NotCovered(f"{why}. Nothing was sent.")
    return cover, client


def _give_back(client: Any, cert: Any) -> None:
    """A certificate that will not be used; if this cannot be said now, it lapses by itself after 15 minutes."""
    if client is None or not isinstance(cert, dict) or cert.get("covered") is not True:
        return
    try:
        client.released(cert.get("id"))
    except Exception as e:  # noqa: BLE001
        log.info("verfy: a certificate was not given back (%s); it lapses in 15 minutes", e)


def _close(rec: Any, intent: dict, refund: Refund, book: OpenPayments, lock: Any, action: str, session: str | None) -> dict:
    """The second receipt: what the payment system answered. Written once, whoever gets there first."""
    status = {"succeeded": "ok", "pending": "pending"}.get(refund.status, "error")
    facts = {k: v for k, v in intent["action"]["args"].items() if k in ("order", "charge", "request", "cover")}
    paid = refund.amount or Money(intent["action"]["args"]["amount_minor"], intent["action"]["args"]["currency"])
    with FileLock(lock, timeout=30.0):
        had = book.refresh().closed.get(intent["id"])
        if had is not None and had["action"]["args"].get("provider_ref") == refund.id and had["outcome"]["status"] == status:
            return had
        out = rec._write(action, system=intent["action"]["server"], kind="payment", include_args=True, status=status, of=intent["id"],
                         args={**facts, "amount_minor": paid.minor, "currency": paid.currency, "provider_ref": refund.id, "provider_status": refund.status},
                         result={"id": refund.id, "status": refund.status, "body_sha256": refund.body_sha256, "api": refund.api},
                         session=session if session is not None else intent["session"], approved_by=None)
    rec._after_write()
    return out


def _not_made(rec: Any, intent: dict, lock: Any, action: str, session: str | None, why: str) -> dict:
    facts = {k: v for k, v in intent["action"]["args"].items() if k in FACTS}
    with FileLock(lock, timeout=30.0):
        out = rec._write(action, system=intent["action"]["server"], kind="payment", include_args=True, status="error", of=intent["id"],
                         args={**facts, "provider_status": "not_made"}, result={"error": why[:500]},
                         session=session if session is not None else intent["session"], approved_by=None)
    rec._after_write()
    return out


def _resume(rec: Any, provider: Any, intent: dict, book: OpenPayments, lock: Any, amount: Money, facts: dict, cover: Any, action: str,
            session: str | None, options: dict) -> Payment | None:
    """Finish a payment that was begun earlier. None: it was never made, is closed as such, and a new one may start."""
    name, args = intent["action"]["server"], intent["action"]["args"]
    try:
        found = provider.find(args, intent["id"])
    except (ProviderRefused, ProviderUnknown) as e:
        raise PaymentUnknown(f"{name}: an earlier attempt at this payment is open, and whether it went through could not be read ({e}). "
                             "Nothing was sent; call again.", intent=intent) from None
    client = cover if cover is not None and not isinstance(cover, dict) else None
    if found is not None:
        result = _close(rec, intent, found, book, lock, action, session)
        _tell(rec, client, args.get("cover"), found.status)
        return Payment(intent, result, found, recovered=True)
    guarded = {**facts, "amount": amount.to_major()}
    _only_stops(rec, action, name, guarded, session)  # already counted against the limits when it began, but a stop still holds
    age = _now() - _when(intent["issued_at"])
    # a certificate asked for by the earlier attempt still stands: it is good for 15 minutes, and the receipt names it
    same = args.get("cover") is not None and (age < IN_FLIGHT if client else isinstance(cover, dict) and args["cover"] == cover.get("id"))
    if cover is not None and not same:  # another certificate needs a receipt that names it, so this one must be over first
        if age < IN_FLIGHT:
            raise PaymentUnknown(f"an earlier attempt at this payment began {int(age.total_seconds())} seconds ago and may still go through; "
                                 f"call again in {int((IN_FLIGHT - age).total_seconds()) // 60 + 1} minutes", intent=intent)
        _not_made(rec, intent, lock, action, session, "the payment system has no refund that names this receipt")
        return None
    try:
        prepared = provider.prepare(facts, amount, options)
    except ProviderRefused as e:
        if age < IN_FLIGHT:  # "already refunded" may be this very payment, not listed yet
            raise PaymentUnknown(f"{name}: {e}, and an earlier attempt at this payment may still go through; call again in a few minutes", intent=intent) from None
        raise PaymentRefused(f"{name}: {e}", intent=intent, result=_not_made(rec, intent, lock, action, session, str(e))) from None
    except ProviderUnknown as e:
        raise PaymentUnknown(f"{name}: {e}. Call again.", intent=intent) from None
    return _send(rec, provider, intent, book, lock, amount, args, prepared, action, session, options, client)


def _tell(rec: Any, client: Any, cert_id: str | None, status: str) -> None:
    """Say whether the certificate was used, and upload the receipts: a covered payment's first receipt must be in the
    public log within 10 minutes. The payment is made either way, so a failure here is logged and tried again later."""
    if client is None or cert_id is None:
        return
    try:
        (client.used if status in ("succeeded", "pending") else client.released)(cert_id)
        if rec.upload != "off":
            rec.sync()
    except Exception as e:  # noqa: BLE001
        log.warning("verfy: the payment is on record, but Verfy Cloud could not be told yet: %s", e)


def _send(rec: Any, provider: Any, intent: dict, book: OpenPayments, lock: Any, amount: Money, args: dict, prepared: Any, action: str,
          session: str | None, options: dict, client: Any) -> Payment:
    name = intent["action"]["server"]
    try:
        got = provider.refund(args, amount, key=intent["id"], prepared=prepared, options=options)
    except ProviderRefused as e:
        # "already refunded" can be the answer to our own earlier request: look before calling it a no
        try:
            got = provider.find(args, intent["id"])
        except (ProviderRefused, ProviderUnknown):
            raise PaymentUnknown(f"{name}: {e}. Whether an earlier request went through could not be read; call again.", intent=intent) from None
        if got is None:
            result = _not_made(rec, intent, lock, action, session, str(e))
            _tell(rec, client, args.get("cover"), "failed")
            raise PaymentRefused(f"{name}: {e}", intent=intent, result=result) from None
    except ProviderUnknown as e:
        raise PaymentUnknown(f"{name}: {e}. The money may or may not have moved: call again with the same payment, which looks for the refund "
                             "first and never pays twice.", intent=intent) from None
    result = _close(rec, intent, got, book, lock, action, session)
    _tell(rec, client, args.get("cover"), got.status)
    if got.status in ("failed", "canceled"):
        raise PaymentRefused(f"{name}: the refund is {got.status}", intent=intent, result=result)
    return Payment(intent, result, got)
