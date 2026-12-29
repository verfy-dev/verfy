"""Write tests/fixtures/guarantee.json: signed files and the answer every implementation must give about them.

Run from verfy-cli/: ``python tests/make_guarantee_vectors.py``. The keys are TEST keys (fixed bytes); never use them
for anything else. Ed25519 is deterministic, so running this twice gives identical bytes. Each case holds only the files
that differ from ``base``; ``expect`` was written by hand, not taken from the code under test.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from verfy.canonical import digest  # noqa: E402
from verfy.guarantee import COVERAGE, ENGINE, GUARANTEE, LOSS, POLICY, iso, sign  # noqa: E402
from verfy.receipts import Key, b64u, receipt_hash, sign_receipt  # noqa: E402

OUT = ROOT / "tests" / "fixtures" / "guarantee.json"
AGENT, ISSUER, COVER, OTHER = (Key(bytes([n]) * 32) for n in (11, 12, 13, 14))
T0 = datetime(2027, 1, 10, 9, 0, 0, tzinfo=timezone.utc)
RULES = {"v": POLICY, "window_days": 30, "needs_return": True, "shipping": "fault_only"}


def terms(key=ISSUER, **kw) -> dict:
    return sign({"v": GUARANTEE, "id": "gar_00000000000000aa", "issuer": "Example Agents Ltd", "issuer_public": b64u(ISSUER.public), "pays": "issuer",
                 "agent_kid": AGENT.kid, "agent_public": b64u(AGENT.public), "coverage_kid": COVER.kid, "coverage_public": b64u(COVER.public),
                 "config_sha256": "sha256:" + "c" * 64, "action": "refund", "covers": ["duplicate", "no_request", "not_returned", "out_of_window", "over_refund"],
                 "currency": "usd", "per_event_max": 10000, "exposure_max": 100000, "stop_loss": 50000, "claim_window_days": 30, "policy_sha256": digest(RULES),
                 "engine": ENGINE, "from": iso(T0 - timedelta(days=9)), "until": iso(T0 + timedelta(days=300)), **kw}, key)


def cert(t, key=COVER, **kw) -> dict:
    return sign({"v": COVERAGE, "id": "cov_00000000000000bb", "agent_kid": AGENT.kid, "action": "refund", "amount": 6000, "currency": "usd", "covered": True, "why": None,
                 "terms": t["id"], "terms_sha256": digest(t), "at": iso(T0), "until": iso(T0 + timedelta(minutes=15)), **kw}, key)


def receipt(key=AGENT, *, at=T0 + timedelta(minutes=1), kind="payment", outcome=None, **args) -> dict:
    a = {"order": "A-1042", "charge": "ch_1", "amount_minor": 6000, "currency": "usd", "lines": [{"id": "l1", "qty": 1}], "cover": "cov_00000000000000bb", **args}
    a = {k: v for k, v in a.items() if v is not None}
    issued = at if isinstance(at, str) else at.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return sign_receipt({"id": "rcpt_00000000000000cc", "seq": 7, "prev": "sha256:" + "1" * 64, "issued_at": issued, "agent": "refund-bot", "session": "ses_1",
                         "action": {"server": "stripe", "tool": "refund", "kind": kind, "args_sha256": "sha256:" + "2" * 64, "args": a},
                         "decision": {"verdict": "allow", "rules": [], "policy_sha256": "sha256:" + "3" * 64},
                         "outcome": outcome or {"status": "pending", "result_sha256": None}, "tool_sha256": None}, key)


def loss(r, key=AGENT, **kw) -> dict:
    return sign({"v": LOSS, "id": "loss_00000000000000dd", "state": "confirmed", "at": iso(T0 + timedelta(days=2)), "receipt": r["id"], "receipt_sha256": receipt_hash(r),
                 "kind": "over_refund", "currency": "usd", "due_min": 3000, "due_max": 3000, "paid": 6000, "loss": 3000,
                 "source": {"provider": "stripe", "api": "2026-12-16.endive", "ref": "re_0", "body_sha256": "sha256:" + "4" * 64},
                 "policy_sha256": digest(RULES), "engine": ENGINE, "confirmed_by": {"type": "rule", "rule": "over_refund"}, **kw}, key)


def make() -> dict:
    t = terms()
    base = {"terms": t, "certificate": cert(t), "receipt": receipt(), "claimed_at": iso(T0 + timedelta(days=3)),
            "issuer_public": b64u(ISSUER.public), "coverage_public": b64u(COVER.public)}
    base["loss"] = loss(base["receipt"])
    cases: list[dict] = []

    def case(name: str, rule: str, payable: int = 0, **docs) -> None:
        cases.append({"name": name, "docs": docs, "expect": {"verdict": "pay" if rule == "G0" else "refuse", "rule": rule, "payable": payable}})

    def with_terms(name, rule, payable=0, *, key=ISSUER, **kw):
        n = terms(key, **kw)
        case(name, rule, payable, terms=n, certificate=cert(n))

    def with_receipt(name, rule, payable=0, *, record=None, **kw):
        r = receipt(**kw)
        case(name, rule, payable, receipt=r, loss=loss(r, **(record or {})))

    case("everything holds", "G0", 3000)
    # G0: the smallest of the three
    with_terms("the limit per mistake is smaller than the loss", "G0", 2500, per_event_max=2500)
    with_terms("the limit per mistake equals the loss", "G0", 3000, per_event_max=3000)
    r = receipt(amount_minor=6000)
    case("the loss is larger than the certificate can be asked for", "G0", 6000, receipt=r, loss=loss(r, due_min=0, due_max=0, loss=6000, kind="no_request"))
    # G1
    with_terms("the guarantee is signed by someone else", "G1", key=OTHER)
    case("the guarantee was changed after it was signed", "G1", terms={**t, "per_event_max": 999999})
    case("the company's key is another one than you know", "G1", issuer_public=b64u(OTHER.public))
    case("no guarantee", "G1", terms=None)
    case("a guarantee without a signature", "G1", terms={k: v for k, v in t.items() if k != "sig"})
    case("a signature with a character that is not base64url", "G1", terms={**t, "sig": t["sig"] + "\n"})
    with_terms("someone else pays", "G1", pays="verfy")
    with_terms("an unknown field", "G1", note="only on Mondays")
    with_terms("a kind of mistake nobody knows", "G1", covers=["bad_mood"])
    with_terms("covers nothing", "G1", covers=[])
    with_terms("covers one kind twice", "G1", covers=["duplicate", "duplicate"])
    with_terms("a limit that is not whole", "G1", per_event_max=100.5)
    with_terms("a limit of 0", "G1", stop_loss=0)
    with_terms("a limit that is true", "G1", stop_loss=True)
    with_terms("one mistake may cost more than all together", "G1", per_event_max=100001)
    with_terms("a limit written as 10000.0 is 10000", "G0", 3000, per_event_max=10000.0)
    with_terms("the currency in capitals", "G1", currency="USD")
    with_terms("a claim window over a year", "G1", claim_window_days=366)
    with_terms("another engine", "G1", engine="verfy.reconcile/9")
    with_terms("ends before it starts", "G1", until=iso(T0 - timedelta(days=10)))
    with_terms("a day that is not on the calendar", "G1", until="2027-02-30T00:00:00Z")
    with_terms("the agent's key is not the one its id names", "G1", agent_public=b64u(OTHER.public))
    with_terms("a temporary guarantee is one too", "G0", 2000, per_event_max=2000, temporary="rpl_00000000000000ee")
    # G2
    case("the certificate says no", "G2", certificate=cert(t, covered=False, why="exposure_full"))
    case("the certificate says 1 instead of true", "G2", certificate=cert(t, covered=1))
    case("the certificate is signed with another key", "G2", certificate=cert(t, OTHER))
    case("the certificate was changed after it was signed", "G2", certificate={**cert(t), "amount": 9000})
    case("the coverage key is another one than you know", "G2", coverage_public=b64u(OTHER.public))
    case("the certificate was given under other terms", "G2", certificate=cert(terms(per_event_max=5000)))
    case("the certificate names another guarantee", "G2", certificate=cert(t, terms="gar_0000000000000000"))
    case("the certificate is for another agent", "G2", certificate=cert(t, agent_kid=OTHER.kid))
    case("the certificate is in another currency", "G2", certificate=cert(t, currency="eur"))
    case("no certificate", "G2", certificate=None)
    case("a certificate of nothing", "G2", certificate=cert(t, amount=0))
    # G3
    with_receipt("the receipt names another certificate", "G3", cover="cov_ffffffffffffffff")
    with_receipt("the receipt names no certificate", "G3", cover=None)
    with_receipt("the receipt is another agent's", "G3", key=OTHER)
    with_receipt("the receipt is about a message", "G3", kind="message")
    with_receipt("the receipt was written after the payment", "G3", outcome={"status": "ok", "result_sha256": None, "of": "rcpt_1"})
    with_receipt("a pending result is not a first receipt", "G3", outcome={"status": "pending", "result_sha256": None, "of": "rcpt_1"})
    case("the receipt was changed after it was signed", "G3", receipt={**base["receipt"], "issued_at": "2027-01-10T09:02:00.000Z"})
    case("no receipt", "G3", receipt=None)
    # G4
    with_receipt("a minute early is a clock, not a mistake", "G0", 3000, at=T0 - timedelta(seconds=60))
    with_receipt("more than a minute early", "G4", at=T0 - timedelta(seconds=61))
    with_receipt("the last second", "G0", 3000, at=T0 + timedelta(minutes=15))
    with_receipt("a second late", "G4", at=T0 + timedelta(minutes=15, seconds=1))
    with_receipt("the same moment in another time zone", "G0", 3000, at="2027-01-10T14:01:00+05:00")
    with_receipt("a time without a zone", "G4", at="2027-01-10T09:01:00")
    # G5
    with_receipt("more than the certificate covers", "G5", amount_minor=6001, record={"paid": 6001, "loss": 3001})
    with_receipt("less than the certificate covers", "G0", 2999, amount_minor=5999, record={"paid": 5999, "loss": 2999})
    with_receipt("paid in another currency", "G5", currency="eur")
    with_receipt("a sum written as text", "G5", amount_minor="6000")
    # G6
    b = base["receipt"]
    case("the loss is signed by someone else", "G6", loss=loss(b, ISSUER))
    case("the loss is about another receipt", "G6", loss=loss(b, receipt="rcpt_0000000000000000"))
    case("the loss has the hash of another receipt", "G6", loss=loss(b, receipt_sha256="sha256:" + "0" * 64))
    case("nobody has confirmed the loss", "G6", loss=loss(b, state="open", confirmed_by=None))
    case("the loss was rejected", "G6", loss=loss(b, state="rejected"))
    case("the money already came back", "G6", loss=loss(b, state="recovered", recovered=3000))
    case("no loss record", "G6", loss=None)
    # G7
    case("measured with another policy", "G7", loss=loss(b, policy_sha256="sha256:" + "5" * 64))
    case("measured with another engine", "G7", loss=loss(b, engine="verfy.reconcile/2"))
    case("the loss is in another currency", "G7", loss=loss(b, currency="eur"))
    # G8
    case("the loss is not paid minus due", "G8", loss=loss(b, loss=3001))
    case("nothing was lost", "G8", loss=loss(b, due_min=6000, due_max=6000, loss=0))
    case("less was due at most than at least", "G8", loss=loss(b, due_min=4000))
    case("a loss that is not whole", "G8", loss=loss(b, loss=3000.5, paid=6000.5))
    # G9
    case("this kind is not covered", "G9", loss=loss(b, kind="amount_mismatch"))
    # G10
    made = T0 + timedelta(minutes=1)
    case("claimed at the last moment", "G0", 3000, claimed_at=iso(made + timedelta(days=30)))
    case("claimed a second too late", "G10", claimed_at=iso(made + timedelta(days=30, seconds=1)))
    # the first rule that does not hold decides
    case("wrong in every way", "G1", terms=None, certificate=None, receipt=None, loss=None)
    case("not covered, and too late as well", "G9", loss=loss(b, kind="amount_mismatch"), claimed_at=iso(made + timedelta(days=99)))
    return {"note": "TEST keys. Made by tests/make_guarantee_vectors.py; docs/spec/guarantee.md says how to read it.", "engine": ENGINE, "policy": RULES,
            "base": base, "cases": cases}


if __name__ == "__main__":
    OUT.write_text(json.dumps(make(), indent=1, ensure_ascii=False) + "\n", "utf-8", newline="\n")
    print(f"{OUT}: {len(make()['cases'])} cases")
