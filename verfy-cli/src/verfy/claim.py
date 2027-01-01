"""``verfy claim``: one signed file with everything an insurer or an arbitrator needs about one disputed action.

A claim (``verfy.claim/1``) carries the dispute record (``verfy dispute open``), the ledger's check at the time,
the passkey approvals in the receipt checked offline, whether the tool matched the lock, the decision of Verfy's
open attribution rules (attribution.py) and, when there is one, the arbitrator's verdict (``verfy.verdict/1``
from Verfy Cloud). It is signed with this computer's key. ``verify`` checks all of it again, offline.

Since 0.84.0 it also carries what happened afterwards: every receipt that names the disputed one (``outcome.of``: its
result, and each ``verfy outcome`` check), the loss records about it (``verfy.loss/1``), and the certificate and
guarantee it was made under (``verfy.coverage/1``, ``verfy.guarantee/1``), with what the guarantee's rules say.

Nothing is sent anywhere: Verfy has no insurance or arbitration partner yet.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from . import attribution, dispute, ed25519, guarantee as promise, passkeys
from .canonical import canonical_bytes
from .receipts import Key, b64u, key_id, receipt_hash, record_problems, unb64u, verify_ledger, verify_receipt

VERSION = "verfy.claim/1"


def _tool_check(receipt: dict, lock: dict | None) -> dict:
    act = receipt.get("action") or {}
    if lock is None:
        return {"checked": False}
    entry = ((lock.get("servers") or {}).get(act.get("server", "")) or {}).get("tools", {}).get(act.get("tool", ""))
    if not entry:
        return {"checked": True, "locked": False, "changed": None}
    got = receipt.get("tool_sha256")
    return {"checked": True, "locked": True, "pin": entry.get("digest"), "seen": got, "changed": bool(got) and got != entry.get("digest")}


def _verdict_check(verdict: dict | None, dispute_sha: str) -> list[str]:
    if verdict is None:
        return []
    problems = []
    if verdict.get("v") != "verfy.verdict/1":
        problems.append("the verdict is not a Verfy verdict (verfy.verdict/1)")
    if verdict.get("dispute_sha256") != dispute_sha:
        problems.append("the verdict is about another dispute record")
    body = {k: v for k, v in verdict.items() if k != "sha256"}
    if receipt_hash(body) != verdict.get("sha256"):
        problems.append("the verdict was changed after it was recorded")
    return problems


def _later(target: dict, receipts: list[dict], public: bytes) -> list[dict]:
    """The receipts that name this one: its result, and what an outside system said about it."""
    return [r for r in receipts if isinstance(r, dict) and isinstance(r.get("outcome"), dict) and r["outcome"].get("of") == target.get("id")
            and not record_problems(r) and verify_receipt(r, public)]


def _papers_check(target: dict, outcomes: Any, losses: Any, coverage: Any, terms: Any, public: bytes) -> list[str]:
    """What is wrong with the later receipts, the loss records, the certificate and the guarantee in a claim."""
    out = []
    for r in outcomes if isinstance(outcomes, list) else ["?"]:
        if not isinstance(r, dict) or record_problems(r) or not verify_receipt(r, public) or r["outcome"].get("of") != target.get("id"):
            out.append("one of the later receipts is not about this one, or not signed with this key")
    for d in losses if isinstance(losses, list) else ["?"]:
        out += ["loss: " + p for p in promise.loss_problems(d, public)]
        if isinstance(d, dict) and (d.get("receipt"), d.get("receipt_sha256")) != (target.get("id"), receipt_hash(target)):
            out.append("loss: it is about another receipt")
    if terms is not None:
        out += ["guarantee: " + p for p in promise.guarantee_problems(terms)]
    if coverage is not None:
        if ((target.get("action") or {}).get("args") or {}).get("cover") != (coverage.get("id") if isinstance(coverage, dict) else ""):
            out.append("coverage: the receipt does not name this certificate")
        if terms is None:
            out.append("coverage: add the guarantee it was given under")
        elif not out:
            out += ["coverage: " + p for p in promise.certificate_problems(coverage, terms, now=promise.when(target.get("issued_at")))]
    return out


def _refund_check(target: dict, case: Any, public: bytes) -> list[str]:
    """A purchase that went wrong (``verfy refund``): what was allowed and bought, and each step, next to its receipt."""
    from . import refund
    if not isinstance(case, dict) or case.get("of") != target.get("id"):
        return ["refund: it is about another purchase"]
    return ["refund: " + p for p in refund.case_problems(case, case.get("receipts") if isinstance(case.get("receipts"), list) else [], public)]


def _by_the_rules(target: dict, losses: list, coverage: Any, terms: Any, at: Any) -> dict | None:
    """What the guarantee says about the newest loss record, when all three papers are there."""
    if not losses or coverage is None or terms is None:
        return None
    return promise.decide(losses[-1], terms, coverage, target, claimed_at=promise.when(at))


def build(doc: dict, receipts: list[dict], key: Key, *, verdict: dict | None = None, lock: dict | None = None, losses: list[dict] | None = None,
          coverage: dict | None = None, guarantee: dict | None = None, refund: dict | None = None) -> dict:
    check = dispute.verify_dispute(doc, key.public)
    if not check["ok"]:
        raise ValueError("the dispute record does not check out: " + "; ".join(check["problems"]))
    target = doc["receipt"]
    dispute_sha = receipt_hash(doc)
    vproblems = _verdict_check(verdict, dispute_sha)
    if vproblems:
        raise ValueError("; ".join(vproblems))
    ledger = verify_ledger(receipts, key.public) if receipts else {"ok": None, "count": 0, "head": None}
    in_ledger = any(isinstance(r, dict) and receipt_hash(r) == doc.get("receipt_sha256") for r in receipts)
    later, losses = _later(target, receipts, key.public), list(losses or [])
    bad = _papers_check(target, later, losses, coverage, guarantee, key.public) + ([] if refund is None else _refund_check(target, refund, key.public))
    if bad:
        raise ValueError("; ".join(bad))
    created = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    by_rules = _by_the_rules(target, losses, coverage, guarantee, created)
    pk = passkeys.check_ledger([target])
    tool = _tool_check(target, lock)
    decision = attribution.decide(doc["finding"], passkey_ok=(pk["checked"] > 0 and not pk["errors"]), tool_changed=tool.get("changed"))
    body: dict[str, Any] = {
        "v": VERSION,
        "id": "clm_" + secrets.token_hex(8),
        "created_at": created,
        "dispute": doc,
        "dispute_sha256": dispute_sha,
        "ledger": {"ok": ledger.get("ok"), "count": ledger.get("count"), "head": ledger.get("head"), "receipt_in_ledger": in_ledger},
        "passkeys": {"checked": pk["checked"], "problems": [e["error"] for e in pk["errors"]]},
        "tool": tool,
        "attribution": decision,
        "verdict": verdict,
        "outcomes": later,
        "losses": losses,
        "coverage": coverage,
        "guarantee": guarantee,
        "decision": by_rules,
        **({"refund": refund} if refund is not None else {}),
        "note": "Evidence for people who decide. Verfy did not judge, and nothing was sent to an insurer or arbitrator.",
        "kid": key.kid,
        "public": b64u(key.public),
    }
    return {**body, "sig": b64u(key.sign(canonical_bytes(body)))}


def verify(claim: Any) -> dict:
    """Check a claim again, offline: its signature, the dispute inside, the passkeys, the verdict and the rules."""
    if not isinstance(claim, dict) or claim.get("v") != VERSION:
        return {"ok": False, "problems": ["not a Verfy claim (verfy.claim/1)"]}
    problems: list[str] = []
    try:
        pub = unb64u(claim["public"])
    except (KeyError, ValueError):
        return {"ok": False, "problems": ["the claim has no public key"]}
    if key_id(pub) != claim.get("kid"):
        problems.append("signed by another key")
    body = {k: v for k, v in claim.items() if k != "sig"}
    try:
        if not ed25519.verify(pub, canonical_bytes(body), unb64u(claim["sig"])):
            problems.append("the claim's signature does not check out")
    except (KeyError, ValueError):
        problems.append("the claim has no signature")
    doc = claim.get("dispute") or {}
    d = dispute.verify_dispute(doc, pub)
    problems += ["dispute: " + p for p in d["problems"]]
    if receipt_hash(doc) != claim.get("dispute_sha256"):
        problems.append("the dispute record does not match its hash")
    pk = passkeys.check_ledger([doc.get("receipt") or {}])
    problems += [e["error"] for e in pk["errors"]]
    problems += _verdict_check(claim.get("verdict"), claim.get("dispute_sha256", ""))
    if "outcomes" in claim or "losses" in claim:  # 0.84.0; an earlier claim has none of these
        target, terms = doc.get("receipt") or {}, claim.get("guarantee")
        papers = _papers_check(target, claim.get("outcomes"), claim.get("losses"), claim.get("coverage"), terms, pub)
        problems += papers
        if not papers and claim.get("decision") != _by_the_rules(target, claim["losses"], claim.get("coverage"), terms, claim.get("created_at")):
            problems.append("the guarantee's rules say something else than the claim does")
    if "refund" in claim:
        problems += _refund_check(doc.get("receipt") or {}, claim["refund"], pub)
    want = attribution.decide(doc.get("finding", ""), passkey_ok=(pk["checked"] > 0 and not pk["errors"]), tool_changed=(claim.get("tool") or {}).get("changed"))
    got = claim.get("attribution") or claim.get("liability") or {}  # "liability": a claim from 0.33.0
    if (got.get("rule"), got.get("party")) != (want["rule"], want["party"]):
        problems.append(f"the attribution rule is not what the evidence shows ({want['rule']}, {want['party']})")
    return {"ok": not problems, "problems": problems, "party": want["party"], "rule": want["rule"]}
