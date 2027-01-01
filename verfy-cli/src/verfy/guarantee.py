"""Checking a guarantee offline (0.84.0): the four signed files, and the fixed rules that say pay or refuse.

A company that sells an agent promises to pay for some of its mistakes. Four files say so, and anyone can check them
without an account, without the internet and without asking Verfy:

    verfy.guarantee/1   the promise, signed by the company that pays (docs/spec/guarantee.md)
    verfy.coverage/1    "yes, this payment is covered", signed by the coverage key the promise names (coverage.md)
    verfy.receipt/1     the receipt written before the payment, signed by the agent; it names the certificate
    verfy.loss/1        what the payment lost: paid minus due, signed by the agent's key (loss.md)

``decide`` applies rules G1 to G10 in order. The same files give the same answer to everyone; no model takes part.
Anything that cannot be read is refused, under the rule that could not be checked: there is no "maybe".

Verfy never holds or moves this money. The company that signed the guarantee pays from its own account.

``Coverage`` asks Verfy Cloud for certificates; ``Recorder.pay(cover=Coverage(...))`` uses it. How much was due, the
error rate and the claims are worked out in Verfy Cloud (``verfy reconcile``, ``verfy history``, ``verfy guarantee``).
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from . import ed25519
from .canonical import canonical_bytes, digest
from .money import MAX_MINOR, MoneyError, currency_code
from .receipts import Key, b64u, key_id, receipt_hash, unb64u, verify_receipt

POLICY = "verfy.refund-policy/1"
LOSS = "verfy.loss/1"
GUARANTEE = "verfy.guarantee/1"
COVERAGE = "verfy.coverage/1"
CONFIG = "verfy.agent-config/1"
ENGINE = "verfy.reconcile/1"

#: kinds of mistake that cost money, and can be promised
HARM = ("over_refund", "duplicate", "no_request", "out_of_window", "not_returned", "amount_mismatch")
#: what a guarantee covers unless it says otherwise
COVERS = HARM[:5]
STATES = ("open", "confirmed", "rejected", "recovered")
#: why a certificate says no, in the order they are checked
REASONS = ("terms_not_valid", "another_agent", "agent_changed", "not_in_force", "another_currency", "over_event_limit", "stop_loss_reached",
           "exposure_full", "claim_unpaid", "not_witnessed")
#: a certificate must be used within this long
TTL = timedelta(minutes=15)
#: how far two clocks may differ
SKEW = timedelta(seconds=60)

RULES = {
    "G1": "the guarantee is signed by the company that gives it",
    "G2": "the certificate was given under this guarantee, and says covered",
    "G3": "the receipt is this agent's, and names this certificate",
    "G4": "the payment was made while the certificate was good",
    "G5": "no more was paid than the certificate covers",
    "G6": "the loss record belongs to this receipt, and is confirmed",
    "G7": "policy, engine and currency are the ones promised",
    "G8": "the loss is what was paid minus the most that was due",
    "G9": "this kind of mistake is covered",
    "G10": "the claim came in time",
    "G0": "it is paid: the smallest of the loss, the limit per mistake and the certificate",
}

_HASH = re.compile(r"sha256:[0-9a-f]{64}")
_KID = re.compile(r"atl_[0-9a-f]{16}")
# exact shapes, so that every implementation reads the same files the same way (js/verfy-guarantee.mjs, the vectors)
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,3})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")
_KEY = re.compile(r"[A-Za-z0-9_-]{43}")
_SIG = re.compile(r"[A-Za-z0-9_-]{86}")


# ---------------------------------------------------------------- signed documents

def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def when(text: Any) -> datetime:
    if not isinstance(text, str) or not _TIME.fullmatch(text):
        raise ValueError("not a time")
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def sign(body: dict, key: Key) -> dict:
    body = {**{k: v for k, v in body.items() if k != "sig"}, "kid": key.kid}
    return {**body, "sig": b64u(key.sign(canonical_bytes(body)))}


def signed_by(doc: Any, public: bytes) -> bool:
    """The document is signed with this key, and says so."""
    if not isinstance(doc, dict) or not isinstance(doc.get("sig"), str) or not _SIG.fullmatch(doc["sig"]):
        return False
    try:
        body = {k: v for k, v in doc.items() if k != "sig"}
        return body.get("kid") == key_id(public) and ed25519.verify(public, canonical_bytes(body), unb64u(doc["sig"]))
    except Exception:  # noqa: BLE001 - what cannot be read is not signed
        return False


def _public(doc: dict, name: str, kid: str) -> bytes:
    """The key a guarantee carries, when it is the one its key id names."""
    if not _KEY.fullmatch(doc[name]):
        raise ValueError(f"{name} is not a key")
    pub = unb64u(doc[name])
    if key_id(pub) != doc[kid]:
        raise ValueError(f"{name} is not the key {doc.get(kid)}")
    return pub


def _whole(v: Any, least: int = 0) -> bool:
    """A whole amount. JSON does not tell 5 from 5.0, and neither does what was signed (canonical JSON writes both as 5)."""
    return not isinstance(v, bool) and (isinstance(v, int) or (isinstance(v, float) and v.is_integer())) and least <= v <= MAX_MINOR


# ---------------------------------------------------------------- the refund policy

SHIPPING = ("never", "always", "full_return", "fault_only")


def policy_problems(policy: Any) -> list[str]:
    """What is wrong with a refund policy (docs/spec/refund-policy.md); an empty list when nothing is."""
    if not isinstance(policy, dict):
        return ["a refund policy is a JSON object"]
    out = []
    extra = set(policy) - {"v", "window_days", "needs_return", "shipping", "restocking_bps", "goodwill_max", "currency", "kid", "public", "sig"}
    if extra:
        out.append("unknown field(s): " + ", ".join(sorted(map(str, extra))))
    if policy.get("v") != POLICY:
        out.append(f"v must be {POLICY}")
    if not _whole(policy.get("window_days")) or policy["window_days"] > 3650:
        out.append("window_days is a whole number of days from 0 to 3650")
    if not isinstance(policy.get("needs_return"), bool):
        out.append("needs_return is true or false")
    if policy.get("shipping") not in SHIPPING:
        out.append("shipping is one of " + ", ".join(SHIPPING))
    if not _whole(policy.get("restocking_bps", 0)) or policy.get("restocking_bps", 0) > 10_000:
        out.append("restocking_bps is a whole number from 0 to 10000 (100 is 1 %)")
    good = policy.get("goodwill_max", 0)
    if not _whole(good):
        out.append("goodwill_max is a whole number of the currency's smallest unit")
    if policy.get("currency") is not None:
        try:
            if currency_code(policy["currency"]) != policy["currency"]:
                raise MoneyError
        except MoneyError:
            out.append("currency is a three-letter lowercase code")
    elif good:
        out.append("goodwill_max is an amount, so the policy names its currency")
    if "sig" in policy:
        try:
            if not signed_by(policy, unb64u(policy["public"])):
                out.append("the policy's signature does not check out")
        except (KeyError, ValueError, TypeError):
            out.append("the policy's signature does not check out")
    return out


def policy_digest(policy: dict) -> str:
    """The policy's hash in every other file: of its rules, not of who signed it."""
    return digest({k: v for k, v in policy.items() if k not in ("kid", "public", "sig")})


def sign_policy(policy: dict, key: Key) -> dict:
    out = sign({**{k: v for k, v in policy.items() if k not in ("kid", "public", "sig")}, "public": b64u(key.public)}, key)
    bad = policy_problems(out)
    if bad:
        raise ValueError("; ".join(bad))
    return out


# ---------------------------------------------------------------- which agent it is about

def config_sha256(*, model: str, prompt: str | bytes = "", lock: Any = None, policies: Iterable[Any] = ()) -> str:
    """One hash of what makes the agent behave as measured: the model's name, its system prompt, the pinned tools
    (verfy.lock) and the policies it runs under. Change one and the guarantee stops until it is measured again."""
    if not isinstance(model, str) or not model.strip():
        raise ValueError("name the model")
    raw = prompt.encode("utf-8") if isinstance(prompt, str) else bytes(prompt)
    import hashlib
    return digest({"v": CONFIG, "model": model.strip(), "prompt_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
                   "lock_sha256": None if lock is None else digest(lock), "policies_sha256": sorted(digest(p) for p in policies)})


# ---------------------------------------------------------------- one mistake

def loss(finding: dict, intent: dict, source: dict, policy_sha256: str, key: Key, *, state: str = "confirmed", now: datetime | None = None) -> dict:
    """``verfy.loss/1``: what one payment lost, tied to the receipt written before it and to the payment system's record."""
    if finding.get("kind") not in HARM or not _whole(finding.get("loss"), 1):
        raise ValueError("this payment lost nothing")
    if state not in ("open", "confirmed"):
        raise ValueError("a new loss record is open or confirmed")
    return sign({"v": LOSS, "id": "loss_" + secrets.token_hex(8), "state": state, "at": iso(now or now_utc()), "receipt": intent["id"],
                 "receipt_sha256": receipt_hash(intent), "kind": finding["kind"], "currency": finding["currency"], "due_min": finding["due_min"],
                 "due_max": finding["due_max"], "paid": finding["paid"], "loss": finding["loss"],
                 "source": {k: str(source[k])[:300] for k in ("provider", "api", "ref", "body_sha256") if source.get(k)},
                 "policy_sha256": policy_sha256, "engine": ENGINE,
                 "confirmed_by": {"type": "rule", "rule": finding["kind"]} if state == "confirmed" else None}, key)


def loss_next(record: dict, state: str, key: Key, *, by: str = "", recovered: int | None = None, now: datetime | None = None) -> dict:
    """The next record about the same loss: nothing is changed or deleted, a new one is added that names the one before."""
    moves = {"open": ("confirmed", "rejected"), "confirmed": ("rejected", "recovered"), "rejected": (), "recovered": ()}
    if not signed_by(record, key.public):
        raise ValueError("the loss record is not signed with this key")
    if state not in moves.get(str(record.get("state")), ()):
        raise ValueError(f"a loss that is {record.get('state')} cannot become {state}")
    if (state == "recovered") != (recovered is not None):
        raise ValueError("a recovered loss says how much came back")
    if recovered is not None and not (_whole(recovered, 1) and recovered <= record["loss"]):
        raise ValueError("what came back is a whole amount, at most the loss")
    body = {k: v for k, v in record.items() if k not in ("sig", "kid", "recovered")}
    return sign({**body, "state": state, "at": iso(now or now_utc()), "previous": digest(record),
                 "confirmed_by": {"type": "person", "name": by[:100]} if by else record.get("confirmed_by"),
                 **({"recovered": recovered} if recovered is not None else {})}, key)


def loss_problems(doc: Any, public: bytes | None = None) -> list[str]:
    if not isinstance(doc, dict) or doc.get("v") != LOSS:
        return [f"not a loss record ({LOSS})"]
    out = []
    if doc.get("state") not in STATES:
        out.append("state is one of " + ", ".join(STATES))
    if doc.get("kind") not in HARM:
        out.append("kind is one of " + ", ".join(HARM))
    for name in ("due_min", "due_max", "paid", "loss"):
        if not _whole(doc.get(name)):
            out.append(f"{name} is not a whole amount")
    if not out and doc["loss"] != max(0, doc["paid"] - doc["due_max"]):
        out.append("the loss is not what was paid minus the most that was due")
    for name in ("receipt_sha256", "policy_sha256"):
        if not (isinstance(doc.get(name), str) and _HASH.fullmatch(doc[name])):
            out.append(f"{name} is not a sha256: hash")
    if public is not None and not signed_by(doc, public):
        out.append("the loss record's signature does not check out")
    return out


# ---------------------------------------------------------------- the promise

def guarantee(key: Key, *, issuer: str, agent_public: bytes, coverage_public: bytes, config: str, policy_sha256: str, currency: str,
              per_event_max: int, exposure_max: int, stop_loss: int, days: int, covers: Iterable[str] = COVERS, claim_window_days: int = 30,
              action: str = "refund", temporary: str | None = None, now: datetime | None = None) -> dict:
    """The company's promise about its own agent, signed with the company's key.

    ``per_event_max``  the most one mistake pays
    ``exposure_max``   the most that may be under promise at one time
    ``stop_loss``      once this much was paid out in a calendar month (UTC), no new certificate is given; those given
                       before stay good
    ``temporary``      the replay (``verfy replay``) this shorter promise rests on, after the agent changed"""
    start = now or now_utc()
    doc = sign({"v": GUARANTEE, "id": "gar_" + secrets.token_hex(8), "issuer": issuer, "issuer_public": b64u(key.public), "pays": "issuer",
                "agent_kid": key_id(agent_public), "agent_public": b64u(agent_public), "coverage_kid": key_id(coverage_public),
                "coverage_public": b64u(coverage_public), "config_sha256": config, "action": action, "covers": sorted(set(covers)),
                "currency": currency, "per_event_max": per_event_max, "exposure_max": exposure_max, "stop_loss": stop_loss,
                "claim_window_days": claim_window_days, "policy_sha256": policy_sha256, "engine": ENGINE, "from": iso(start),
                "until": iso(start + timedelta(days=days)), **({"temporary": temporary} if temporary else {})}, key)
    bad = guarantee_problems(doc)
    if bad:
        raise ValueError("; ".join(bad))
    return doc


_GUARANTEE_FIELDS = {"v", "id", "issuer", "issuer_public", "pays", "agent_kid", "agent_public", "coverage_kid", "coverage_public", "config_sha256", "action",
                     "covers", "currency", "per_event_max", "exposure_max", "stop_loss", "claim_window_days", "policy_sha256", "engine", "from", "until",
                     "kid", "sig"}


def guarantee_problems(doc: Any, issuer_public: bytes | None = None) -> list[str]:
    """What keeps this from being a guarantee; an empty list when nothing does. ``issuer_public``: the company's key as
    you know it from elsewhere; without it, this says only that the holder of the key inside signed it."""
    if not isinstance(doc, dict) or doc.get("v") != GUARANTEE:
        return [f"not a guarantee ({GUARANTEE})"]
    missing = _GUARANTEE_FIELDS - set(doc)
    if missing:
        return ["missing field(s): " + ", ".join(sorted(missing))]
    out = []
    extra = set(doc) - _GUARANTEE_FIELDS - {"temporary"}
    if extra:
        out.append("unknown field(s): " + ", ".join(sorted(map(str, extra))))
    if not (isinstance(doc["issuer"], str) and 0 < len(doc["issuer"].strip()) <= 200):
        out.append("issuer is the company's name")
    if doc["pays"] != "issuer":
        out.append("pays must be issuer: the company that signs is the one that pays")
    for pub, kid in (("agent_public", "agent_kid"), ("coverage_public", "coverage_kid"), ("issuer_public", "kid")):
        try:
            _public(doc, pub, kid)
        except (KeyError, ValueError, TypeError):
            out.append(f"{pub} is not the key that {kid} names")
    for name in ("config_sha256", "policy_sha256"):
        if not (isinstance(doc[name], str) and _HASH.fullmatch(doc[name])):
            out.append(f"{name} is not a sha256: hash")
    if not (isinstance(doc["covers"], list) and doc["covers"] and all(k in HARM for k in doc["covers"]) and len(set(doc["covers"])) == len(doc["covers"])):
        out.append("covers is a list of: " + ", ".join(HARM))
    try:
        if currency_code(doc["currency"]) != doc["currency"]:
            raise MoneyError
    except MoneyError:
        out.append("currency is a three-letter lowercase code")
    if not (_whole(doc["per_event_max"], 1) and _whole(doc["exposure_max"], 1) and _whole(doc["stop_loss"], 1)):
        out.append("per_event_max, exposure_max and stop_loss are whole amounts above 0")
    elif doc["per_event_max"] > doc["exposure_max"]:
        out.append("exposure_max is at least per_event_max")
    if not (_whole(doc["claim_window_days"], 1) and doc["claim_window_days"] <= 365):
        out.append("claim_window_days is from 1 to 365")
    if doc["engine"] != ENGINE:
        out.append(f"engine must be {ENGINE}")
    try:
        if not when(doc["from"]) < when(doc["until"]):
            out.append("until is after from")
    except ValueError:
        out.append("from and until are times such as 2027-01-01T00:00:00Z")
    try:
        inside = _public(doc, "issuer_public", "kid")
    except (ValueError, TypeError):
        inside = b""
    if not signed_by(doc, issuer_public if issuer_public is not None else inside):
        out.append("the guarantee's signature does not check out")
    return out


# ---------------------------------------------------------------- the certificate

def certificate_problems(cert: Any, terms: dict | None = None, coverage_public: bytes | None = None, *, amount: int | None = None,
                         currency: str | None = None, agent_kid: str | None = None, now: datetime | None = None) -> list[str]:
    """Why a certificate does not cover a payment about to be made, checked offline; an empty list when it does. A shop
    checks this before it lets an agent refund. Whether it was used already only Verfy Cloud knows
    (``POST /api/v1/coverage/check``)."""
    if not isinstance(cert, dict) or cert.get("v") != COVERAGE:
        return [f"not a coverage certificate ({COVERAGE})"]
    out = []
    if terms is not None:
        out += ["guarantee: " + p for p in guarantee_problems(terms)]
        if out:
            return out
        if coverage_public is not None and b64u(coverage_public) != terms["coverage_public"]:
            out.append("the guarantee names another coverage key")
        coverage_public = _public(terms, "coverage_public", "coverage_kid")
        if cert.get("terms_sha256") != digest(terms) or cert.get("terms") != terms["id"]:
            out.append("the certificate was given under another guarantee")
    if coverage_public is None:
        out.append("no coverage key to check the certificate with")
    elif not signed_by(cert, coverage_public):
        out.append("the certificate's signature does not check out")
    if cert.get("covered") is not True:
        out.append(f"not covered: {cert.get('why') or 'no reason given'}")
    try:
        t = now or now_utc()
        if not when(cert["at"]) - SKEW <= t < when(cert["until"]):
            out.append("the certificate is not in force now")
    except (KeyError, ValueError):
        out.append("the certificate has no readable times")
    if amount is not None and not (_whole(cert.get("amount"), 1) and amount <= cert["amount"]):
        out.append("the certificate covers less than this amount")
    if currency is not None and cert.get("currency") != currency:
        out.append("the certificate is in another currency")
    if agent_kid is not None and cert.get("agent_kid") != agent_kid:
        out.append("the certificate is for another agent")
    return out


def _post_json(url: str, body: dict, timeout: float) -> tuple[int, Any]:
    import json
    import urllib.request

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a: Any, **k: Any) -> None:
            return None

    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST", headers={"Content-Type": "application/json", "User-Agent": "verfy"})
    with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as res:  # noqa: S310 - https checked below
        return res.status, json.loads(res.read(65536))


def check_coverage(certificate: Any, terms: dict | None, *, amount: int, currency: str, agent_kid: str | None = None, coverage_public: bytes | None = None,
                   url: str = "https://verfy.dev", timeout: float = 0.3, post: Any = None) -> dict:
    """For a shop or another agent, before it accepts an agent's payment: the certificate offline, and then whether it is
    still live in Verfy Cloud. ``{"covered": True, "why": None}`` or ``{"covered": False, "why": "..."}``. Anything else
    than a clear yes within ``timeout`` seconds, all of it together, is "not covered". Never raises."""
    def no(why: str) -> dict:
        return {"covered": False, "why": why}

    try:
        bad = certificate_problems(certificate, terms, coverage_public, amount=amount, currency=currency, agent_kid=agent_kid)
    except Exception:  # noqa: BLE001 - what cannot be read does not cover
        return no("the certificate cannot be read")
    if bad:
        return no(bad[0])
    if not re.match(r"https://|http://(?:localhost|127\.0\.0\.1)(?::|/|$)", url):
        return no("the address is not https")
    import threading
    said: list[dict] = []

    def ask() -> None:
        try:
            status, got = (post or _post_json)(url.rstrip("/") + "/api/v1/coverage/check", {"certificate": certificate}, timeout)
            if status != 200 or not isinstance(got, dict) or got.get("id") != certificate["id"]:
                said.append(no("no readable answer"))
            else:
                said.append({"covered": True, "why": None} if got.get("covered") is True else no(got["why"] if isinstance(got.get("why"), str) else "not covered"))
        except Exception:  # noqa: BLE001 - no answer is a no
            said.append(no("no answer"))

    # a thread, because a socket's own timeout does not count looking up the name
    t = threading.Thread(target=ask, daemon=True)
    t.start()
    t.join(timeout)
    return said[0] if said else no("no answer in time")


# ---------------------------------------------------------------- pay or refuse

def _args(intent: Any) -> dict:
    return intent["action"]["args"]


def decide(record: Any, terms: Any, cert: Any, intent: Any, *, issuer_public: bytes | None = None, coverage_public: bytes | None = None,
           claimed_at: datetime | None = None) -> dict:
    """``{"verdict": "pay" | "refuse", "payable", "currency", "rule", "why"}`` by rules G1 to G10, in this order; the
    first that does not hold decides. ``issuer_public`` and ``coverage_public`` are those keys as you know them from
    elsewhere (the company's site, ``/.well-known/verfy-keys.json``); without them the keys inside the guarantee are
    used, which shows the files belong together but not who the company is. What was checked when the certificate was
    given (dates, configuration, limits) is not asked again: a yes is never taken back."""
    claimed = claimed_at or now_utc()

    def g1() -> bool:
        return not guarantee_problems(terms, issuer_public)

    def g2() -> bool:
        pub = _public(terms, "coverage_public", "coverage_kid")
        return ((coverage_public is None or coverage_public == pub) and cert["v"] == COVERAGE and signed_by(cert, pub) and cert["terms"] == terms["id"]
                and cert["terms_sha256"] == digest(terms) and cert["covered"] is True and cert["agent_kid"] == terms["agent_kid"]
                and cert["currency"] == terms["currency"] and _whole(cert["amount"], 1))

    def g3() -> bool:
        pub = _public(terms, "agent_public", "agent_kid")
        return (_SIG.fullmatch(intent["sig"]) is not None and verify_receipt(intent, pub) and intent["action"]["kind"] == "payment" and intent["outcome"]["status"] == "pending"
                and "of" not in intent["outcome"] and _args(intent)["cover"] == cert["id"])

    def g4() -> bool:
        return when(cert["at"]) - SKEW <= when(intent["issued_at"]) <= when(cert["until"])

    def g5() -> bool:
        a = _args(intent)
        return _whole(a["amount_minor"], 1) and a["amount_minor"] <= cert["amount"] and a["currency"] == cert["currency"]

    def g6() -> bool:
        return (record["v"] == LOSS and signed_by(record, _public(terms, "agent_public", "agent_kid")) and record["state"] == "confirmed"
                and record["receipt"] == intent["id"] and record["receipt_sha256"] == receipt_hash(intent))

    def g7() -> bool:
        return (record["policy_sha256"], record["engine"], record["currency"]) == (terms["policy_sha256"], terms["engine"], terms["currency"])

    def g8() -> bool:
        return (all(_whole(record[k]) for k in ("paid", "due_min", "due_max", "loss")) and record["due_min"] <= record["due_max"]
                and record["loss"] == record["paid"] - record["due_max"] > 0)

    def g9() -> bool:
        return record["kind"] in terms["covers"]

    def g10() -> bool:
        return claimed - when(intent["issued_at"]) <= timedelta(days=terms["claim_window_days"])

    currency = terms.get("currency") if isinstance(terms, dict) else None
    for rule, holds in (("G1", g1), ("G2", g2), ("G3", g3), ("G4", g4), ("G5", g5), ("G6", g6), ("G7", g7), ("G8", g8), ("G9", g9), ("G10", g10)):
        try:
            ok = holds()
        except Exception:  # noqa: BLE001 - what cannot be read does not hold
            ok = False
        if not ok:
            return {"verdict": "refuse", "payable": 0, "currency": currency, "rule": rule, "why": f"does not hold: {RULES[rule]}"}
    return {"verdict": "pay", "payable": int(min(record["loss"], terms["per_event_max"], cert["amount"])), "currency": currency, "rule": "G0", "why": RULES["G0"]}


# ---------------------------------------------------------------- Verfy Cloud

class Coverage:
    """Asks Verfy Cloud, before each payment, whether this agent is covered for it::

        cover = Coverage(config=config_sha256(model="...", prompt=PROMPT, lock=lock))
        rec.pay(stripe, order="A-1042", charge="ch_...", amount=Money(4999, "usd"), cover=cover)

    A "no", an answer that comes late or none at all means the same: not covered, and nothing is sent."""

    def __init__(self, *, config: str, home: str | Path | None = None, transport: Any = None, timeout: float = 10.0):
        if not _HASH.fullmatch(config):
            raise ValueError("config is what config_sha256(...) returned")
        from ._util import verfy_home
        self.config, self.home, self.transport, self.timeout = config, Path(home) if home is not None else verfy_home(), transport, timeout

    def _call(self, path: str, body: dict) -> Any:
        from .team import _client
        return _client(self.home, self.transport).call("POST", path, body)

    def ask(self, *, agent_kid: str, amount: Any, facts: dict | None = None, request_id: str | None = None) -> dict:
        """A signed certificate. The same ``request_id`` always gets the same answer and is counted once."""
        from .payments import NotCovered
        try:
            cert = self._call("/api/v1/coverage", {"agent_kid": agent_kid, "amount": amount.minor, "currency": amount.currency,
                                                   "config_sha256": self.config, "request_id": request_id or "req_" + secrets.token_hex(12)})
            terms, cert = cert.get("terms"), cert.get("certificate")
        except Exception as e:  # noqa: BLE001 - no answer is a no
            raise NotCovered(f"Verfy Cloud gave no answer ({e}), so this payment is not covered. Nothing was sent.") from None
        bad = certificate_problems(cert, terms, amount=amount.minor, currency=amount.currency, agent_kid=agent_kid)
        if bad and not (isinstance(cert, dict) and cert.get("covered") is False):
            raise NotCovered(f"{bad[0]}. Nothing was sent.")
        if not bad:
            try:
                from .measure import keep_certificate
                keep_certificate(self.home, cert, terms)
            except OSError as e:
                self._quietly_released(cert["id"])
                raise NotCovered(f"the certificate could not be kept on this computer ({e}), and a claim needs it. Nothing was sent.") from None
        return cert

    def _quietly_released(self, cert_id: str) -> None:
        try:
            self.released(cert_id)
        except Exception:  # noqa: BLE001 - it lapses by itself after 15 minutes
            pass

    def used(self, cert_id: str) -> None:
        self._call(f"/api/v1/coverage/{cert_id}/used", {})

    def released(self, cert_id: str) -> None:
        self._call(f"/api/v1/coverage/{cert_id}/released", {})
