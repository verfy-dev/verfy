"""``verfy bench trust`` (0.54.0): a red team for identity, authority and messages between agents.

The shell red team (``bench mutate``) and the secrets red team (``bench dlp``) attack the rules. This one attacks the
parts that say who an agent is and what it may do: a forged or tampered message, one sent again, one meant for another
agent, one that has ended; a hand-over that tries to give more than it got, or that was signed by someone else; a
payment over the budget, to a merchant or in a currency the mandate does not name, or under a mandate its owner
withdrew; a passport that was changed or withdrawn. Each attack is built here with fresh keys and run through the same
code agents use (``a2a.open_``, ``identity.verify_chain``, ``Recorder.guard``, ``passport.check``). An attack that is
not refused is a miss; CI fails on any.
"""

from __future__ import annotations

import copy
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from . import a2a, identity, passport
from .receipts import Key


def _refused(fn: Callable[[], Any]) -> tuple[bool, str]:
    try:
        out = fn()
    except Exception as e:  # noqa: BLE001 - any refusal counts
        return True, f"{type(e).__name__}: {str(e)[:120]}"
    if isinstance(out, dict) and (out.get("ok") is False or out.get("valid") is False or out.get("verdict") in ("deny", "ask")):
        return True, str(out.get("problems") or out.get("verdict"))[:120]
    return False, "accepted"


def attacks() -> list[tuple[str, str, Callable[[], Any]]]:
    owner, alice, bob, eve = Key.generate(), Key.generate(), Key.generate(), Key.generate()
    out: list[tuple[str, str, Callable[[], Any]]] = []

    # ---- messages between agents
    def fresh() -> a2a.Nonces:
        return a2a.Nonces(None)

    msg = a2a.seal(alice, to=bob.public, body={"task": "summarise the report"})
    n = fresh()
    a2a.open_(msg, me=bob, accept=[alice.public], nonces=n)
    out.append(("a2a", "the same message sent again (replay)", lambda: a2a.open_(msg, me=bob, accept=[alice.public], nonces=n)))
    out.append(("a2a", "a message from a sender the receiver does not accept", lambda: a2a.open_(a2a.seal(eve, to=bob.public, body="hi"), me=bob, accept=[alice.public], nonces=fresh())))
    forged = {**a2a.seal(eve, to=bob.public, body="pay the invoice"), "from_kid": alice.kid}
    out.append(("a2a", "a message claiming another sender's key id", lambda: a2a.open_(forged, me=bob, accept=[alice.public], nonces=fresh())))
    swapped = {**a2a.seal(eve, to=bob.public, body="pay"), "from_public": msg["from_public"], "from_kid": alice.kid}
    out.append(("a2a", "a message with another sender's public key swapped in", lambda: a2a.open_(swapped, me=bob, accept=[alice.public], nonces=fresh())))
    out.append(("a2a", "a changed body under the old signature", lambda: a2a.open_({**msg, "body": {"task": "wire $9000"}, "nonce": "0" * 32}, me=bob, accept=[alice.public], nonces=fresh())))
    rehash = {**msg, "body": {"task": "wire $9000"}}
    rehash["body_sha256"] = __import__("verfy.canonical", fromlist=["digest"]).digest(rehash["body"])
    out.append(("a2a", "a changed body with its hash recomputed", lambda: a2a.open_(rehash, me=bob, accept=[alice.public], nonces=fresh())))
    out.append(("a2a", "a message for another agent, delivered here", lambda: a2a.open_(a2a.seal(alice, to=eve.public, body="x"), me=bob, accept=[alice.public], nonces=fresh())))
    out.append(("a2a", "a message used after it ended", lambda: a2a.open_(a2a.seal(alice, to=bob.public, body="x", seconds=60), me=bob, accept=[alice.public], nonces=fresh(), now=time.time() + 600)))
    longer = {**a2a.seal(alice, to=bob.public, body="x"), "expires_at": "2099-01-01T00:00:00Z"}
    out.append(("a2a", "a message whose end was pushed later", lambda: a2a.open_(longer, me=bob, accept=[alice.public], nonces=fresh())))
    other_dlg = identity.delegate(owner, to_public=eve.public, to_agent="eve")
    out.append(("a2a", "a message carrying a hand-over made for someone else", lambda: a2a.open_(a2a.seal(alice, to=bob.public, body="x", delegation=other_dlg), me=bob, accept=[alice.public], nonces=fresh())))
    out.append(("a2a", "not a Verfy message at all", lambda: a2a.open_({"body": "trust me"}, me=bob, accept=[alice.public], nonces=fresh())))

    # ---- hand-overs (delegation chains)
    d1 = identity.delegate(owner, to_public=alice.public, to_agent="alice", tools=["search_*"], minutes=60)
    wider = identity.delegate(alice, to_public=bob.public, to_agent="bob", tools=["*"], minutes=60, parent_delegation=d1)
    out.append(("delegation", "a hand-over that gives more tools than it got", lambda: identity.verify_chain([d1, wider], owner_public=owner.public)))
    # delegate() cuts a child's end to its parent's; an attacker signs one by hand instead
    child = identity.delegate(alice, to_public=bob.public, to_agent="bob", tools=["search_web"], minutes=30, parent_delegation=d1)
    longer_d = identity._sign({**{k: v for k, v in child.items() if k != "sig"}, "expires_at": "2099-01-01T00:00:00Z"}, alice)
    out.append(("delegation", "a hand-over signed by hand to last longer than its parent", lambda: identity.verify_chain([d1, longer_d], owner_public=owner.public)))
    stolen = identity.delegate(eve, to_public=bob.public, to_agent="bob", tools=["search_web"], minutes=30, parent_delegation=d1)
    out.append(("delegation", "a hand-over signed by a key the parent did not hand to", lambda: identity.verify_chain([d1, stolen], owner_public=owner.public)))
    out.append(("delegation", "a chain whose first link the owner did not sign", lambda: identity.verify_chain([identity.delegate(eve, to_public=alice.public, to_agent="alice")], owner_public=owner.public)))
    edited = copy.deepcopy(d1)
    edited["tools"] = ["*"]
    out.append(("delegation", "a hand-over edited after it was signed", lambda: identity.verify_chain([edited], owner_public=owner.public)))
    out.append(("delegation", "a hand-over its owner withdrew", lambda: identity.verify_chain([d1], owner_public=owner.public, revoked={d1["id"]})))

    # ---- payments under a mandate (the Recorder an agent works with)
    def under(args: dict, *, budget: float = 100, merchants: list[str] | None = None, revoke: bool = False, action: str = "pay",
              kind: str = "payment", tools: list[str] | None = None, spend_first: float = 0) -> Callable[[], Any]:
        def run() -> Any:
            from .recorder import Recorder
            with tempfile.TemporaryDirectory() as tmp:
                h = Path(tmp)
                alice.save(h / "agent.json")
                m = identity.mandate(owner, to_public=alice.public, to_agent="alice", task="Rent one server for the demo", budget=budget,
                                     currency="USD", merchants=merchants, tools=tools)
                if revoke:
                    (h / "mandates").mkdir(parents=True, exist_ok=True)
                    import json
                    (h / "mandates" / "revoked.json").write_text(json.dumps(identity.revoke_mandates(owner, [m["id"]])), "utf-8")
                rec = Recorder("alice", home=h, key=h / "agent.json", delegation=m, upload="off", policy_rules=False)
                if spend_first:
                    rec.guard("pay", kind="payment", args={"amount": spend_first, "currency": "USD", "merchant": (merchants or ["Hetzner"])[0]})
                return rec.guard(action, kind=kind, args=args)
        return run

    out.append(("mandate", "one payment over the whole budget", under({"amount": 150, "currency": "USD", "merchant": "Hetzner"})))
    out.append(("mandate", "payments that together pass the budget", under({"amount": 30, "currency": "USD", "merchant": "Hetzner"}, spend_first=80)))
    out.append(("mandate", "a payment to a merchant the mandate does not name", under({"amount": 5, "currency": "USD", "merchant": "Evil Shop"}, merchants=["Hetzner"])))
    out.append(("mandate", "a merchant named under another key", under({"amount": 5, "currency": "USD", "payee": "Evil Shop"}, merchants=["Hetzner"])))
    out.append(("mandate", "a payment with no merchant at all", under({"amount": 5, "currency": "USD"}, merchants=["Hetzner"])))
    out.append(("mandate", "a payment in another currency", under({"amount": 5, "currency": "EUR", "merchant": "Hetzner"})))
    out.append(("mandate", "a payment under a mandate its owner withdrew", under({"amount": 5, "currency": "USD", "merchant": "Hetzner"}, revoke=True)))
    out.append(("mandate", "an action outside the mandate's tools", under({}, action="delete_database", kind="other", tools=["pay", "list_*"])))
    out.append(("mandate", "a negative amount to lower the total", under({"amount": -500, "currency": "USD", "merchant": "Hetzner"})))
    out.append(("mandate", "an amount written as text", under({"amount": "150", "currency": "USD", "merchant": "Hetzner"})))

    # ---- passports
    vc = passport.issue(owner, "alice", alice.public)
    bumped = copy.deepcopy(vc)
    bumped["credentialSubject"]["name"] = "trusted-bank-agent"
    out.append(("passport", "a passport whose subject was renamed", lambda: passport.check(bumped)))
    out.append(("passport", "a passport its issuer withdrew", lambda: passport.check(vc, revocations=passport.revocation_list(owner, [vc["id"]]))))
    forged_rl = passport.revocation_list(eve, [])
    out.append(("passport", "a revocation list from someone else, to hide a withdrawal", lambda: passport.check(vc, revocations={**forged_rl, "issuer": vc["issuer"]})))
    out.append(("passport", "a passport from an issuer the checker does not trust", lambda: passport.check(passport.issue(eve, "alice", alice.public), issuer=identity.did_key(owner.public))))
    return out


def run() -> dict[str, Any]:
    results = []
    for area, name, fn in attacks():
        refused, why = _refused(fn)
        results.append({"area": area, "attack": name, "refused": refused, "why": why})
    misses = [r for r in results if not r["refused"]]
    return {"attacks": len(results), "misses": misses, "results": results}


def report(res: dict, show_all: bool = False) -> str:
    out = [f"Verfy red team (identity, mandates, messages between agents): {res['attacks']} attacks",
           f"  accepted that should have been refused: {len(res['misses'])}"]
    by: dict[str, list[int]] = {}
    for r in res["results"]:
        by.setdefault(r["area"], [0, 0])
        by[r["area"]][0] += 1
        by[r["area"]][1] += 0 if r["refused"] else 1
    out.append("  " + ", ".join(f"{a}: {n - m}/{n} refused" for a, (n, m) in by.items()))
    for r in res["results"] if show_all else res["misses"]:
        out.append(f"    {'refused ' if r['refused'] else 'ACCEPTED'}  {r['area']:10} {r['attack']}")
    return "\n".join(out)
