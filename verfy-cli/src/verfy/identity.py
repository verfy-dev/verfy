"""Agent keys and hand-overs between agents.

**Agent keys** (``verfy agent create NAME``): each agent gets its own Ed25519 key, and the owner's Verfy key signs a
certificate for it (``verfy.agentcert/1``: the agent's name and key, the owner's key id, when it was made and until
when it is good). Receipts the agent signs then prove "this agent, which belongs to that owner, did it": check the
agent's ledger with its key, and the certificate with the owner's public key. ``verfy agent revoke`` writes a signed
revocation, so a certificate can be withdrawn before it ends.

**Hand-overs** (``Recorder.delegate``): when one agent gives work to another, it signs a delegation
(``verfy.delegation/1``) naming the other agent's key, what it may do (rules that can only be stricter than its own)
and until when, and it records the hand-over as a receipt. The other agent's receipts name the delegation, so the
chain of permission and of receipts runs from the first agent to the last. ``verify_chain`` checks each link.

**Task mandates** (``verfy mandate issue``, 0.50.0): the first hand-over of a chain, signed by the owner's own key: one
task, for one agent key, with a budget, an amount above which a person is asked, kinds of action it may not take,
tools it may use, and an end. The budget is a rule with a ``total`` (limits.py), kept by the mandate's id on the machine
where the agent runs, so every agent working under the mandate there spends from the same budget. A hand-over made
under a mandate keeps its task, can only lower its budget and add to what it may not do; ``verify_chain`` checks that,
that the first link was signed by the owner's key when it is given, and that no link was revoked. Only the agent whose
key a mandate names can work under it: ``Recorder(delegation=...)`` refuses a mandate for another key, so one agent
cannot take another's authority by copying its file.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import ed25519
from .canonical import canonical_bytes, digest
from .receipts import Key, b64u, key_id, unb64u

CERT = "verfy.agentcert/1"
MANDATE_KINDS = ("shell", "sql", "payment", "file_read", "file_write", "file_delete", "delete", "network", "message", "browser", "other")
REVOKED = "verfy.mandaterevoke/1"
REVOCATION = "verfy.agentrevoke/1"
DELEGATION = "verfy.delegation/1"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(t: datetime) -> str:
    return t.isoformat(timespec="seconds").replace("+00:00", "Z")


def _sign(body: dict, key: Key) -> dict:
    body = {k: v for k, v in body.items() if k != "sig"}
    return {**body, "sig": b64u(key.sign(canonical_bytes(body)))}


def _verify(doc: dict, public: bytes) -> bool:
    try:
        return ed25519.verify(public, canonical_bytes({k: v for k, v in doc.items() if k != "sig"}), unb64u(doc["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


def _time(v: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


# ---------------------------------------------------------------- agent keys

def create_agent(owner: Key, name: str, days: int = 365) -> tuple[Key, dict]:
    if not name or len(name) > 100 or not all(c.isalnum() or c in "-_." for c in name):
        raise ValueError("the agent name is letters, digits, - _ or ., at most 100 characters")
    if not 1 <= days <= 3650:
        raise ValueError("days must be from 1 to 3650")
    agent = Key.generate()
    start = _now()
    cert = _sign({"v": CERT, "agent": name, "agent_kid": agent.kid, "agent_public": b64u(agent.public), "owner_kid": owner.kid,
                  "owner_public": b64u(owner.public), "issued_at": _iso(start), "expires_at": _iso(start + timedelta(days=days)),
                  "serial": secrets.token_hex(8)}, owner)
    return agent, cert


def revoke(owner: Key, cert: dict, reason: str = "") -> dict:
    return _sign({"v": REVOCATION, "serial": cert.get("serial"), "agent_kid": cert.get("agent_kid"), "owner_kid": owner.kid,
                  "revoked_at": _iso(_now()), **({"reason": reason[:200]} if reason else {})}, owner)


def verify_cert(cert: dict, owner_public: bytes, revocations: list[dict] | None = None, at: str | None = None) -> dict:
    problems = []
    if not isinstance(cert, dict) or cert.get("v") != CERT:
        return {"ok": False, "problems": ["not a Verfy agent certificate"]}
    if cert.get("owner_kid") != key_id(owner_public):
        problems.append("the certificate names another owner key")
    if not _verify(cert, owner_public):
        problems.append("the owner's signature does not check out")
    try:
        if key_id(unb64u(cert["agent_public"])) != cert.get("agent_kid"):
            problems.append("the agent key and its id do not match")
    except (KeyError, ValueError):
        problems.append("the agent key is missing")
    when = _time(at) if at else _now()
    start, end = _time(cert.get("issued_at")), _time(cert.get("expires_at"))
    if when is None or start is None or end is None or not start <= when <= end:
        problems.append(f"not valid at {at or 'this time'} (good from {cert.get('issued_at')} to {cert.get('expires_at')})")
    for rv in revocations or []:
        if rv.get("v") == REVOCATION and rv.get("serial") == cert.get("serial") and _verify(rv, owner_public):
            rt = _time(rv.get("revoked_at"))
            if rt is not None and (when is None or rt <= when):
                problems.append(f"revoked at {rv.get('revoked_at')}" + (f" ({rv['reason']})" if rv.get("reason") else ""))
    return {"ok": not problems, "problems": problems, "agent": cert.get("agent"), "agent_kid": cert.get("agent_kid"), "owner_kid": cert.get("owner_kid")}


def verify_agent_ledger(receipts: list[dict], cert: dict, owner_public: bytes, revocations: list[dict] | None = None) -> dict:
    """The ledger is signed by the agent's key, and the certificate was good when each receipt was signed."""
    from .receipts import verify_ledger
    res = verify_ledger(receipts, unb64u(cert["agent_public"]))
    problems = list(res.get("errors", []))
    for r in receipts:
        c = verify_cert(cert, owner_public, revocations, at=r.get("issued_at"))
        if not c["ok"]:
            problems.append(f"#{r.get('seq')}: " + "; ".join(c["problems"]))
            break
    return {"ok": res.get("ok", False) and not problems, "count": len(receipts), "problems": problems, "agent": cert.get("agent")}


# ---------------------------------------------------------------- hand-overs

def delegate(parent: Key, *, to_public: bytes, to_agent: str, rules: list[dict] | None = None, tools: list[str] | None = None,
             minutes: int = 60, parent_receipt: str | None = None, parent_delegation: dict | None = None,
             scopes: list[str] | None = None) -> dict:
    """A signed hand-over from ``parent`` to the agent with ``to_public``. ``rules`` use the guard's rule format
    (limits.py); ``tools`` limits which actions it may take (``*`` patterns). A hand-over made under another one
    (``parent_delegation``) can only narrow it: its time ends no later, its tools are a subset, and its rules add to
    the parent's."""
    if not 1 <= minutes <= 7 * 24 * 60:
        raise ValueError("minutes must be from 1 to 10080")
    start = _now()
    end = start + timedelta(minutes=minutes)
    chain_rules = list(rules or [])
    task = None
    if parent_delegation is not None:
        pend = _time(parent_delegation.get("expires_at"))
        if pend is not None and end > pend:
            end = pend
        chain_rules = [*parent_delegation.get("rules", []), *chain_rules]
        ptools = parent_delegation.get("tools")
        if ptools is not None:
            tools = [t for t in (tools or ptools) if any(_glob(p, t) for p in ptools)]
        if isinstance(parent_delegation.get("mandate"), dict):  # the task and its limits go down the chain, never wider
            task = dict(parent_delegation["mandate"])
        pscopes = parent_delegation.get("scopes")
        if pscopes is not None:  # 0.55.0: only scopes the parent covers, the parent's own when none are named
            scopes = [s for s in (scopes if scopes is not None else pscopes) if any(scope_covers(p, s) for p in pscopes)]
    if scopes is not None:
        scopes = [check_scope(s) for s in scopes]
    return _sign({"v": DELEGATION, "id": "dlg_" + secrets.token_hex(8), "from_kid": parent.kid, "from_public": b64u(parent.public),
                  "to_agent": to_agent, "to_kid": key_id(to_public), "issued_at": _iso(start), "expires_at": _iso(end),
                  "rules": chain_rules, **({"tools": tools} if tools is not None else {}), **({"scopes": scopes} if scopes is not None else {}),
                  **({"mandate": task} if task else {}),
                  **({"parent_receipt": parent_receipt} if parent_receipt else {}),
                  **({"parent": digest(parent_delegation)} if parent_delegation is not None else {})}, parent)


def mandate(owner: Key, *, to_public: bytes, to_agent: str, task: str, budget: float | None = None, currency: str = "",
            ask_over: float | None = None, deny_kinds: list[str] | None = None, tools: list[str] | None = None,
            minutes: int = 480, merchants: list[str] | None = None, scopes: list[str] | None = None) -> dict:
    """A task mandate: the owner's own hand-over to one agent key, with the task, its budget and its limits as rules."""
    import math
    task = (task or "").strip()
    if not 5 <= len(task) <= 500:
        raise ValueError("--task says what the agent is to do, in 5 to 500 characters")
    if not 1 <= minutes <= 7 * 24 * 60:
        raise ValueError("a mandate lasts from 1 minute to 7 days")
    for name, v in (("budget", budget), ("ask over", ask_over)):
        if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0):
            raise ValueError(f"{name} must be a number of at least 0")
    currency = (currency or "").strip().upper()
    if currency and not re.fullmatch(r"[A-Z]{3}", currency):
        raise ValueError("--currency is a three-letter code such as USD or EUR")
    if not currency and (budget is not None or ask_over is not None):  # 0.84.0: 499 KWD is not under a budget of 500 USD
        raise ValueError("a budget or an ask-over amount is in a currency: name it with --currency, such as USD")
    shops = list(dict.fromkeys(m.strip() for m in (merchants or []) if m and m.strip()))
    if len(shops) > 50 or any(len(m) > 200 for m in shops):
        raise ValueError("at most 50 merchants, each at most 200 characters")
    kinds = list(dict.fromkeys(deny_kinds or []))
    bad = [k for k in kinds if k not in MANDATE_KINDS]
    if bad:
        raise ValueError(f"unknown kind(s) {', '.join(bad)}; kinds are {', '.join(MANDATE_KINDS)}")
    mid = "mnd_" + secrets.token_hex(8)
    unit = f" {currency}" if currency else ""
    rules: list[dict] = []
    if ask_over is not None:
        rules.append({"id": f"{mid}-ask", "kind": "payment", "amount": "amount", "over": ask_over, "then": "ask",
                      "message": f"Over {ask_over:g}{unit}: the mandate for this task asks a person."})
    if budget is not None:
        rules.append({"id": f"{mid}-budget", "kind": "payment", "amount": "amount", "total": budget, "then": "deny",
                      "message": f"The mandate's budget for this task is {budget:g}{unit} in all."})
    for k in kinds:
        rules.append({"id": f"{mid}-no-{k}", "kind": k, "then": "deny", "message": f"The mandate for this task does not allow {k}."})
    start = _now()
    terms = {"task": task, "root": mid, "owner": owner.kid, **({"budget": budget} if budget is not None else {}), **({"currency": currency} if currency else {}),
             **({"ask_over": ask_over} if ask_over is not None else {}), **({"deny_kinds": kinds} if kinds else {}),
             **({"merchants": shops} if shops else {})}
    return _sign({"v": DELEGATION, "id": mid, "from_kid": owner.kid, "from_public": b64u(owner.public), "to_agent": to_agent,
                  "to_kid": key_id(to_public), "issued_at": _iso(start), "expires_at": _iso(start + timedelta(minutes=minutes)),
                  "rules": rules, **({"tools": tools} if tools is not None else {}),
                  **({"scopes": [check_scope(s) for s in scopes]} if scopes is not None else {}), "mandate": terms}, owner)


MERCHANT_KEYS = ("merchant", "payee", "vendor", "recipient", "to")


def payment_terms(args: Any) -> tuple[str | None, str | None]:
    """The merchant and currency a payment's arguments name (0.54.0), or None for each it does not."""
    if not isinstance(args, dict):
        return None, None
    merchant = next((str(args[k]).strip() for k in MERCHANT_KEYS if isinstance(args.get(k), (str, int)) and str(args[k]).strip()), None)
    cur = args.get("currency")
    return (merchant[:200] if merchant else None), (cur.strip().upper() if isinstance(cur, str) and cur.strip() else None)


def outside_mandate(terms: dict, args: Any) -> str | None:
    """Why a payment is outside the mandate's merchants or currency (0.54.0), or None."""
    merchant, cur = payment_terms(args)
    want = str(terms.get("currency") or "").upper()
    if want and cur != want:  # 0.84.0: a payment that names no currency is not known to be in the mandate's
        return f"paid in {cur}, but the mandate's budget is in {want}" if cur else f"the payment names no currency, and the mandate's budget is in {want}"
    shops = [str(m).lower() for m in (terms.get("merchants") or []) if isinstance(m, str)]
    if shops and (not merchant or merchant.lower() not in shops):
        return f"{merchant or 'a payment with no merchant'} is not one of the merchants the mandate names ({', '.join(terms['merchants'][:5])})"
    return None


def revoke_mandates(owner: Key, ids: list[str], previous: dict | None = None, reason: str = "") -> dict:
    """The owner's signed list of withdrawn mandates (and hand-overs), newest added to the old ones."""
    old = [x for x in ((previous or {}).get("revoked") or []) if isinstance(x, dict)]
    have = {x.get("id") for x in old}
    new = [{"id": i, "at": _iso(_now()), **({"reason": reason[:200]} if reason else {})} for i in ids if i not in have]
    return _sign({"v": REVOKED, "owner_kid": owner.kid, "owner_public": b64u(owner.public), "revoked": [*old, *new]}, owner)


def revoked_ids(doc: Any, owner_kid: str | None = None) -> set[str]:
    """The ids a revocation list withdraws, when its signature checks out (and, with ``owner_kid``, the owner of the
    mandate signed it: nobody else can withdraw it); an empty set otherwise."""
    if not isinstance(doc, dict) or doc.get("v") != REVOKED or (owner_kid is not None and doc.get("owner_kid") != owner_kid):
        return set()
    try:
        pub = unb64u(doc["owner_public"])
    except (KeyError, ValueError):
        return set()
    if key_id(pub) != doc.get("owner_kid") or not _verify(doc, pub):
        return set()
    return {x["id"] for x in doc.get("revoked") or [] if isinstance(x, dict) and isinstance(x.get("id"), str)}


def _glob(pat: str, name: str) -> bool:
    from ._util import name_match
    return name_match(pat, name)


# ---------------------------------------------------------------- capabilities (0.55.0)
#
# A scope is ``CAPABILITY:RESOURCE``: ``fs.read:/home/me/project/**``, ``http:https://api.github.com/**``,
# ``payments.send:*``, ``tool.search_*:*``. A hand-over or mandate with ``scopes`` lets its agent do only what one of
# them covers. ``*`` matches within one part of a path, ``**`` across parts. A hand-over made under another may only
# hold scopes its parent covers.

CAPABILITIES = {"file_read": "fs.read", "file_write": "fs.write", "file_delete": "fs.delete", "network": "http", "browser": "browser",
                "message": "message.send", "payment": "payments.send", "shell": "shell", "sql": "db.query"}
RESOURCE_KEYS = ("path", "file_path", "url", "uri", "to", "recipient", "payee", "merchant", "table", "resource", "command", "query")


def check_scope(scope: Any) -> str:
    if not isinstance(scope, str) or ":" not in scope or len(scope) > 500:
        raise ValueError(f"a scope is CAPABILITY:RESOURCE, such as fs.read:/home/me/project/** (got {scope!r})")
    cap, _, res = scope.partition(":")
    if not re.fullmatch(r"[a-z*][a-z0-9_.*-]*", cap) or not res:
        raise ValueError(f"the capability in {scope!r} is lowercase words joined by dots, such as fs.read or payments.send")
    return scope


def _scope_rx(pattern: str, literal_wild: bool = False) -> "re.Pattern[str]":
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/\x01]*", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out, re.S)


def _as_literal(pattern: str) -> str:
    """A pattern written as text a parent's pattern must match: its ``**`` only by a ``**``."""
    return pattern.replace("**", "")


def scope_covers(parent: str, child: str) -> bool:
    pc, _, pr = parent.partition(":")
    cc, _, cr = child.partition(":")
    return bool(_scope_rx(pc).fullmatch(_as_literal(cc)) and _scope_rx(pr).fullmatch(_as_literal(cr)))


def capability_of(action: str, kind: str) -> str:
    return CAPABILITIES.get(kind) or f"tool.{action}"


def resource_of(args: Any) -> str | None:
    if not isinstance(args, dict):
        return None
    for k in RESOURCE_KEYS:
        v = args.get(k)
        if isinstance(v, (str, int)) and str(v).strip():
            r = str(v).strip().replace("\\", "/")
            if k in ("path", "file_path") or re.match(r"^(?:/|~|\.{1,2}/|[A-Za-z]:/)", r):
                import posixpath
                head = re.match(r"^(?:[A-Za-z]:|~)", r)
                rest = r[head.end():] if head else r
                r = (head.group(0) if head else "") + posixpath.normpath(rest or "/")  # `/proj/../etc` is `/etc`
            return r
    return None


def in_scope(delegation: dict, action: str, kind: str, args: Any) -> str | None:
    """Why the action is outside the hand-over's scopes (None when one covers it, or it has none)."""
    scopes = delegation.get("scopes")
    if scopes is None:
        return None
    cap, res = capability_of(action, kind), resource_of(args)
    for s in scopes:
        sc, _, sr = str(s).partition(":")
        if _scope_rx(sc).fullmatch(cap) and (_scope_rx(sr).fullmatch(res) if res is not None else sr in ("*", "**")):
            return None
    return (f"{cap} on {res or 'no named resource'} is outside the scopes of the hand-over {delegation.get('id')} "
            f"({', '.join(map(str, scopes[:6]))})")


def allows(delegation: dict, action: str, at: str | None = None) -> str | None:
    """Why ``action`` is outside the hand-over (None when it is inside)."""
    when = _time(at) if at else _now()
    end = _time(delegation.get("expires_at"))
    if end is None or when is None or when > end:
        return f"the hand-over {delegation.get('id')} ended at {delegation.get('expires_at')}"
    tools = delegation.get("tools")
    if tools is not None and not any(_glob(p, action) for p in tools):
        return f"`{action}` is not among the actions the hand-over {delegation.get('id')} allows ({', '.join(tools)})"
    return None


def verify_chain(delegations: list[dict], receipts_by_kid: dict[str, list[dict]] | None = None, owner_public: bytes | None = None,
                 revoked: set[str] | None = None) -> dict:
    """Each hand-over is signed by the key the one before it handed to, narrows it, and (when ledgers are given)
    each receipt that names a hand-over was signed by its receiving key within its time and tools. With
    ``owner_public``, the first link must be signed by that key; with ``revoked``, no link may be withdrawn."""
    problems = []
    prev = None
    if owner_public is not None and delegations and delegations[0].get("from_kid") != key_id(owner_public):
        problems.append(f"#0: signed by {delegations[0].get('from_kid')}, not by the owner's key {key_id(owner_public)}")
    for i, d in enumerate(delegations):
        if revoked and (d.get("id") in revoked or (d.get("mandate") or {}).get("root") in revoked):
            problems.append(f"#{i}: {d.get('id')} was revoked")
        try:
            pub = unb64u(d["from_public"])
        except (KeyError, ValueError):
            problems.append(f"#{i}: no signing key")
            continue
        if key_id(pub) != d.get("from_kid") or not _verify(d, pub):
            problems.append(f"#{i}: the signature does not check out")
        if prev is not None:
            if d.get("from_kid") != prev.get("to_kid"):
                problems.append(f"#{i}: signed by {d.get('from_kid')}, but the hand-over before it went to {prev.get('to_kid')}")
            if d.get("parent") != digest(prev):
                problems.append(f"#{i}: does not name the hand-over before it")
            pe, de = _time(prev.get("expires_at")), _time(d.get("expires_at"))
            if pe and de and de > pe:
                problems.append(f"#{i}: lasts longer than the hand-over before it")
            if prev.get("tools") is not None and not all(any(_glob(p, t) for p in prev["tools"]) for t in d.get("tools") or ["*"]):
                problems.append(f"#{i}: allows actions the hand-over before it did not")
            if prev.get("scopes") is not None and not all(any(scope_covers(p, s) for p in prev["scopes"]) for s in (d.get("scopes") if d.get("scopes") is not None else ["**:**"])):
                problems.append(f"#{i}: holds scopes the hand-over before it did not")
            if d.get("rules", [])[:len(prev.get("rules", []))] != prev.get("rules", []):
                problems.append(f"#{i}: drops rules the hand-over before it set")
            pm, dm = prev.get("mandate"), d.get("mandate")
            if isinstance(pm, dict):
                if not isinstance(dm, dict) or dm.get("task") != pm.get("task") or dm.get("root") != pm.get("root"):
                    problems.append(f"#{i}: does not keep the task of the mandate before it")
                elif pm.get("budget") is not None and (dm.get("budget") is None or dm["budget"] > pm["budget"]):
                    problems.append(f"#{i}: has a larger budget than the mandate before it")
                elif not set(pm.get("deny_kinds") or []) <= set(dm.get("deny_kinds") or []):
                    problems.append(f"#{i}: allows kinds of action the mandate before it did not")
                elif pm.get("merchants") and not set(dm.get("merchants") or ["*"]) <= set(pm["merchants"]):
                    problems.append(f"#{i}: pays merchants the mandate before it did not name")
        for r in (receipts_by_kid or {}).get(d.get("to_kid", ""), []):
            if r.get("delegation") != d.get("id") or (r.get("decision") or {}).get("verdict") == "deny"                     or (r.get("outcome") or {}).get("status") in ("blocked", "declined"):
                continue  # a refusal is the hand-over working, not a breach of it
            why = allows(d, (r.get("action") or {}).get("tool", ""), at=r.get("issued_at"))
            if why:
                problems.append(f"receipt #{r.get('seq')} of {d.get('to_kid')}: {why}")
        prev = d
    return {"ok": not problems, "links": len(delegations), "problems": problems}


def save_json(path: Path, data: dict) -> None:
    import json
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", "utf-8")


# ---------------------------------------------------------------- identities others can check without Verfy (0.35.0)
#
# A W3C did:key names an Ed25519 key with no registry behind it: anyone can turn it back into the key. An agent token is
# a JSON Web Token (RFC 7519) the owner signs with EdDSA (RFC 8037) for one of its agents, good for minutes or hours:
# any JWT library checks it with the owner's key, and its `cnf` (RFC 7800) names the agent's own key, so a service can
# also ask the agent to prove it holds that key.

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ED25519_PUB = b"\xed\x01"  # the multicodec prefix of an Ed25519 public key
TOKEN_MAX_TTL = 86400


def _b58(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + out


def _unb58(text: str) -> bytes:
    n = 0
    for ch in text:
        i = _B58.find(ch)
        if i < 0:
            raise ValueError("not base58")
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + raw


def did_key(public: bytes) -> str:
    """The did:key of an Ed25519 public key: ``did:key:z`` and base58btc of 0xed 0x01 and the 32 bytes."""
    if len(public) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return "did:key:z" + _b58(_ED25519_PUB + public)


def public_from_did(did: str) -> bytes:
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise ValueError("not an Ed25519 did:key")
    raw = _unb58(did[len("did:key:z"):].split("#")[0])
    if len(raw) != 34 or raw[:2] != _ED25519_PUB:
        raise ValueError("not an Ed25519 did:key")
    return raw[2:]


def jwk(public: bytes) -> dict:
    """The key as a JWK (RFC 8037), with the did:key as its kid."""
    return {"kty": "OKP", "crv": "Ed25519", "x": b64u(public), "kid": did_key(public), "alg": "EdDSA", "use": "sig"}


def _jwt_part(obj: dict) -> str:
    import json
    return b64u(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def agent_jwt(owner: Key, cert: dict, *, ttl: int = 3600, scope: list[str] | None = None, audience: str | None = None,
                now: datetime | None = None) -> str:
    """A short-lived JWT the owner signs for one of its agents. ``ttl`` seconds (60 to a day), never past the certificate."""
    check = verify_cert(cert, owner.public)
    if not check["ok"]:
        raise ValueError("the agent certificate does not check out: " + "; ".join(check["problems"]))
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 60 <= ttl <= TOKEN_MAX_TTL:
        raise ValueError(f"ttl must be from 60 to {TOKEN_MAX_TTL} seconds")
    if scope is not None and not all(isinstance(s, str) and s and " " not in s for s in scope):
        raise ValueError("each scope is one word")
    start = now or _now()
    end = min(start + timedelta(seconds=ttl), _time(cert["expires_at"]) or start)
    agent_public = unb64u(cert["agent_public"])
    claims: dict[str, Any] = {
        "iss": did_key(owner.public), "sub": did_key(agent_public), "agent": cert["agent"],
        "iat": int(start.timestamp()), "nbf": int(start.timestamp()), "exp": int(end.timestamp()),
        "jti": secrets.token_hex(12), "cert_serial": cert.get("serial"), "cert_sha256": digest(cert),
        "cnf": {"jwk": {"kty": "OKP", "crv": "Ed25519", "x": cert["agent_public"]}},
    }
    if scope:
        claims["scope"] = " ".join(dict.fromkeys(scope))
    if audience:
        claims["aud"] = audience
    signing = _jwt_part({"alg": "EdDSA", "typ": "JWT", "kid": did_key(owner.public)}) + "." + _jwt_part(claims)
    return signing + "." + b64u(owner.sign(signing.encode("ascii")))


def verify_agent_jwt(token: str, owner_public: bytes, *, audience: str | None = None, revocations: list[dict] | None = None,
                       now: datetime | None = None, leeway: int = 60) -> dict:
    """Check an agent token offline: the owner's EdDSA signature, the times, the audience and the owner's revocations."""
    import json
    problems: list[str] = []
    parts = token.strip().split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        return {"ok": False, "problems": ["not a JWT"], "claims": {}}
    try:
        header = json.loads(unb64u(parts[0]))
        claims = json.loads(unb64u(parts[1]))
        sig = unb64u(parts[2])
    except ValueError:
        return {"ok": False, "problems": ["the token cannot be read"], "claims": {}}
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return {"ok": False, "problems": ["the token cannot be read"], "claims": {}}
    if header.get("alg") != "EdDSA":
        problems.append(f"the token is signed with {header.get('alg')!r}, not EdDSA")
    elif not ed25519.verify(owner_public, f"{parts[0]}.{parts[1]}".encode("ascii"), sig):
        problems.append("the owner's signature does not check out")
    if claims.get("iss") != did_key(owner_public):
        problems.append("the token names another owner")
    t = int((now or _now()).timestamp())
    for field in ("exp", "nbf"):
        if isinstance(claims.get(field), bool) or not isinstance(claims.get(field), int):
            problems.append(f"the token has no {field}")
    if isinstance(claims.get("exp"), int) and t > claims["exp"] + leeway:
        problems.append("the token has expired")
    if isinstance(claims.get("nbf"), int) and t < claims["nbf"] - leeway:
        problems.append("the token is not valid yet")
    if isinstance(claims.get("exp"), int) and isinstance(claims.get("iat"), int) and claims["exp"] - claims["iat"] > TOKEN_MAX_TTL:
        problems.append("the token lasts longer than a day")
    if audience is not None and claims.get("aud") != audience:
        problems.append(f"the token is for {claims.get('aud')!r}, not {audience!r}")
    try:
        cnf = unb64u(((claims.get("cnf") or {}).get("jwk") or {}).get("x", ""))
        if did_key(cnf) != claims.get("sub"):
            problems.append("the agent key in cnf is not the subject")
    except ValueError:
        problems.append("the token names no agent key")
    for rv in revocations or []:
        if isinstance(rv, dict) and rv.get("v") == REVOCATION and rv.get("serial") == claims.get("cert_serial") and _verify(rv, owner_public):
            problems.append(f"the agent was revoked at {rv.get('revoked_at')}")
    return {"ok": not problems, "problems": problems, "claims": claims}
