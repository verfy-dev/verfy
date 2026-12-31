"""Signed receipts for anything an agent or a program does: ``verfy.record()`` and ``verfy.Recorder``.

The hook and the gateway write a receipt for every tool call a coding agent makes. This module lets any program write
the same kind of receipt for any action it takes: a refund, an email sent, a row deleted, a deploy. Each record is a
``verfy.receipt/1`` receipt, signed with this machine's key and chained to the receipt before it in the same ledger,
so ``verfy ledger verify``, the check on verfy.dev/verify and Verfy Cloud check it like every other receipt.

    import verfy

    rec = verfy.Recorder(agent="refund-bot")
    rec.record("refund", system="stripe", kind="payment", args={"order": "A-1042", "amount": 4999})

    @rec.track("send_email", system="gmail", kind="message")
    def send(to, subject, body): ...

    with rec.action("delete_rows", system="postgres", kind="delete", args={"table": "carts"}) as act:
        act.result = db.execute(...)

What a record proves: the holder of this key wrote this record at this point in its ledger, and nothing in the ledger
was changed afterwards. It does not prove that the action happened as described: the program that records it says
so. Once the record is in Verfy Cloud, the cloud's signed witness statement adds when Verfy first saw it.

How a record fills the receipt:

    action.server        the system acted on ("stripe", "gmail", "postgres"; may be empty)
    action.tool          the action ("refund", "send_email")
    action.kind          one word for the kind of action ("payment", "message", "delete", ...)
    action.args_sha256   salted hash of the arguments; the arguments themselves only with include_args
    decision             verdict "allow", no rules, policy_sha256 "none": no Verfy policy decided this action
    outcome              "ok" or "error", and the salted hash of the result

Everything a record would carry is checked before anything is written, against the limits Verfy Cloud applies, so a
record never stops a later upload.
"""

from __future__ import annotations

import dataclasses
import datetime as _dt
import decimal
import enum
import functools
import hashlib
import inspect
import json
import logging
import math
import numbers
import os
import re
import secrets
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, TypeVar

from . import identity
from . import limits as limitslib
from . import team as teamlib
from .fileio import FileLock
from .receipts import Key, Ledger, read_ledger, receipt_hash, verify_ledger
from ._util import verfy_home as _verfy_home

log = logging.getLogger("verfy")

#: ``decision.policy_sha256`` of a record: no Verfy policy decided it.
RECORD_POLICY = "none"
#: kinds Verfy suggests; any lowercase word up to 40 characters is accepted
KINDS = ("payment", "message", "write", "delete", "read", "exec", "network", "deploy", "access", "data", "other")
STATUSES = ("ok", "error")
# a guarded action that never ran: stopped by a rule, or not approved
_STOPPED = ("blocked", "declined")
# a payment that is about to be made (payments.py), or that the payment system has not finished
_OPEN = ("pending",)
UPLOAD_MODES = ("auto", "now", "off")
POLL_SECONDS = 2.0

TEXT_MAX = 200  # agent, session, system and action, in UTF-16 code units, the way Verfy Cloud counts them
APPROVER_MAX = 100
RECEIPT_MAX_BYTES = 12 * 1024  # Verfy Cloud refuses receipts over 16 KB; the rest is headroom
ARGS_NODES_MAX = 1000  # stored arguments: keeps the database's copy of a receipt under its 32 KB limit
DEPTH_MAX = 64
SAFE_INT = 2**53 - 1  # larger integers lose digits in JavaScript, which checks signatures in Verfy Cloud

_KIND = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
F = TypeVar("F", bound=Callable[..., Any])


class RecordError(ValueError):
    """A record was refused before anything was written."""


# ---------------------------------------------------------------- values

def jsonable(value: Any, *, strict: bool = True, _depth: int = 0) -> Any:
    """The JSON data a value is recorded (and hashed) as.

    dict, list, tuple, str, int, float, bool and None stay as they are. Decimal becomes its exact text ("49.99"), dates
    and times their ISO text, UUIDs and paths their text, an Enum its value, a set a sorted list, a dataclass or a
    pydantic model its fields, bytes ``{"$bytes": length, "sha256": ...}`` (never the bytes themselves). Integers
    outside JavaScript's safe range become text, and NaN and the infinities the text "NaN", "Infinity", "-Infinity",
    so every engine signs the same bytes.

    Anything else raises ``TypeError`` when ``strict``, and is recorded as ``{"$type": "module.Class"}`` otherwise."""
    if _depth > DEPTH_MAX:
        if strict:
            raise RecordError(f"the value is nested more than {DEPTH_MAX} levels deep")
        return {"$truncated": True}
    d = _depth + 1
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value if -SAFE_INT <= value <= SAFE_INT else str(value)
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        return "NaN" if math.isnan(value) else ("Infinity" if value > 0 else "-Infinity")
    if isinstance(value, decimal.Decimal):
        return str(value)
    if isinstance(value, enum.Enum):
        return jsonable(value.value, strict=strict, _depth=d)
    if isinstance(value, (_dt.datetime, _dt.date, _dt.time)):
        return value.isoformat()
    if isinstance(value, _dt.timedelta):
        return value.total_seconds()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, os.PathLike):
        return os.fspath(value) if isinstance(os.fspath(value), str) else repr(os.fspath(value))
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return {"$bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if isinstance(value, dict):
        return {k if isinstance(k, str) else str(jsonable(k, strict=False, _depth=d)): jsonable(v, strict=strict, _depth=d)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v, strict=strict, _depth=d) for v in value]
    if isinstance(value, (set, frozenset)):
        from .canonical import canonical
        return sorted((jsonable(v, strict=strict, _depth=d) for v in value), key=canonical)
    if isinstance(value, numbers.Integral):
        return jsonable(int(value), strict=strict, _depth=d)
    if isinstance(value, numbers.Real):
        return jsonable(float(value), strict=strict, _depth=d)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return jsonable({f.name: getattr(value, f.name) for f in dataclasses.fields(value)}, strict=strict, _depth=d)
    dump = getattr(value, "model_dump", None)
    if callable(dump) and not isinstance(value, type):
        try:
            return jsonable(dump(), strict=strict, _depth=d)
        except Exception:  # noqa: BLE001 (a model that cannot dump itself falls through)
            pass
    if strict:
        raise RecordError(f"cannot record a value of type {type(value).__name__}: pass JSON-like data "
                          "(dict, list, str, int, float, bool, None, Decimal, datetime, UUID)")
    return {"$type": f"{type(value).__module__}.{type(value).__qualname__}"}


def _utf16_len(s: str) -> int:
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def _text(name: str, value: Any, *, required: bool = False, limit: int = TEXT_MAX) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise RecordError(f"{name} must be text, not {type(value).__name__}")
    if required and not value.strip():
        raise RecordError(f"{name} must not be empty")
    if _utf16_len(value) > limit:
        raise RecordError(f"{name} is longer than {limit} characters")
    _check_text(name, value)
    return value


def _check_text(where: str, s: str, stored: bool = True) -> None:
    if stored and "\x00" in s:
        raise RecordError(f"{where} contains a NUL character, which Verfy Cloud cannot store")
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise RecordError(f"{where} is not valid Unicode (it has a lone surrogate)") from None


def _check_tree(where: str, value: Any, stored: bool) -> int:
    """Check every string in a JSON tree and return how many values it holds. A value that goes into the receipt
    (``stored``) may not hold a NUL character; one that is only hashed may."""
    if isinstance(value, str):
        _check_text(where, value, stored)
        return 1
    if isinstance(value, dict):
        n = 1
        for k, v in value.items():
            _check_text(where, k, stored)
            n += _check_tree(where, v, stored)
        return n
    if isinstance(value, list):
        return 1 + sum(_check_tree(where, v, stored) for v in value)
    return 1


# ---------------------------------------------------------------- the recorder

class ActionDenied(Exception):
    """A guarded action was stopped before it ran: a rule denied it, or nobody approved it. ``receipt`` is the signed
    record of that, ``verdict`` "deny" or "ask", ``findings`` the rules and why."""

    def __init__(self, message: str, *, verdict: str, findings: list[dict], receipt: dict | None):
        super().__init__(message)
        self.verdict = verdict
        self.findings = findings
        self.receipt = receipt


class Action:
    """What ``Recorder.action()`` yields. Set ``result`` before the block ends to record its hash."""

    __slots__ = ("result", "receipt")

    def __init__(self) -> None:
        self.result: Any = None
        self.receipt: dict | None = None


class Recorder:
    """Writes signed receipts for one agent into this machine's Verfy ledger.

    ``agent``         the agent's name in every receipt (default: $VERFY_AGENT, else "agent")
    ``home``          Verfy's folder (default: $VERFY_HOME, else ~/.verfy). Its key.json signs the receipts and is
                      created on first use; ledger.jsonl holds them. A separate home is a separate key and chain.
    ``session``       the session in every receipt unless a call gives its own (default: a new random id)
    ``include_args``  keep the arguments themselves in the receipt (secrets redacted), not only their hash
    ``upload``        "auto": on a machine enrolled in Verfy Cloud, upload in the background at most every 5 minutes,
                      as the hook does. "now": upload after every record (a failed upload is logged, not raised).
                      "off": never; call ``sync()`` yourself.
    ``on_error``      what ``track`` and ``action`` do when the record itself fails after the action ran:
                      "log" (default) logs it and lets the program carry on, "raise" raises it.
    ``rules``         rules checked before a guarded action runs (see ``verfy.limits``): limits, "ask", "deny". The
                      "actions" rules in ~/.verfy/policy.json and the team policy are added (``policy_rules=False``
                      leaves them out). With any rule, ``track`` and ``action`` guard by default.
    ``budget``        "local" (default): a task mandate's budget is counted on this machine; "cloud" (0.51.0): it is
                      counted in Verfy Cloud, for every machine working under the mandate, and a payment that cannot
                      be counted there does not run. A hand-over made under a mandate passes the mandate itself as
                      ``mandate_root``, since the budget is held under the mandate's id.
    ``on_ask``        what happens to an action a rule says to ask about: "deny" (default: nobody is there to ask),
                      "team" (wait for an owner or admin in Verfy Cloud, at most ``approval_timeout`` seconds), or a
                      function ``(request) -> bool | str`` that asks someone and returns who approved, or False.
    """

    def __init__(self, agent: str | None = None, *, home: str | os.PathLike | None = None, session: str | None = None,
                 include_args: bool = False, upload: str = "auto", on_error: str = "log", rules: list | None = None,
                 policy_rules: bool = True, on_ask: str | Callable[[dict], Any] = "deny", approval_timeout: int = 120,
                 field_hashes: bool = False, key: str | os.PathLike | None = None, delegation: dict | None = None,
                 policy: bool | dict | str | os.PathLike | None = None, budget: str = "local", mandate_root: dict | None = None,
                 offline_grace: int = 0):
        self.agent = _text("agent", agent if agent is not None else os.environ.get("VERFY_AGENT") or "agent", required=True)
        self.session = _text("session", session if session is not None else "sess_" + secrets.token_hex(8), required=True)
        if upload not in UPLOAD_MODES:
            raise RecordError(f"upload must be one of {', '.join(UPLOAD_MODES)}")
        if on_error not in ("log", "raise"):
            raise RecordError("on_error must be 'log' or 'raise'")
        self.home = Path(home) if home is not None else _verfy_home()
        self.include_args = bool(include_args)
        self.field_hashes = bool(field_hashes)
        self.upload = upload
        self.on_error = on_error
        # an agent key from `verfy agent create` signs its own ledger next to it; the owner's key signs the rest
        kp = Path(key).expanduser() if key is not None else None
        self.key = Key.load(kp) if kp is not None else _load_or_create_key(self.home / "key.json")
        self.ledger_path = (kp.parent / "ledger.jsonl") if kp is not None else self.home / "ledger.jsonl"
        if delegation is not None:
            if not isinstance(delegation, dict) or delegation.get("to_kid") != self.key.kid:
                raise RecordError("the hand-over is for another key")
        self.delegation = delegation
        self._mandate_root = mandate_root
        self._ledger = Ledger(self.ledger_path, self.key)
        self._sync_lock = threading.Lock()
        self.last: dict | None = None
        if not (callable(on_ask) or on_ask in ("deny", "team")):
            raise RecordError("on_ask must be 'deny', 'team' or a function")
        if isinstance(approval_timeout, bool) or not isinstance(approval_timeout, int) or not 10 <= approval_timeout <= 900:
            raise RecordError("approval_timeout must be a whole number of seconds from 10 to 900")
        try:
            # 0.84.0: this program's own limits on payments must name their currency; a hand-over's rules are signed and
            # cannot be changed here, so one without a currency is kept and denies the payments it covers
            own = limitslib.load_rules(rules)
            self.rules = limitslib.load_rules([*own, *((delegation or {}).get("rules") or [])], strict=False) + (limitslib.rules_from_policies(self.home) if policy_rules else [])
        except limitslib.RuleError as e:
            raise RecordError(str(e)) from None
        self.rules_sha = limitslib.rules_digest(self.rules)
        terms = (delegation or {}).get("mandate")
        self._mandate_rules = frozenset(f"{terms.get('root')}-{x}" for x in ("budget", "ask")) if isinstance(terms, dict) and terms.get("currency") else frozenset()
        self.policy = self._load_policy(policy)
        self._policy_live = policy is True  # this computer's policy: its grants are read again before each check
        if budget not in ("local", "cloud"):
            raise RecordError("budget must be 'local' or 'cloud'")
        self.budget = budget
        if not isinstance(offline_grace, int) or isinstance(offline_grace, bool) or not 0 <= offline_grace <= 3600:
            raise RecordError("offline_grace is a number of seconds from 0 to 3600")
        self.offline_grace = offline_grace  # 0.56.0: how long Verfy Cloud's last "in force" holds while it cannot be asked
        self._cloud_ok_at: float | None = None
        self.instructions: str | None = None  # what brought text written as instructions into this recorder's work
        self.on_ask = on_ask
        self.approval_timeout = approval_timeout
        self._totals = limitslib.Totals(self.home / "limits.json")
        self._team_transport: teamlib.Transport | None = None

    # -------------------------------------------------- rules

    def check(self, action: str, *, system: str = "", kind: str = "other", args: Any = None) -> dict:
        """What the rules say about an action, without running, recording or counting anything:
        ``{"verdict": "allow" | "ask" | "deny", "findings": [{"rule", "verdict", "message"}]}``."""
        res = limitslib.evaluate(self.rules, action=action, system=system, kind=kind, args=jsonable(args if args is not None else {}, strict=False),
                                 spent=self._totals.current(), agent=self.agent, signed=self._mandate_rules)
        return {"verdict": res["verdict"], "findings": res["findings"]}

    def guard(self, action: str, *, system: str = "", kind: str = "other", args: Any = None, session: str | None = None) -> dict:
        """Check an action before running it. Returns ``{"verdict", "findings", "approved_by"}`` when it may run (it
        is then counted towards daily limits); raises ``ActionDenied``, after recording the refusal, when it may not.
        Record what happened afterwards with ``record(..., decision=...)``, or use ``track`` / ``action``, which do
        both."""
        return self._guard(action, system=system, kind=kind, args=jsonable(args if args is not None else {}), session=session)

    def _guard(self, action: str, *, system: str, kind: str, args: Any, session: str | None) -> dict:
        _text("action", action, required=True)
        if not isinstance(kind, str) or not _KIND.match(kind):
            raise RecordError("kind must be one lowercase word (letters, digits, - or _) of at most 40 characters")

        policy_findings = self._policy_findings(action, system=system, args=args)
        from . import lineage
        if kind in lineage.OUTWARD_KINDS:  # 0.55.0: data marked sensitive in this session does not leave the computer
            src = lineage.source_of(self.home, session or self.session, lineage.strings_of(args))
            if src:
                policy_findings = [lineage.finding(src), *policy_findings]

        def first(totals: dict[str, float]):
            res = _with(limitslib.evaluate(self.rules, action=action, system=system, kind=kind, args=args, spent=totals, agent=self.agent, signed=self._mandate_rules),
                        policy_findings)
            why, rule = self._held_back(action, kind, args)
            if why:  # `verfy stop`, the team's stop, or outside the hand-over: nothing runs
                res = {**res, "verdict": "deny", "findings": [{"rule": rule, "verdict": "deny", "message": why}, *res["findings"]]}
            return res, (res["amounts"] if res["verdict"] == "allow" else None)

        res = self._totals.decide(first)
        if res["verdict"] != "deny" and self.budget == "cloud" and self.delegation:
            # 0.53.0: a mandate the owner withdrew on another machine, seen here at the next action (at most 15 s old)
            gone = self._revoked_in_cloud()
            if gone:
                res = {**res, "verdict": "deny", "findings": [{"rule": "VFY-DLG-002", "verdict": "deny", "message": gone}, *res["findings"]]}
        if res["verdict"] == "allow" and self._cloud_budget(kind):
            # 0.51.0: the mandate's budget held in Verfy Cloud, shared by every machine working under it; fails closed
            why = self._spend_in_cloud(args)
            if why:
                res = {**res, "verdict": "deny", "findings": [{"rule": "VFY-DLG-003", "verdict": "deny", "message": why}, *res["findings"]]}
        if res["verdict"] == "allow":
            return {"verdict": "allow", "findings": res["findings"], "approved_by": None}
        if res["verdict"] == "deny":
            self._refuse(action, system=system, kind=kind, args=args, session=session, verdict="deny", findings=res["findings"],
                         status="blocked", why="; ".join(f["message"] for f in res["findings"] if f["verdict"] == "deny"))
        approver, why, approval = self._ask(action, system=system, kind=kind, args=args, findings=res["findings"])
        if not approver:
            self._refuse(action, system=system, kind=kind, args=args, session=session, verdict="ask", findings=res["findings"],
                         status="declined", why=why)

        def again(totals: dict[str, float]):
            # an approval covers the "ask" rules it was asked about, not a deny that became true while waiting
            now = _with(limitslib.evaluate(self.rules, action=action, system=system, kind=kind, args=args, spent=totals, agent=self.agent, signed=self._mandate_rules),
                        [f for f in policy_findings if f["verdict"] == "deny"])
            return now, (now["amounts"] if now["verdict"] != "deny" else None)

        now = self._totals.decide(again)
        if now["verdict"] == "deny":
            self._refuse(action, system=system, kind=kind, args=args, session=session, verdict="deny", findings=now["findings"],
                         status="blocked", why="; ".join(f["message"] for f in now["findings"] if f["verdict"] == "deny"))
        out = {"verdict": "ask", "findings": now["findings"], "approved_by": str(approver)[:APPROVER_MAX]}
        if approval:
            out["approval"] = approval  # the team approval and its passkey proofs, for the receipt
        return out

    def _held_back(self, action: str, kind: str, args: Any) -> tuple[str | None, str]:
        """Why nothing may run now, whatever the limits say: ``verfy stop``, the team's stop, or the hand-over this
        agent works under (its tools, scopes, merchants and currency, or withdrawn). ``(None, ...)`` when it may."""
        why, rule = self._stopped(), "VFY-STOP-001"
        if why or not self.delegation:
            return why, rule
        why, rule = identity.allows(self.delegation, action), "VFY-DLG-001"
        if not why:  # 0.55.0: outside its scopes (capability and resource)
            why, rule = identity.in_scope(self.delegation, action, kind, args), "VFY-DLG-005"
        if not why:  # 0.50.0: a mandate or hand-over the owner withdrew, read before each action
            terms = self.delegation.get("mandate") or {}
            owner = terms.get("owner") or self.delegation.get("from_kid")  # only the mandate's owner can withdraw it
            gone = identity.revoked_ids(_read_json(self.home / "mandates" / "revoked.json"), owner_kid=str(owner or ""))
            root = terms.get("root")
            if self.delegation.get("id") in gone or (root and root in gone):
                why, rule = f"the mandate {root or self.delegation.get('id')} was revoked by its owner", "VFY-DLG-002"
        if not why and kind == "payment":  # 0.54.0: the mandate's merchants and currency
            top = (getattr(self, "_mandate_root", None) or self.delegation).get("mandate") or {}
            why, rule = identity.outside_mandate(top, args), "VFY-DLG-004"
        return why, rule

    # -------------------------------------------------- the policy engine (0.47.0)

    def _load_policy(self, policy: Any) -> dict | None:
        """``policy=True``: the policy in force where the agent runs (as for the hooks); a dict or a file: that policy."""
        if policy is None or policy is False:
            return None
        from .hookenv import resolve_policy
        from .policy import load_policy
        try:
            if policy is True:
                return resolve_policy(Path.cwd())
            if isinstance(policy, dict):
                return load_policy(policy)
            return load_policy(json.loads(Path(policy).read_text("utf-8")))
        except (OSError, ValueError) as e:
            raise RecordError(f"policy: {e}") from None

    def guards(self) -> bool:
        """Whether calls are checked before they run: there are rules, or a policy."""
        return bool(self.rules) or self.policy is not None

    def mark_sensitive(self, value: Any, source: str) -> None:
        """Data from ``source`` is sensitive (a customer record, a document, a credential): from now on this session may
        not send it, or any part of it 40 characters long, out of this computer (VFY-FLOW-001, lineage.py)."""
        from . import lineage
        text = value if isinstance(value, str) else json.dumps(jsonable(value), ensure_ascii=False)
        lineage.remember(self.home, self.session, text, str(source))

    def mark_instructions(self, where: str) -> None:
        """Text written as instructions to the agent came in (``where``): from now on, the policy's risky actions need a
        person (VFY-SESSION-002), as in a hooked agent's session."""
        self.instructions = self.instructions or str(where)[:200]

    def _policy_findings(self, action: str, *, system: str, args: Any) -> list[dict]:
        """The policy engine's findings on a call, the ones the hooks would give: shell commands, files, URLs, secrets,
        SQL, messages and payments. An error checking it is a deny: a call Verfy could not check does not run."""
        if self.policy is None:
            return []
        from .precheck import check
        try:
            call = {"server": system or "app", "tool": action, "arguments": args if isinstance(args, dict) else {"input": args}}
            context = {"agent": self.agent, "agent_key": self.key.kid, **({"instructions": self.instructions} if self.instructions else {})}
            if self._policy_live:
                from ._util import verfy_home
                from .control import live
                live(self.policy, verfy_home())  # a grant revoked while this runs ends here at once (0.49.0)
            decision = check(call, self.policy, context)
            return [f for f in decision["findings"] if f.get("verdict") in ("ask", "deny") and not f.get("waived")]
        except Exception as e:  # noqa: BLE001 - fail closed
            return [{"rule": "VFY-ADAPT-001", "verdict": "deny", "message": f"Verfy could not check this call ({type(e).__name__}), so it did not run."}]

    def delegate(self, *, to_public: str | bytes, to_agent: str, rules: list | None = None, tools: list[str] | None = None,
                 minutes: int = 60, scopes: list[str] | None = None) -> dict:
        """Hand work to another agent: a signed hand-over to its key, recorded here as a receipt, that it passes to
        ``Recorder(delegation=...)``. Its receipts then name this hand-over, and it may only do less than this agent."""
        from .receipts import public_from
        pub = public_from(to_public)
        limitslib.load_rules(rules or [])
        receipt = self._write("delegate", system="verfy", kind="other", args={"to_agent": to_agent, "to_kid": identity.key_id(pub)},
                              result=None, status="ok", session=None, approved_by=None, include_args=True)
        return identity.delegate(self.key, to_public=pub, to_agent=to_agent, rules=rules, tools=tools, minutes=minutes,
                                 parent_receipt=receipt["id"], parent_delegation=self.delegation, scopes=scopes)

    # -------------------------------------------------- messages between agents (0.53.0, a2a.py)

    def send_to(self, to: Any, body: Any, *, seconds: int = 300) -> dict:
        """A message to another agent (its key id, did:key, passport or public key), signed with this agent's key, for
        that agent only, until ``seconds`` from now, carrying the hand-over this agent works under. A receipt records
        it (the body's hash, not the body)."""
        from . import a2a
        msg = a2a.seal(self.key, to=to, body=jsonable(body), delegation=self.delegation, seconds=seconds)
        self._write("a2a_send", system="verfy", kind="message", args={"to_kid": msg["to_kid"], "id": msg["id"], "body_sha256": msg["body_sha256"]},
                    result=None, status="ok", session=None, approved_by=None, include_args=True)
        return msg

    def receive(self, msg: Any, *, accept: list[Any]) -> Any:
        """The body of a message from another agent, after every check (a2a.open_): signed by a sender in ``accept``,
        addressed to this agent, not ended, not seen before. A body that holds text written as instructions marks this
        session, so risky actions after it need a person. A message that fails is refused and recorded as refused."""
        from . import a2a
        try:
            got = a2a.open_(msg, me=self.key, accept=accept, nonces=a2a.Nonces(self.home / "a2a-nonces.json"))
        except a2a.A2AError as e:
            self._write("a2a_receive", system="verfy", kind="message",
                        args={"from_kid": (msg or {}).get("from_kid") if isinstance(msg, dict) else None, "id": (msg or {}).get("id") if isinstance(msg, dict) else None,
                              "refused": e.problems[:5]},
                        result=None, status="blocked", session=None, approved_by=None, include_args=True)
            raise
        if got["findings"]:
            self.mark_instructions(f"a message from agent {got['from_kid']}: {got['findings'][0]['message']}")
        self._write("a2a_receive", system="verfy", kind="message",
                    args={"from_kid": got["from_kid"], "id": got["id"], "instructions": bool(got["findings"])},
                    result=None, status="ok", session=None, approved_by=None, include_args=True)
        return got["body"]

    def _stopped(self) -> str | None:
        from .control import state
        from .precheck import stopped
        stop = state(self.home)["stop"] or {}
        try:
            team = json.loads((self.home / "team" / "policy.json").read_text("utf-8")).get("stop")
        except (OSError, ValueError, AttributeError):
            team = None
        if isinstance(team, dict) and team.get("all") and not stop.get("all"):
            stop = {**stop, "all": team["all"]}
        # the agent registry (lifecycle.py), with the policy's lifecycle.require_approved
        from .lifecycle import inject
        try:
            own = json.loads((self.home / "policy.json").read_text("utf-8")).get("lifecycle")
        except (OSError, ValueError, AttributeError):
            own = None
        stop = inject({"stop": stop, "agent": self.agent, "lifecycle": own if isinstance(own, dict) else {}}, self.home).get("stop") or stop
        return stopped(stop, self.agent) if stop else None

    def _revoked_in_cloud(self) -> str | None:
        """Why the mandate this agent works under is withdrawn, per Verfy Cloud, or None. Asked at most every 15 s;
        Verfy Cloud that cannot be asked counts as withdrawn, as a budget that cannot be checked does."""
        from . import team as teamlib
        ids = [i for i in dict.fromkeys([(self.delegation.get("mandate") or {}).get("root"), self.delegation.get("id")]) if isinstance(i, str)]
        now = time.monotonic()
        cached = getattr(self, "_revoked_cache", None)
        if cached and now - cached[0] < 15:
            return cached[1]
        try:
            gone = teamlib.mandate_status(self.home, ids)
            why = f"the mandate {gone[0]} was revoked by its owner (Verfy Cloud)" if gone else None
            if not gone:
                self._cloud_ok_at = now
        except Exception as e:  # noqa: BLE001 - fails closed, unless a recent answer may stand in (offline_grace)
            if self.offline_grace and self._cloud_ok_at is not None and now - self._cloud_ok_at <= self.offline_grace:
                return None  # not cached: Verfy Cloud is asked again at the next action
            why = f"Verfy Cloud could not say whether the mandate is still in force ({type(e).__name__}), so nothing runs under it"
        self._revoked_cache = (now, why)
        return why

    def _cloud_budget(self, kind: str) -> bool:
        terms = (self.delegation or {}).get("mandate") if isinstance(self.delegation, dict) else None
        return self.budget == "cloud" and kind == "payment" and isinstance(terms, dict) and isinstance(terms.get("budget"), (int, float))

    def _spend_in_cloud(self, args: Any) -> str | None:
        """Why Verfy Cloud refused this payment under the mandate (or could not be asked), or None when it counted it.
        The mandate sent is the first link of the chain: the owner's own, which holds the budget."""
        from . import team as teamlib
        amount = limitslib.amount_at(args, "amount")
        if amount is None:
            return "no number at amount in the arguments, so the mandate's budget cannot be checked"
        root = self._mandate_root or self.delegation
        try:
            merchant, cur = identity.payment_terms(args)
            key = args.get("idempotency_key") if isinstance(args, dict) else None
            key = key if isinstance(key, str) and 8 <= len(key) <= 128 else "vfy_" + secrets.token_hex(12)
            r = teamlib.spend_mandate(self.home, root, amount, key=key, currency=cur, merchant=merchant)
        except Exception as e:  # noqa: BLE001 - a budget that cannot be checked is not spent
            return f"Verfy Cloud could not count this payment against the mandate's budget ({type(e).__name__}), so it did not run"
        if r.get("allowed") is True:
            return None
        if r.get("replayed") and r.get("allowed") is not True and r.get("reason") is None:
            return "Verfy Cloud refused it the first time it was sent"
        return f"Verfy Cloud refused it: {r.get('reason') or 'over the budget'} (spent {r.get('spent')} of {r.get('budget')})"

    def _ask(self, action: str, *, system: str, kind: str, args: Any, findings: list[dict]) -> tuple[str | None, str, dict | None]:
        """Who approved the action (or None and why not), and for a team approval its record with any passkey proofs."""
        asked = [f for f in findings if f["verdict"] == "ask"]
        if callable(self.on_ask):
            try:
                answer = self.on_ask({"agent": self.agent, "action": action, "system": system, "kind": kind, "args": args, "findings": asked})
            except Exception as e:  # noqa: BLE001 (a failing approver approves nothing)
                return None, f"the approval function failed: {type(e).__name__}", None
            if answer is True:
                return "callback", "", None
            if isinstance(answer, str) and answer.strip():
                return answer.strip(), "", None
            return None, "not approved", None
        if self.on_ask != "team":
            return None, "a rule says to ask, and on_ask is deny: " + "; ".join(f["message"] for f in asked), None
        try:
            req = teamlib.request_approval(self.home, system or "app", action, kind, self._ledger.hash(args), findings,
                                           self.approval_timeout, transport=self._team_transport)
            state = req
            deadline = time.monotonic() + self.approval_timeout + 5
            while state.get("status") == "pending" and time.monotonic() < deadline:
                time.sleep(POLL_SECONDS)
                state = teamlib.approval_status(self.home, req["id"], transport=self._team_transport)
        except (teamlib.TeamError, OSError, ValueError, KeyError) as e:
            return None, f"Verfy could not reach your team to approve it ({e})", None
        if state.get("status") == "approved":
            from .passkeys import approval_record
            return "team:" + str(state.get("decided_by") or "admin")[:90], "", approval_record(req["id"], state, teamlib.team_url(self.home))
        return None, {"rejected": "your team rejected it", "expired": "nobody on your team approved it in time"}.get(
            str(state.get("status")), "your team did not approve it") + (f" ({state['note']})" if state.get("note") else ""), None

    def _refuse(self, action: str, *, system: str, kind: str, args: Any, session: str | None, verdict: str,
                findings: list[dict], status: str, why: str) -> None:
        receipt = None
        try:
            receipt = self._write(action, system=system, kind=kind, args=args, result=None, status=status, session=session,
                                  approved_by=None, include_args=False, verdict=verdict, rules=[f["rule"] for f in findings],
                                  policy_sha=self.rules_sha)
            self._after_write()
        except Exception as e:  # noqa: BLE001 (the action is refused either way)
            log.error("verfy: could not record that %s was refused: %s", action, e)
        raise ActionDenied(f"verfy stopped {action}: {why}", verdict=verdict, findings=findings, receipt=receipt)

    # -------------------------------------------------- writing

    def record(self, action: str, *, system: str = "", kind: str = "other", args: Any = None, result: Any = None,
               status: str = "ok", session: str | None = None, approved_by: str | None = None,
               include_args: bool | None = None, decision: dict | None = None) -> dict:
        """Sign and append one receipt, and return it. Nothing is written when anything in it is refused.
        ``decision`` is what ``guard`` returned for this action, so the receipt names the rules that let it through."""
        if status not in STATUSES:
            raise RecordError(f"status must be one of {', '.join(STATUSES)}")
        verdict, rules, policy_sha = self._decision_fields(decision)
        if decision and decision.get("approved_by") and approved_by is None:
            approved_by = decision["approved_by"]
        receipt = self._write(action, system=system, kind=kind, args=jsonable(args if args is not None else {}),
                              result=None if result is None else jsonable(result), status=status, session=session,
                              approved_by=approved_by, include_args=self.include_args if include_args is None else bool(include_args),
                              verdict=verdict, rules=rules, policy_sha=policy_sha, approval=(decision or {}).get("approval"))
        self._after_write()
        return receipt

    def _decision_fields(self, decision: dict | None) -> tuple[str, list[str], str]:
        if not decision:
            return "allow", [], RECORD_POLICY
        if not isinstance(decision, dict) or decision.get("verdict") not in ("allow", "ask"):
            raise RecordError("decision must be what guard() returned for this action")
        return decision["verdict"], [f["rule"] for f in decision.get("findings", []) if isinstance(f, dict) and isinstance(f.get("rule"), str)], self.rules_sha

    def track(self, action: str, *, system: str = "", kind: str = "other", args: Callable[..., Any] | None = None,
              record_result: bool = True, session: str | None = None, guard: bool | None = None) -> Callable[[F], F]:
        """A decorator that records every call of a function (plain or async).

        The arguments recorded are the call's named arguments (``self`` and ``cls`` left out), or what ``args`` returns
        when given, for example ``args=lambda order, amount, **_: {"order": order, "amount": amount}``. A call that
        raises is recorded with status "error", and the exception is raised again. Values that are not JSON-like are
        recorded as their type name. With ``guard`` (the default when the recorder has rules) the rules are checked
        first, and a call they stop raises ``ActionDenied`` without running."""
        return _tracker(lambda: self, action, system=system, kind=kind, args=args, record_result=record_result, session=session, guard=guard)

    def action(self, action: str, *, system: str = "", kind: str = "other", args: Any = None, session: str | None = None,
               guard: bool | None = None) -> "_ActionBlock":
        """A ``with`` block recorded when it ends: status "error" if it raised, else "ok" with the hash of ``.result``.
        With ``guard`` (the default when the recorder has rules) a block the rules stop raises ``ActionDenied`` on
        entry and never runs."""
        return _ActionBlock(self, action, system=system, kind=kind, args=args, session=session, guard=guard)

    def _write(self, action: str, *, system: str, kind: str, args: Any, result: Any, status: str, session: str | None,
               approved_by: str | None, include_args: bool, verdict: str = "allow", rules: list[str] | None = None,
               policy_sha: str = RECORD_POLICY, approval: dict | None = None, of: str | None = None) -> dict:
        action = _text("action", action, required=True)
        system = _text("system", system)
        if not isinstance(kind, str) or not _KIND.match(kind):
            raise RecordError("kind must be one lowercase word (letters, digits, - or _) of at most 40 characters, "
                              f"such as {', '.join(KINDS[:6])}")
        if status not in STATUSES + _STOPPED + _OPEN:
            raise RecordError(f"status must be one of {', '.join(STATUSES)}")
        if verdict not in ("allow", "ask", "deny"):
            raise RecordError("verdict must be allow, ask or deny")
        session = _text("session", session if session is not None else self.session, required=True)
        decision: dict[str, Any] = {"verdict": verdict, "kind": kind, "findings": [{"rule": r} for r in (rules or [])][:100]}
        if approved_by is not None:
            decision["approved_by"] = _text("approved_by", approved_by, required=True, limit=APPROVER_MAX)
            if isinstance(approval, dict):
                decision["approval"] = approval
        nodes = _check_tree("args", args, stored=include_args)
        if result is not None:
            _check_tree("result", result, stored=False)
        if include_args and nodes > ARGS_NODES_MAX:
            raise RecordError(f"the arguments hold more than {ARGS_NODES_MAX} values; record them without include_args "
                              "(only their hash), or pass fewer")
        outcome = {"status": status, "result_sha256": None if result is None else self._ledger.hash(result), **({"of": of} if of else {})}
        fields = dict(agent=self.agent, session=session, action={"server": system, "tool": action, "arguments": args},
                      decision=decision, outcome=outcome, policy_sha256=policy_sha, include_args=include_args,
                      fields=self.field_hashes, delegation=(self.delegation or {}).get("id"))
        self._check_size(fields)
        receipt = self._ledger.append(**fields)
        self.last = receipt
        return receipt

    def _check_size(self, fields: dict) -> None:
        from .receipts import build_receipt
        body = build_receipt(seq=2**31 - 1, prev="sha256:" + "0" * 64, salt=self.key.hash_salt(), **fields)
        body.update({"kid": self.key.kid, "sig": "x" * 86})
        size = len(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        if size > RECEIPT_MAX_BYTES:
            raise RecordError(f"this receipt would be {size} bytes, over the {RECEIPT_MAX_BYTES} byte limit; "
                              "record the arguments without include_args (only their hash), or shorten the text")

    def _after_write(self) -> None:
        if self.upload == "off":
            return
        if self.upload == "now" and self._enrolled():
            try:
                self.sync()
                return
            except Exception as e:  # noqa: BLE001 (the receipt is written; the upload is retried later)
                log.warning("verfy: upload failed, will retry in the background: %s", e)
        self._sync_soon()

    def _enrolled(self) -> bool:
        try:
            return teamlib.load_team(self.home) is not None
        except Exception:  # noqa: BLE001
            return False

    def _sync_soon(self) -> None:
        # In a program frozen into one executable, `sys.executable -m verfy` would start that program again, not Verfy.
        if getattr(sys, "frozen", False) and Path(sys.executable).stem.lower() != "verfy":
            return
        teamlib.sync_soon(self.home)

    # -------------------------------------------------- deals and payments

    def offer(self, action: str, *, counterparty: str, terms: Any, system: str = "", kind: str = "other",
              session: str | None = None, guard: bool | None = None) -> dict:
        """Sign this side of a two-party deal and return the deal document to send to the other side, who calls
        ``accept``. The terms stay in the document; the receipt carries only their salted-by-deal-id hash."""
        from . import deals
        terms = jsonable(terms)
        decision = self._guard(action, system=system, kind=kind, args=terms, session=session) if (self.rules if guard is None else guard) else None
        deal_id = deals.new_deal_id()
        args = {"deal": deal_id, "terms_sha256": deals.terms_hash(deal_id, terms), "role": "offer",
                "counterparty": _text("counterparty", counterparty, required=True)}
        receipt = self._write_reference(action, system=system, kind=kind, args=args, session=session, decision=decision)
        return {"v": deals.VERSION, "deal": deal_id, "terms": terms, "offer": receipt, "offer_key": self.public_key}

    def accept(self, offer: dict, *, action: str | None = None, system: str | None = None, kind: str | None = None,
               session: str | None = None, guard: bool | None = None) -> dict:
        """Check the other side's offer (signature and terms) and sign this side, naming their receipt. Returns the
        whole deal, which ``verfy.deals.verify_deal`` and ``verfy deal verify`` check. Raises ``DealError`` for an
        offer that does not check out."""
        from . import deals
        a = deals.check_offer(offer)
        if a.get("kid") == self.kid:
            raise RecordError("this recorder made the offer; the other side accepts it")
        act = a.get("action") or {}
        name = action or act.get("tool") or "deal"
        sysname = act.get("server", "") if system is None else system
        k = act.get("kind", "other") if kind is None else kind
        decision = self._guard(name, system=sysname, kind=k, args=offer["terms"], session=session) if (self.rules if guard is None else guard) else None
        args = {"deal": offer["deal"], "terms_sha256": act["args"]["terms_sha256"], "role": "accept",
                "offer_receipt": receipt_hash(a), "offer_kid": a["kid"]}
        receipt = self._write_reference(name, system=sysname, kind=k, args=args, session=session, decision=decision)
        return {**offer, "accept": receipt, "accept_key": self.public_key}

    def record_payment(self, amount: Any, currency: str, *, payee: str, mandate: Any = None, mandate_type: str | None = None,
                       action: str = "payment", system: str = "", status: str = "ok", session: str | None = None,
                       decision: dict | None = None) -> dict:
        """Record a payment made: the amount, currency and payee only as a salted hash (``details_sha256``), and the
        payment mandate it carried out as ``mandate_sha256`` (the canonical SHA-256 of that JSON), so whoever holds
        the mandate can show this receipt carried it out. Check limits first with ``guard("payment", kind="payment",
        args={"amount": ...})`` and pass its answer as ``decision``."""
        from .canonical import digest
        if status not in STATUSES:
            raise RecordError(f"status must be one of {', '.join(STATUSES)}")
        details = jsonable({"amount": amount, "currency": _text("currency", currency, required=True), "payee": _text("payee", payee, required=True)})
        args: dict[str, str] = {"details_sha256": self._ledger.hash(details)}
        if mandate is not None:
            args["mandate_sha256"] = digest(jsonable(mandate))
        if mandate_type is not None:
            args["mandate_type"] = _text("mandate_type", mandate_type, required=True, limit=100)
        return self._write_reference(action, system=system, kind="payment", args=args, session=session, decision=decision, status=status)

    def record_purchase(self, *, shop: str, order: str, items: list, total: str, currency: str, paid: str | None = None, payment: tuple[str, str] | None = None,
                        allowed: dict | None = None, mandate: dict | None = None, returns: dict | None = None, session: str | None = None, decision: dict | None = None) -> dict:
        """Record something the agent bought, with the paper that lets it be returned (0.84.0, refund.py): what was allowed,
        what was bought, its price and the shop's return rule. The paper stays in this home; the receipt has its hash::

            rec.record_purchase(shop="shop.uz", order="A-1042", items=[("Running shoes, size 42", 1, "650000")],
                                total="650000", currency="UZS", mandate=mandate, returns={"days": 14, "from": "delivery",
                                "quote": "...", "source": "https://shop.uz/returns", "read": "2027-01-05"})

        ``mandate`` is the signed one from ``verfy mandate issue`` (default: the one this agent works under); without it, ``allowed`` holds ``task``, ``items``, ``max``,
        ``currency``, ``shops`` and ``until``, and a person confirms them when the money is asked back."""
        from datetime import date

        from . import refund
        names = {"task": None, "items": [], "max": None, "currency": None, "shops": [], "until": None}
        if set(allowed or {}) - set(names):
            raise RecordError(f"allowed holds {', '.join(names)}")
        if mandate is None and allowed is None and isinstance((self.delegation or {}).get("mandate"), dict):
            mandate = self.delegation
        limits = refund.mandate_terms(mandate) if mandate is not None else {**names, **(allowed or {})}
        doc = refund.new_purchase(limits, {"shop": shop, "order": order, "items": [[i, 1, None] if isinstance(i, str) else [i[0], i[1], i[2] if len(i) > 2 else None] for i in items], "total": total, "currency": currency,
                                           "paid": paid or date.today().isoformat(), "payment": {"system": payment[0], "id": payment[1]} if payment else None}, returns, mandate)
        bad = refund.purchase_problems(doc)
        if bad:  # before the receipt: a purchase that cannot be returned later is said now
            raise RecordError("; ".join(bad))
        r = self.record_payment(total, currency, payee=shop, mandate=mandate, action="purchase", session=session, decision=decision)
        refund.keep(self, r["id"], doc)
        self.last = r
        return r

    def pay(self, provider: Any, **payment: Any) -> Any:
        """Refund through ``provider`` (``verfy.providers.Stripe`` or ``Shopify``) with a signed receipt before the money
        moves and another after it (0.84.0, payments.py)::

            rec = verfy.Recorder("refund-bot", on_error="raise")
            rec.pay(Stripe(key_env="STRIPE_KEY"), order="A-1042", charge="ch_...", amount=Money(4999, "usd"))

        The first receipt's id is the payment system's idempotency key, so calling it again after a crash finishes the
        same payment and never pays twice. Nothing is sent when the receipt cannot be written."""
        from .payments import pay
        return pay(self, provider, **payment)

    def _write_reference(self, action: str, *, system: str, kind: str, args: dict, session: str | None,
                         decision: dict | None, status: str = "ok") -> dict:
        verdict, rules, policy_sha = self._decision_fields(decision)
        receipt = self._write(action, system=system, kind=kind, args=args, result=None, status=status, session=session,
                              approved_by=(decision or {}).get("approved_by"), include_args=True, verdict=verdict, rules=rules,
                              policy_sha=policy_sha)
        self._after_write()
        return receipt

    # -------------------------------------------------- Verfy Cloud

    def sync(self, *, transport: teamlib.Transport | None = None) -> dict:
        """Upload every receipt not uploaded yet. Raises ``TeamError`` when this machine is not enrolled or the upload fails."""
        with self._sync_lock:
            return teamlib.sync(self.home, self.ledger_path, self.key, allow_args=self.include_args, transport=transport)

    def share(self, receipt: dict | str | None = None, *, expires_in_days: int | None = None, label: str | None = None,
              transport: teamlib.Transport | None = None) -> str:
        """A link anyone can open to check one receipt: its signature, its place in the chain and Verfy's witness
        statement. Uploads what is waiting first. ``receipt`` is a receipt, its id (``rcpt_...``) or None for the
        last one this recorder wrote."""
        target = self._find(receipt)
        self.sync(transport=transport)
        res = teamlib.create_share(self.home, "receipt", receipt_hash=receipt_hash(target), expires_in_days=expires_in_days,
                                   label=label, transport=transport)
        return res["url"]

    def share_agent(self, *, expires_in_days: int | None = None, label: str | None = None,
                    transport: teamlib.Transport | None = None) -> str:
        """A link to this key's record as a whole: how many actions, of which kinds, since when, and whether the chain
        is intact, with Verfy's witness statement. No single action's details are shown. Uploads what is waiting first."""
        self.sync(transport=transport)
        return teamlib.create_share(self.home, "agent", expires_in_days=expires_in_days, label=label, transport=transport)["url"]

    def _find(self, receipt: dict | str | None) -> dict:
        if receipt is None:
            if self.last is None:
                raise RecordError("this recorder has not written a receipt yet; pass the receipt or its id")
            receipt = self.last
        if isinstance(receipt, str):
            found = [r for r in read_ledger(self.ledger_path) if isinstance(r, dict) and r.get("id") == receipt and r.get("kid") == self.key.kid]
            if not found:
                raise RecordError(f"no receipt {receipt} signed by {self.key.kid} in {self.ledger_path}")
            receipt = found[-1]
        if not isinstance(receipt, dict) or receipt.get("kid") != self.key.kid:
            raise RecordError("that receipt was not signed by this recorder's key")
        return receipt

    # -------------------------------------------------- checking

    def verify(self) -> dict:
        """Check every signature and link of this key's receipts in the ledger: ``{"ok", "count", "head", "errors"}``."""
        receipts = [r for r in read_ledger(self.ledger_path) if isinstance(r, dict) and r.get("kid") == self.key.kid]
        return verify_ledger(receipts, self.key.public)

    @property
    def kid(self) -> str:
        return self.key.kid

    @property
    def public_key(self) -> str:
        return self.key.to_json(include_secret=False)["public"]


class _ActionBlock:
    def __init__(self, rec: Recorder, action: str, *, system: str, kind: str, args: Any, session: str | None, guard: bool | None):
        self.rec, self.action_name, self.system, self.kind, self.session = rec, action, system, kind, session
        self.args = jsonable(args if args is not None else {})
        self.guard = bool(rec.rules) if guard is None else bool(guard)
        self.decision: dict | None = None
        self.act = Action()

    def __enter__(self) -> Action:
        if self.guard:
            self.decision = self.rec._guard(self.action_name, system=self.system, kind=self.kind, args=self.args, session=self.session)
        return self.act

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc is None:
            outcome: dict[str, Any] = {"status": "ok", "result": None if self.act.result is None else jsonable(self.act.result, strict=False)}
        else:
            outcome = {"status": "error", "result": _error_value(exc)}
        self.act.receipt = _safe_write(self.rec, self.action_name, system=self.system, kind=self.kind, args=self.args,
                                       session=self.session, **outcome, raising=exc is None, decision=self.decision)
        return False


def _read_json(path: Path) -> Any:
    """A JSON file, or None when it is missing or cannot be read."""
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return None

def _with(res: dict, findings: list[dict]) -> dict:
    """A rules result with the policy engine's findings added: the stricter verdict wins."""
    if not findings:
        return res
    rank = {"allow": 0, "ask": 1, "deny": 2}
    verdict = max([res["verdict"], *[f["verdict"] for f in findings]], key=lambda v: rank.get(v, 0))
    return {**res, "verdict": verdict, "findings": [*findings, *res["findings"]]}


def _error_value(exc: BaseException) -> dict:
    return {"error": f"{type(exc).__module__}.{type(exc).__qualname__}", "message": str(exc)[:2000]}


def _safe_write(rec: Recorder, action: str, *, system: str, kind: str, args: Any, status: str, result: Any,
                session: str | None, raising: bool = True, decision: dict | None = None) -> dict | None:
    """Write a record for an action that already ran. A record that fails must not undo or repeat the action, so by
    default the failure is logged; an over-large record is written again with the hash of the arguments only."""
    verdict, rules, policy_sha = rec._decision_fields(decision)
    kw = dict(system=system, kind=kind, args=args, result=result, status=status, session=session,
              approved_by=(decision or {}).get("approved_by"), verdict=verdict, rules=rules, policy_sha=policy_sha)
    try:
        try:
            receipt = rec._write(action, include_args=rec.include_args, **kw)
        except RecordError as e:
            if not rec.include_args:
                raise
            log.warning("verfy: %s; recording %s with the hash of its arguments only", e, action)
            receipt = rec._write(action, include_args=False, **kw)
        rec._after_write()
        return receipt
    except Exception as e:  # noqa: BLE001
        if rec.on_error == "raise" and raising:
            raise
        log.error("verfy: could not record %s: %s", action, e)
        return None


def _tracker(get: Callable[[], Recorder], action: str, *, system: str, kind: str, args: Callable[..., Any] | None,
             record_result: bool, session: str | None, guard: bool | None = None) -> Callable[[F], F]:
    if not isinstance(action, str) or not action.strip():
        raise RecordError("action must not be empty")
    if not isinstance(kind, str) or not _KIND.match(kind):
        raise RecordError("kind must be one lowercase word (letters, digits, - or _) of at most 40 characters")

    def deco(fn: F) -> F:
        sig = inspect.signature(fn)

        def capture(a: tuple, kw: dict) -> Any:
            try:
                if args is not None:
                    return jsonable(args(*a, **kw), strict=False)
                bound = sig.bind_partial(*a, **kw)
                values = dict(bound.arguments)
                for name, p in sig.parameters.items():
                    if p.kind is inspect.Parameter.VAR_KEYWORD and name in values:
                        values.update(values.pop(name))
                values.pop("self", None)
                values.pop("cls", None)
                return jsonable(values, strict=False)
            except Exception as e:  # noqa: BLE001 (recording must not change how the function is called)
                return {"$unrecorded": type(e).__name__}

        def finish(rec: Recorder, a: Any, ok: bool, value: Any, decision: dict | None) -> None:
            if ok:
                result = jsonable(value, strict=False) if record_result and value is not None else None
                _safe_write(rec, action, system=system, kind=kind, args=a, status="ok", result=result, session=session, decision=decision)
            else:
                _safe_write(rec, action, system=system, kind=kind, args=a, status="error", result=_error_value(value),
                            session=session, raising=False, decision=decision)

        def guarding(rec: Recorder) -> bool:
            return rec.guards() if guard is None else bool(guard)

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def run_async(*a: Any, **kw: Any) -> Any:
                import asyncio
                rec = get()
                recorded = capture(a, kw)
                # asking a person can take minutes: wait in a thread, not on the event loop
                decision = await asyncio.to_thread(rec._guard, action, system=system, kind=kind, args=recorded, session=session) if guarding(rec) else None
                try:
                    value = await fn(*a, **kw)
                except BaseException as e:
                    finish(rec, recorded, False, e, decision)
                    raise
                finish(rec, recorded, True, value, decision)
                return value
            return run_async  # type: ignore[return-value]

        @functools.wraps(fn)
        def run(*a: Any, **kw: Any) -> Any:
            rec = get()
            recorded = capture(a, kw)
            decision = rec._guard(action, system=system, kind=kind, args=recorded, session=session) if guarding(rec) else None
            try:
                value = fn(*a, **kw)
            except BaseException as e:
                finish(rec, recorded, False, e, decision)
                raise
            finish(rec, recorded, True, value, decision)
            return value
        return run  # type: ignore[return-value]
    return deco


def _load_or_create_key(path: Path) -> Key:
    """This machine's signing key, created once. Two processes starting at the same moment get the same key: the
    first creates it under a lock and the second reads it, so a ledger never holds receipts from two keys."""
    if path.exists():
        return Key.load(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(path, timeout=30.0):
        if path.exists():
            return Key.load(path)
        key = Key.generate()
        key.save(path)
        key.path = path
        log.info("verfy: created signing key %s at %s", key.kid, path)
        return key


# ---------------------------------------------------------------- module level

_default: Recorder | None = None
_default_lock = threading.Lock()


def default_recorder() -> Recorder:
    """The recorder ``verfy.record`` and ``verfy.track`` use: agent $VERFY_AGENT (else "agent"), home $VERFY_HOME."""
    global _default
    with _default_lock:
        if _default is None:
            _default = Recorder()
        return _default


def record(action: str, **kw: Any) -> dict:
    """``verfy.record("refund", system="stripe", kind="payment", args={...})``: one signed receipt, with the default recorder."""
    return default_recorder().record(action, **kw)


def track(action: str, *, system: str = "", kind: str = "other", args: Callable[..., Any] | None = None,
          record_result: bool = True, session: str | None = None, guard: bool | None = None) -> Callable[[F], F]:
    """``@verfy.track("send_email", system="gmail", kind="message")``: record every call, with the default recorder,
    which is created at the first call, not when the module is imported."""
    return _tracker(default_recorder, action, system=system, kind=kind, args=args, record_result=record_result, session=session, guard=guard)
