"""Rules that stop an agent's action before it runs: ``Recorder(rules=[...])`` and ``rec.guard(...)``.

A rule names which actions it covers and what happens to them::

    {"id": "big-refund", "kind": "payment", "amount": "amount_minor", "over": {"amount": 50000, "currency": "USD"}, "then": "ask"}
    {"id": "refund-day", "kind": "payment", "amount": "amount_minor", "daily": {"amount": 200000, "currency": "USD"}, "then": "deny"}
    {"id": "no-drop", "action": "drop_table", "then": "deny"}
    {"system": "prod-*", "kind": "delete", "then": "ask"}
    {"agent": "intern-*", "kind": "payment", "amount": "amount", "over": 50, "currency": "USD", "then": "ask"}

* ``kind``, ``system`` and ``action`` select actions; each is a name, a ``*`` pattern or a list of them. A rule
  without any of them covers every action. ``agent`` (0.35.0) selects the agents a rule is for, by the name the
  recorder signs as, so one agent may pay up to 50 and another up to 500.
* ``amount`` is the dotted path of a number in the arguments ("amount", "payment.total"). ``over`` covers an action
  whose amount is above it; ``daily`` an action that would take today's total (UTC) above it; ``total`` (0.50.0) an
  action that would take the total since the rule first counted above it, kept by rule id on this machine for every
  agent together, which is how a task mandate's budget is held (``verfy mandate``). An action a rule with
  a limit covers but whose amount is missing or not a number counts as over the limit: a guard fails closed.
* a limit on money names its currency (0.84.0). ``{"amount": 50000, "currency": "USD"}`` is 500 dollars, counted in the
  currency's smallest unit: the action's amount must then be a whole number of that unit (never a float) and its
  currency (``currency_at``, by default ``currency`` next to the amount) one the limit names; a list of these holds one
  limit per currency, and totals are kept per currency. Another currency, or none, is denied whatever ``then`` says.
  A plain number is a limit on money only together with ``"currency": "USD"`` on the rule, and compares with the
  number in the arguments as it stands. "Over 500" with no currency let 499 Kuwaiti dinars through (about 1,600
  dollars), stopped 4999 cents, and added yen to dollars.
* ``then`` is "ask" (a person must approve it, in Verfy Cloud or by a callback) or "deny".

Rules come from the recorder, ``~/.verfy/policy.json`` and the team policy ``verfy team pull`` saves
(``"actions": [...]`` in either). Together they can only make an action stricter: the strictest rule that covers it
decides. Daily totals are kept on this machine (``limits.json``, amounts only) and count every action the guard let
through, also one that failed afterwards.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import json
import math
import re
from pathlib import Path
from typing import Any

from .canonical import digest
from .fileio import FileLock, atomic_write
from .money import Money, MoneyError, currency_code

THEN = ("ask", "deny")
SEVERITY = {"allow": 0, "ask": 1, "deny": 2}
_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_FIELDS = {"id", "kind", "system", "action", "agent", "amount", "over", "daily", "total", "then", "message", "currency", "currency_at"}
LIMITS = ("over", "daily", "total")
LIFE = "life|"  # totals that never reset: a key of Totals that starts with it


class RuleError(ValueError):
    """A rule that cannot be used."""


def _names(rule: dict, key: str) -> list[str] | None:
    v = rule.get(key)
    if v is None:
        return None
    vals = [v] if isinstance(v, str) else v
    if not isinstance(vals, list) or not vals or not all(isinstance(x, str) and x for x in vals):
        raise RuleError(f"rule {rule.get('id', '?')}: {key} must be a name, a * pattern or a list of them")
    return vals


def _money_limit(rid: Any, key: str, value: Any) -> list[dict]:
    """``{"amount": 50000, "currency": "USD"}``, or a list of them with one per currency."""
    items = [value] if isinstance(value, dict) else value
    out: list[dict] = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"amount", "currency"}:
            raise RuleError(f'rule {rid}: {key} is a number or {{"amount": 50000, "currency": "USD"}} (the smallest unit), or a list of those')
        if isinstance(item["amount"], bool) or not isinstance(item["amount"], int) or item["amount"] < 0:
            raise RuleError(f"rule {rid}: {key}.amount is a whole number of the currency's smallest unit (50000 is 500.00 USD), never a float")
        try:
            code = currency_code(item["currency"])
            Money(item["amount"], code)
        except MoneyError as e:
            raise RuleError(f"rule {rid}: {key}: {e}") from None
        if any(x["currency"] == code.upper() for x in out):
            raise RuleError(f"rule {rid}: {key} names {code.upper()} twice")
        out.append({"amount": item["amount"], "currency": code.upper()})
    if not out:
        raise RuleError(f"rule {rid}: {key} is an empty list")
    return out


def _covers_payments(rule: dict) -> bool:
    """The rule names payments (its ``kind`` matches "payment")."""
    kinds = _names(rule, "kind")
    return kinds is not None and _matches(kinds, "payment")


def normalize(rule: Any, *, strict: bool = True) -> dict:
    """Check one rule and give it an id (from its content when it has none). ``strict`` (0.84.0) refuses a limit on
    payments that names no currency; a rule read from a file is kept instead, and every payment it covers is denied
    until the currency is added, so an update never keeps a program from starting."""
    if not isinstance(rule, dict):
        raise RuleError("a rule is a JSON object")
    extra = set(rule) - _FIELDS
    if extra:
        raise RuleError(f"rule {rule.get('id', '?')}: unknown field(s) {', '.join(sorted(extra))}")
    if rule.get("then") not in THEN:
        raise RuleError(f"rule {rule.get('id', '?')}: then must be ask or deny")
    for key in ("kind", "system", "action", "agent"):
        _names(rule, key)
    money: dict[str, list[dict]] = {}
    for key in LIMITS:
        v = rule.get(key)
        if isinstance(v, (dict, list)):
            money[key] = _money_limit(rule.get("id", "?"), key, v)
        elif v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0):
            raise RuleError(f"rule {rule.get('id', '?')}: {key} must be a number of at least 0")
    has_limit = any(rule.get(k) is not None for k in LIMITS)
    plain = [k for k in LIMITS if rule.get(k) is not None and k not in money]
    if plain and money:
        raise RuleError(f"rule {rule.get('id', '?')}: {', '.join(plain)} is a plain number and {', '.join(money)} names a currency; write both the same way")
    if rule.get("currency") is not None:
        if not plain:
            raise RuleError(f"rule {rule.get('id', '?')}: currency goes with a plain number in over, daily or total")
        try:
            currency_code(rule["currency"])
        except MoneyError as e:
            raise RuleError(f"rule {rule.get('id', '?')}: {e}") from None
    if rule.get("currency_at") is not None and not (has_limit and isinstance(rule["currency_at"], str) and rule["currency_at"]):
        raise RuleError(f"rule {rule.get('id', '?')}: currency_at is the path of the currency in the arguments, and needs a limit")
    if strict and plain and rule.get("currency") is None and _covers_payments(rule):
        raise RuleError(f"rule {rule.get('id', '?')}: a limit on payments names its currency: "
                        f'"{plain[0]}": {{"amount": 50000, "currency": "USD"}} (the smallest unit, 500.00 USD), or "currency": "USD" next to the plain number')
    if has_limit and not isinstance(rule.get("amount"), str):
        raise RuleError(f"rule {rule.get('id', '?')}: over, daily and total need amount, the path of the number in the arguments")
    if rule.get("amount") is not None and not has_limit:
        raise RuleError(f"rule {rule.get('id', '?')}: amount needs over, daily or total")
    if rule.get("message") is not None and not isinstance(rule["message"], str):
        raise RuleError(f"rule {rule.get('id', '?')}: message must be text")
    out = {k: v for k, v in rule.items() if v is not None}
    out.update({k: (v[0] if isinstance(rule[k], dict) else v) for k, v in money.items()})
    if "currency" in out:
        out["currency"] = currency_code(out["currency"]).upper()
    if "id" in out:
        if not isinstance(out["id"], str) or not _ID.match(out["id"]):
            raise RuleError("a rule id is 1 to 64 letters, digits or . _ : -")
    else:
        out["id"] = "rule-" + digest({k: v for k, v in out.items() if k != "message"})[7:15]
    return out


def load_rules(rules: list | None, *, strict: bool = True) -> list[dict]:
    seen: set[str] = set()
    out = []
    for r in rules or []:
        n = normalize(r, strict=strict)
        if n["id"] in seen:
            raise RuleError(f"two rules have the id {n['id']}")
        seen.add(n["id"])
        out.append(n)
    return out


def rules_from_policies(home: Path) -> list[dict]:
    """The "actions" rules in ~/.verfy/policy.json and in the team policy saved by `verfy team pull`."""
    found: list[dict] = []
    for path in (home / "team" / "policy.json", home / "policy.json"):
        if not path.exists():
            continue
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise RuleError(f"{path} cannot be read: {e}") from None
        acts = data.get("actions") if isinstance(data, dict) else None
        if acts is None:
            continue
        if not isinstance(acts, list):
            raise RuleError(f'{path}: "actions" must be a list of rules')
        for r in acts:
            n = normalize(r, strict=False)
            n["id"] = n["id"] if path.parent.name != "team" or n["id"].startswith("team:") else "team:" + n["id"]
            found.append(n)
    return found


def _matches(patterns: list[str] | None, value: str) -> bool:
    return patterns is None or any(fnmatch.fnmatchcase(value, p) for p in patterns)


def amount_at(args: Any, path: str) -> float | None:
    cur = args
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    if isinstance(cur, bool):
        return None
    if isinstance(cur, (int, float)) and math.isfinite(cur):
        return float(cur)
    if isinstance(cur, str):
        try:
            v = float(cur)
        except ValueError:
            return None
        return v if math.isfinite(v) else None
    return None


def _at(args: Any, path: str) -> Any:
    cur = args
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def currency_of(args: Any, rule: dict) -> str | None:
    """The currency the action names, in capitals: at ``currency_at``, else ``currency`` next to the amount, else at the top."""
    if rule.get("currency_at"):
        paths = [rule["currency_at"]]
    else:
        head = str(rule.get("amount") or "").rpartition(".")[0]
        paths = [f"{head}.currency", "currency"] if head else ["currency"]
    for path in paths:
        v = _at(args, path)
        if v is not None:
            try:
                return currency_code(v).upper()
            except MoneyError:
                return None
    return None


def _limits_of(rule: dict, key: str) -> list[dict]:
    v = rule[key]
    return v if isinstance(v, list) else [v]


def _judge_money(r: dict, args: Any, agent: str, spent: dict[str, float], amounts: dict[str, float]) -> tuple[str | None, str | None]:
    """``(verdict, why)`` of a rule whose limits name a currency. None: the action is within them."""
    cur = currency_of(args, r)
    named = sorted({x["currency"] for k in LIMITS if k in r for x in _limits_of(r, k)})
    if cur is None:
        return "deny", f"the payment names no currency, so the limit in {', '.join(named)} cannot be checked"
    raw = _at(args, r["amount"])
    try:
        value = Money(raw, cur.lower())
    except MoneyError:
        return "deny", (f"the amount at {r['amount']} is not a whole number of {cur}'s smallest unit, so the limit cannot be checked"
                        if raw is not None else f"no amount at {r['amount']} in the arguments, so the limit cannot be checked")
    if value.minor < 0:
        return "deny", f"the amount at {r['amount']} is negative ({value}); it cannot count against a limit"
    why, add = None, {}
    for key in LIMITS:
        if key not in r:
            continue
        cap = next((x for x in _limits_of(r, key) if x["currency"] == cur), None)
        if cap is None:  # 499 KWD is not under a limit of 500 USD
            return "deny", f"{value} is in {cur}, and this rule's limit is in {', '.join(x['currency'] for x in _limits_of(r, key))}"
        top = Money(cap["amount"], cur.lower())
        if key == "over":
            if value > top:
                why = f"{value} is over {top}"
            continue
        slot = f"{agent}|{r['id']}|{cur}" if key == "daily" else f"{LIFE}{r['id']}|{cur}"
        try:
            total = Money(int(spent.get(slot, 0)) + value.minor, cur.lower())
        except MoneyError:
            return "deny", "the running total is too large to count exactly"
        add[slot] = value.minor
        if total > top:
            why = f"today's total would be {total}, over {top}" if key == "daily" else f"the total would be {total}, over {top}"
    amounts.update(add)
    return (r["then"], why) if why else (None, None)


def today() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")


def evaluate(rules: list[dict], *, action: str, system: str, kind: str, args: Any, spent: dict[str, float],
             agent: str, signed: frozenset[str] | set[str] = frozenset()) -> dict:
    """``{"verdict", "findings", "amounts"}``. ``amounts`` maps each daily rule that covered the action to the amount
    to add to its total when the action goes ahead. ``signed``: ids of the rules inside a signed hand-over, whose
    currency the hand-over's own terms hold (identity.outside_mandate); they cannot be rewritten here."""
    findings: list[dict] = []
    amounts: dict[str, float] = {}
    for r in rules:
        if not (_matches(_names(r, "kind"), kind) and _matches(_names(r, "system"), system) and _matches(_names(r, "action"), action)
                and _matches(_names(r, "agent"), agent)):
            continue
        hit, why = True, None
        if any(isinstance(r.get(k), (dict, list)) for k in LIMITS):
            verdict, why = _judge_money(r, args, agent, spent, amounts)
            if verdict:
                own = r.get("message") if verdict == r["then"] else None
                findings.append({"rule": r["id"], "verdict": verdict, "message": own or why})
            continue
        if "amount" in r:
            value = amount_at(args, r["amount"])
            if kind == "payment" and r["id"] not in signed:  # 0.84.0: a plain number is a limit on money only with its currency
                cur, want = currency_of(args, r), r.get("currency")
                if want is None:
                    findings.append({"rule": r["id"], "verdict": "deny", "message": f"the limit of rule {r['id']} names no currency; add \"currency\": \"USD\" to it"})
                    continue
                if cur != want:
                    findings.append({"rule": r["id"], "verdict": "deny", "message": f"the payment is in {cur}, and this rule's limit is in {want}" if cur
                                     else f"the payment names no currency, so the limit in {want} cannot be checked"})
                    continue
            if value is None:
                why = f"no number at {r['amount']} in the arguments, so the limit cannot be checked"
            elif value < 0:  # 0.54.0 (bench trust): a negative payment would lower the running total
                findings.append({"rule": r["id"], "verdict": "deny",
                                 "message": f"the amount at {r['amount']} is negative ({value:g}); it cannot count against a limit"})
                continue
            else:
                hit = False
                if "over" in r and value > r["over"]:
                    hit, why = True, f"{value:g} is over {r['over']:g}"
                if "daily" in r:
                    key = f"{agent}|{r['id']}"
                    total = spent.get(key, 0.0) + value
                    amounts[key] = value
                    if total > r["daily"]:
                        hit, why = True, f"today's total would be {total:g}, over {r['daily']:g}"
                if "total" in r:
                    key = f"{LIFE}{r['id']}"
                    total = spent.get(key, 0.0) + value
                    amounts[key] = value
                    if total > r["total"]:
                        hit, why = True, f"the total would be {total:g}, over {r['total']:g}"
        if hit:
            findings.append({"rule": r["id"], "verdict": r["then"], "message": r.get("message") or why or f"{action} needs {'approval' if r['then'] == 'ask' else 'to be stopped'}"})
    verdict = max((f["verdict"] for f in findings), key=lambda v: SEVERITY[v], default="allow")
    return {"verdict": verdict, "findings": findings, "amounts": amounts}


class Totals:
    """Today's totals per agent and daily rule, in ``limits.json``, read and written under a lock."""

    def __init__(self, path: Path):
        self.path = path

    def _file(self) -> dict:
        try:
            data = json.loads(self.path.read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _numbers(d: Any) -> dict[str, float]:
        return {k: float(v) for k, v in (d or {}).items() if isinstance(v, (int, float)) and not isinstance(v, bool)} if isinstance(d, dict) else {}

    def _read(self) -> dict[str, float]:
        data = self._file()
        daily = self._numbers(data.get("totals")) if data.get("date") == today() else {}
        return {**daily, **{LIFE + k: v for k, v in self._numbers(data.get("lifetime")).items()}}

    def current(self) -> dict[str, float]:
        return self._read()

    def decide(self, fn):
        """Run ``fn(totals) -> (result, amounts_to_add)`` under the lock and add the amounts it returns, so two
        processes never both spend the last of a daily limit."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with FileLock(self.path, timeout=30.0):
            totals = self._read()
            result, add = fn(totals)
            if add:
                for k, v in add.items():
                    totals[k] = totals.get(k, 0.0) + v
                daily = {k: v for k, v in totals.items() if not k.startswith(LIFE)}
                life = {k[len(LIFE):]: v for k, v in totals.items() if k.startswith(LIFE)}
                atomic_write(self.path, json.dumps({"date": today(), "totals": daily, **({"lifetime": life} if life else {})},
                                                   indent=2, sort_keys=True) + "\n", mode=0o600)
            return result


def rules_digest(rules: list[dict]) -> str:
    return digest({"actions": rules})
