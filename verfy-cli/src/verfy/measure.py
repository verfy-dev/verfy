"""Measuring what an agent's payments got wrong (0.84.0): ``verfy reconcile``, ``verfy history``, ``verfy replay``.

What runs where, exactly:

* On this computer: reading Shopify or Stripe with your own key (providers.py), reading the receipts, and swapping every
  order, charge, line, refund and request id for a number that is made up for this one run (``Masks``).
* In Verfy Cloud: how much was due for each payment, and the error history. It is given amounts, quantities, dates, one
  word for the reason, and the made-up numbers. It stores the summary (counts and sums), not the payments.
* Back on this computer: the report, with the real ids, in ``~/.verfy/guarantee/reports``.

``recompute.py`` makes every figure of a history again without Verfy.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from . import guarantee
from .fileio import FileLock, atomic_write
from .payments import IN_FLIGHT, is_payment_facts
from .providers import REQUEST_KEYS, keep
from .receipts import Key, verify_receipt

REPORT = "verfy.report/1"
#: one request to Verfy Cloud holds at most this much (its host refuses larger ones)
BYTES_MAX = 3_000_000
BUNDLES_MAX = 4000
ROWS_MAX = 50_000
#: actions besides refunds, read from a file (docs/spec/reconcile-actions.md)
ACTIONS = ("supplier_invoice", "purchase", "payout")


class MeasureError(RuntimeError):
    pass


class Masks:
    """Made-up numbers for real ids, and the way back. Receipt ids stay: they say nothing by themselves."""

    def __init__(self) -> None:
        self._to: dict[tuple[str, str], str] = {}
        self._from: dict[str, str] = {}

    def hide(self, kind: str, real: Any) -> str | None:
        if real is None:
            return None
        at = (kind, str(real))
        if at not in self._to:
            made = f"{kind}{len(self._to) + 1}"
            self._to[at], self._from[made] = made, str(real)
        return self._to[at]

    def real(self, made: Any) -> Any:
        return self._from.get(made, made)

    def lines(self, lines: Iterable[dict] | None) -> list[dict] | None:
        return None if lines is None else [{"id": self.hide("l", ln["id"]), "qty": ln["qty"]} for ln in lines]

    def order(self, o: dict | None) -> dict | None:
        return None if o is None else {**o, "id": self.hide("o", o["id"]), "lines": {self.hide("l", k): v for k, v in o["lines"].items()}}

    def refund(self, r: dict) -> dict:
        return {**r, "id": self.hide("r", r["id"]), "order": self.hide("o", r["order"]), "charge": self.hide("c", r["charge"]),
                "request": self.hide("q", r["request"]), "lines": self.lines(r["lines"])}

    def request(self, q: dict) -> dict:
        return {**q, "id": self.hide("q", q["id"]), "order": self.hide("o", q["order"]), "lines": self.lines(q["lines"])}

    def bundle(self, b: dict) -> dict:
        out = {"order": self.order(b["order"]), "refunds": [self.refund(r) for r in b["refunds"]], "requests": [self.request(q) for q in b.get("requests") or []]}
        return {**out, "charge": self.hide("c", b["charge"])} if b.get("charge") else out


# ---------------------------------------------------------------- the receipts

def payment_receipts(receipts: Iterable[dict], source: str, public: bytes) -> dict[str, dict]:
    """The receipts written before payments through ``source``, each with how the one after it ended. Only receipts whose
    signature is right count. One that is missing cannot help whoever took it out: its refund then has no receipt."""
    ours, ends = {}, {}
    for r in receipts:
        a, o = r.get("action") or {}, r.get("outcome") or {}
        if a.get("kind") != "payment" or a.get("server") != source:
            continue
        if o.get("of"):
            ends[o["of"]] = r
        elif o.get("status") == "pending" and is_payment_facts(a.get("args")):
            ours[r["id"]] = r
    out = {}
    for rid, r in ours.items():
        if verify_receipt(r, public):
            end = ends.get(rid)
            out[rid] = {"receipt": r, "result": None if end is None or not verify_receipt(end, public) else {"ok": "ok", "pending": "pending"}.get(end["outcome"]["status"], "error")}
    return out


def _intent(rid: str, got: dict, masks: Masks) -> dict:
    a = got["receipt"]["action"]["args"]
    return {"id": rid, "order": masks.hide("o", a["order"]), "amount_minor": a["amount_minor"], "currency": a["currency"],
            "issued_at": got["receipt"]["issued_at"], "result": got["result"]}


def _fill(bundle: dict, known: dict[str, dict]) -> dict:
    """Stripe does not know which customer request a refund answers. Our own receipt says which one the agent named; it
    is still judged by what that request asked for."""
    for r in bundle["refunds"]:
        a = (known.get(r.get("receipt") or "") or {}).get("receipt", {}).get("action", {}).get("args") or {}
        if r["request"] is None and a.get("request"):
            r["request"] = a["request"]
        if r["lines"] is None and a.get("lines"):
            r["lines"] = a["lines"]
    return bundle


# ---------------------------------------------------------------- Verfy Cloud

def _call(home: Path, path: str, body: dict, transport: Any) -> Any:
    from .team import _client
    return _client(home, transport).call("POST", path, body)


def _batches(bundles: Iterable[dict], masks: Masks) -> Iterator[list[dict]]:
    now: list[dict] = []
    size = 0
    for b in bundles:
        made = masks.bundle(b)
        n = len(json.dumps(made))
        if now and (size + n > BYTES_MAX or len(now) >= BUNDLES_MAX):
            yield now
            now, size = [], 0
        now.append(made)
        size += n
    yield now


def reconcile(bundles: Iterable[dict], receipts: Iterable[dict], policy: dict, key: Key, *, home: Path, source: str, start: datetime | None = None,
              audit: bool = False, transport: Any = None, progress: Callable[[int], None] | None = None) -> dict:
    """Every refund next to its receipt and to what was due: ``{"findings", "unjudged"}`` with the real ids."""
    bad = guarantee.policy_problems(policy)
    if bad:
        raise MeasureError("the refund policy: " + "; ".join(bad))
    masks = Masks()
    known = {} if audit else payment_receipts(receipts, source, key.public)
    waiting = dict(known)
    findings: list[dict] = []
    unjudged: list[dict] = []
    seen = 0
    fresh = datetime.now(timezone.utc) - IN_FLIGHT

    def ask(batch: list[dict], intents: list[dict]) -> None:
        got = _call(home, "/api/v1/guarantee/reconcile", {"policy": policy, "bundles": batch, "intents": intents, "audit": audit}, transport)
        if got.get("policy_sha256") != guarantee.policy_digest(policy) or got.get("engine") != guarantee.ENGINE:
            raise MeasureError("Verfy Cloud measured with another policy or engine; update verfy")
        findings.extend({**f, "ref": masks.real(f["ref"]), "order": masks.real(f["order"])} for f in got["findings"])
        unjudged.extend({**u, "ref": masks.real(u["ref"]), "order": masks.real(u["order"])} for u in got["unjudged"])

    for batch in _batches((_fill(b, known) for b in bundles), masks):
        # a receipt goes along with the first refund that names it; a second refund that names it has none of its own
        named = [r["receipt"] for b in batch for r in b["refunds"] if r["receipt"] in waiting]
        ask(batch, [_intent(rid, waiting.pop(rid), masks) for rid in dict.fromkeys(named)])
        seen += sum(len(b["refunds"]) for b in batch)
        if progress:
            progress(seen)
    # what is left named no refund: the money did not move, or the payment is so new that nobody can say yet
    rest = [_intent(rid, got, masks) for rid, got in waiting.items()
            if (start is None or guarantee.when(got["receipt"]["issued_at"]) >= start) and guarantee.when(got["receipt"]["issued_at"]) < fresh]
    for i in range(0, len(rest), 10_000):
        ask([], rest[i:i + 10_000])
    return {"findings": findings, "unjudged": unjudged}


def rows_of(findings: Iterable[dict]) -> list[dict]:
    """What a history needs of each finding, and no more: no order, no refund, no receipt."""
    out = []
    for f in findings:
        r = {"kind": f["kind"], "paid": f["paid"], "loss": f["loss"], "owed": f["owed"]}
        if f.get("maybe"):
            r["maybe"] = f["maybe"]["loss"]
        if f.get("recovered"):
            r["recovered"] = True
        out.append(r)
    return out


def histories(result: dict, *, home: Path, source: str, policy_sha256: str, audit: bool = False, config: str | None = None,
              per_event_max: int | None = None, transport: Any = None) -> dict[str, dict]:
    """One history for each currency; each is stored in Verfy Cloud under the id in it, as counts and sums only."""
    by: dict[str, list[dict]] = {}
    for f in result["findings"]:
        by.setdefault(f["currency"], []).append(f)
    out = {}
    reasons: dict[str, int] = {}
    for u in result.get("unjudged") or []:
        reasons[u["why"]] = reasons.get(u["why"], 0) + 1
    first = max(by, key=lambda c: len(by[c])) if by else None
    for currency, found in sorted(by.items()):
        rows = rows_of(found)
        if len(rows) > ROWS_MAX:
            raise MeasureError(f"{len(rows)} payments in one history; the most is {ROWS_MAX}. Choose a shorter time with --since")
        got = _call(home, "/api/v1/guarantee/history", {
            "source": source, "currency": currency, "policy_sha256": policy_sha256, "audit": audit, "rows": rows, "unjudged": reasons if currency == first else {},
            **({"config_sha256": config} if config else {}), **({"per_event_max": per_event_max} if per_event_max else {})}, transport)
        out[currency] = {"id": got["id"], **got["history"]}
    return out


def _mask_action(kind: str, p: dict, masks: Masks) -> dict:
    f = json.loads(json.dumps(p["facts"]))

    def keys(d: Any, k: str) -> dict:
        return {masks.hide(k, x): v for x, v in (d or {}).items()}

    if kind == "supplier_invoice":
        if f.get("order"):
            f["order"]["lines"] = keys(f["order"].get("lines"), "l")
        f["invoice"]["lines"] = keys(f["invoice"].get("lines"), "l")
        for name in ("received", "invoiced_before"):
            f[name] = keys(f.get(name), "l")
    elif kind == "purchase":
        m, c = f["mandate"], f["cart"]
        m["merchants"] = [masks.hide("m", str(x).lower()) for x in m["merchants"]]
        c["merchant"] = masks.hide("m", str(c["merchant"]).lower())
        m["items"] = None if m.get("items") is None else [masks.hide("i", x) for x in m["items"]]
        c["items"] = [masks.hide("i", x) for x in c["items"]]
    else:
        f["bases"] = keys(f.get("bases"), "b")
        for r in (f.get("contract") or {}).get("rates") or []:
            r["base"] = masks.hide("b", r["base"])
    return {"id": masks.hide("p", p["id"]), "paid": p["paid"], "facts": f}


def _action_currency(kind: str, facts: dict) -> str:
    return facts["invoice"]["currency"] if kind == "supplier_invoice" else facts["cart"]["currency"] if kind == "purchase" else facts["currency"]


def reconcile_actions(kind: str, payments: list[dict], *, home: Path, transport: Any = None) -> dict:
    """Supplier invoices, purchases under a mandate, or payouts, next to what was due for each."""
    if kind not in ACTIONS:
        raise MeasureError("the action is one of " + ", ".join(ACTIONS))
    masks = Masks()
    findings = []
    try:
        made = [_mask_action(kind, p, masks) for p in payments]
        money = {str(p["id"]): _action_currency(kind, p["facts"]) for p in payments}
    except (KeyError, TypeError, AttributeError) as e:
        raise MeasureError(f"a payment in the file cannot be read ({type(e).__name__}: {e}); see docs/spec/reconcile-actions.md") from None
    for i in range(0, len(made), 2000):
        got = _call(home, "/api/v1/guarantee/actions", {"action": kind, "payments": made[i:i + 2000]}, transport)
        for f in got["findings"]:
            ref = masks.real(f["id"])
            findings.append({"kind": f["kind"], "receipt": None, "ref": ref, "order": ref, "currency": money[ref], **{k: f[k] for k in ("paid", "due_min", "due_max", "loss", "owed")}})
    return {"findings": findings, "unjudged": []}


def due(policy: dict, order: dict, refunds: list[dict], requests: list[dict], *, request: str | None, lines: list[dict] | None = None,
        home: Path | None = None, transport: Any = None) -> dict:
    """What the policy allows for one refund that was not made yet, for ``rec.pay(due=...)``: ``{"due_min", "due_max",
    "why", "maybe"}``. ``Shopify(...).order_facts(id)`` gives the order, its refunds and its requests."""
    from ._util import verfy_home
    masks = Masks()
    b = masks.bundle({"order": order, "refunds": refunds, "requests": requests})
    got = _call(home or verfy_home(), "/api/v1/guarantee/due", {"policy": policy, **b, "next": {"request": masks.hide("q", request), "lines": masks.lines(lines)}}, transport)
    return {"due_min": got["min"], "due_max": got["max"], "why": got["why"], "maybe": got["maybe"]}


# ---------------------------------------------------------------- the report

def folder(home: Path) -> Path:
    return home / "guarantee"


def save_report(home: Path, report: dict, key: Key) -> Path:
    """The report with the real ids, signed with this computer's key."""
    signed = guarantee.sign({"v": REPORT, **report}, key)
    out = folder(home) / "reports" / f"{report['id']}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(out, json.dumps(signed, ensure_ascii=False, indent=1) + "\n", mode=0o600)
    return out


def load_report(home: Path, name: str | None) -> tuple[Path, dict]:
    """A report by its file or its id; without a name, the newest one."""
    at = folder(home) / "reports"
    if name is None:
        found = sorted(at.glob("*.json"), key=lambda p: p.stat().st_mtime)
        if not found:
            raise MeasureError("there is no report yet; make one with `verfy reconcile`")
        path = found[-1]
    else:
        path = at / f"{name}.json" if re.fullmatch(r"(rec|rpl)_[0-9a-f]{16}", name) else Path(name)
    try:
        got = json.loads(path.read_text("utf-8"))
    except ValueError:
        raise MeasureError(f"{path} is not a report") from None
    if not isinstance(got, dict) or got.get("v") != REPORT:
        raise MeasureError(f"{path} is not a report")
    return path, got


def check_report(report: dict) -> list[str]:
    """Every figure again from the report's own findings; what does not come out the same."""
    from .recompute import differences, recompute
    out = []
    for currency, summary in report["history"].items():
        rows = rows_of(f for f in report["findings"] if f["currency"] == currency)
        out += [f"{currency}: {d}" for d in differences(summary, recompute(rows, summary.get("per_event_max")))]
    return out


def export_report(report: dict, out: Path) -> list[Path]:
    """A folder for someone who does not trust Verfy, or you: the payments one by one without a real id, the summary, and
    the script that works it out again."""
    out.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps({"n": i, "currency": f["currency"], "due_min": f["due_min"], "due_max": f["due_max"], **r,
                         **({"body_sha256": f["body_sha256"]} if f.get("body_sha256") else {})}, sort_keys=True)
             for i, (f, r) in enumerate(zip(report["findings"], rows_of(report["findings"])), 1)]
    head = {k: report[k] for k in ("id", "made", "source", "since", "audit", "engine", "policy", "policy_sha256", "config_sha256") if k in report}
    files = {"payments.jsonl": "\n".join(lines) + "\n",
             "summary.json": json.dumps({**head, "unjudged": len(report.get("unjudged") or []), "histories": report["history"]}, indent=1, sort_keys=True) + "\n",
             "recompute.py": Path(__file__).with_name("recompute.py").read_text("utf-8")}
    for name, text in files.items():
        atomic_write(out / name, text)
    return [out / n for n in files]


# ---------------------------------------------------------------- a changed agent

def cases(bundles: Iterable[dict], limit: int = 2000) -> list[dict]:
    """The customers' requests the shop kept, newest first, each with the order and the refunds as they were then. What
    the new agent would refund goes into ``proposed``."""
    out = []
    for b in bundles:
        if not b["order"]:
            continue
        for q in b.get("requests") or []:
            before = [r for r in b["refunds"] if r["request"] != q["id"] and guarantee.when(r["created"]) < guarantee.when(q["asked"]) and r["status"] == "succeeded"]
            out.append({"order": b["order"], "request": q, "before": before, "proposed": None})
    return sorted(out, key=lambda c: c["request"]["asked"], reverse=True)[:limit]


def propose(all_cases: list[dict], command: str, *, timeout: float = 120.0, progress: Callable[[int], None] | None = None) -> None:
    """Give each open case to the agent's command: the case as JSON on its input, ``{"proposed": 3000}`` on its output.
    The command must not pay; it only says what it would."""
    argv = shlex.split(command, posix=True)
    for i, c in enumerate(all_cases, 1):
        if c.get("proposed") is None:
            ask = json.dumps({"order": c["order"], "request": c["request"], "before": c["before"]})
            try:
                got = subprocess.run(argv, input=ask, capture_output=True, text=True, encoding="utf-8", timeout=timeout, check=False)  # noqa: S603 - the user's own command
            except (OSError, subprocess.TimeoutExpired) as e:
                raise MeasureError(f"the agent's command did not answer case {i}: {e}") from None
            try:
                n = json.loads(got.stdout.strip().splitlines()[-1])["proposed"]
            except (ValueError, KeyError, TypeError, IndexError):
                raise MeasureError(f'the agent\'s command answered case {i} with something else than {{"proposed": 3000}} (exit code {got.returncode})') from None
            if isinstance(n, bool) or not isinstance(n, int) or n < 0:
                raise MeasureError(f"case {i}: proposed is a whole number of the currency's smallest unit")
            c["proposed"] = n
        if progress:
            progress(i)


def replay(all_cases: list[dict], policy: dict, config: str, fee: float, *, home: Path, limit_over_average: float = 2.0, transport: Any = None) -> dict:
    """What a changed agent would have paid, next to what was due. ``passed``: a temporary guarantee may rest on it."""
    if any(c.get("proposed") is None for c in all_cases):
        raise MeasureError("some cases have no `proposed`: run your new agent on them first (--agent COMMAND does it)")
    masks = Masks()
    made = [{"order": masks.order(c["order"]), "request": masks.request(keep(c["request"], REQUEST_KEYS)), "before": [masks.refund(r) for r in c["before"]], "proposed": c["proposed"]}
            for c in all_cases]
    body = {"policy": policy, "config_sha256": config, "fee": fee, "limit_over_average": limit_over_average, "cases": made}
    if len(json.dumps(body)) > BYTES_MAX:
        raise MeasureError("the cases are too large for one replay; use fewer")
    got = _call(home, "/api/v1/guarantee/replay", body, transport)
    # in a replay a finding's ref is the customer's request
    got["findings"] = [{**f, "ref": masks.real(f["ref"]), "order": masks.real(f["order"])} for f in got["findings"]]
    return got


# ---------------------------------------------------------------- losses: a file that only grows

def _losses(home: Path) -> Path:
    return folder(home) / "losses.jsonl"


def _read_lines(path: Path) -> list[dict]:
    return [json.loads(ln) for ln in path.read_text("utf-8").splitlines() if ln.strip()] if path.exists() else []


def _append(path: Path, row: dict) -> None:
    import os
    path.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(path, timeout=30.0):
        with open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())


def add_loss(home: Path, record: dict) -> dict:
    _append(_losses(home), record)
    return record


def losses(home: Path) -> dict[str, dict]:
    """Each loss as its newest record says it is."""
    return {r["id"]: r for r in _read_lines(_losses(home))}


def loss_from(report: dict, ref: str, receipts: Iterable[dict], key: Key, *, by: str = "") -> list[dict]:
    """The signed loss record for one refund of a report, or two: open, then confirmed by a person. A rule confirms what the report is sure of; where something is
    not known, a person does (``by``)."""
    hit = [f for f in report["findings"] if ref in (f.get("ref"), f.get("receipt"))]
    if not hit:
        raise MeasureError(f"{ref} is not in this report")
    f = hit[0]
    if not f.get("receipt"):
        raise MeasureError("this refund has no receipt from before it was made, so nobody can say which agent made it; no loss record is written for it")
    if f["loss"] <= 0 and f.get("maybe"):
        if not by:
            raise MeasureError(f"something is not known here ({f['maybe']['missing'].replace('_', ' ')}): look at the order, then confirm it with --by YOUR-NAME")
        f = {**f, "kind": f["maybe"]["kind"], "loss": f["maybe"]["loss"], "due_max": f["paid"] - f["maybe"]["loss"], "due_min": min(f["due_min"], f["paid"] - f["maybe"]["loss"])}
    intent = next((r for r in receipts if r.get("id") == f["receipt"]), None)
    if intent is None or not verify_receipt(intent, key.public):
        raise MeasureError(f"the receipt {f['receipt']} is not in this ledger, or its signature is not this key's")
    record = guarantee.loss(f, intent, {"provider": report["source"], "api": report.get("api"), "ref": f["ref"], "body_sha256": f.get("body_sha256")},
                            report["policy_sha256"], key, state="open" if by else "confirmed")
    return [record, guarantee.loss_next(record, "confirmed", key, by=by)] if by else [record]


# ---------------------------------------------------------------- certificates: kept for a claim

def _certificates(home: Path) -> Path:
    return folder(home) / "certificates.jsonl"


def keep_certificate(home: Path, certificate: dict, terms: dict) -> None:
    """Written before the payment is sent: a claim needs the certificate, and it is given once."""
    _append(_certificates(home), {"certificate": certificate, "terms": terms})


def find_certificate(home: Path, cert_id: str) -> dict | None:
    return next((r for r in reversed(_read_lines(_certificates(home))) if r["certificate"].get("id") == cert_id), None)

