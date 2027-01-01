"""Stripe and Shopify, as ``Recorder.pay()`` and ``verfy reconcile`` use them (0.84.0).

Both run on your computer with your own key, read from an environment variable, and talk only to the payment system. The
key never goes to Verfy, and neither does a customer's name, email address, postal address or card: what is read from
the payment system is reduced to ids, whole amounts, quantities, dates and one word for the reason before anything else
sees it (``ORDER_KEYS`` and the lists after it say exactly what is kept).

    Stripe(key_env="STRIPE_KEY")                    refunds: write; charges: read (a restricted key, rk_...)
    Shopify("my-shop", token_env="SHOPIFY_TOKEN")   write_orders to pay; read_orders and read_returns to reconcile
                                                    (read_all_orders for orders older than 60 days)

A payment client raises ``ProviderRefused`` only when the payment definitely was not made. Everything else, a timeout, a
5xx answer, "another request with this key is running", is ``ProviderUnknown``, and the payment is looked up by its
receipt id before anything is sent again.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterator
from urllib.parse import quote, urlencode

from . import safehttp
from .money import Money, MoneyError
from .payments import ProviderRefused, ProviderUnknown, Refund

STRIPE_API = "2026-12-16.endive"
SHOPIFY_API = "2026-10"

#: everything that is kept of an order, a refund and a customer's request; nothing else leaves this module
ORDER_KEYS = ("id", "currency", "paid", "shipping", "created", "delivered", "shipped", "lines")
LINE_KEYS = ("qty", "total", "tax", "unit")
REFUND_KEYS = ("id", "order", "charge", "amount", "currency", "status", "created", "receipt", "request", "lines", "body_sha256")
REQUEST_KEYS = ("id", "order", "lines", "reason", "asked", "received")
#: why the customer asked. "fault": the shop's doing; "unknown": judged both ways, and only what is wrong either way counts
REASONS = ("changed_mind", "fault", "not_shipped", "unknown")

Transport = Callable[[str, str, dict, bytes | None], tuple[int, dict, bytes]]


def _sha(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def since(text: str, now: datetime | None = None) -> datetime:
    """``60d``, ``12h`` or a date such as 2026-11-01."""
    now = now or datetime.now(timezone.utc)
    m = re.fullmatch(r"(\d{1,4})([dh])", text.strip().lower())
    if m:
        return now - (timedelta(days=int(m.group(1))) if m.group(2) == "d" else timedelta(hours=int(m.group(1))))
    try:
        t = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("--since is a number of days such as 60d, or a date such as 2026-11-01") from None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


class _Client:
    name = ""

    def __init__(self, key: str, transport: Transport | None):
        self._key, self._transport = key, transport

    def __repr__(self) -> str:
        return f"<{type(self).__name__} client>"  # never the key

    def _http(self, method: str, url: str, headers: dict, body: bytes | None = None) -> tuple[int, dict, bytes]:
        try:
            if self._transport is not None:
                return self._transport(method, url, headers, body)
            return safehttp.request(method, url, headers=headers, body=body, secret=self._key)
        except (OSError, TimeoutError) as e:
            raise ProviderUnknown(safehttp.hide(str(e), self._key)) from None

    def _json(self, raw: bytes) -> Any:
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            raise ProviderUnknown("the answer is not JSON") from None


# ---------------------------------------------------------------- Stripe

class Stripe(_Client):
    """Refunds through Stripe's API, version ``STRIPE_API``. The first receipt's id is the ``Idempotency-Key`` and
    ``metadata.verfy_receipt``."""
    name = "stripe"
    api = STRIPE_API
    base = "https://api.stripe.com"

    def __init__(self, *, key_env: str = "STRIPE_KEY", transport: Transport | None = None):
        super().__init__(safehttp.secret_from_env(key_env), transport)

    def _call(self, method: str, path: str, params: dict | None = None, key: str | None = None) -> tuple[Any, bytes]:
        q = urlencode({k: v for k, v in (params or {}).items() if v is not None})
        headers = {"Authorization": f"Bearer {self._key}", "Stripe-Version": self.api}
        url, body = self.base + path, None
        if method == "POST":
            headers["Content-Type"], body = "application/x-www-form-urlencoded", q.encode()
            if key:
                headers["Idempotency-Key"] = key
        elif q:
            url += "?" + q
        status, _h, raw = self._http(method, url, headers, body)
        if 200 <= status < 300:
            return self._json(raw), raw
        try:
            err = json.loads(raw.decode("utf-8")).get("error") or {}
        except (ValueError, AttributeError):
            err = {}
        said = safehttp.hide(str(err.get("message") or err.get("code") or f"status {status}")[:300], self._key)
        if status in (409, 429) or status >= 500 or err.get("type") in ("idempotency_error", "api_error"):
            raise ProviderUnknown(f"Stripe answered {status}: {said}")
        raise ProviderRefused(f"Stripe answered {status}: {said}")

    @staticmethod
    def _target(charge: Any) -> dict:
        if isinstance(charge, str) and re.fullmatch(r"(?:ch|py)_[A-Za-z0-9]+", charge):
            return {"charge": charge}
        if isinstance(charge, str) and re.fullmatch(r"pi_[A-Za-z0-9]+", charge):
            return {"payment_intent": charge}
        raise ProviderRefused("name the payment to refund: charge='ch_...' or 'pi_...'")

    def _refund(self, r: dict, raw: bytes) -> Refund:
        state = {"succeeded": "succeeded", "pending": "pending", "requires_action": "pending", "failed": "failed", "canceled": "canceled"}.get(str(r.get("status")))
        if not isinstance(r.get("id"), str) or state is None:
            raise ProviderUnknown("Stripe's answer is not a refund this version knows")
        try:
            amount = Money.stripe(r["amount"], r["currency"])
        except (KeyError, MoneyError) as e:
            raise ProviderUnknown(f"Stripe's answer holds no readable amount ({e})") from None
        return Refund(r["id"], state, amount, _sha(raw), self.api)

    def _refunds(self, params: dict) -> Iterator[tuple[dict, bytes]]:
        after = None
        while True:
            page, raw = self._call("GET", "/v1/refunds", {**params, "limit": 100, "starting_after": after})
            data = page.get("data") if isinstance(page, dict) else None
            if not isinstance(data, list):
                raise ProviderUnknown("Stripe's list of refunds could not be read")
            yield from ((r, raw) for r in data)
            if not page.get("has_more") or not data:
                return
            after = data[-1]["id"]

    def prepare(self, facts: dict, amount: Money, options: dict) -> dict:
        """The charge as it is now: its currency, and what is left to refund. A refund is made in the charge's own
        currency whatever we meant, so this is checked before anything is written or sent."""
        target = self._target(facts.get("charge"))
        if "payment_intent" in target:
            page, _ = self._call("GET", "/v1/charges", {"payment_intent": target["payment_intent"], "limit": 100})
            paid = [c for c in page.get("data") or [] if c.get("status") == "succeeded"]
            if len(paid) != 1:
                raise ProviderRefused(f"{target['payment_intent']} has {len(paid)} successful charges; name one: charge='ch_...'")
            charge = paid[0]
        else:
            charge, _ = self._call("GET", f"/v1/charges/{quote(target['charge'])}")
        try:
            left = Money.stripe(charge["amount"], charge["currency"]) - Money.stripe(charge.get("amount_refunded") or 0, charge["currency"])
        except (KeyError, TypeError, MoneyError) as e:
            raise ProviderUnknown(f"the charge could not be read ({e})") from None
        if left.currency != amount.currency:
            raise ProviderRefused(f"the charge is in {left.currency.upper()}, and this refund is in {amount.currency.upper()}")
        if amount > left:
            raise ProviderRefused(f"{left} is left to refund on this charge, not {amount}")
        return {"charge": charge["id"]}

    def refund(self, args: dict, amount: Money, *, key: str, prepared: dict, options: dict) -> Refund:
        params = {"charge": prepared["charge"], "amount": amount.to_stripe(), "metadata[verfy_receipt]": key, "metadata[order]": args["order"]}
        if options.get("reason"):
            params["reason"] = options["reason"]
        got, raw = self._call("POST", "/v1/refunds", params, key=key)
        if not isinstance(got, dict):
            raise ProviderUnknown("Stripe's answer is not a refund")
        out = self._refund(got, raw)
        if (got.get("metadata") or {}).get("verfy_receipt") != key:
            raise ProviderUnknown("Stripe's answer is about another refund")
        return out

    def find(self, args: dict, key: str) -> Refund | None:
        """The refund that names this receipt, if there is one. It looks through every refund of the charge: Stripe
        forgets an idempotency key after a day or more, but keeps the metadata."""
        for r, raw in self._refunds(self._target(args.get("charge"))):
            if (r.get("metadata") or {}).get("verfy_receipt") == key:
                return self._refund(r, raw)
        return None

    def facts(self, start: datetime, orders: dict[str, dict]) -> Iterator[dict]:
        """One bundle per order with a refund since ``start``: every refund of its charges, reduced to REFUND_KEYS.
        ``orders``: what was bought, from your shop (Stripe does not know); each names its ``charge``, and in ``requests``
        what the customer asked for."""
        by_charge = {str(c): oid for oid, o in orders.items() for c in ([o["charge"]] if isinstance(o.get("charge"), str) else o.get("charge") or [])}
        touched: dict[str, None] = {}
        for r, _raw in self._refunds({"created[gte]": int(start.timestamp())}):
            touched.setdefault(str(r.get("charge")), None)
        done: set[str] = set()
        for charge in touched:
            first = by_charge.get(charge)
            if first is None:
                for r, raw in self._refunds({"charge": charge}):
                    first = first or str((r.get("metadata") or {}).get("order") or "")
                if first not in orders:
                    yield {"order": None, "charge": charge, "refunds": [self._fact(r, raw, None) for r, raw in self._refunds({"charge": charge})]}
                    continue
            if first in done:
                continue
            done.add(first)
            charges = [c for c, oid in by_charge.items() if oid == first] or [charge]
            yield {"order": keep_order({**orders[first], "id": first}),
                   "refunds": [self._fact(r, raw, first) for c in charges for r, raw in self._refunds({"charge": c})],
                   "requests": [keep({**q, "order": first}, REQUEST_KEYS) for q in orders[first].get("requests") or []]}

    def _fact(self, r: dict, raw: bytes, order: str | None) -> dict:
        got = self._refund(r, raw)
        return {"id": got.id, "order": order, "charge": r.get("charge"), "amount": got.amount.minor, "currency": got.amount.currency, "status": got.status,
                "created": _iso(datetime.fromtimestamp(r["created"], timezone.utc)), "receipt": receipt_named((r.get("metadata") or {}).get("verfy_receipt")),
                "request": None, "lines": None, "body_sha256": _sha(json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))}


# ---------------------------------------------------------------- Shopify

_MONEY = "{ presentmentMoney { amount currencyCode } }"
_Q_PARENT = """query($id: ID!) { order(id: $id) { id presentmentCurrencyCode transactions(first: 100) { id kind status gateway
  amountSet %(m)s parentTransaction { id } } } }""" % {"m": _MONEY}
_Q_FIND = "query($id: ID!) { order(id: $id) { refunds(first: 250) { id note } } }"
_Q_REFUND = """query($id: ID!, $after: String) { node(id: $id) { ... on Refund { id note createdAt processedAt return { id }
  refundLineItems(first: 100, after: $after) { nodes { quantity restockType restocked lineItem { id } } pageInfo { hasNextPage endCursor } }
  transactions(first: 25) { nodes { id kind status processedAt amountSet %(m)s } } } } }""" % {"m": _MONEY}
_Q_ORDERS = """query($q: String!, $after: String) { orders(first: 100, after: $after, query: $q, sortKey: ID) { nodes { id }
  pageInfo { hasNextPage endCursor } } }"""
_Q_ORDER = """query($id: ID!, $after: String) { order(id: $id) { id createdAt presentmentCurrencyCode taxesIncluded totalReceivedSet %(m)s
  fulfillments(first: 50) { status createdAt deliveredAt } refunds(first: 100) { id }
  shippingLines(first: 10) { nodes { discountedPriceSet %(m)s taxLines { priceSet %(m)s } } }
  lineItems(first: 50, after: $after) { nodes { id quantity originalTotalSet %(m)s discountAllocations { allocatedAmountSet %(m)s }
  taxLines { priceSet %(m)s } } pageInfo { hasNextPage endCursor } } } }""" % {"m": _MONEY}
_Q_RETURN = """query($id: ID!) { node(id: $id) { ... on Return { id status createdAt
  returnLineItems(first: 50) { nodes { ... on ReturnLineItem { quantity returnReason fulfillmentLineItem { lineItem { id } } } } }
  reverseFulfillmentOrders(first: 5) { nodes { lineItems(first: 20) { nodes { dispositions { type quantity } } } } } } } }"""
_Q_SUGGEST = """query($id: ID!, $lines: [RefundLineItemInput!], $ship: Boolean) { order(id: $id) {
  suggestedRefund(refundLineItems: $lines, refundShipping: $ship) { amountSet %(m)s } } }""" % {"m": _MONEY}
_M_REFUND = """mutation($input: RefundInput!) { refundCreate(input: $input) @idempotent(key: %(key)s) { refund { id note
  transactions(first: 25) { nodes { id kind status amountSet %(m)s } } } userErrors { field message } } }"""

_FAULT = {"DEFECTIVE", "NOT_AS_DESCRIBED", "WRONG_ITEM"}
_MIND = {"COLOR", "SIZE_TOO_LARGE", "SIZE_TOO_SMALL", "STYLE", "UNWANTED"}


def _money(bag: Any) -> Money:
    m = bag["presentmentMoney"]
    return Money.major(m["amount"], m["currencyCode"])


class Shopify(_Client):
    """Refunds through Shopify's GraphQL Admin API, version ``SHOPIFY_API``. The first receipt's id is the
    ``@idempotent`` key, and the refund's note says ``verfy:rcpt_...``."""
    name = "shopify"
    api = SHOPIFY_API

    def __init__(self, store: str, *, token_env: str = "SHOPIFY_TOKEN", transport: Transport | None = None, sleep: Callable[[float], None] = time.sleep):
        host = store.strip().lower().removeprefix("https://").rstrip("/").removesuffix(".myshopify.com")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", host):
            raise ValueError("the store is its myshopify.com name, such as my-shop")
        super().__init__(safehttp.secret_from_env(token_env), transport)
        self.url, self._sleep = f"https://{host}.myshopify.com/admin/api/{self.api}/graphql.json", sleep

    def _gql(self, query: str, variables: dict) -> tuple[dict, bytes]:
        body = json.dumps({"query": query, "variables": variables}).encode()
        for attempt in range(8):
            status, _h, raw = self._http("POST", self.url, {"X-Shopify-Access-Token": self._key, "Content-Type": "application/json"}, body)
            if status == 429 and attempt < 7:  # not run: there was no room for it
                self._sleep(min(30.0, 2.0 ** attempt))
                continue
            if status == 429 or status >= 500:
                raise ProviderUnknown(f"Shopify answered {status}")
            if status != 200:
                raise ProviderRefused(f"Shopify answered {status}" + (": the token is wrong, or lacks a permission" if status in (401, 403) else ""))
            data = self._json(raw)
            errors = data.get("errors") if isinstance(data, dict) else ["?"]
            if not errors:
                return data.get("data") or {}, raw
            codes = {str((e.get("extensions") or {}).get("code") or "") for e in errors if isinstance(e, dict)} if isinstance(errors, list) else set()
            if codes == {"THROTTLED"} and attempt < 7:
                room = ((data.get("extensions") or {}).get("cost") or {}).get("throttleStatus") or {}
                need = ((data.get("extensions") or {}).get("cost") or {}).get("requestedQueryCost") or 500
                self._sleep(min(30.0, max(1.0, (need - (room.get("currentlyAvailable") or 0)) / max(1.0, room.get("restoreRate") or 50.0))))
                continue
            said = "; ".join(str(e.get("message") if isinstance(e, dict) else e)[:200] for e in (errors if isinstance(errors, list) else [errors]))[:400]
            if codes & {"ACCESS_DENIED", "MAX_COST_EXCEEDED"} or (codes <= {""} and "exist" in said):
                raise ProviderRefused(f"Shopify: {said}")
            raise ProviderUnknown(f"Shopify: {said}")
        raise ProviderUnknown("Shopify is too busy")

    @staticmethod
    def _order(args: dict) -> str:
        oid = args.get("order")
        if not isinstance(oid, str) or not re.fullmatch(r"gid://shopify/Order/\d+", oid):
            raise ProviderRefused("name the order by its id: order='gid://shopify/Order/123'")
        return oid

    def _answer(self, r: dict, raw: bytes) -> Refund:
        """A refund record alone does not say the money went back: its transactions do."""
        tx = [t for t in ((r.get("transactions") or {}).get("nodes") or []) if t.get("kind") == "REFUND"]
        states = {str(t.get("status")) for t in tx}
        good = [t for t in tx if t.get("status") == "SUCCESS"]
        waiting = [t for t in tx if t.get("status") in ("PENDING", "AWAITING_RESPONSE", "UNKNOWN")]
        try:
            counted = [_money(t["amountSet"]) for t in (good + waiting or tx)]
            total = counted[0] if counted else None
            for m in counted[1:]:
                total = total + m
        except (KeyError, TypeError, MoneyError) as e:
            raise ProviderUnknown(f"the refund's amounts could not be read ({e})") from None
        state = "pending" if waiting else "succeeded" if good else "failed" if states <= {"FAILURE", "ERROR"} and tx else "pending" if not tx else "failed"
        return Refund(r["id"], state, total, _sha(raw), self.api)

    def prepare(self, facts: dict, amount: Money, options: dict) -> dict:
        oid = self._order(facts)
        data, _ = self._gql(_Q_PARENT, {"id": oid})
        order = data.get("order")
        if not order:
            raise ProviderRefused("Shopify has no such order (or the token may not read it)")
        try:
            if str(order["presentmentCurrencyCode"]).lower() != amount.currency:
                raise ProviderRefused(f"the customer paid in {order['presentmentCurrencyCode']}, and this refund is in {amount.currency.upper()}")
            paid = [t for t in order["transactions"] if t["kind"] in ("SALE", "CAPTURE") and t["status"] == "SUCCESS"]
            if facts.get("charge"):
                paid = [t for t in paid if t["id"] == facts["charge"]]
            if len(paid) != 1:
                raise ProviderRefused(f"the order has {len(paid)} payments that match; name one: charge='gid://shopify/OrderTransaction/...'")
            left = _money(paid[0]["amountSet"])
            for t in order["transactions"]:
                if t["kind"] == "REFUND" and t["status"] in ("SUCCESS", "PENDING", "AWAITING_RESPONSE", "UNKNOWN") and (t.get("parentTransaction") or {}).get("id") == paid[0]["id"]:
                    left = left - _money(t["amountSet"])
        except (KeyError, TypeError, MoneyError) as e:
            raise ProviderUnknown(f"the order's payments could not be read ({e})") from None
        if amount > left:
            raise ProviderRefused(f"{left} is left to refund on this payment, not {amount}")
        return {"parent": paid[0]["id"], "gateway": paid[0]["gateway"]}

    def _lines(self, args: dict, options: dict) -> list[dict]:
        restock = options.get("restock", "NO_RESTOCK")
        if restock not in ("NO_RESTOCK", "RETURN", "CANCEL") or (restock != "NO_RESTOCK" and not options.get("location")):
            raise ProviderRefused("restock is NO_RESTOCK, or RETURN or CANCEL with location='gid://shopify/Location/...'")
        return [{"lineItemId": ln["id"], "quantity": ln["qty"], "restockType": restock,
                 **({"locationId": options["location"]} if restock != "NO_RESTOCK" else {})} for ln in args.get("lines") or []]

    def suggested(self, args: dict, options: dict) -> Money | None:
        """What Shopify itself would refund for these lines: the second count (``Order.suggestedRefund``)."""
        data, _ = self._gql(_Q_SUGGEST, {"id": self._order(args), "lines": self._lines(args, options), "ship": bool(options.get("shipping"))})
        got = ((data.get("order") or {}).get("suggestedRefund") or {}).get("amountSet")
        try:
            return _money(got) if got else None
        except (KeyError, TypeError, MoneyError) as e:
            raise ProviderUnknown(f"the suggested amount could not be read ({e})") from None

    def refund(self, args: dict, amount: Money, *, key: str, prepared: dict, options: dict) -> Refund:
        oid = self._order(args)
        entry = {"orderId": oid, "currency": amount.currency.upper(), "note": f"verfy:{key}", "notify": bool(options.get("notify", False)),
                 "refundLineItems": self._lines(args, options),
                 "transactions": [{"orderId": oid, "parentId": prepared["parent"], "gateway": prepared["gateway"], "kind": "REFUND", "amount": amount.to_major()}]}
        if options.get("shipping"):
            ship = options["shipping"]
            entry["shipping"] = {"amount": ship.to_major()} if isinstance(ship, Money) else {"fullRefund": True}
        data, raw = self._gql(_M_REFUND % {"key": json.dumps(key), "m": _MONEY}, {"input": entry})
        got = data.get("refundCreate") or {}
        said = "; ".join(str(e.get("message"))[:200] for e in got.get("userErrors") or [])
        if said:
            if re.search(r"idempot|concurrent|same key", said, re.I):
                raise ProviderUnknown(f"Shopify: {said}")
            raise ProviderRefused(f"Shopify: {said}")
        if not isinstance(got.get("refund"), dict):
            raise ProviderUnknown("Shopify's answer holds no refund")
        return self._answer(got["refund"], raw)

    def find(self, args: dict, key: str) -> Refund | None:
        data, _ = self._gql(_Q_FIND, {"id": self._order(args)})
        order = data.get("order")
        if not order:
            raise ProviderUnknown("the order could not be read")
        for r in order.get("refunds") or []:
            if receipt_named(r.get("note")) == key:
                data, raw = self._gql(_Q_REFUND, {"id": r["id"], "after": None})
                return self._answer(data.get("node") or {"id": r["id"]}, raw)
        if len(order.get("refunds") or []) >= 250:
            raise ProviderUnknown("the order has more than 250 refunds; look for it by hand")
        return None

    # -- reading for `verfy reconcile`

    def _pages(self, query: str, variables: dict, at: tuple[str, ...]) -> Iterator[tuple[dict, dict]]:
        """Each page of a connection, with the object around it."""
        after = None
        while True:
            data, _ = self._gql(query, {**variables, "after": after})
            top: Any = data
            for step in at[:-1]:
                top = top.get(step) if isinstance(top, dict) else None
            conn = (top or {}).get(at[-1]) if isinstance(top, dict) else None
            if not isinstance(conn, dict):
                raise ProviderUnknown("Shopify's answer could not be read; does the token have read_orders and read_returns?")
            yield conn, top
            info = conn.get("pageInfo") or {}
            if not info.get("hasNextPage"):
                return
            after = info["endCursor"]

    def facts(self, start: datetime, orders: dict[str, dict] | None = None) -> Iterator[dict]:
        """One bundle per order that was refunded and changed since ``start``: the order, every refund on it and the
        customer's requests (Shopify's returns), reduced to the keys at the top of this file."""
        q = f"updated_at:>='{_iso(start)}' AND (financial_status:refunded OR financial_status:partially_refunded)"
        for page, _top in self._pages(_Q_ORDERS, {"q": q}, ("orders",)):
            for o in page.get("nodes") or []:
                yield self._bundle(o["id"])

    def order_facts(self, order: str) -> dict:
        """One order as ``measure.due`` wants it: ``order``, ``refunds`` and ``requests``."""
        return self._bundle(self._order({"order": order}))

    def _bundle(self, oid: str) -> dict:
        try:
            lines: dict[str, dict] = {}
            order: dict = {}
            for conn, order in self._pages(_Q_ORDER, {"id": oid}, ("order", "lineItems")):
                for li in conn["nodes"]:
                    total = _money(li["originalTotalSet"])
                    for d in li.get("discountAllocations") or []:
                        total = total - _money(d["allocatedAmountSet"])
                    lines[li["id"]] = {"qty": li["quantity"], "total": total.minor, "tax": self._tax(li, order, total.currency)}
            cur = str(order["presentmentCurrencyCode"]).lower()
            ship = sum(_money(s["discountedPriceSet"]).minor + self._tax(s, order, cur) for s in order["shippingLines"]["nodes"])
            sent = [f for f in order["fulfillments"] if f["status"] == "SUCCESS"]
            arrived = [f["deliveredAt"] for f in sent if f.get("deliveredAt")]
            facts = {"id": oid, "currency": cur, "paid": _money(order["totalReceivedSet"]).minor, "shipping": ship, "created": order["createdAt"],
                     "delivered": max(arrived) if arrived and len(arrived) == len(sent) else None, "shipped": bool(sent), "lines": lines}
            refunds, requests = [], {}
            for r in order["refunds"]:
                fact, asked = self._refund_facts(r["id"], oid, bool(sent), cur)
                refunds.append(fact)
                if asked:
                    requests[asked["id"]] = asked
        except (KeyError, TypeError, AttributeError, MoneyError) as e:
            raise ProviderUnknown(f"order {oid} could not be read ({type(e).__name__}: {e})") from None
        return {"order": keep_order(facts), "refunds": [keep(r, REFUND_KEYS) for r in refunds], "requests": [keep(q, REQUEST_KEYS) for q in requests.values()]}

    @staticmethod
    def _tax(item: dict, order: dict, currency: str) -> int:
        if order["taxesIncluded"]:
            return 0
        got = Money(0, currency)
        for t in item.get("taxLines") or []:
            got = got + _money(t["priceSet"])
        return got.minor

    def _refund_facts(self, rid: str, oid: str, shipped: bool, currency: str) -> tuple[dict, dict | None]:
        items: list[dict] = []
        node: dict = {}
        raw = b""
        after = None
        while True:
            data, page = self._gql(_Q_REFUND, {"id": rid, "after": after})
            node, raw = data["node"], raw or page
            items += node["refundLineItems"]["nodes"]
            info = node["refundLineItems"]["pageInfo"]
            if not info["hasNextPage"]:
                break
            after = info["endCursor"]
        got = self._answer(node, raw)
        amount = got.amount or Money(0, currency)
        lines = [{"id": i["lineItem"]["id"], "qty": i["quantity"]} for i in items]
        made = node.get("processedAt") or node["createdAt"]
        fact = {"id": rid, "order": oid, "charge": None, "amount": amount.minor, "currency": amount.currency, "status": got.status, "created": made,
                "receipt": receipt_named(node.get("note")), "request": None, "lines": lines, "body_sha256": _sha(raw)}
        if (node.get("return") or {}).get("id"):
            asked = self._request(node["return"]["id"], oid, items)
            fact["request"] = asked["id"]
            return fact, asked
        if lines and not shipped:  # nothing was ever sent, by the order's own fulfillments: the money goes back
            asked = {"id": f"unshipped:{rid}", "order": oid, "lines": lines, "reason": "not_shipped", "asked": made, "received": True}
            fact["request"] = asked["id"]
            return fact, asked
        return fact, None

    def _request(self, ret: str, oid: str, items: list[dict]) -> dict:
        """What the customer asked, from the shop's return, never from the agent."""
        data, _ = self._gql(_Q_RETURN, {"id": ret})
        node = data["node"]
        rows = [x for x in node["returnLineItems"]["nodes"] if x.get("fulfillmentLineItem")]
        reasons = {str(x.get("returnReason")) for x in rows}
        reason = "fault" if reasons and reasons <= _FAULT else "changed_mind" if reasons and reasons <= _MIND else "unknown"
        back = sum(d["quantity"] for f in node["reverseFulfillmentOrders"]["nodes"] for li in f["lineItems"]["nodes"]
                   for d in li["dispositions"] if d["type"] in ("RESTOCKED", "NOT_RESTOCKED"))
        want = sum(x["quantity"] for x in rows)
        # the warehouse's own record says it came back; "restocked" on the refund alone was written by whoever made the refund
        received = True if want and back >= want else None if any(i.get("restocked") and i.get("restockType") == "RETURN" for i in items) else False
        lines: dict[str, int] = {}
        for x in rows:
            lid = x["fulfillmentLineItem"]["lineItem"]["id"]
            lines[lid] = lines.get(lid, 0) + x["quantity"]
        return {"id": ret, "order": oid, "lines": [{"id": k, "qty": v} for k, v in lines.items()], "reason": reason, "asked": node["createdAt"], "received": received}


# ---------------------------------------------------------------- what is kept

def receipt_named(text: Any) -> str | None:
    """The receipt a refund's note or metadata names, or None."""
    m = re.fullmatch(r"\s*(?:verfy:)?(rcpt_[A-Za-z0-9]{1,64})\s*", text) if isinstance(text, str) else None
    if m:
        return m.group(1)
    m = re.search(r"\bverfy:(rcpt_[A-Za-z0-9]{1,64})\b", text) if isinstance(text, str) else None
    return m.group(1) if m else None


def keep(d: dict, keys: tuple[str, ...]) -> dict:
    return {k: d.get(k) for k in keys}


def keep_order(o: dict) -> dict:
    out = keep(o, ORDER_KEYS)
    out["lines"] = {str(k): {n: v[n] for n in LINE_KEYS if n in v} for k, v in (o.get("lines") or {}).items()}
    out["shipped"] = bool(o.get("shipped", True))
    return out


CLIENTS = {"stripe": Stripe, "shopify": Shopify}
