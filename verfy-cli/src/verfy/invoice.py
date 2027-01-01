"""An invoice for exactly what a signed timesheet says, in the seller's own cash register (0.84.0).

Verfy holds no money, sees no card and has no wallet: it asks the seller's own Payme or Stripe to send the customer an
invoice, with the seller's own key. The sum is the sheet's and nothing else.

Neither system can be trusted to notice a second request by itself (Payme has no idempotency key at all), so an invoice
is looked for before it is made: each one carries ``reference``, made from the hash of the month's signed figures.

Click is not here on purpose. Its documents (docs.click.uz/en/merchant-api, read 1 January 2027) do not say whether an
invoice's amount is in so'm or in tiyin, and it has no test cash register to find out in: an invoice a hundred times too
large would go to a real customer. Make that one by hand, from the signed page.
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from typing import Any

from .money import Money, MoneyError
from .payments import ProviderRefused, ProviderUnknown
from .providers import Stripe, _Client

PAGE = 50
PAGES = 100
DAY = 86_400_000


def reference(core_sha256: str, month: str) -> str:
    """The same for the same signed month, whoever asks and whenever."""
    return f"verfy-{month}-{core_sha256.split(':')[1][:20]}"


def _whole(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


class PaymeInvoices(_Client):
    """``receipts.create`` and ``receipts.send`` of Payme's Subscribe API, with the cash register's own id and key."""
    name = "payme"
    urls = {False: "https://checkout.paycom.uz/api", True: "https://checkout.test.paycom.uz/api"}

    def __init__(self, *, auth_env: str = "PAYME_AUTH", test: bool = False, account: str = "order_id", transport: Any = None):
        from .outcome import _pair
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,40}", account):
            raise ValueError("--account is the name of the account field in your cash register, such as order_id")
        cash, key = _pair(auth_env, "CASH-REGISTER-ID:KEY, as Payme's cabinet shows them")
        super().__init__(key, transport)
        self._auth, self.test, self.account = f"{cash}:{key}", test, account

    def _call(self, method: str, params: dict) -> Any:
        body = json.dumps({"id": int(time.time()), "method": method, "params": params}, ensure_ascii=False).encode("utf-8")
        status, _h, raw = self._http("POST", self.urls[self.test], {"X-Auth": self._auth, "Content-Type": "application/json"}, body)
        got = self._json(raw)
        if isinstance(got, dict) and isinstance(got.get("error"), dict):
            code = got["error"].get("code")
            # -32504: the key is wrong or lacks the right; the rest are also answers, not silence
            raise ProviderRefused(f"Payme refused {method} (code {code if _whole(code) else '?'}): check the key, its rights and the name of the account field")
        if status != 200 or not isinstance(got, dict) or "result" not in got:
            raise ProviderUnknown(f"Payme's answer to {method} could not be read (status {status})")
        return got["result"]

    def _read(self, r: Any, due: Money) -> dict:
        """What one receipt is: only an open or paid one for exactly the sheet's sum is taken for ours."""
        if not isinstance(r, dict) or not isinstance(r.get("_id"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", r["_id"]) or not _whole(r.get("state")) or not _whole(r.get("amount")):
            raise ProviderUnknown("Payme's answer holds no receipt this version can read")
        if r["amount"] != due.minor:
            raise ProviderRefused(f"Payme has an invoice {r['_id']} for {Money(r['amount'], 'uzs')}, and the timesheet says {due}. A person looks at it in Payme's cabinet; nothing was sent")
        return {"id": r["_id"], "paid": r["state"] == 4, "url": None}

    def find(self, ref: str, due: Money, since: str) -> dict | None:
        """Our invoice among the cash register's receipts since the month closed. A cancelled one that was never paid is
        no longer an invoice."""
        start = int(datetime.fromisoformat(since + "T00:00:00+00:00").timestamp() * 1000) - DAY
        end = int(time.time() * 1000) + DAY
        for page in range(PAGES):
            got = self._call("receipts.get_all", {"count": PAGE, "from": start, "to": end, "offset": page * PAGE})
            if not isinstance(got, list):
                raise ProviderUnknown("Payme's list of receipts could not be read")
            for r in got:
                if isinstance(r, dict) and _names(r.get("account"), self.account, ref) and not (r.get("state") == 50 and not r.get("pay_time")):
                    return self._read(r, due)
            if len(got) < PAGE:
                return None
        raise ProviderUnknown(f"the cash register has more than {PAGE * PAGES} receipts since {since}; look for {ref} there by hand")

    def make(self, ref: str, due: Money, text: str) -> dict:
        got = self._call("receipts.create", {"amount": due.minor, "account": {self.account: ref}, "description": text})
        r = got.get("receipt") if isinstance(got, dict) else None
        if isinstance(r, dict) and r.get("account") is not None and not _names(r["account"], self.account, ref):
            raise ProviderUnknown("Payme answered about another invoice")
        return self._read(r, due)

    def send(self, invoice: str, to: str | None) -> None:
        if not to:
            raise ProviderRefused("Payme sends an invoice to a phone number; give one")
        got = self._call("receipts.send", {"id": invoice, "phone": to})
        if not isinstance(got, dict) or got.get("success") is not True:
            raise ProviderRefused("Payme did not send it: check the phone number")


def _names(account: Any, field: str, ref: str) -> bool:
    """A receipt's account comes back as {"order_id": "..."} or as a list of {"name", "value"}."""
    if isinstance(account, dict):
        return account.get(field) == ref
    return isinstance(account, list) and any(isinstance(x, dict) and x.get("name") == field and x.get("value") == ref for x in account)


class StripeInvoices(Stripe):
    """An invoice through Stripe's API, made as a draft, compared with the sheet, and only then finalized and sent."""

    def __init__(self, *, auth_env: str = "STRIPE_KEY", test: bool = False, customer: str | None = None, days: int = 7, transport: Any = None):
        super().__init__(key_env=auth_env, transport=transport)
        if not re.fullmatch(r"cus_[A-Za-z0-9]{1,100}", customer or ""):
            raise ValueError("--customer is the payer in your Stripe, such as cus_Abc123")
        if not 1 <= days <= 90:
            raise ValueError("--days is from 1 to 90")
        kind = re.match(r"(?:sk|rk)_(test|live)_", self._key)
        if kind is None or (kind[1] == "test") != test:
            raise ValueError("this is a live key, and --test was given" if test else f"this is a test key: add --test ({auth_env})" if kind else f"{auth_env} is not a secret key of Stripe")
        self.test, self.customer, self.days = test, customer, days

    def _one(self, v: Any, ref: str) -> dict:
        if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not re.fullmatch(r"in_[A-Za-z0-9]{1,200}", v["id"]) or (v.get("metadata") or {}).get("verfy_timesheet") != ref:
            raise ProviderUnknown("Stripe's answer is not the invoice that was asked about")
        if v.get("livemode") is not (not self.test):
            raise ProviderUnknown("Stripe answered from the other mode")
        return v

    def _all(self) -> list[dict]:
        out, after = [], None
        for _ in range(PAGES):
            page, _raw = self._call("GET", "/v1/invoices", {"customer": self.customer, "limit": 100, "starting_after": after})
            data = page.get("data") if isinstance(page, dict) else None
            if not isinstance(data, list):
                raise ProviderUnknown("Stripe's list of invoices could not be read")
            out += [v for v in data if isinstance(v, dict)]
            if not page.get("has_more") or not data:
                return out
            after = data[-1]["id"]
        raise ProviderUnknown("the customer has too many invoices to look through")

    def _same(self, v: dict, due: Money) -> None:
        """What the customer would be asked for is the sheet's sum, whatever taxes, discounts or credit their account has."""
        try:
            total, asked = Money.stripe(v["total"], v["currency"]), Money.stripe(v["amount_due"], v["currency"])
        except (KeyError, TypeError, MoneyError):
            raise ProviderUnknown("Stripe's answer holds no readable sum") from None
        if total != due or asked != due:
            raise ProviderRefused(f"Stripe would ask for {asked} (total {total}), and the timesheet says {due}: this customer has a tax rate, a discount or a balance in Stripe. The draft {v['id']} was not sent")

    def find(self, ref: str, due: Money, since: str) -> dict | None:
        mine = [v for v in self._all() if (v.get("metadata") or {}).get("verfy_timesheet") == ref]
        self._tries = sum(v.get("status") == "void" for v in mine)
        for v in mine:
            if v.get("status") == "void":
                continue
            v = self._one(v, ref)
            return self._finish(v, ref, due) if v.get("status") == "draft" else self._made(v, due)
        return None

    _tries = 0

    def _made(self, v: dict, due: Money) -> dict:
        if v.get("status") == "paid":
            return {"id": v["id"], "paid": True, "url": v.get("hosted_invoice_url")}
        if v.get("status") != "open":
            raise ProviderRefused(f"the invoice {v['id']} is {v.get('status')} in Stripe; a person looks at it there")
        self._same(v, due)
        return {"id": v["id"], "paid": False, "url": v.get("hosted_invoice_url")}

    def make(self, ref: str, due: Money, text: str) -> dict:
        v, _ = self._call("POST", "/v1/invoices", {
            "customer": self.customer, "collection_method": "send_invoice", "days_until_due": self.days, "currency": due.currency, "auto_advance": "false",
            "pending_invoice_items_behavior": "exclude", "discounts": "", "description": text, "metadata[verfy_timesheet]": ref}, key=f"{ref}:{self._tries}:invoice")
        return self._finish(self._one(v, ref), ref, due)

    def _finish(self, v: dict, ref: str, due: Money) -> dict:
        """From a draft to an open invoice. A line is added once: Stripe keeps the key a day, and a draft that already has a
        line is not given another."""
        if not (v.get("lines") or {}).get("data"):
            self._call("POST", "/v1/invoiceitems", {"customer": self.customer, "invoice": v["id"], "amount": due.to_stripe(), "currency": due.currency,
                                                    "description": v.get("description") or ref}, key=f"{ref}:{self._tries}:line")
            v, _ = self._call("GET", f"/v1/invoices/{v['id']}")
        self._same(self._one(v, ref), due)
        v, _ = self._call("POST", f"/v1/invoices/{v['id']}/finalize", {"auto_advance": "false"}, key=f"{ref}:{self._tries}:finalize")
        return self._made(self._one(v, ref), due)

    def send(self, invoice: str, to: str | None) -> None:
        self._call("POST", f"/v1/invoices/{invoice}/send", {})

    def payment(self, invoice: str) -> str | None:
        """The payment behind a paid invoice. One marked as paid by hand has none."""
        page, _ = self._call("GET", "/v1/invoice_payments", {"invoice": invoice, "status": "paid", "limit": 100})
        data = page.get("data") if isinstance(page, dict) else None
        if not isinstance(data, list):
            raise ProviderUnknown("Stripe's list of payments could not be read")
        ids = [p.get("payment_intent") or p.get("charge") for x in data if isinstance(x, dict) and isinstance(p := x.get("payment"), dict)]
        if len(ids) > 1:
            raise ProviderRefused(f"the invoice was paid in {len(ids)} parts; a person looks at it in Stripe")
        return ids[0] if ids else None


def paid(client: PaymeInvoices | StripeInvoices, auth_env: str, invoice: str, due: Money, *, transport: Any = None, opener: Any = None) -> dict:
    """``{"paid": bool, "said": str}``: whether the money is there now, asked of the payment system itself."""
    from . import outcome
    if isinstance(client, PaymeInvoices):
        row = outcome.payme_row(invoice, auth_env=auth_env, test=client.test, opener=opener)
    else:
        ref = client.payment(invoice)
        row = outcome.stripe_row(ref, auth_env=auth_env, transport=transport) if ref else {"problem": "no payment stands behind this invoice yet"}
    if row.get("problem"):
        return {"paid": False, "said": row["problem"]}
    if row["status"] != "paid":
        return {"paid": False, "said": {"waiting": "not paid yet", "returned": "it was paid, and the money went back"}.get(row["status"], row["status"])}
    if Money.major(row["amount"], row["currency"]) != due or row.get("returned"):
        return {"paid": False, "said": f"{row['amount']} {row['currency']} came{', and ' + row['returned'] + ' went back' if row.get('returned') else ''}; the timesheet says {due}"}
    return {"paid": True, "said": f"paid on {row['at'][:10]}"}


def fresh(started: str, now: datetime | None = None) -> bool:
    """Whether a request that never got its answer may still be on its way."""
    t = datetime.fromisoformat(started)
    return ((now or datetime.now(timezone.utc)) - t).total_seconds() < 120
