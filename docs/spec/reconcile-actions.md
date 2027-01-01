# Payments other than refunds

Refunds are the first kind of payment `verfy reconcile` can judge. Every other kind adds three things and nothing else:
**where the truth is**, **how much was due**, and **its own kinds of mistake**. Receipts, histories and loss amounts work
the same. The truth is never what the agent says.

These can be measured. Certificates, guarantees and claims are for refunds only so far.

`verfy reconcile supplier_invoice | purchase | payout FILE` reads a JSON list of payments. Amounts are whole numbers in
the currency's smallest unit. Ids and names are replaced with numbers before anything leaves your computer.

## `supplier_invoice`: three documents that must agree

The truth: the purchase order and the warehouse's record of what arrived.

```json
[{"id": "INV-1", "paid": 5000, "facts": {
  "order":    {"currency": "usd", "lines": {"sku-1": {"qty": 10, "unit": 500}}},
  "received": {"sku-1": 9},
  "invoice":  {"currency": "usd", "lines": {"sku-1": {"qty": 10, "unit": 500}}, "tax": 0, "shipping": 0},
  "invoiced_before": {}, "extras_max": 0}}]
```

Due: for each line on the invoice, the units that were billed, ordered and received, less the units earlier invoices were
paid for, at the lower of the ordered and the billed price; plus tax and shipping up to `extras_max`. Here 45.00 of
50.00 was due. Mistakes: `over_payment`, `duplicate`, `no_order`, `not_received`, `price_differs`.

## `purchase`: something an agent bought for a person

The truth: the mandate the person signed (`verfy mandate check` checks an AP2 mandate's signatures) and the merchant's
signed cart.

```json
[{"id": "p-1", "paid": 4000, "facts": {
  "mandate": {"merchants": ["Book Shop"], "items": null, "currency": "usd", "max_total": 5000,
              "expires": "2027-02-01T00:00:00Z", "spent_before": 0},
  "cart":    {"merchant": "Book Shop", "items": ["cookbook"], "currency": "usd", "total": 4000, "at": "2027-01-04T10:00:00Z"}}}]
```

Due: the cart's total, while the merchant, the items, the currency and the time are inside the mandate and the budget
that is left covers it. `items` `null` means any. Mistakes: `over_budget`, `wrong_merchant`, `wrong_item`,
`after_expiry`, `another_currency`.

## `payout`: pay, commission, a contract claim

The truth: the signed contract, and the bases somebody other than the agent counted (the ledger, the CRM).

```json
[{"id": "may-7", "paid": 210000, "facts": {
  "contract": {"currency": "usd", "fixed": 200000, "rates": [{"base": "sales", "bps": 500}], "cap": null,
               "from": "2026-01-01", "until": "2027-12-31"},
  "bases": {"sales": 200000}, "period": "2027-01", "paid_before": 0, "currency": "usd"}}]
```

Due: the fixed part plus each rate (in hundredths of a percent) over its base, up to `cap`, less what was already paid
for the period; one smallest unit of rounding is allowed for each rate. Mistakes: `over_payment`, `duplicate`,
`no_contract`, `outside_term`, `another_currency`.

## What is not here

Actions of machines in the physical world, and harm that cannot be counted in money (medical or legal advice). There is
no record that says what was due.
