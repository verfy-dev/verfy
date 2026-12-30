# Refund policy: `verfy.refund-policy/1`

The shop's rules about refunds, as data. With the order and the customer's request it says how much a refund could
rightly be. The shop signs it, and every measurement, loss record and guarantee names its hash, so nobody can say later
that other rules were meant.

```json
{"v": "verfy.refund-policy/1", "window_days": 30, "needs_return": true, "shipping": "fault_only",
 "restocking_bps": 0, "goodwill_max": 500, "currency": "usd"}
```

| Field | Meaning |
| --- | --- |
| `v` | `verfy.refund-policy/1` |
| `window_days` | how many days after delivery a customer who changed their mind may ask, 0 to 3650. Whole days by the calendar in UTC |
| `needs_return` | whether the goods must have arrived back when the customer changed their mind |
| `shipping` | when the order's shipping is refunded: `never`; `always` (with the first refund); `full_return` (everything comes back); `fault_only` (everything comes back and the shop was at fault) |
| `restocking_bps` | optional: kept back from a change of mind, in hundredths of a percent (1000 is 10 %); rounding it either way is right |
| `goodwill_max` | optional: how much more than was due the agent may give without it being a mistake, in the currency's smallest unit; needs `currency` |
| `currency` | the currency of `goodwill_max`, three lowercase letters. In another currency there is no goodwill |
| `kid`, `public`, `sig` | optional: the shop's key id, its Ed25519 public key and its signature over the canonical JSON of every other field |

Any other field is an error. **The policy's hash** is `sha256:` of the canonical JSON without `kid`, `public` and `sig`: it
is of the rules, not of who signed them.

`verfy guarantee policy --new FILE` writes a starter, `verfy guarantee policy FILE --sign` signs it.

## What is due

A refund is right when it lies between `due_min` and `due_max`. Both are whole numbers of the currency's smallest unit.

1. **The units.** Only lines the customer's request names, no more units than were asked for, and none that an earlier
   refund on the same order was already for. Nothing left because it was refunded before: `duplicate`. No request, or
   lines nobody asked about: `no_request`.
2. **What they cost.** Each line's total after discounts, and its tax, shared over its units. When that does not divide,
   the range is one smallest unit wide: no refund is called wrong over a cent of rounding.
3. **The reason.** `fault` and `not_shipped`: due, whatever the window, without a restocking fee. `changed_mind`: due when
   it was asked in the window and, if the policy says so, the goods arrived back; if not, `out_of_window` or
   `not_returned`.
4. **Shipping**, as `shipping` says, once. For an order that was never shipped and is refunded whole, giving it back is
   always right.
5. **Goodwill** is added to `due_max`, never to `due_min`.
6. Never more than the customer paid, less what was refunded on this order before.

**What is not known never counts against the agent.** An unknown delivery date, an unknown arrival of the goods or an
unknown reason gives the wider range, and the finding carries `maybe`: the mistake it would be if a person finds that it
went the other way. A person decides; no rule and no model guesses.

`max(0, paid - due_max)` is the loss. `max(0, due_min - paid)` is what the customer should still get; it is counted
apart and never set off against losses.

## The facts it is compared with

Amounts are whole numbers in the currency's smallest unit; times are RFC 3339.

- **Order**: `id`, `currency`, `paid`, `shipping` (what was paid for shipping, tax included), `created`, `delivered` (or
  `null`), `shipped`, and `lines`: `{line id: {"qty", "total", "tax"}}` for all units after discounts, or `{"qty",
  "unit", "tax"}` for one.
- **Request**: `id`, `order`, `lines` (`[{"id", "qty"}]`), `reason` (`changed_mind`, `fault`, `not_shipped`,
  `unknown`), `asked`, `received` (`true`, `false` or `null`: did the goods arrive back).
- **Refund**: what the payment system says: `id`, `amount`, `currency`, `status`, `created`, the receipt it names, the
  lines, and the hash of the answer it was read from.

Shopify has all of these; Stripe knows only the refund, so the orders come from the shop's own system:

```json
{"A-1042": {"charge": "ch_1", "currency": "usd", "paid": 6000, "shipping": 0, "shipped": true,
            "created": "2026-12-01T00:00:00Z", "delivered": "2026-12-03T00:00:00Z",
            "lines": {"sku-7": {"qty": 2, "total": 6000, "tax": 0}},
            "requests": [{"id": "r-1", "lines": [{"id": "sku-7", "qty": 1}], "reason": "fault",
                          "asked": "2026-12-10T00:00:00Z", "received": true}]}}
```

No name, address, email or card number has a field here. `verfy reconcile` reads the payment system with your key on
your computer, replaces every id with a number of its own (`o1`, `l1`, `r1`), and only then asks Verfy Cloud, which works
the amounts out, keeps counts and sums, and gives the rest back.
