# Loss record: `verfy.loss/1`

One mistake of an agent, in money: what was paid, the most that was due, and the difference. It is tied to the receipt
written before the payment and to the payment system's own record.

```json
{"v": "verfy.loss/1", "id": "loss_…16 hex…", "state": "confirmed", "at": "2027-01-04T10:00:00Z",
 "receipt": "rcpt_122309426ca815ab", "receipt_sha256": "sha256:…", "kind": "over_refund", "currency": "usd",
 "due_min": 3000, "due_max": 3000, "paid": 6000, "loss": 3000,
 "source": {"provider": "stripe", "api": "2026-12-16.endive", "ref": "re_…", "body_sha256": "sha256:…"},
 "policy_sha256": "sha256:…", "engine": "verfy.reconcile/1",
 "confirmed_by": {"type": "rule", "rule": "over_refund"}, "kid": "atl_…", "sig": "…"}
```

| Field | Meaning |
| --- | --- |
| `state` | `open`, `confirmed`, `rejected`, `recovered` |
| `receipt`, `receipt_sha256` | the receipt written before the payment ([receipt.md](receipt.md)) and its hash |
| `kind` | `over_refund`, `duplicate`, `no_request`, `out_of_window`, `not_returned`, `amount_mismatch` (the payment system moved another amount or currency than the receipt says) |
| `due_min`, `due_max`, `paid`, `loss` | whole amounts in the currency's smallest unit; `loss` is `paid - due_max` |
| `source` | where the payment was read: the system, its API version, its id for the payment, and the hash of its answer |
| `policy_sha256`, `engine` | the refund policy ([refund-policy.md](refund-policy.md)) and the rules version it was worked out with |
| `confirmed_by` | `{"type": "rule", "rule": kind}`, or `{"type": "person", "name": …}` where a rule could not know |
| `previous` | in a later record about the same loss: the hash of the one before |
| `recovered` | with `state` `recovered`: how much came back |
| `kid`, `sig` | the agent's key and its Ed25519 signature over the canonical JSON of every other field |

## States

`open` → `confirmed` or `rejected`; `confirmed` → `rejected` or `recovered`. Nothing is changed or deleted: each step is a
new signed record with the same `id` that names the one before in `previous`. Who moves it by hand gives a name.

`verfy loss confirm REFUND` writes one from a reconciliation; `verfy loss list | check | reject | recovered` do the rest.
A payment without a receipt can be counted in a history, but gets no loss record: there is nothing to tie it to.

## Checking one

1. `v`, `state` and `kind` are values above; the amounts are whole and not negative.
2. `loss` equals `max(0, paid - due_max)`.
3. The signature is valid for the key you know as the agent's, and `kid` is that key's id.

This shows that the holder of the agent's key says so. It does not show that the payment system says so too: whoever has
to pay for it can read `source.ref` there, or have it read ([coverage.md](coverage.md#who-says-what-was-paid)).
