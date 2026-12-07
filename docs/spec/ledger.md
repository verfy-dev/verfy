# Revocation and the mandate ledger

A task mandate ([passport.md](passport.md)) is signed once and then used on many machines. This page covers how it
is withdrawn everywhere at once, how its budget is shared and counted, and how a passport is withdrawn in public.

## `verfy.mandaterevoke/1`: the owner's list of withdrawn mandates

```json
{
  "v": "verfy.mandaterevoke/1",
  "owner_kid": "atl_418a9944d54ceb73",
  "owner_public": "hm73clCVEyqz-vaSL3BYcJsnRyqd6mOUFIbYH1jFEcQ",
  "revoked": [{"id": "mnd_00000000000000aa", "at": "2026-12-07T17:37:21Z", "reason": "done"}],
  "sig": "<base64url Ed25519 signature over the canonical JSON of the other fields>"
}
```

Each new list holds every id of the one before it. A reader honours an id only when the list is signed by the
mandate's owner (`mandate.owner` in its terms). `verfy mandate revoke ID` writes it; on an enrolled machine it also
sends it to Verfy Cloud.

## Verfy Cloud endpoints (device token)

| Endpoint | Body | Answer |
| --- | --- | --- |
| `POST /api/v1/mandates/revoke` | `{"list": <verfy.mandaterevoke/1>}` | `{"added": n}`; the list's key must be an enrolled device of the organization |
| `POST /api/v1/mandates/status` | `{"ids": ["mnd_…", …]}` (at most 50) | `{"revoked": [ids withdrawn in this organization]}` |
| `POST /api/v1/mandates/spend` | `{"mandate", "amount", "key"?, "currency"?, "merchant"?}` | `{"allowed", "spent", "budget", "reason"?, "replayed"?}` |
| `POST /api/v1/mandates/payments` | `{"mandate_id": "mnd_…"}` | `{"mandate", "budget", "spent", "currency", "payments": [...]}` |

A `Recorder` with `budget="cloud"` asks `status` before each action (an answer is kept 15 seconds) and `spend` before
each payment. Verfy Cloud that cannot be asked counts as a refusal.

## The ledger (CLI 0.54.0)

One budget per mandate is shared by every device of the organization; payments are counted one after another under a
row lock, so 100 agents on 100 machines cannot together spend past it. Each payment is one row:

- **Idempotency.** `key` (8 to 128 of `A-Za-z0-9_.:-`) names the payment. The same key again gets the first answer,
  with `"replayed": true`, and is not counted twice; the same key with another amount, currency or merchant is
  refused. The Recorder sends the payment's own `idempotency_key` argument when it has one, else a new key per call,
  so a network retry is never counted twice.
- **Currency.** A mandate whose terms name a currency refuses a payment in another one; a payment that names none is
  taken to be in the mandate's.
- **Merchants.** A mandate whose terms list `merchants` refuses a payment to anyone else (compared without case). The
  merchant is read from the payment's `merchant`, `payee`, `vendor`, `recipient` or `to` argument.
- **Revoked or ended** mandates refuse every payment.
- **Reconciliation.** `payments` lists every row, allowed or refused, with its key, amount, currency, merchant, reason
  and the total after it; `verfy mandate payments ID` prints it.

The same merchant and currency checks run on the machine first (VFY-DLG-004), so a payment outside them is refused
without Verfy Cloud too.

## Passport revocation lists

An issuer withdraws passports with a `VerfyPassportRevocationList` credential signed with its own key
([passport.md](passport.md)). `verfy passport revoke` publishes it from an enrolled machine
(`POST /api/v1/passports/revocations`); anyone reads the newest list, and every id that issuer ever withdrew, at
`GET /api/v1/passports/revocations/{issuer did:key}`. An id once withdrawn stays withdrawn. `verfy passport verify
--online` checks against it, and Verfy Exchange marks a listing whose passport is on it.
