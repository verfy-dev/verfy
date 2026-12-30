# Coverage certificate: `verfy.coverage/1`

"Yes, this one payment is covered", signed, for 15 minutes. An agent asks for it before it pays, as a card terminal asks
before it takes a card, and a shop checks it before it lets the agent refund.

```json
{"v": "verfy.coverage/1", "id": "cov_…16 hex…", "agent_kid": "atl_…", "action": "refund", "amount": 4999, "currency": "usd",
 "covered": true, "why": null, "terms": "gar_…", "terms_sha256": "sha256:…",
 "at": "2027-01-04T10:00:00Z", "until": "2027-01-04T10:15:00Z", "kid": "atl_…", "sig": "…"}
```

`terms` and `terms_sha256` are the guarantee's id and the hash of its canonical JSON ([guarantee.md](guarantee.md)); `kid`
is the key the guarantee names as `coverage_kid`; `sig` is Ed25519 over the canonical JSON of every other field.

(`verfy coverage --matrix --json` also writes a file with `"v": "verfy.coverage/1"`: a list of what Verfy sees in each
agent. It has `agents` and no `id`, and is never signed. A certificate is a file with `id` `cov_…`.)

## Asking

`POST /api/v1/coverage` with a device token:

```json
{"agent_kid": "atl_…", "amount": 4999, "currency": "usd", "config_sha256": "sha256:…", "request_id": "one per payment"}
```

The answer is `{"certificate": …, "terms": …}`. A "no" is a signed certificate too, with `covered: false` and `why`:

| `why` | Meaning |
| --- | --- |
| `terms_not_valid` | there is no guarantee that can be read |
| `another_agent` | the guarantee is for another key |
| `agent_changed` | the setup is not the one that was measured |
| `not_in_force` | before `from`, after `until`, or withdrawn |
| `another_currency` | |
| `over_event_limit` | more than `per_event_max` |
| `stop_loss_reached` | this month's claims reached `stop_loss` |
| `exposure_full` | the promises still open reached `exposure_max` |
| `claim_unpaid` | the company owes a claim that was due |
| `not_witnessed` | the receipt of a covered payment came too late (below) |

A "yes" takes the amount out of `exposure_max` at once. The same `request_id` gets the same answer and is counted once.
The certificate then becomes one of:

- **used** (`POST /api/v1/coverage/{id}/used`): the payment was made. It stays under promise until the claim window is over.
- **released** (`…/released`): no payment was made, and the amount is free again.
- **lapsed**: 15 minutes went by and nobody said anything.

**A yes is never taken back.** What was checked when it was given (dates, setup, limits) is not asked again when a claim
comes.

`Recorder.pay(cover=Coverage(config=…))` does all of this: it asks, keeps the certificate on disk, writes the receipt that
names it, pays, and reports back. No answer means not covered, and nothing is sent.

## Checking one that you were shown

Offline: the guarantee is valid ([guarantee.md](guarantee.md), G1), the certificate is signed with the key it names, has
its hash, says `covered: true`, is in force now, and has at least this amount in this currency for this agent.

Whether it was used, given back or stopped since then only Verfy Cloud knows: `POST /api/v1/coverage/check` with
`{"certificate": …}`, no account needed, answers `{"id", "covered", "why"}`. **No clear yes within 300 ms, all of it
together, means not covered.** So does a server that does not answer.

```python
from verfy.guarantee import check_coverage
check_coverage(certificate, terms, amount=4999, currency="usd", agent_kid=kid)   # {"covered": True, "why": None}
```

```js
import { checkCoverage } from "./verfy-guarantee.mjs";
const { covered, why } = await checkCoverage({ certificate, terms, amount: 4999, currency: "usd", agentKid });
```

`verfy cover check FILE --amount 49.99 --currency usd` does the same in a terminal. The keys are at
`https://verfy.dev/.well-known/verfy-keys.json`. A certificate has a page at `https://verfy.dev/coverage/{id}` that says
what is true at that moment. There is no badge or picture to copy: a picture stays green when the guarantee has ended.

## The outside witness

The agent's key lies with the company that pays, which could sign its ledger again from the start. So the receipt of a
covered payment has to reach Verfy Cloud, and through it the public log ([log.md](log.md)), within 10 minutes. When one
is late, the guarantee gives no new certificates until a person looked at it and said why. The CLI uploads it at once.

## Who says what was paid

While the company pays its own claims, it has no reason to invent one. When somebody else pays, such as an insurer, a
company and a shop could agree on a mistake that never was. For those claims Verfy Cloud can read the one refund at its
source itself: the shop's owner opens a link and gives permission to read, at Stripe (`read_only`) or Shopify
(`read_orders`); Verfy refuses when it was given more than that, signs what it saw, lists what differs from the claim,
and gives the permission back.

## In a SCITT statement

A guarantee, a certificate and a loss record can each be carried in a SCITT Signed Statement
([RFC 9943](https://www.rfc-editor.org/rfc/rfc9943)), so that any transparency service can register it:

| Part of the COSE_Sign1 | Value |
| --- | --- |
| protected, 1 (`alg`) | -8, EdDSA with Ed25519 |
| protected, 3 (content type) | `application/json` |
| protected, 4 (`kid`) | the key id of the one who makes the statement, as UTF-8 |
| protected, 15 (CWT claims) | 1 (`iss`): who makes it, 1 to 8192 characters; 2 (`sub`): `sha256:` of the document's canonical JSON |
| payload | the document's canonical JSON, with its own signature inside |

The one who makes the statement need not be the one who signed the document: a shop can register a certificate it was
shown. A reader checks both signatures, each with its own key, and that `sub` is the hash.

`verfy scitt export --document guarantee.json --out guarantee.cose`, `verfy scitt verify guarantee.cose --document
--signer KEY`. Verfy does not run a SCITT transparency service.
