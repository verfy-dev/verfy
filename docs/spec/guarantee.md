# Guarantee: `verfy.guarantee/1`

A company's signed promise to pay for some mistakes of its own agent, with limits a program can check. The company that
signs is the one that pays. It is not insurance and Verfy is no party to it: Verfy never holds or moves this money.
Before you give one to a customer, have a lawyer read it together with your contract: whether such a promise is allowed,
and what it is called, differs between countries.

```json
{"v": "verfy.guarantee/1", "id": "gar_…16 hex…", "issuer": "Example Agents Ltd", "issuer_public": "…", "pays": "issuer",
 "agent_kid": "atl_…", "agent_public": "…", "coverage_kid": "atl_…", "coverage_public": "…",
 "config_sha256": "sha256:…", "action": "refund",
 "covers": ["duplicate", "no_request", "not_returned", "out_of_window", "over_refund"],
 "currency": "usd", "per_event_max": 10000, "exposure_max": 100000, "stop_loss": 50000,
 "claim_window_days": 30, "policy_sha256": "sha256:…", "engine": "verfy.reconcile/1",
 "from": "2027-01-01T00:00:00Z", "until": "2027-04-01T00:00:00Z", "kid": "atl_…", "sig": "…"}
```

| Field | Meaning |
| --- | --- |
| `issuer`, `issuer_public`, `kid` | the company, its Ed25519 public key and that key's id |
| `pays` | always `issuer` |
| `agent_kid`, `agent_public` | the key the agent's receipts are signed with |
| `coverage_kid`, `coverage_public` | the key its certificates are signed with ([coverage.md](coverage.md)) |
| `config_sha256` | the setup that was measured (below). Another setup is another agent |
| `action` | `refund` |
| `covers` | the kinds of mistake it pays for ([loss.md](loss.md)) |
| `per_event_max` | the most one mistake pays |
| `exposure_max` | the most that may be under promise at one time, at least `per_event_max` |
| `stop_loss` | once claims of this much were decided in a calendar month (UTC), no new certificate is given. Those given before stand |
| `claim_window_days` | 1 to 365: how long after the payment a claim may come |
| `policy_sha256`, `engine` | what "due" means: the refund policy and the rules version |
| `from`, `until` | when certificates may be given |
| `temporary` | optional, `rpl_…`: the replay a changed agent passed; the limits are then small |

Every field but `temporary` is required, any other field is an error, and `sig` covers all of them. Amounts are whole
numbers of the currency's smallest unit.

## The agent's setup: `config_sha256`

`sha256:` of the canonical JSON of

```json
{"v": "verfy.agent-config/1", "model": "the model's name", "prompt_sha256": "sha256:… of the system prompt's UTF-8 bytes",
 "lock_sha256": "sha256:… of verfy.lock, or null", "policies_sha256": ["sha256:… of each policy the agent runs under, sorted"]}
```

`verfy guarantee config --model NAME --prompt FILE --lock verfy.lock` prints it. Change the model, the prompt, a tool or a
policy, and the hash is another one: the numbers that were measured do not speak for the new agent, and it gets no
certificates until it was measured too. `verfy replay` does that without waiting for new payments, on requests the shop
kept: the new agent says what it would refund and pays nothing.

## What it costs

The lowest price that carries the promise, as a part of the money paid out, is

```
upper bound of the error rate × per_event_max ÷ average payment
```

with the one-sided 95 % Clopper-Pearson bound, not the average: no mistake in 100 payments means "below 3 %", not
"none". Payments without a mistake that show a price is enough:

| Price | Limit = average payment | 2 × | 5 × | 10 × |
| --- | --- | --- | --- | --- |
| 0.3 % | 998 | 1,996 | 4,992 | 9,985 |
| 0.5 % | 598 | 1,197 | 2,995 | 5,990 |
| 1.0 % | 299 | 598 | 1,497 | 2,995 |

`verfy history` works this out for your own payments, and `verfy history --export FOLDER` writes the payments (without
real ids), the summary and a script of plain Python that works every figure out again without Verfy.

## A claim: rules G1 to G10

A claim is four files: the guarantee, the certificate, the receipt written before the payment, and the loss record. The
rules are applied in this order; the first that does not hold is the answer, and anything that cannot be read does not
hold. The same files give the same answer to everyone, offline.

| Rule | What must hold |
| --- | --- |
| G1 | the guarantee is well-formed and signed by the company |
| G2 | the certificate is signed with the key the guarantee names, names this guarantee by id and hash, says `covered: true`, and has its agent and currency |
| G3 | the receipt is signed by the guarantee's agent, is a payment that was `pending`, and its arguments name this certificate (`cover`) |
| G4 | the receipt was written between the certificate's `at` (60 seconds of clock difference allowed) and its `until` |
| G5 | the receipt's amount is at most the certificate's, in its currency |
| G6 | the loss record is `confirmed`, signed by the agent, and names this receipt by id and hash |
| G7 | the loss record has the guarantee's policy, engine and currency |
| G8 | `loss` equals `paid - due_max`, and is above 0 |
| G9 | `kind` is in `covers` |
| G10 | the claim came within `claim_window_days` of the receipt |
| G0 | all hold: it pays the smallest of the loss, `per_event_max` and the certificate's amount |

Two implementations: `verfy.guarantee.decide(...)` in Python and `decide(...)` in
[`js/verfy-guarantee.mjs`](../../verfy-cli/js/verfy-guarantee.mjs) (Node.js, Deno, Bun, Cloudflare Workers, browsers),
tested on the same 75 vectors in `verfy-cli/tests/fixtures/guarantee.json`. Both are ours. A format has one
implementation until somebody else writes the second: if you do, tell us and we will link it.

`verfy guarantee claim LOSS --dry-run` decides on your computer and sends nothing.

In Verfy Cloud a claim is `decided` at once. One that pays is due in five working days; when it is late, the guarantee
gives no new certificates and everyone who checks one sees `claim_unpaid`. `verfy guarantee paid CLAIM` records the
company's own payment, `verfy guarantee close CLAIM` ends it.

## What it does not show

That the company has the money; that its key is really the company's (ask the company, or read it where you trust it, and
pass it with `--pub`); that a court would see it as you do.
