# `verfy.claim/1` and the attribution rules (`verfy.attribution/1`)

A claim is one signed file with what an insurer or an arbitrator needs about one disputed action: the dispute record,
the ledger's check, the passkey approvals, whether the tool matched its lock, the attribution rule's answer and, when
there is one, an arbitrator's verdict. `verfy claim build DISPUTE.json` writes it; `verfy claim verify` checks all of it
again, offline. Nothing is sent anywhere.

## Fields

| Field | Meaning |
| --- | --- |
| `v` | `verfy.claim/1` |
| `id` | `clm_` and 16 hex characters |
| `created_at` | RFC 3339, UTC |
| `dispute` | The whole dispute record (`verfy dispute open`), which holds the disputed receipt |
| `dispute_sha256` | `sha256:` of the canonical JSON of `dispute` |
| `ledger` | `{ok, count, head, receipt_in_ledger}`: the ledger check when the claim was built |
| `passkeys` | `{checked, problems}`: the passkey proofs in the disputed receipt ([approval.md](approval.md)) |
| `tool` | `{checked: false}` without a lock; else `{checked, locked, pin, seen, changed}` from `verfy.lock` |
| `attribution` | The rule's answer: `{v, rule, party, why}`, plus `open` when something could not be checked |
| `verdict` | An arbitrator's `verfy.verdict/1` from Verfy Cloud, or `null` |
| `note` | Fixed text: evidence for people who decide |
| `kid`, `public` | The signing key's id and its 32-byte Ed25519 public key, base64url |
| `sig` | Ed25519 over the canonical JSON of every other field |

Claims built with 0.33.0 carry `liability` (with `v` `verfy.liability/1`) where newer ones carry `attribution`. A
verifier accepts either; the rules are the same.

## Checking a claim

1. `v` is `verfy.claim/1`; `kid` is the id of `public`; `sig` verifies.
2. The dispute record checks out with the same key, and `dispute_sha256` matches it.
3. The passkey proofs in the disputed receipt check out.
4. A `verdict`, when present, is `verfy.verdict/1`, names this `dispute_sha256`, and its `sha256` is the hash of the
   rest of it.
5. The rule and party in `attribution` are what the rules below give for the dispute's finding, the passkey check and
   `tool.changed`. A valid signature over a different party is still a failure.

## The rules

The dispute record's fixed-rule finding comes first; the first rule that applies is used.

| Rule | When | Party |
| --- | --- | --- |
| R1 | finding `blocked` | `nobody` |
| R2 | finding `chain_broken` | `agent_operator` |
| R3 | finding `emergency_access` | `agent_operator` |
| R4 | finding `observe_mode` | `agent_operator` |
| R5 | finding `person_approved` and at least one passkey proof checked, with no problem | `approver` |
| R6 | finding `person_approved` otherwise | `agent_operator` |
| R7 | finding `asked_not_approved` | `agent_operator` |
| R8 | any other finding, and `tool.changed` is true | `tool_author` |
| R9 | any other finding | `agent_operator` |

When the finding is `policy_allowed` and no lock was given, R8 could not be checked and the answer carries `open`. The wording of each rule, the parties and
what the rules leave open are in [../ATTRIBUTION_RULES.md](../ATTRIBUTION_RULES.md). Attribution says whose side an
action came from; it is not a finding of legal liability.
