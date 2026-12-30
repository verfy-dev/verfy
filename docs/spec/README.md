# Verfy formats: the Open Trust Protocol

These pages describe every format Verfy writes or checks, precisely enough to build a second implementation that
interoperates with this one. They are part of the MIT-licensed project: anyone may implement them.

Together they are a trust layer that sits on top of MCP and A2A, not in place of them. They answer, between
companies as well as inside one, six questions about an agent:

| Question | Formats |
| --- | --- |
| Who is this agent, and who answers for it? | Verfy Passport ([passport.md](passport.md)), passport revocation lists ([ledger.md](ledger.md)) |
| What may it do, and for how much? | Task mandates and hand-overs ([passport.md](passport.md)), action rules ([rules.md](rules.md)), the mandate ledger and revocation ([ledger.md](ledger.md)) |
| Is this message really from it? | `verfy.a2a/1` ([a2a.md](a2a.md)) |
| What did it do? | Receipts ([receipt.md](receipt.md)), passkey approvals ([approval.md](approval.md)), deals ([deal.md](deal.md)) |
| Who pays when it is wrong, and how much? | Refund policies ([refund-policy.md](refund-policy.md)), loss records ([loss.md](loss.md)), guarantees ([guarantee.md](guarantee.md)), coverage certificates ([coverage.md](coverage.md)) |
| Can a third party check that? | Witness statements ([witness.md](witness.md)), the transparency log ([log.md](log.md)), incidents ([incident.md](incident.md)), claims ([claim.md](claim.md)) |

What Verfy sees and stops for each agent, framework and runtime is published as data, not prose:
`verfy coverage --matrix --json` (`verfy.coverage/1`) and https://verfy.dev/coverage.

| Format | What it is | Page |
| --- | --- | --- |
| `verfy.receipt/1` | One signed, chained record of one action an agent took | [receipt.md](receipt.md) |
| Action rules | Limits checked before an action runs (`ask` or `deny`) | [rules.md](rules.md) |
| `verfy.witness/1` | A statement Verfy Cloud signs about receipts it holds | [witness.md](witness.md) |
| Transparency log | The append-only Merkle tree of every receipt Verfy Cloud accepted | [log.md](log.md) |
| `verfy.deal/1` | One action two agents both sign; payments tied to a mandate | [deal.md](deal.md) |
| `verfy.incident/1` | The evidence for a stretch of an agent's work, in one file | [incident.md](incident.md) |
| Rule feed | Rules Verfy publishes between releases, signed | [rule-feed.md](rule-feed.md) |
| `verfy.approval-proof/1` | A person's passkey approval of one action, inside its receipt | [approval.md](approval.md) |
| AER-1 outcomes | How `verfy verify` maps onto AER-1's five outcomes, and what its corpus found | [aer1-mapping.md](aer1-mapping.md) |
| `verfy.claim/1`, `verfy.attribution/1` | One signed file about a disputed action, and the rules for whose side it came from | [claim.md](claim.md) |
| Verfy Passport, task mandates | An agent's identity as a W3C Verifiable Credential (`eddsa-jcs-2022`); a task, budget and limits the owner signs for one agent key | [passport.md](passport.md) |
| `verfy.a2a/1` | A message from one agent key to another: signed, for one receiver, until a set time, once | [a2a.md](a2a.md) |
| `verfy.mandaterevoke/1`, the mandate ledger | Withdrawing mandates on every machine; one budget shared and counted once per payment, with merchants and currency; public passport revocation lists | [ledger.md](ledger.md) |
| `verfy.server-attestation/1`, `verfy-attest/1` | What an MCP server is, signed; the pin `verfy proxy --attest` holds it to | [server-attestation.md](server-attestation.md) |
| `verfy.refund-policy/1` | A shop's refund rules as data, and what is due under them | [refund-policy.md](refund-policy.md) |
| `verfy.loss/1` | One mistake in money: paid, due, and the difference | [loss.md](loss.md) |
| `verfy.guarantee/1`, `verfy.agent-config/1` | A company's promise to pay for its own agent's mistakes, with limits; the setup it was measured with; rules G1 to G10 for a claim | [guarantee.md](guarantee.md) |
| `verfy.coverage/1` (certificate) | "This payment is covered", for 15 minutes; how a shop checks it; SCITT statements | [coverage.md](coverage.md) |
| Payments other than refunds | Supplier invoices, purchases under a mandate, pay and commission: what is due for each | [reconcile-actions.md](reconcile-actions.md) |
| Agentic Risk Standard | How the four formats above fit it | [agentic-risk-standard.md](agentic-risk-standard.md) |
| `verfy.completeness/1` | Every tool call matched to its receipt, and the ledger checked against its earlier heads | [completeness.md](completeness.md) |
| `verfy-corpus/1` | Attacks and harmless calls in one open format, to run against any guard | [../BYPASS_CORPUS.md](../BYPASS_CORPUS.md) |

Four implementations check these formats, tested against each other on shared vectors:

- Python: the `verfy` package (`verfy-cli/src/verfy`).
- JavaScript: `verfy-cli/js/verfy-engine.mjs` (browsers and Node.js) and `verfy-cli/js/verfy-node.mjs` (a Node.js
  recorder). Verfy Cloud's server uses the same engine.
  Guarantees, certificates and loss records: `verfy-cli/js/verfy-guarantee.mjs`, with no dependencies.
- Go: `verifiers/go` (standard library only): receipts, ledgers and passkey approvals.
- Rust: `verifiers/rust` (crate `verfy-verify`): receipts, ledgers and passkey approvals.

The vectors are in `verfy-cli/tests/fixtures`: `canonical.json`, `receipts.json`, `witness.json`, `merkle.json`,
`passkey_proofs.json` (made with node:crypto), `ap2_jws.json` (AP2 mandate signatures), `guarantee.json` (75 cases of
guarantees, certificates and claims, right and wrong) and `history.json` (error histories, worked out by Verfy Cloud). A new implementation that
passes them interoperates with these four.

Verfy also speaks two outside formats: the OWASP Agent Control Standard as a Guardian ([../ACS.md](../ACS.md)), and
OCSF and OpenTelemetry logs for the ledger (`verfy export --format ocsf|otel`).

## Conventions

- **Canonical JSON** is the byte form everything is hashed and signed in: UTF-8, no whitespace, object keys sorted by
  their UTF-16 code units, strings escaped as `JSON.stringify` escapes them, numbers written as ECMAScript's
  `Number.prototype.toString` writes them. NaN, Infinity and integers outside ±(2^53 − 1) cannot be signed.
- **`sha256:<hex>`** is SHA-256 of the canonical JSON of a value, as 64 lowercase hex characters after the prefix.
- **base64url** is RFC 4648 section 5 without padding.
- **Ed25519** is RFC 8032 (pure Ed25519, no prehash). Keys are 32 bytes.
- Times are RFC 3339 in UTC with a `Z`.

A format's version string (`v`) changes only when a reader of the old version would misread the new one. Fields may
be added to a version; readers ignore fields they do not know, except that a signature always covers every field.
