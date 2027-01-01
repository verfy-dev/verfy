# How these formats fit the Agentic Risk Standard

The Agentic Risk Standard (ARS) is described in *Quantifying Trust: Financial Risk Management for Trustworthy AI Agents*
([arXiv:2604.03976](https://arxiv.org/abs/2604.03976), April 2026). It is a job-level state machine for settling work that
agents do: escrow for the fee, and for jobs that move money an optional track in which an underwriter prices the risk and
pays the user when the job fails. It leaves open how a loss is worked out and how a risk is priced, "since these depend on
the application domain".

Verfy fills that gap for one domain, payments whose right amount can be worked out from records: it measures how often an
agent is wrong and by how much, and applies fixed rules to a claim. It is no escrow, holds no collateral and moves no
money. The authors of ARS have not reviewed this page, and Verfy has not been run together with an ARS implementation.

| In ARS | Here |
| --- | --- |
| the agreement both sides sign, named by `agreement_hash` | a guarantee names the refund policy by `policy_sha256`, and a certificate names the guarantee by `terms_sha256` |
| the underwriter, who approves or rejects, and sets premium and collateral (`UWDecision`) | the coverage key answers per payment: covered, or not and why. The company that made the promise carries the risk itself (`pays: "issuer"`); no premium or collateral is set here |
| what an underwriter needs to set a premium: how likely a failure is and how much it costs | `verfy history`: the error rate with its 95 % upper bound, the losses, and the lowest price that carries a limit, which anyone can work out again |
| the execution evidence the business agent submits | the receipt before the payment and the one after it, in the public log within 10 minutes |
| the evaluator's `EvaluateOutcome` | the reconciliation: the payment system's record and the order next to the policy. Fixed rules, no model |
| a claim after a covered failure, and the payout | the loss record and rules G1 to G10; the company pays within five working days |
| a human who accepts the risk when there is no coverage | the payment is not sent, or a person approves it without a certificate |

An ARS underwriter could take a `verfy.loss/1` as the evidence of a failure and a Verfy history as the input of its
pricing model without trusting Verfy: both can be checked without it.
