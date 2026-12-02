# verfy.receipt/1 and the AER-1 outcomes

AER-1 (draft-zambo-aer1, revision 26) is a draft standard for agent execution receipts. A checker that follows it
gives each receipt one of five outcomes: **verified**, **verification failed**, **rejected: unresolvable record**,
**not checked** and **absent**. Absent is a result, not a failure by default. This page maps what `verfy verify`
reports onto those five, and records what happened when the record-level cases of AER-1's public conformance corpus
(kit 1.6.1, 143 vectors, 146 checks, `https://zambo.dev/aer1/corpus.json`) were tried on Verfy's checker. It was
promised in the MCP discussion #3215.

## Two claims, scored apart

A Verfy ledger makes two claims. The chain says these receipts were signed by this key, in this order, with nothing
removed. An approval inside a receipt says a person approved that call, and with a passkey, which arguments they
approved. Since 0.40.0 `verfy verify` scores them separately, so a sound chain with a bad approval in it, or an approval
made without a passkey, is visible as such.

| AER-1 outcome | The chain (`chain.outcome`) | A team approval (`approvals.outcomes`) |
| --- | --- | --- |
| verified | every signature, every link and the form of every record check out | every passkey proof in it verifies: the signature, the challenge bound to the approval id, the arguments hash and the decision, the origin, presence and user verification |
| verification failed | a signature does not check, a link is broken or a number is missing | a proof's signature or binding does not check |
| rejected: unresolvable record | a record is signed but is not a valid `verfy.receipt/1` record (below) | a proof cannot be read |
| not checked | (not used: `verfy verify` always has the key) | a proof with a key type this checker does not know |
| absent | the ledger holds no receipts | a person approved without a passkey (Slack, Telegram, the dashboard) |

`verfy verify` exits 1 on verification failed and on rejected, for either claim. With `--require-passkey`, an approval
without a passkey fails too. `--json` gives both outcomes and every approval.

## What the corpus found

Most AER-1 vectors test AER-1's own fields, so they cannot run unchanged on a Verfy receipt. Its record-level invalid
cases can: each was made on a real `verfy.receipt/1` receipt and signed again with the right key, so only the checker's
reading of the record could catch it. Before 0.40.0, Verfy's checker accepted all of these:

| Corpus case (file in `base/test-vectors/invalid/`) | Before 0.40.0 | Since 0.40.0 |
| --- | --- | --- |
| impossible date, Feb 29 in a non-leap year (`impossible-date`, `feb29-non-leap`) | accepted | rejected: unresolvable record |
| leap second (`leap-second-created-at`) | accepted | rejected |
| lowercase `t` and `z`, no time zone (`lowercase-timestamp`, `timestamp-no-timezone`) | accepted | rejected |
| uppercase id, id with a trailing newline (`uppercase-id`, `id-trailing-newline`) | accepted | rejected |
| hash in a bad format (`hash-bad-format`) | accepted | rejected |
| a duplicate member name (`duplicate-member-name`) | read, last value won | refused when reading |
| a string that is not text (`non-utf8-bytes`; here a lone surrogate) | read | refused when reading |
| a version that is not the format's (`version-downgrade`) | refused as a bad signature | also named as the wrong version |

Also found: `NaN` and `Infinity` were read as numbers, and `seq: true` passed where 1 was expected (Python counts
`True` as 1). Both are refused now. Every one of the 5,656 receipts on the machine that ran this, most of them written by
an old 0.2.0 hook, is still accepted.

The form rules come from the field table in [receipt.md](receipt.md): `id` is `rcpt_` and 1 to 64 letters or digits;
`seq` a whole number; `prev` null or a `sha256:` hash; `issued_at` a real RFC 3339 time with `T` and a time zone;
`agent`, `session`, `action.server` and `action.tool` text of at most 200 UTF-16 units; `action.kind` one lowercase
word; `action.args_sha256` a `sha256:` hash; `decision.verdict` allow, ask or deny; `outcome.status` one of ok, error,
blocked, declined, pending, asked. The fields a writer passes in (`decision.policy_sha256`, `outcome.result_sha256`,
`tool_sha256`) must be text, so ledgers written through `Ledger.append` with other values keep checking.

## Where the two formats differ

- **The result hash.** AER-1's `output_hash` is a plain SHA-256 of the saved result, so anyone holding the result can
  recompute it. Verfy's `outcome.result_sha256` and `action.args_sha256` are salted with a secret that never leaves the
  machine, because receipts go to a server and a plain hash of a short value can be guessed. A stranger checks a Verfy
  receipt's signature and chain, not its hashes, unless the owner discloses one argument with its salt
  (`verfy disclose`).
- **The passkey check offline** is therefore signature-only: the proof is checked against the `args_sha256` written in
  the receipt, and the salt does not travel with it.
- **Signatures.** AER-1 defines no signature scheme; every Verfy receipt is signed with Ed25519 over its canonical
  JSON, and the id is inside what is signed.
- **Anchors and Merkle proofs** (`anchor-vectors`, `merkle-vectors`) have their Verfy counterpart in the transparency
  log (`verfy log`, C2SP checkpoints), not in the receipt.
- The libraries in `verifiers/` (Go, Rust, JavaScript, Python) check signatures and the chain; the record form above is
  checked by `verfy verify`.
