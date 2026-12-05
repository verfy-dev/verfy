# Passports and task mandates (0.50.0)

## Verfy Passport

A passport is a [W3C Verifiable Credential 2.0](https://www.w3.org/TR/vc-data-model-2.0/) secured with a
[Data Integrity](https://www.w3.org/TR/vc-data-integrity/) proof using the `eddsa-jcs-2022` cryptosuite
([vc-di-eddsa](https://www.w3.org/TR/vc-di-eddsa/), W3C Recommendation, May 2025). Any implementation of that suite
checks it; nothing below is Verfy-only except the names of the subject's fields.

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2"],
  "id": "urn:uuid:…",
  "type": ["VerifiableCredential", "VerfyAgentPassport"],
  "issuer": "did:key:z6Mk… (the owner's key)",
  "validFrom": "2026-12-05T18:00:00Z",
  "validUntil": "2027-03-05T18:00:00Z",
  "credentialSubject": {
    "id": "did:key:z6Mk… (the agent's key)",
    "name": "ops-agent",
    "owner": {"id": "did:key:z6Mk…", "name": "Ops team", "organization": "…"},
    "model": "…", "framework": "…",
    "capabilities": {"tools": ["db/*"], "kinds": ["sql"]},
    "attestations": [
      {"type": "verfy-version", "value": "0.50.0"},
      {"type": "policy", "sha256": "sha256:…"},
      {"type": "registry", "state": "approved"},
      {"type": "benchmark", "name": "Verfy Agent Security Benchmark", "data_version": "2", "held_out_first_run": "68 of 81 attacks stopped"},
      {"type": "tool-lock", "sha256": "sha256:…"}
    ],
    "agentCertificate": "the serial of its verfy.agentcert/1"
  },
  "proof": {
    "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "…",
    "verificationMethod": "did:key:z6Mk…#z6Mk…", "proofPurpose": "assertionMethod",
    "@context": ["https://www.w3.org/ns/credentials/v2"], "proofValue": "z…"
  }
}
```

Proof: the proof without `proofValue` (with the document's `@context` copied into it) and the document without
`proof` are each canonicalized with RFC 8785 and hashed with SHA-256; the Ed25519 signature is over the proof hash
followed by the document hash, written as base58btc with the multibase prefix `z`. The verification method is a
`did:key` (multicodec `0xed01`) whose fragment repeats the key. Verfy's implementation reproduces Example 38 of
vc-di-eddsa (`tests/test_release_050.py`).

Checked by `verfy passport verify`: the proof; `issuer` equals the signer; `validFrom` ≤ now ≤ `validUntil`; the
subject is an Ed25519 `did:key`; with a revocation list, its `id` is not listed.

**Revocation list:** a credential of type `VerfyPassportRevocationList` from the same issuer, signed the same way, with
`credentialSubject.revoked` the list of withdrawn passport ids. A list signed by anyone else is ignored.

## Task mandate

A task mandate is a `verfy.delegation/1` hand-over (signed as in [receipt.md](receipt.md): Ed25519 over the canonical
JSON without `sig`) whose signer is the owner and which carries a `mandate` object:

| Field | Meaning |
| --- | --- |
| `id` | `mnd_` and 16 hex digits |
| `from_kid`, `from_public` | the owner's key |
| `to_agent`, `to_kid` | the agent and the only key that may work under it |
| `issued_at`, `expires_at` | at most 7 days apart |
| `tools` | optional: the actions it may take (`*` patterns) |
| `rules` | action rules ([rules.md](rules.md)) derived from the terms: `ID-ask` (`over`), `ID-budget` (`total`), `ID-no-KIND` |
| `mandate.task` | what the agent is to do |
| `mandate.root`, `mandate.owner` | the first mandate's id and its owner's key id, kept down the chain |
| `mandate.budget`, `currency`, `ask_over`, `deny_kinds` | optional terms |

A hand-over under it (signed by the agent's key, `parent` = digest of the mandate) copies `mandate`. A chain is valid
when each link is signed by the key the previous one handed to, names it, ends no later, allows no more tools, keeps
its rules as a prefix, keeps `task` and `root`, has a budget no larger and forbids at least the same kinds; with the
owner's key, the first link is signed by it; no link's `id` or `root` is on the owner's revocation list.

**Revocation list:** `{"v": "verfy.mandaterevoke/1", "owner_kid", "owner_public", "revoked": [{"id", "at", "reason"}], "sig"}`,
signed by the owner. Only a list whose `owner_kid` is the mandate's `owner` counts.
