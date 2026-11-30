# Passkey approval proofs (`decision.approval`, `verfy.approval-proof/1`)

When a person approves an agent's action in Verfy Cloud with a passkey (Face ID, a fingerprint, a security key), the
receipt of that action carries the approval and the passkey's signature, so anyone can check offline that this passkey
approved these arguments. Written by the gateway and the SDK's `Recorder` since 0.31.0; checked by `verfy verify`, the
JavaScript engine (`checkApprovals`), the Go package (`verfy.CheckApprovals`) and the Rust crate
(`verfy_verify::check_approvals`).

## `decision.approval`

```json
{
  "id": "apr_…",
  "origin": "https://verfy.dev",
  "required": 2,
  "proofs": [{
    "v": "verfy.approval-proof/1",
    "method": "passkey",
    "decision": "approve",
    "user_id": "…",
    "credential_id": "…",
    "alg": -7,
    "public_key": {"kty": "EC", "crv": "P-256", "x": "…", "y": "…"},
    "client_data_json": "…",
    "authenticator_data": "…",
    "signature": "…"
  }]
}
```

| Field | Meaning |
| --- | --- |
| `id` | The approval request's id in Verfy Cloud (at most 64 characters) |
| `origin` | The site the passkey was used on |
| `required` | How many distinct approvals the organization's rule asked for: 1 or 2 |
| `proofs` | At most two proofs, one per approver |
| `decision` | `approve` or `reject` |
| `user_id` | The Verfy Cloud account the passkey is registered to |
| `alg` | COSE algorithm: `-7` ES256 (P-256), `-8` EdDSA (Ed25519), `-257` RS256 |
| `public_key` | The passkey's public key as a JWK |
| `client_data_json`, `authenticator_data`, `signature` | The WebAuthn assertion, base64url. Bounded: 2048, 1024 and 1024 characters; `credential_id` 1400 |

## The challenge

```
base64url( SHA-256( "verfy-approval/1" LF id LF args_sha256 LF decision LF user_id ) )
```

where LF is one line feed, `id` is `decision.approval.id`, `args_sha256` is the receipt's own `action.args_sha256` and
`decision` is `approve` or `reject`. Because it covers the arguments' hash, a proof made for one call cannot be moved to
another.

## Checking one proof

A verifier MUST check, and report each failure:

1. `v` is `verfy.approval-proof/1` and `method` is `passkey`; `decision` is `approve` or `reject`.
2. `client_data_json` decodes to JSON with `type` `webauthn.get` and `challenge` equal to the value above.
3. Its `origin` equals `decision.approval.origin`, and `crossOrigin` is not `true`.
4. The first 32 bytes of `authenticator_data` are SHA-256 of the origin's host name (the relying party id).
5. The flags byte (offset 32) has User Present (`0x01`) and User Verified (`0x04`) set.
6. `signature` verifies over `authenticator_data || SHA-256(client_data_json)` with `public_key` under `alg`. ES256
   signatures are DER-encoded, as WebAuthn returns them.

## What a proof does not show

Whose passkey it is. Verfy Cloud registered the key to the account `user_id` names, and the receipt that carries the
proof is signed by the device that asked; binding an account to a person is the organization's job.

Test vectors: `verfy-cli/tests/fixtures/passkey_proofs.json` (made with node:crypto).
