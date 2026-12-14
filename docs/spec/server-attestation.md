# `verfy.server-attestation/1` and `verfy-attest/1`

What an MCP server is, signed: the program it runs, the script it is given, the package and version a launcher
fetches, the container image and its digest, or, for a remote server, its URL and the key its TLS certificate holds.
`verfy attest server` writes one; `verfy proxy --attest` refuses to start a server that is not what was pinned.

## The statement

```json
{
  "type": "verfy.server-attestation/1",
  "server": "github",
  "identity": {
    "parts": {
      "program": { "name": "npx", "path": "/usr/local/bin/npx", "sha256": "…" },
      "package": { "ecosystem": "npm", "spec": "@modelcontextprotocol/server-github@1.2.3", "exact": true }
    },
    "unpinned": [],
    "digest": "sha256:…"
  },
  "sandbox": "contain",
  "at": "2026-12-14T10:00:00Z",
  "kid": "atl_…",
  "public": "<base64url Ed25519 public key>",
  "sig": "<base64url Ed25519 signature>"
}
```

| Field | Meaning |
| --- | --- |
| `identity.parts.program` | The file the command starts, and its SHA-256 (`null` when it cannot be read) |
| `identity.parts.script` | The script an interpreter is given (`node server.js`), and its SHA-256 |
| `identity.parts.package` | What `npx`, `bunx`, `pnpm dlx`, `uvx` or `pipx run` fetches; `exact` is true only for one exact version |
| `identity.parts.image` | A container image and its `@sha256:` digest, when the reference has one |
| `identity.parts.url`, `identity.parts.tls` | A remote server: its URL; the SHA-256 of its certificate, of the certificate's SubjectPublicKeyInfo (`spki_sha256`), its subject, issuer, expiry and TLS version |
| `identity.unpinned` | Each part that can change without the digest changing: a package with no exact version, an image with no digest, a remote server |
| `identity.digest` | `sha256:` of the canonical JSON (sorted keys, no whitespace, numbers as JavaScript writes them; see [receipt.md](receipt.md)) of the parts that decide what runs: the program's hash, the package spec, the image reference, the script's hash and the arguments; for a remote server, the URL and the key's hash |
| `sandbox` | `none`, `watch` or `contain`: how the server was run |

The signature is Ed25519 over the canonical JSON of every field but `sig`. `kid` is the key id of `public`
(`atl_` and the first 16 hex characters of its SHA-256). A verifier that is given the expected key checks that
`kid` names it; without one it can only say which key signed.

## The pin file

`verfy.attest.json`, in the project:

```json
{ "format": "verfy-attest/1", "servers": { "github": { "digest": "sha256:…", "parts": { … }, "unpinned": [], "pinned_at": "…" } } }
```

A server listed there starts only when its digest now equals the pinned one. A remote server pinned there is checked
again every ten minutes while the gateway runs; a different key stops the gateway.
