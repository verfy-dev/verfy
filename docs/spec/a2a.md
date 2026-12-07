# `verfy.a2a/1`: signed messages between agents

When one agent hands work or an answer to another (over A2A, a queue, an MCP tool or a file), the receiver cannot
tell who wrote it, whether it changed on the way, whether it is an old message sent again, or whether the sender may
ask for this at all. A `verfy.a2a/1` message answers each. It sits inside whatever carries it; it does not replace A2A
or MCP.

```json
{
  "v": "verfy.a2a/1",
  "id": "msg_00f4a00aa9af9058",
  "nonce": "e67edcba4a1c7362765435596adfbbb5",
  "from_kid": "atl_418a9944d54ceb73",
  "from_public": "hm73clCVEyqz-vaSL3BYcJsnRyqd6mOUFIbYH1jFEcQ",
  "to_kid": "atl_8c6354abe6a1eb74",
  "issued_at": "2026-12-07T17:37:21Z",
  "expires_at": "2026-12-07T17:42:21Z",
  "body": {"task": "x"},
  "body_sha256": "sha256:cd09025192232dfb4074bdfeb1dd279054444614039c6c4d29ff683eee635047",
  "delegation": { "…": "optional: the hand-over or task mandate the sender works under" },
  "sig": "<base64url Ed25519 signature>"
}
```

| Field | Meaning |
| --- | --- |
| `id` | `msg_` and 16 random hex characters |
| `nonce` | 32 random hex characters; a receiver accepts each nonce once |
| `from_kid`, `from_public` | The sender's agent key (`verfy agent create`): its key id and its 32-byte Ed25519 public key in base64url |
| `to_kid` | The one key the message is for |
| `issued_at`, `expires_at` | RFC 3339 UTC; at most 3600 seconds apart |
| `body` | Any JSON value |
| `body_sha256` | `sha256:` of the canonical JSON of `body` |
| `delegation` | Optional. A `verfy.delegation/1` hand-over or task mandate ([passport.md](passport.md)) whose `to_kid` is the sender |
| `sig` | Ed25519 over the canonical JSON of every other field |

## Checking a message

A receiver refuses the message, with every reason, unless all of these hold:

1. `v` is `verfy.a2a/1`, `from_kid` is the key id of `from_public`, and `sig` checks with `from_public`.
2. `body_sha256` is the hash of `body`.
3. `to_kid` is the receiver's own key id.
4. The sender is one the receiver accepts, named by key id, by `did:key`, or by a Verfy Passport (its subject).
5. `expires_at` has not passed, `issued_at` is at most 120 seconds in the future, and the two are at most an hour
   apart.
6. A `delegation`, when present, names the sender as its `to_kid` and has not ended.
7. The `nonce` was not seen before. The receiver keeps each nonce until its message's end, so a replay is refused and
   the store stays small.

Then the body is read for text written as instructions (the injection reader). A body that holds some does not stop
the message, but marks the receiving session: risky actions after it need a person (VFY-SESSION-002).

In Python, `Recorder.send_to(agent, body)` seals and records a message, and `Recorder.receive(msg, accept=[...])`
checks one and records it, refused or accepted. Each side's receipt holds the message id and the body's hash, not the
body.
