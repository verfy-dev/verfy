# `verfy.completeness/1`

Whether every tool call an agent made reached Verfy, and whether the ledger is still what it said before. Written by
`verfy completeness`; `--sign` signs it.

## How calls are matched

- **By arguments** (Claude Code): a receipt keeps `action.args_sha256`, the SHA-256 of the canonical JSON of
  `{"salt": <base64url key salt>, "value": <arguments>}` (`receipts.salted_digest`). The same mapping the hook uses
  turns each `tool_use` in the transcript into those arguments, so the hash can be made again.
- **By call id** (every agent whose hook sends one, from 0.67.0): the hook writes, for each call it records,
  `{"call": <first 32 hex of SHA-256("verfy-call:" + id)>, "agent": …, "at": …}` to `~/.verfy/call-index.jsonl`; the id is
  Claude Code's `tool_use_id`, Codex's `call_id` or Gemini CLI's tool call id. A call in the transcript whose id hashes
  to one in the index was seen.
- A Codex or Gemini call made before that agent's first indexed call is not reported as unseen (its hook may not send
  an id); it is counted under `not_matched`.

## How the ledger is checked

Each run appends the ledger's head, `{"seq", "hash", "id", "at"}` with `hash` the receipt's digest, to
`~/.verfy/heads.jsonl`, then checks that every head recorded before is still in the ledger with the same digest. A
missing one means the ledger was cut short; a different one, that it was rewritten. The hash chain alone cannot show
either.

## The result

```json
{
  "type": "verfy.completeness/1",
  "ok": false,
  "receipts": 6037,
  "chain_ok": true,
  "chain_errors": [],
  "heads": [],
  "head": { "seq": 6036, "hash": "…", "id": "rcpt_…", "at": "…" },
  "calls": 412,
  "observed": 410,
  "unobserved": [{ "session": "…", "tool": "Bash", "agent": "claude-code", "at": "…", "cwd": "…", "args_sha256": "…" }],
  "before_verfy": 0,
  "not_matched": {},
  "kid": "atl_…",
  "public": "…",
  "at": "…",
  "sig": "…"
}
```

The signature is Ed25519 over the canonical JSON of every field but `sig`, as for receipts. `unobserved` lists at most
200 calls in a signed result.
