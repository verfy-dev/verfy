# Audit brief

For a security firm, a researcher or a customer's security team that tests Verfy. It says what Verfy claims, where
the trust boundaries are, where we think the weak places are, and how to build and test it. **Verfy has not had an
independent security audit or penetration test yet.** Everything here was written by the people who build Verfy; the
only test so far is our own ([SECURITY_TEST_2026-11.md](../SECURITY_TEST_2026-11.md)).

If you want to test Verfy, or fund a test, write to security@verfy.dev. Report what you find as in
[SECURITY.md](../../SECURITY.md) (private reporting, 90 days, safe harbor).

## What Verfy claims, and what it does not

Verfy checks what an AI agent is about to do (a shell command, a file write, a URL, an MCP tool call, a payment)
against fixed rules and a policy, before it runs, and signs a receipt for each decision. It claims:

1. A call that reaches Verfy is answered deny, ask or allow by fixed rules; nothing an agent sends makes the check
   fail open (it fails to ask, or to deny with `fail_mode`).
2. An agent cannot switch Verfy off through the paths the rules know (hook settings, the policy, `verfy.lock`,
   `~/.verfy`, the Verfy install, person-only commands).
3. A receipt chain that was edited, cut, reordered or signed by another key fails `verfy verify`.
4. A changed MCP tool definition is not shown to the agent until a person approves it (`verfy.lock`).
5. In Verfy Cloud, one organization cannot read or change another's data, and a device can only act for its own
   organization.

It does **not** claim to catch every attack: the rules are patterns, and
[SECURITY_LIMITATIONS.md](../SECURITY_LIMITATIONS.md) lists what gets through by design. A finding there is not a
bypass; a way past one of the five claims above is.

## Components and trust boundaries

| Component | Where | Trusts | Untrusted input |
| --- | --- | --- | --- |
| Rule engine (`precheck.py`, its twin `js/verfy-engine.mjs`) | the developer's machine | the policy | every tool call an agent sends |
| Hooks (`hook.py`, `hookenv.py`, `entry.py`) | started by the agent for each call | the agent's hook input format | the whole hook input (stdin) |
| Script reader (`scripts.py`) | inside the hook | | scripts in the project and written by the agent |
| Result reader (`injection.py`, 0.42.0) | the PostToolUse hook, the gateway | | every tool result: pages, files, command output |
| MCP gateway (`gateway.py`, `bridge.py`) | between agent and MCP server | the policy, `verfy.lock` | the server's tool lists and answers, the client's requests |
| Network proxy (`egress.py`, 0.42.0) | 127.0.0.1, for `verfy run --proxy` | the policy | requests from any local program |
| Landlock (`landlock.py`) | Linux kernel | the kernel | the command it runs |
| Receipts (`receipts.py`, `ed25519.py`, `canonical.py`) | `~/.verfy/ledger.jsonl` | the key in `~/.verfy/key.json` | ledgers handed to `verfy verify` |
| Verifiers (`verifiers/` Go and Rust) | anyone's machine | | ledgers |
| Verfy Cloud | Vercel, Supabase (Postgres with row-level security) | Supabase Auth | browsers, device API calls, webhooks, SCIM, SAML responses |

The agent itself is the attacker in the main model: it may be steered by text it read (prompt injection) or by a
changed tool, and it may try variants of a blocked action. A person at a terminal is trusted. Someone who controls the
developer's account can remove Verfy; Verfy makes that visible (Cloud sees a device go quiet), not impossible.

## Where we would look first

- **Shell parsing** (`parse_shell`, `check_shell`): quoting, here-documents, `$(...)`, aliases, `env`, `busybox`,
  `xargs`, encoded strings, Windows commands (pattern-based, weaker). A command that does what a rule names and is
  allowed is a bypass.
- **Self-protection** (`self_protect` in `data/patterns.json`, `PERSON_ONLY` in `precheck.py`): any way for a tool
  call to change hook settings, the policy, `verfy.lock` or `~/.verfy`, or to run a person-only command.
- **The two engines**: the Python and JavaScript engines must agree (`tests/fixtures/*.json`, nightly comparison on
  generated cases). A case where one allows what the other stops is a bug in one of them.
- **Path handling**: symlinks, `..`, case on Windows and macOS, `/c/...` Git Bash forms, UNC paths, `~user`.
- **URLs**: number forms of addresses, IPv6, userinfo, DNS names that point inside (the proxy resolves and checks the
  address; the hook cannot).
- **Receipts**: canonical JSON, duplicate keys (`strict_loads`), signature malleability, the chain and its checkpoint.
- **Gateway**: JSON-RPC edge cases (ids, batches, notifications), tool list changes mid-session, large messages.
- **Verfy Cloud**: row-level security on every table, the device API's token checks, approvals and passkeys
  (WebAuthn), SCIM tokens, SAML responses (signature wrapping, replay, audience, the domain check), webhooks (SSRF).

## Build and test

```bash
git clone https://github.com/verfy-dev/verfy && cd verfy/verfy-cli
python -m pip install -e .            # no dependencies
python -m unittest discover -s tests  # the unit tests (Linux, macOS, Windows)
node tests/test_engine.mjs            # the JavaScript engine against the shared fixtures
verfy check "rm -rf ~"                 # one decision, with its rules
verfy check --tool fetch_url --args '{"url": "http://169.254.169.254/"}'
verfy redteam                          # the built-in attack set against your policy
python tests/fuzz_precheck.py -max_total_time=300   # Atheris (pip install atheris), Linux
```

The Cloud is a separate, private repository; a tester of the Cloud gets access to a test organization on request.

## What we already know

- [SECURITY_LIMITATIONS.md](../SECURITY_LIMITATIONS.md): every known limit, release by release.
- [SECURITY_TEST_2026-11.md](../SECURITY_TEST_2026-11.md): our own attack test and what it found.
- [REAUDIT.md](REAUDIT.md): the three outside reviews (of 0.71.0, 0.73.0 and 0.74.0), what each found, the fix, and
  `scripts/reaudit.py`, which replays every finding on your machine and lets you try your own variants.
- [CHALLENGE.md](CHALLENGE.md): the re-audit challenge: what counts as a finding, and where to start.
- Advisories: [verfy.dev/advisories](https://verfy.dev/advisories) and `advisories/` in this repository.
- Continuous checks in this repository: CodeQL, OpenSSF Scorecard, secret scanning, `pip-audit`, hash-pinned CI
  tools, Sigstore attestations on every release, fuzzing (every test run, and nightly with Atheris and the engine
  comparison).
